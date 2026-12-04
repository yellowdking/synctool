package client

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"time"

	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

const (
	maxSealedHeaderFutureSkewSec = int64(600)
	recvCheckpointTTLSec         = int64(7 * 86400)
)

type replayWatermarkKeyStore interface {
	GetReplayWatermark() (int64, error)
}

// --- Parcel preparation & streaming chunk engine ---

type preparedBlob struct {
	PartID  uint32
	BlobKey [32]byte
	Desc    envelope.BlobDescriptor
	Input   envelope.BlobInput
}

type preparedParcel struct {
	MsgIDRaw     [16]byte
	MsgID        string
	CreatedAt    int64
	Manifest     envelope.Manifest
	ManifestUTF8 []byte
	ManifestPad  []byte
	ManifestSHA  [32]byte
	Blobs        []preparedBlob
	Parts        []envelope.PartLayout
	TotalEnc     int64
}

func (p *preparedParcel) Zero() {
	if p == nil {
		return
	}
	for i := range p.Blobs {
		clear(p.Blobs[i].BlobKey[:])
	}
	clear(p.ManifestUTF8)
	clear(p.ManifestPad)
}

func (c *Client) prepareParcel(input envelope.ParcelInput, blocksPerChunk int) (*preparedParcel, error) {
	if len(input.Blobs) > envelope.MaxBlobs {
		return nil, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0, fmt.Sprintf("blobs count exceeds max %d", envelope.MaxBlobs), nil)
	}
	if blocksPerChunk <= 0 {
		blocksPerChunk = 16
	}
	msgIDSlice, err := synccrypto.GenerateRandomBytes(synccrypto.MsgIDRawSize)
	if err != nil {
		return nil, envelope.WrapError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "generate msg_id", err)
	}
	var msgIDRaw [16]byte
	copy(msgIDRaw[:], msgIDSlice)
	clear(msgIDSlice)
	msgIDHex := hex.EncodeToString(msgIDRaw[:])

	appID := input.AppID
	if appID == "" {
		appID = c.appID
	}
	schema := input.Schema
	if schema == "" {
		schema = "generic.parcel.v1"
	}
	// ST-P1-6: Strictly use local wall clock for signed Manifest.CreatedAt & SealedHeader.CreatedAt (never relay-adjusted X-Sync-TS).
	createdAt := time.Now().Unix()

	blobs := make([]preparedBlob, 0, len(input.Blobs))
	wipeBlobs := func() {
		for i := range blobs {
			clear(blobs[i].BlobKey[:])
		}
	}
	descs := make([]envelope.BlobDescriptor, 0, len(input.Blobs))
	for i, bi := range input.Blobs {
		partID := uint32(i + 1)
		rc, size, err := bi.OpenStream()
		if err != nil {
			wipeBlobs()
			return nil, err
		}
		h := sha256.New()
		n, copyErr := io.CopyBuffer(h, rc, make([]byte, 64*1024))
		_ = rc.Close()
		if copyErr != nil {
			wipeBlobs()
			return nil, envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "hash blob stream", copyErr)
		}
		if size >= 0 && n != size {
			size = n
		}
		bkSlice, err := synccrypto.GenerateRandomBytes(32)
		if err != nil {
			wipeBlobs()
			return nil, envelope.WrapError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "generate blob key", err)
		}
		var bk [32]byte
		copy(bk[:], bkSlice)
		clear(bkSlice)

		role := bi.Role
		if role == "" {
			role = "file"
		}
		name := bi.Name
		if name == "" && bi.FilePath != "" {
			name = filepath.Base(bi.FilePath)
		}
		if name == "" {
			name = fmt.Sprintf("part_%d.bin", partID)
		}
		mimeType := bi.MIME
		if mimeType == "" {
			mimeType = "application/octet-stream"
		}
		enc := bi.Encoding
		if enc == "" {
			enc = "identity"
		}
		desc := envelope.BlobDescriptor{
			PartID:   partID,
			Role:     role,
			Name:     name,
			MIME:     mimeType,
			Size:     size,
			SHA256:   hex.EncodeToString(h.Sum(nil)),
			Key:      base64.RawURLEncoding.EncodeToString(bk[:]),
			Encoding: enc,
			Meta:     bi.Meta,
		}
		blobs = append(blobs, preparedBlob{PartID: partID, BlobKey: bk, Desc: desc, Input: bi})
		descs = append(descs, desc)
	}

	manifest := envelope.Manifest{
		EnvelopeVersion: envelope.EnvelopeVersion,
		MsgID:           msgIDHex,
		AppID:           appID,
		Schema:          schema,
		CreatedAt:       createdAt,
		Sender: envelope.SenderInfo{
			DeviceID: c.deviceKeys.DeviceID,
			Label:    c.deviceLabel,
			Platform: c.platform,
		},
		InlinePayload: input.InlinePayload,
		Blobs:         descs,
	}
	manifestUTF8, err := envelope.MarshalManifest(&manifest)
	if err != nil {
		wipeBlobs()
		return nil, err
	}
	manifestPad, err := synccrypto.PadManifest(manifestUTF8)
	if err != nil {
		clear(manifestUTF8)
		wipeBlobs()
		return nil, envelope.WrapError(envelope.ErrCodeManifestInvalid, false, 0, "pad manifest", err)
	}
	manifestSHA := sha256.Sum256(manifestUTF8)

	parts := make([]envelope.PartLayout, 0, 1+len(blobs))
	p0Enc := synccrypto.EncryptedPartSize(int64(len(manifestPad)))
	parts = append(parts, envelope.PartLayout{
		PartID:     0,
		TotalBytes: p0Enc,
		ChunkCount: synccrypto.TransportChunkCount(p0Enc, blocksPerChunk),
	})
	totalEnc := p0Enc
	for _, b := range blobs {
		encSz := synccrypto.EncryptedPartSize(b.Desc.Size)
		parts = append(parts, envelope.PartLayout{
			PartID:     b.PartID,
			TotalBytes: encSz,
			ChunkCount: synccrypto.TransportChunkCount(encSz, blocksPerChunk),
		})
		totalEnc += encSz
	}

	return &preparedParcel{
		MsgIDRaw:     msgIDRaw,
		MsgID:        msgIDHex,
		CreatedAt:    createdAt,
		Manifest:     manifest,
		ManifestUTF8: manifestUTF8,
		ManifestPad:  manifestPad,
		ManifestSHA:  manifestSHA,
		Blobs:        blobs,
		Parts:        parts,
		TotalEnc:     totalEnc,
	}, nil
}

// streamUploadPart reads plaintext sequentially in 64 KiB atomic blocks, packs blocksPerChunk blocks
// into each transport chunk buffer (<= 2 MiB), and invokes putChunk(txIdx, chunkBytes).
// Memory stays strictly O(blocksPerChunk * 64 KiB) even for multi-GB videos.
func streamUploadPart(
	r io.Reader,
	plaintextSize int64,
	encKey [32]byte,
	noncePrefix [7]byte,
	msgIDRaw [16]byte,
	partID uint32,
	blocksPerChunk int,
	startTxIdx int,
	putChunk func(txIdx int, chunkBytes []byte) error,
) error {
	sc, err := synccrypto.NewStreamCipher(encKey, noncePrefix, msgIDRaw, partID)
	if err != nil {
		return envelope.WrapError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "init stream cipher", err)
	}
	totalBlocks := synccrypto.TotalBlocks(plaintextSize)
	ptBuf := make([]byte, synccrypto.ChunkPlaintextMax)
	defer clear(ptBuf)
	chunkBuf := make([]byte, 0, blocksPerChunk*synccrypto.ChunkCiphertextMax)

	var blockIdx uint32
	txIdx := 0
	for blockIdx < totalBlocks {
		isFinal := blockIdx == totalBlocks-1
		wantPT := synccrypto.ChunkPlaintextMax
		if isFinal {
			if plaintextSize == 0 {
				wantPT = 0
			} else {
				wantPT = int(((plaintextSize - 1) % synccrypto.ChunkPlaintextMax) + 1)
			}
		}
		var ptSlice []byte
		if wantPT > 0 {
			if _, err := io.ReadFull(r, ptBuf[:wantPT]); err != nil {
				return envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "read blob plaintext block", err)
			}
			ptSlice = ptBuf[:wantPT]
		}
		if txIdx >= startTxIdx {
			chunkBuf, err = sc.SealBlockAt(blockIdx, isFinal, ptSlice, chunkBuf)
			if err != nil {
				return envelope.WrapError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "seal block", err)
			}
		}
		blockIdx++
		atBoundary := (int(blockIdx)%blocksPerChunk == 0) || blockIdx == totalBlocks
		if atBoundary {
			if txIdx >= startTxIdx {
				if err := putChunk(txIdx, chunkBuf); err != nil {
					return err
				}
				chunkBuf = chunkBuf[:0]
			}
			txIdx++
		}
	}
	return nil
}

// decryptChunkIntoStream splits a transport chunk into 65,552 B atomic blocks, decrypts each block,
// enforces ST-P0-2 sawFinal & totalBlocks hard stops, and writes verified plaintext to w.
// When expectedPlaintextSize >= 0, the final block's exact ciphertext length is enforced before decryption.
func decryptChunkIntoStream(
	sc *synccrypto.StreamCipher,
	chunkBytes []byte,
	startBlockIdx uint32,
	totalBlocks uint32,
	expectedPlaintextSize int64,
	isLastTransportChunk bool,
	w io.Writer,
) (blocksDone uint32, bytesWritten int64, sawFinal bool, err error) {
	if len(chunkBytes) == 0 {
		return 0, 0, false, envelope.NewError(envelope.ErrCodeStreamTruncated, false, 0, "empty transport chunk", nil)
	}
	off := 0
	blk := startBlockIdx
	ptBuf := make([]byte, 0, synccrypto.ChunkPlaintextMax)
	defer func() {
		clear(ptBuf[:cap(ptBuf)])
	}()
	for off < len(chunkBytes) {
		if sawFinal {
			return blocksDone, bytesWritten, false, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "trailing bytes after authenticated final block", synccrypto.ErrIntegrityMismatch)
		}
		if totalBlocks > 0 && blk >= totalBlocks {
			return blocksDone, bytesWritten, false, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "stream block index exceeded declared total blocks", synccrypto.ErrIntegrityMismatch)
		}
		rem := len(chunkBytes) - off
		isFinal := false
		if totalBlocks > 0 {
			isFinal = (blk == totalBlocks-1)
		}
		take := synccrypto.ChunkCiphertextMax
		if isFinal && expectedPlaintextSize >= 0 {
			wantFinalPT := 0
			if expectedPlaintextSize > 0 {
				wantFinalPT = int(((expectedPlaintextSize - 1) % synccrypto.ChunkPlaintextMax) + 1)
			}
			wantFinalCT := wantFinalPT + synccrypto.AEADTagLen
			if rem < wantFinalCT {
				return blocksDone, bytesWritten, false, envelope.WrapError(envelope.ErrCodeStreamTruncated, false, 0, "truncated final stream block", synccrypto.ErrStreamTruncated)
			}
			take = wantFinalCT
		} else {
			if rem < take {
				take = rem
			}
			if totalBlocks == 0 && isLastTransportChunk && (off+take == len(chunkBytes)) {
				isFinal = true
			}
		}
		if !isFinal && blk == math.MaxUint32 {
			return blocksDone, bytesWritten, false, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "stream block counter overflow", synccrypto.ErrIntegrityMismatch)
		}
		pt, decErr := sc.OpenBlockAt(blk, isFinal, chunkBytes[off:off+take], ptBuf[:0])
		if decErr != nil {
			if isFinal {
				return blocksDone, bytesWritten, false, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "decrypt final stream block", decErr)
			}
			return blocksDone, bytesWritten, false, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "decrypt stream block", decErr)
		}
		if isFinal && off+take < len(chunkBytes) {
			return blocksDone, bytesWritten, false, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "trailing bytes after authenticated final block", synccrypto.ErrIntegrityMismatch)
		}
		if len(pt) > 0 {
			nw, werr := w.Write(pt)
			bytesWritten += int64(nw)
			if werr != nil {
				return blocksDone, bytesWritten, false, envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "write decrypted block", werr)
			}
		}
		off += take
		if isFinal {
			sawFinal = true
			blocksDone++
			break
		}
		blk++
		blocksDone++
	}
	return blocksDone, bytesWritten, sawFinal, nil
}

func (c *Client) openAndVerifySealedHeader(hdrBytes []byte) (*synccrypto.SealedHeaderOpenResult, error) {
	_, msgIDHex, err := synccrypto.ParseClearHeaderMsgID(hdrBytes)
	if err != nil {
		return nil, envelope.WrapError(envelope.ErrCodeCryptoSignatureInvalid, false, 0, "parse sealed_header", err)
	}
	seen, err := c.keyStore.HasSeenMsgID(msgIDHex)
	if err != nil {
		return nil, err
	}
	if seen {
		return nil, envelope.NewError(envelope.ErrCodeMsgReplayDetected, false, 0, "msg_id already processed (replay rejected)", map[string]any{"msg_id": msgIDHex})
	}
	opened, err := synccrypto.Open0RTTHeader(c.deviceKeys, hdrBytes, func(senderID string) (ed25519.PublicKey, error) {
		card, err := c.keyStore.GetDevice(senderID)
		if err != nil || card == nil || card.Revoked {
			return nil, synccrypto.ErrUntrustedSender
		}
		pk, err := base64.RawURLEncoding.DecodeString(card.SignPK)
		if err != nil || len(pk) != ed25519.PublicKeySize {
			return nil, synccrypto.ErrInvalidKeyLength
		}
		return ed25519.PublicKey(pk), nil
	})
	if err != nil {
		if errors.Is(err, synccrypto.ErrUntrustedSender) {
			return nil, envelope.WrapError(envelope.ErrCodeDeviceUntrusted, false, 0, "sender device untrusted or revoked", err)
		}
		if errors.Is(err, synccrypto.ErrDecryptFailed) {
			return nil, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "decrypt sealed_header", err)
		}
		return nil, envelope.WrapError(envelope.ErrCodeCryptoSignatureInvalid, false, 0, "verify sealed_header", err)
	}

	// ST-P1-7: Enforce Flow 2 SealedHeader.CreatedAt freshness window [max(localNow - 30*86400, watermark), localNow + 600].
	localNow := time.Now().Unix()
	minAllowed := localNow - int64(envelope.DefaultSeenMsgRetentionDays)*86400
	if wms, ok := c.keyStore.(replayWatermarkKeyStore); ok {
		if wm, werr := wms.GetReplayWatermark(); werr == nil && wm > minAllowed {
			minAllowed = wm
		}
	}
	maxAllowed := localNow + maxSealedHeaderFutureSkewSec
	if opened.CreatedAt < minAllowed || opened.CreatedAt > maxAllowed {
		opened.Zero()
		return nil, envelope.NewError(envelope.ErrCodeMsgReplayDetected, false, 0,
			"sealed_header created_at outside allowed freshness window",
			map[string]any{
				"msg_id":      opened.MsgID,
				"created_at":  opened.CreatedAt,
				"min_allowed": minAllowed,
				"max_allowed": maxAllowed,
			})
	}
	return opened, nil
}

// suppress unused import if context is only used in client_pull.go
var _ context.Context
