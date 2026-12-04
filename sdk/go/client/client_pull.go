package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

// --- Shared decryption & verification helpers ---

func (c *Client) pullAndVerifyManifest(
	msgIDRaw [16]byte,
	msgIDHex string,
	p0Key [32]byte,
	p0NP [7]byte,
	p0Layout envelope.PartLayout,
	opened *synccrypto.SealedHeaderOpenResult,
	fetchChunk func(txIdx int) ([]byte, error),
) (*envelope.Manifest, [32]byte, error) {
	var zeroSHA [32]byte
	// Anti-OOM hard cap before allocating or downloading any part_id=0 chunks.
	if p0Layout.TotalBytes <= 0 || p0Layout.TotalBytes > envelope.MaxEncryptedManifestBytes || p0Layout.ChunkCount < 1 || p0Layout.ChunkCount > envelope.MaxManifestChunks {
		return nil, zeroSHA, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0, fmt.Sprintf("part_id=0 layout out of bounds (bytes=%d chunks=%d)", p0Layout.TotalBytes, p0Layout.ChunkCount), nil)
	}
	sc, err := synccrypto.NewStreamCipher(p0Key, p0NP, msgIDRaw, 0)
	if err != nil {
		return nil, zeroSHA, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "init manifest stream cipher", err)
	}
	var padded bytes.Buffer
	defer func() {
		clear(padded.Bytes())
	}()
	var blkIdx uint32
	var encRead int64
	sawFinal := false
	for tx := 0; tx < p0Layout.ChunkCount; tx++ {
		if sawFinal {
			return nil, zeroSHA, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "manifest stream has trailing chunks after final block", synccrypto.ErrIntegrityMismatch)
		}
		chunkBytes, err := fetchChunk(tx)
		if err != nil {
			return nil, zeroSHA, err
		}
		encRead += int64(len(chunkBytes))
		if encRead > p0Layout.TotalBytes || encRead > envelope.MaxEncryptedManifestBytes {
			return nil, zeroSHA, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0, "part_id=0 stream exceeded declared or maximum manifest byte budget", nil)
		}
		nBlk, _, isFin, err := decryptChunkIntoStream(sc, chunkBytes, blkIdx, 0, -1, tx == p0Layout.ChunkCount-1, &padded)
		if err != nil {
			return nil, zeroSHA, err
		}
		blkIdx += nBlk
		if isFin {
			sawFinal = true
			if tx != p0Layout.ChunkCount-1 {
				return nil, zeroSHA, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "manifest final block arrived before declared chunk_count", synccrypto.ErrIntegrityMismatch)
			}
		}
	}
	if !sawFinal {
		return nil, zeroSHA, envelope.NewError(envelope.ErrCodeStreamTruncated, false, 0, "manifest stream missing final block", nil)
	}
	if encRead != p0Layout.TotalBytes {
		return nil, zeroSHA, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0, "part_id=0 encrypted byte total mismatch", nil)
	}
	rawManifest, err := synccrypto.UnpadManifest(padded.Bytes())
	if err != nil {
		return nil, zeroSHA, envelope.WrapError(envelope.ErrCodeStreamTruncated, false, 0, "unpad manifest", err)
	}
	rawSHA := sha256.Sum256(rawManifest)
	if opened != nil {
		if rawSHA != opened.ManifestSHA256 {
			clear(rawManifest)
			return nil, zeroSHA, envelope.NewError(envelope.ErrCodeCryptoSignatureInvalid, false, 0, "manifest SHA-256 does not match signed SealedHeader", nil)
		}
	}
	manifest, err := envelope.ParseManifest(rawManifest)
	clear(rawManifest)
	if err != nil {
		return nil, zeroSHA, err
	}
	if manifest.MsgID != msgIDHex {
		return nil, zeroSHA, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0, "manifest msg_id mismatch", nil)
	}
	if opened != nil {
		if manifest.Sender.DeviceID != opened.SenderDeviceID {
			return nil, zeroSHA, envelope.NewError(envelope.ErrCodeCryptoSignatureInvalid, false, 0, "manifest sender.device_id does not match SealedHeader", nil)
		}
		if manifest.CreatedAt != opened.CreatedAt {
			return nil, zeroSHA, envelope.NewError(envelope.ErrCodeCryptoSignatureInvalid, false, 0, "manifest created_at does not match SealedHeader", nil)
		}
	}
	return manifest, rawSHA, nil
}

func ensureSafeRealDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return envelope.NewError(envelope.ErrCodeStorageIO, false, 0, "temp directory must be a real directory, not a symlink", nil)
		}
	} else if !os.IsNotExist(err) {
		return envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "lstat temp dir", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "create temp dir", err)
	}
	_ = os.Chmod(dir, 0o700)
	return nil
}

func verifyFileSizeAndSHA256(path string, wantSize int64, wantSHAHex string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != wantSize {
		return false
	}
	rf, err := os.Open(path)
	if err != nil {
		return false
	}
	defer rf.Close()
	h := sha256.New()
	gotSize, err := io.CopyBuffer(h, rf, make([]byte, 64*1024))
	if err != nil || gotSize != wantSize {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == wantSHAHex
}

func (c *Client) pullAndVerifyBlobs(
	ctx context.Context,
	itemID string,
	msgIDRaw [16]byte,
	manifest *envelope.Manifest,
	partMap map[uint32]envelope.PartLayout,
	blocksPerChunk int,
	totalBytes int64,
	doneBytes *int64,
	mode string,
	fetchChunk func(partID uint32, txIdx int) ([]byte, error),
	onProgress func(envelope.TransferEvent),
) ([]envelope.ReceivedBlob, error) {
	if len(manifest.Blobs) == 0 {
		return nil, nil
	}

	// ST-P0-2: Validate ALL wire PartLayouts against signed Manifest.Blobs[i] BEFORE creating files or streaming chunks!
	for _, blob := range manifest.Blobs {
		layout, ok := partMap[blob.PartID]
		if !ok {
			return nil, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0, fmt.Sprintf("missing part layout for part_id=%d", blob.PartID), nil)
		}
		wantEnc := synccrypto.EncryptedPartSize(blob.Size)
		totalBlocks := synccrypto.TotalBlocks(blob.Size)
		if layout.TotalBytes != wantEnc {
			return nil, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0,
				fmt.Sprintf("part_id=%d wire total_bytes (%d) does not match signed manifest size (%d -> %d)", blob.PartID, layout.TotalBytes, blob.Size, wantEnc), nil)
		}
		if layout.ChunkCount < 1 || int64(layout.ChunkCount) > int64(totalBlocks) {
			return nil, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0,
				fmt.Sprintf("part_id=%d wire chunk_count (%d) out of valid range 1..%d", blob.PartID, layout.ChunkCount, totalBlocks), nil)
		}
		if blocksPerChunk > 0 {
			wantChunks := synccrypto.TransportChunkCount(wantEnc, blocksPerChunk)
			if layout.ChunkCount != wantChunks {
				return nil, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0,
					fmt.Sprintf("part_id=%d wire chunk_count (%d) does not match expected %d", blob.PartID, layout.ChunkCount, wantChunks), nil)
			}
		}
	}

	if err := ensureSafeRealDir(c.tempDir); err != nil {
		return nil, err
	}
	msgDir := filepath.Join(c.tempDir, manifest.MsgID)
	if err := ensureSafeRealDir(msgDir); err != nil {
		return nil, err
	}
	c.trackMsgDir(msgDir)

	out := make([]envelope.ReceivedBlob, 0, len(manifest.Blobs))
	for _, blob := range manifest.Blobs {
		if err := ctx.Err(); err != nil {
			if mode == "pipe" {
				_ = os.RemoveAll(msgDir)
			}
			return nil, envelope.WrapError(envelope.ErrCodeCancelled, false, 0, "download cancelled", err)
		}
		layout := partMap[blob.PartID]
		wantEnc := synccrypto.EncryptedPartSize(blob.Size)
		totalBlocks := synccrypto.TotalBlocks(blob.Size)

		partPath := filepath.Join(msgDir, fmt.Sprintf("part_%d.part", blob.PartID))
		verifiedPath := filepath.Join(msgDir, fmt.Sprintf("part_%d.verified", blob.PartID))

		// ST-P1-13: On multi-part Mode B resume, skip re-downloading blobs already verified on disk!
		if mode == "spool" && verifyFileSizeAndSHA256(verifiedPath, blob.Size, blob.SHA256) {
			_ = c.keyStore.DeleteCheckpoint("recv", manifest.MsgID, blob.PartID)
			*doneBytes += layout.TotalBytes
			if onProgress != nil {
				onProgress(envelope.TransferEvent{
					Type:           "event",
					Event:          "transfer_progress",
					Stage:          "transferring",
					Direction:      "recv",
					Mode:           mode,
					MsgID:          manifest.MsgID,
					PartID:         blob.PartID,
					PartsTotal:     len(partMap),
					BytesDone:      *doneBytes,
					BytesTotal:     totalBytes,
					PartBytesDone:  layout.TotalBytes,
					PartBytesTotal: layout.TotalBytes,
					Resumed:        true,
					TS:             time.Now().Unix(),
				})
			}
			out = append(out, envelope.ReceivedBlob{
				Descriptor: blob,
				SafePath:   verifiedPath,
				SafeName:   envelope.SanitizeFilename(blob.Name),
			})
			continue
		}

		rawKey, err := base64.RawURLEncoding.DecodeString(blob.Key)
		if err != nil || len(rawKey) != 32 {
			clear(rawKey)
			_ = os.RemoveAll(msgDir)
			return nil, envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0, "invalid blob key", nil)
		}
		encKey, np, err := synccrypto.DeriveBlobPartKeys(msgIDRaw, blob.PartID, rawKey)
		clear(rawKey)
		if err != nil {
			_ = os.RemoveAll(msgDir)
			return nil, err
		}
		sc, err := synccrypto.NewStreamCipher(encKey, np, msgIDRaw, blob.PartID)
		clear(encKey[:])
		if err != nil {
			_ = os.RemoveAll(msgDir)
			return nil, err
		}

		if fi, lerr := os.Lstat(partPath); lerr == nil && !fi.Mode().IsRegular() {
			_ = os.RemoveAll(msgDir)
			return nil, envelope.NewError(envelope.ErrCodeStorageIO, false, 0, "refusing non-regular temp part file", nil)
		}

		// ST-P2-12 & ST-Opt-5: Check resumable checkpoint (strictly NextTxIdx < ChunkCount; promote directly if complete).
		startTx := 0
		var blkIdx uint32
		resumed := false
		if mode == "spool" {
			if cp, _ := c.keyStore.GetCheckpoint("recv", manifest.MsgID, blob.PartID); cp != nil && (cp.ItemID == "" || cp.ItemID == itemID) {
				if cp.NextTxIdx == layout.ChunkCount && verifyFileSizeAndSHA256(partPath, blob.Size, blob.SHA256) {
					_ = c.keyStore.DeleteCheckpoint("recv", manifest.MsgID, blob.PartID)
					_ = os.Remove(verifiedPath)
					if err := envelope.RenameWithRetry(partPath, verifiedPath); err != nil {
						_ = os.RemoveAll(msgDir)
						return nil, envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "atomic finalize verified blob", err)
					}
					*doneBytes += layout.TotalBytes
					if onProgress != nil {
						onProgress(envelope.TransferEvent{
							Type:           "event",
							Event:          "transfer_progress",
							Stage:          "transferring",
							Direction:      "recv",
							Mode:           mode,
							MsgID:          manifest.MsgID,
							PartID:         blob.PartID,
							PartsTotal:     len(partMap),
							BytesDone:      *doneBytes,
							BytesTotal:     totalBytes,
							PartBytesDone:  layout.TotalBytes,
							PartBytesTotal: layout.TotalBytes,
							Resumed:        true,
							TS:             time.Now().Unix(),
						})
					}
					out = append(out, envelope.ReceivedBlob{
						Descriptor: blob,
						SafePath:   verifiedPath,
						SafeName:   envelope.SanitizeFilename(blob.Name),
					})
					continue
				}
				if cp.NextTxIdx > 0 && cp.NextTxIdx < layout.ChunkCount && cp.NextBlockIdx > 0 && cp.NextBlockIdx < totalBlocks {
					if st, statErr := os.Stat(partPath); statErr == nil && st.Mode().IsRegular() && st.Size() == int64(cp.NextBlockIdx)*synccrypto.ChunkPlaintextMax {
						startTx = cp.NextTxIdx
						blkIdx = cp.NextBlockIdx
						resumed = true
					}
				}
			}
		}

		openFlags := os.O_CREATE | os.O_WRONLY
		if !resumed {
			openFlags |= os.O_TRUNC
		}
		f, err := os.OpenFile(partPath, openFlags, 0o600)
		if err != nil {
			if mode == "pipe" {
				_ = os.RemoveAll(msgDir)
			}
			return nil, envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "open temp blob file", err)
		}
		_ = f.Chmod(0o600)
		if resumed {
			if _, err := f.Seek(0, io.SeekEnd); err != nil {
				_ = f.Close()
				return nil, envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "seek temp blob file", err)
			}
		}

		sawFinal := false
		var partDone int64
		if resumed {
			// ST-Opt-5: Seed resumed progress counters with already-verified ciphertext blocks.
			partDone = int64(blkIdx) * synccrypto.ChunkCiphertextMax
			*doneBytes += partDone
		}

		for tx := startTx; tx < layout.ChunkCount; tx++ {
			if sawFinal {
				_ = f.Close()
				_ = os.RemoveAll(msgDir)
				_ = c.keyStore.DeleteCheckpoint("recv", manifest.MsgID, blob.PartID)
				return nil, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "blob stream has trailing chunks after final block", synccrypto.ErrIntegrityMismatch)
			}
			chunkBytes, err := fetchChunk(blob.PartID, tx)
			if err != nil {
				_ = f.Close()
				if mode == "spool" && tx > 0 {
					return nil, envelope.WrapError(envelope.ErrCodeInterruptedResumable, true, 0, "blob download interrupted with checkpoint saved", err)
				}
				if mode == "pipe" {
					_ = os.RemoveAll(msgDir)
				} else if !resumed {
					_ = os.Remove(partPath)
				}
				return nil, err
			}
			if partDone+int64(len(chunkBytes)) > wantEnc {
				_ = f.Close()
				_ = os.RemoveAll(msgDir)
				_ = c.keyStore.DeleteCheckpoint("recv", manifest.MsgID, blob.PartID)
				return nil, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "blob stream exceeded declared encrypted byte size", synccrypto.ErrIntegrityMismatch)
			}
			nBlk, _, isFin, err := decryptChunkIntoStream(sc, chunkBytes, blkIdx, totalBlocks, blob.Size, tx == layout.ChunkCount-1, f)
			if err != nil {
				_ = f.Close()
				_ = os.RemoveAll(msgDir)
				_ = c.keyStore.DeleteCheckpoint("recv", manifest.MsgID, blob.PartID)
				return nil, err
			}
			blkIdx += nBlk
			partDone += int64(len(chunkBytes))
			*doneBytes += int64(len(chunkBytes))

			if isFin {
				sawFinal = true
				if tx != layout.ChunkCount-1 {
					_ = f.Close()
					_ = os.RemoveAll(msgDir)
					_ = c.keyStore.DeleteCheckpoint("recv", manifest.MsgID, blob.PartID)
					return nil, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "blob final block arrived before declared chunk_count", synccrypto.ErrIntegrityMismatch)
				}
			}
			if mode == "spool" && tx+1 < layout.ChunkCount {
				_ = c.keyStore.PutCheckpoint(envelope.TransferCheckpoint{
					Direction:    "recv",
					MsgID:        manifest.MsgID,
					ItemID:       itemID,
					PartID:       blob.PartID,
					NextTxIdx:    tx + 1,
					NextBlockIdx: blkIdx,
					ExpiresAt:    time.Now().Unix() + recvCheckpointTTLSec,
				})
			}
			if onProgress != nil {
				onProgress(envelope.TransferEvent{
					Type:           "event",
					Event:          "transfer_progress",
					Stage:          "transferring",
					Direction:      "recv",
					Mode:           mode,
					MsgID:          manifest.MsgID,
					PartID:         blob.PartID,
					PartsTotal:     len(partMap),
					BytesDone:      *doneBytes,
					BytesTotal:     totalBytes,
					PartBytesDone:  partDone,
					PartBytesTotal: layout.TotalBytes,
					Resumed:        resumed,
					TS:             time.Now().Unix(),
				})
			}
		}
		_ = f.Close()
		if !sawFinal || partDone != wantEnc || blkIdx != totalBlocks {
			_ = os.RemoveAll(msgDir)
			_ = c.keyStore.DeleteCheckpoint("recv", manifest.MsgID, blob.PartID)
			return nil, envelope.NewError(envelope.ErrCodeStreamTruncated, false, 0, "blob stream missing authenticated final block or incomplete", nil)
		}

		// Verify exact plaintext size and SHA-256 on disk BEFORE exposing verified SafePath via atomic rename!
		if !verifyFileSizeAndSHA256(partPath, blob.Size, blob.SHA256) {
			_ = os.RemoveAll(msgDir)
			_ = c.keyStore.DeleteCheckpoint("recv", manifest.MsgID, blob.PartID)
			return nil, envelope.NewError(envelope.ErrCodeHashMismatch, false, 0, fmt.Sprintf("part_id=%d size/sha256 mismatch", blob.PartID), nil)
		}
		_ = c.keyStore.DeleteCheckpoint("recv", manifest.MsgID, blob.PartID)
		_ = os.Remove(verifiedPath)
		if err := envelope.RenameWithRetry(partPath, verifiedPath); err != nil {
			_ = os.RemoveAll(msgDir)
			return nil, envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "atomic finalize verified blob", err)
		}

		out = append(out, envelope.ReceivedBlob{
			Descriptor: blob,
			SafePath:   verifiedPath,
			SafeName:   envelope.SanitizeFilename(blob.Name),
		})
	}
	return out, nil
}
