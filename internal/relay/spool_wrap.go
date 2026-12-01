package relay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"os"
)

const (
	spoolWrapHeaderDomain = "synctool-v1/spool-wrap/header\x00"
	spoolWrapChunkDomain  = "synctool-v1/spool-wrap/chunk\x00"
	spoolWrapKeyIVLen     = 32 + 16 // 32-byte AES-256 key + 16-byte CTR IV
)

// EphemeralWrap reports whether RAM-only ephemeral key wrapping (crypto-shredding)
// is active for disk-backed spool items.
func (s *SpoolStore) EphemeralWrap() bool {
	return s.backend == SpoolDisk && s.ephemeralWrap
}

func generateEphemeralWrapKey() ([32]byte, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return k, err
	}
	return k, nil
}

func newSpoolHeaderCTR(wrapKey [32]byte, itemID string) (cipher.Stream, error) {
	info := spoolWrapHeaderDomain + itemID
	okm, err := hkdf.Key(sha256.New, wrapKey[:], nil, info, spoolWrapKeyIVLen)
	if err != nil {
		return nil, err
	}
	defer clear(okm)
	block, err := aes.NewCipher(okm[:32])
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(block, okm[32:48]), nil
}

func wrapSealedHeaderRaw(wrapKey [32]byte, itemID string, plainHdr []byte) ([]byte, error) {
	if len(plainHdr) != SealedHeaderLen {
		return nil, errors.New("invalid sealed header length")
	}
	stream, err := newSpoolHeaderCTR(wrapKey, itemID)
	if err != nil {
		return nil, err
	}
	out := make([]byte, SealedHeaderLen)
	stream.XORKeyStream(out, plainHdr)
	return out, nil
}

func unwrapSealedHeaderB64(wrapKey [32]byte, itemID string, wrappedHdr []byte) (string, error) {
	if len(wrappedHdr) != SealedHeaderLen {
		return "", errors.New("invalid wrapped header length")
	}
	stream, err := newSpoolHeaderCTR(wrapKey, itemID)
	if err != nil {
		return "", err
	}
	var plain [SealedHeaderLen]byte
	stream.XORKeyStream(plain[:], wrappedHdr)
	b64 := base64.RawURLEncoding.EncodeToString(plain[:])
	clear(plain[:])
	return b64, nil
}

func (it *spoolItem) sealedHeaderForListLocked() (string, error) {
	if !it.ephemeralWrapped {
		return it.sealedHeader, nil
	}
	if it.destroyed || len(it.wrappedHeaderRaw) != SealedHeaderLen {
		return "", errors.New("ephemeral wrapped header unavailable")
	}
	return unwrapSealedHeaderB64(it.ephemeralWrapKey, it.id, it.wrappedHeaderRaw)
}

func (it *spoolItem) shredSecretsLocked() {
	clear(it.ephemeralWrapKey[:])
	clear(it.wrappedHeaderRaw)
	it.wrappedHeaderRaw = nil
	it.sealedHeader = ""
	clear(it.chunkWriteSeq)
	it.chunkWriteSeq = nil
}

func buildSpoolChunkWrapInfo(itemID string, partID int, txIdx uint32, writeSeq uint64) string {
	buf := make([]byte, 0, len(spoolWrapChunkDomain)+len(itemID)+16)
	buf = append(buf, spoolWrapChunkDomain...)
	buf = append(buf, itemID...)
	var tail [16]byte
	binary.BigEndian.PutUint32(tail[0:4], uint32(partID))
	binary.BigEndian.PutUint32(tail[4:8], txIdx)
	binary.BigEndian.PutUint64(tail[8:16], writeSeq)
	buf = append(buf, tail[:]...)
	return string(buf)
}

func newSpoolChunkCTR(wrapKey [32]byte, itemID string, partID int, txIdx uint32, writeSeq uint64) (cipher.Stream, error) {
	if partID < 0 || writeSeq == 0 {
		return nil, errors.New("invalid spool chunk wrap parameters")
	}
	info := buildSpoolChunkWrapInfo(itemID, partID, txIdx, writeSeq)
	okm, err := hkdf.Key(sha256.New, wrapKey[:], nil, info, spoolWrapKeyIVLen)
	if err != nil {
		return nil, err
	}
	defer clear(okm)
	block, err := aes.NewCipher(okm[:32])
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(block, okm[32:48]), nil
}

func (s *SpoolStore) serveWrappedDiskChunk(
	w http.ResponseWriter,
	r *http.Request,
	rc *http.ResponseController,
	f *os.File,
	expectedSize int64,
	wrapKey [32]byte,
	itemID string,
	partID int,
	txIdx uint32,
	writeSeq uint64,
) error {
	defer clear(wrapKey[:])
	info, serr := f.Stat()
	if serr != nil {
		return serr
	}
	if !info.Mode().IsRegular() || info.Size() != expectedSize {
		return newAPIError(404, "ERR_NOT_FOUND", "wrapped chunk file missing or size mismatch", false)
	}
	ctrStream, cerr := newSpoolChunkCTR(wrapKey, itemID, partID, txIdx, writeSeq)
	if cerr != nil {
		return cerr
	}
	unwrapped := cipher.StreamReader{S: ctrStream, R: f}
	return s.streamReaderWithDeadline(w, r, rc, unwrapped, expectedSize)
}
