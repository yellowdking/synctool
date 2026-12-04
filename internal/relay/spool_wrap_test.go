package relay

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSpoolEphemeralWrapConfigAndCaps(t *testing.T) {
	// 1. Env parsing coverage.
	t.Setenv("SYNCTOOL_SPOOL_EPHEMERAL_WRAP", "true")
	cfgEnv, err := LoadConfigFromEnv(DefaultConfig())
	if err != nil || !cfgEnv.SpoolEphemeralWrap {
		t.Fatalf("expected SYNCTOOL_SPOOL_EPHEMERAL_WRAP=true to parse true, got %v (err=%v)", cfgEnv.SpoolEphemeralWrap, err)
	}
	t.Setenv("SYNCTOOL_SPOOL_EPHEMERAL_WRAP", "0")
	cfgEnv, err = LoadConfigFromEnv(DefaultConfig())
	if err != nil || cfgEnv.SpoolEphemeralWrap {
		t.Fatalf("expected SYNCTOOL_SPOOL_EPHEMERAL_WRAP=0 to parse false, got %v (err=%v)", cfgEnv.SpoolEphemeralWrap, err)
	}
	t.Setenv("SYNCTOOL_SPOOL_EPHEMERAL_WRAP", "not-a-bool")
	if _, err := LoadConfigFromEnv(DefaultConfig()); err == nil {
		t.Fatal("expected invalid SYNCTOOL_SPOOL_EPHEMERAL_WRAP to fail")
	}
	t.Setenv("SYNCTOOL_SPOOL_EPHEMERAL_WRAP", "")

	checkCaps := func(spool SpoolBackend, wrapFlag bool, wantActive bool) {
		t.Helper()
		_, _, cli, _ := newTestServerAndClient(t, func(c *Config) {
			c.Spool = spool
			c.SpoolEphemeralWrap = wrapFlag
		})
		resp, body := cli.do(http.MethodGet, "/v1/caps", reqOpts{})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/caps failed: %d %s", resp.StatusCode, body)
		}
		var caps struct {
			Features           []string `json:"features"`
			SpoolEphemeralWrap bool     `json:"spool_ephemeral_wrap"`
		}
		if err := json.Unmarshal(body, &caps); err != nil {
			t.Fatalf("unmarshal caps: %v", err)
		}
		if caps.SpoolEphemeralWrap != wantActive {
			t.Fatalf("spool=%s wrap=%v: got spool_ephemeral_wrap=%v, want %v", spool, wrapFlag, caps.SpoolEphemeralWrap, wantActive)
		}
		hasFeat := slices.Contains(caps.Features, "spool_ephemeral_wrap")
		if hasFeat != wantActive {
			t.Fatalf("spool=%s wrap=%v: features=%v, want spool_ephemeral_wrap=%v", spool, wrapFlag, caps.Features, wantActive)
		}
	}

	checkCaps(SpoolDisk, false, false)
	checkCaps(SpoolMemory, true, false)
	checkCaps(SpoolOff, true, false)
	checkCaps(SpoolDisk, true, true)
}

func TestSpoolEphemeralWrapCryptoShreddingRetryAndRestartPurge(t *testing.T) {
	dataDir := t.TempDir()
	accessKey := "ephemeral_wrap_test_access_key_32_characters_minimum_01"

	srv, ts, cli, clk := newTestServerAndClient(t, func(c *Config) {
		c.Profile = ProfileStandard
		c.Spool = SpoolDisk
		c.SpoolEphemeralWrap = true
		c.DataDir = dataDir
		c.AccessKey = accessKey
		c.MaxBandwidthMbps = 500 // Also exercises rate-limited reader with wrapped stream!
	})

	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	mbID := DeriveMailboxID(pubB)
	tokRaw, _ := GenerateAccessKey()
	regBody, _ := json.Marshal(map[string]any{
		"auth_pk_b64": base64.RawURLEncoding.EncodeToString(pubB),
		"deposit_tokens": []DepositTokenEntry{
			{TokenID: "dt_wrap_01", TokenHashHex: HashDepositToken(tokRaw)},
		},
	})
	resp, body := cli.do(http.MethodPut, "/v1/mailboxes/"+mbID, reqOpts{
		body:      regBody,
		mailboxID: mbID,
		mailboxSK: privB,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register mailbox failed: %d %s", resp.StatusCode, body)
	}

	// Prepare test payloads.
	sealedHdrB64 := makeValidSealedHeaderB64()
	sealedHdrRaw, _ := base64.RawURLEncoding.DecodeString(sealedHdrB64)
	part0 := bytes.Repeat([]byte("MANIFEST-CIPHERTEXT-BLOCK-"), 160) // 4160 B
	part1c0 := bytes.Repeat([]byte("BLOB-CHUNK-0-SECRET-DATA-"), 3000)
	part1c1 := bytes.Repeat([]byte("BLOB-CHUNK-1-SECRET-DATA-"), 2100)

	initItem := func(hdr string) SpoolInitResponse {
		t.Helper()
		reqBytes, _ := json.Marshal(SpoolInitRequest{
			MailboxID:          mbID,
			DeclaredTotalBytes: int64(len(part0) + len(part1c0) + len(part1c1)),
			TTLSec:             600,
			SealedHeader:       hdr,
			Parts: []SpoolPartSpec{
				{PartID: 0, TotalBytes: int64(len(part0)), ChunkCount: 1},
				{PartID: 1, TotalBytes: int64(len(part1c0) + len(part1c1)), ChunkCount: 2},
			},
		})
		r, b := cli.do(http.MethodPost, "/v1/spool/init", reqOpts{body: reqBytes, depositToken: tokRaw})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("spool init failed: %d %s", r.StatusCode, b)
		}
		var res SpoolInitResponse
		_ = json.Unmarshal(b, &res)
		return res
	}

	putChunk := func(itemID, uploadTok string, partID, txIdx int, payload []byte) {
		t.Helper()
		r, b := cli.do(http.MethodPut, fmt.Sprintf("/v1/spool/%s/parts/%d/chunks/%d", itemID, partID, txIdx), reqOpts{
			body:        payload,
			isStream:    true,
			uploadToken: uploadTok,
		})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("put chunk %d:%d failed: %d %s", partID, txIdx, r.StatusCode, b)
		}
	}

	// --- 1. Upload Item 1, retry part 1 chunk 0, inspect disk state, verify HKDF spec & download ---
	init1 := initItem(sealedHdrB64)
	item1Dir := filepath.Join(dataDir, "spool", mbID[:2], mbID, init1.ItemID)

	putChunk(init1.ItemID, init1.UploadToken, 0, 0, part0)
	putChunk(init1.ItemID, init1.UploadToken, 1, 0, part1c0)
	diskC0First, err := os.ReadFile(filepath.Join(item1Dir, "p1_c0.enc"))
	if err != nil {
		t.Fatalf("read first p1_c0.enc: %v", err)
	}
	// Retry identical upload of (part=1, tx=0): MUST allocate fresh writeSeq and produce distinct CTR ciphertext!
	putChunk(init1.ItemID, init1.UploadToken, 1, 0, part1c0)
	diskC0Retry, err := os.ReadFile(filepath.Join(item1Dir, "p1_c0.enc"))
	if err != nil {
		t.Fatalf("read retried p1_c0.enc: %v", err)
	}
	if bytes.Equal(diskC0First, diskC0Retry) {
		t.Fatal("PutChunk retry reused identical CTR keystream on disk!")
	}
	if len(diskC0Retry) != len(part1c0) || bytes.Equal(diskC0Retry, part1c0) {
		t.Fatal("on-disk wrapped chunk must have 1:1 size and differ from client ciphertext")
	}

	putChunk(init1.ItemID, init1.UploadToken, 1, 1, part1c1)
	resp, body = cli.do(http.MethodPost, "/v1/spool/"+init1.ItemID+"/commit", reqOpts{
		body:        []byte(`{}`),
		uploadToken: init1.UploadToken,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("commit item1 failed: %d %s", resp.StatusCode, body)
	}

	// Inspect committed item.json on disk: zero plaintext SealedHeader / E_A, exact HKDF header derivation.
	rawMetaBytes, err := os.ReadFile(filepath.Join(item1Dir, "item.json"))
	if err != nil {
		t.Fatalf("read item.json: %v", err)
	}
	if strings.Contains(string(rawMetaBytes), sealedHdrB64) || strings.Contains(string(rawMetaBytes), `"sealed_header"`) {
		t.Fatalf("item.json leaked plaintext sealed_header: %s", rawMetaBytes)
	}
	if bytes.Contains(rawMetaBytes, sealedHdrRaw[24:56]) {
		t.Fatal("item.json leaked raw E_A bytes")
	}
	var diskMeta itemDiskMeta
	if err := json.Unmarshal(rawMetaBytes, &diskMeta); err != nil {
		t.Fatal(err)
	}
	if !diskMeta.EphemeralWrapped || diskMeta.WrappedHeaderB64 == "" {
		t.Fatalf("expected ephemeral_wrapped=true and wrapped_header_b64, got %+v", diskMeta)
	}

	// Grab internal item reference & verify normative HKDF-SHA256 domain strings match disk bytes.
	srv.spool.mu.Lock()
	it1Ref := srv.spool.items[init1.ItemID]
	wrapKey1 := it1Ref.ephemeralWrapKey
	seq10 := it1Ref.chunkWriteSeq[chunkKey{partID: 1, txIdx: 0}]
	srv.spool.mu.Unlock()

	if wrapKey1 == ([32]byte{}) {
		t.Fatal("expected non-zero CSPRNG ephemeralWrapKey")
	}
	if seq10 != 3 { // 1: p0_c0, 2: p1_c0 first, 3: p1_c0 retry
		t.Fatalf("expected p1_c0 writeSeq=3 after retry, got %d", seq10)
	}
	hdrOKM, _ := hkdf.Key(sha256.New, wrapKey1[:], nil, "synctool-v1/spool-wrap/header\x00"+init1.ItemID, 48)
	hdrBlk, _ := aes.NewCipher(hdrOKM[:32])
	wantWrappedHdr := make([]byte, SealedHeaderLen)
	cipher.NewCTR(hdrBlk, hdrOKM[32:48]).XORKeyStream(wantWrappedHdr, sealedHdrRaw)
	if base64.RawURLEncoding.EncodeToString(wantWrappedHdr) != diskMeta.WrappedHeaderB64 {
		t.Fatal("wrapped_header_b64 does not match normative HKDF-SHA256 header derivation")
	}

	var chunkInfo bytes.Buffer
	chunkInfo.WriteString("synctool-v1/spool-wrap/chunk\x00")
	chunkInfo.WriteString(init1.ItemID)
	_ = binary.Write(&chunkInfo, binary.BigEndian, uint32(1))
	_ = binary.Write(&chunkInfo, binary.BigEndian, uint32(0))
	_ = binary.Write(&chunkInfo, binary.BigEndian, seq10)
	chkOKM, _ := hkdf.Key(sha256.New, wrapKey1[:], nil, chunkInfo.String(), 48)
	chkBlk, _ := aes.NewCipher(chkOKM[:32])
	wantDiskC0 := make([]byte, len(part1c0))
	cipher.NewCTR(chkBlk, chkOKM[32:48]).XORKeyStream(wantDiskC0, part1c0)
	if !bytes.Equal(wantDiskC0, diskC0Retry) {
		t.Fatal("on-disk chunk does not match normative HKDF-SHA256 chunk derivation")
	}

	// Verify ListItems unwraps SealedHeader transparently & ServeChunk unwraps every chunk with exact Content-Length.
	resp, body = cli.do(http.MethodGet, "/v1/mailboxes/"+mbID+"/items", reqOpts{
		mailboxID: mbID,
		mailboxSK: privB,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list items failed: %d %s", resp.StatusCode, body)
	}
	var listRes MailboxListResponse
	_ = json.Unmarshal(body, &listRes)
	if len(listRes.Items) != 1 || listRes.Items[0].SealedHeader != sealedHdrB64 {
		t.Fatalf("expected unwrapped SealedHeader in ListItems, got %+v", listRes.Items)
	}

	for _, tc := range []struct {
		partID int
		txIdx  int
		want   []byte
	}{
		{0, 0, part0},
		{1, 0, part1c0},
		{1, 1, part1c1},
	} {
		r, b := cli.do(http.MethodGet, fmt.Sprintf("/v1/spool/%s/parts/%d/chunks/%d", init1.ItemID, tc.partID, tc.txIdx), reqOpts{
			mailboxID: mbID,
			mailboxSK: privB,
		})
		if r.StatusCode != http.StatusOK || r.ContentLength != int64(len(tc.want)) || !bytes.Equal(b, tc.want) {
			t.Fatalf("download %d:%d mismatch: status=%d cl=%d len=%d", tc.partID, tc.txIdx, r.StatusCode, r.ContentLength, len(b))
		}
	}

	// AckBurn Item 1 -> immediate RAM key zeroing + directory removal.
	resp, body = cli.do(http.MethodPost, "/v1/spool/"+init1.ItemID+"/ack", reqOpts{
		body:      []byte(`{}`),
		mailboxID: mbID,
		mailboxSK: privB,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ack failed: %d %s", resp.StatusCode, body)
	}
	srv.spool.mu.Lock()
	zeroedOnAck := it1Ref.ephemeralWrapKey == ([32]byte{}) && it1Ref.wrappedHeaderRaw == nil && it1Ref.sealedHeader == ""
	srv.spool.mu.Unlock()
	if !zeroedOnAck {
		t.Fatal("AckBurn failed to immediately zero ephemeralWrapKey and wrappedHeaderRaw in RAM")
	}
	if _, err := os.Stat(item1Dir); !os.IsNotExist(err) {
		t.Fatalf("expected item1Dir removed after AckBurn, stat err=%v", err)
	}

	// --- 2. Verify Abort and TTL SweepExpired ALSO immediately zero RAM keys ---
	initAbort := initItem(makeValidSealedHeaderB64())
	srv.spool.mu.Lock()
	itAbortRef := srv.spool.items[initAbort.ItemID]
	srv.spool.mu.Unlock()
	resp, body = cli.do(http.MethodDelete, "/v1/spool/"+initAbort.ItemID, reqOpts{uploadToken: initAbort.UploadToken})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("abort failed: %d %s", resp.StatusCode, body)
	}
	srv.spool.mu.Lock()
	zeroedOnAbort := itAbortRef.ephemeralWrapKey == ([32]byte{}) && itAbortRef.wrappedHeaderRaw == nil
	srv.spool.mu.Unlock()
	if !zeroedOnAbort {
		t.Fatal("Abort failed to zero ephemeralWrapKey in RAM")
	}

	initTTL := initItem(makeValidSealedHeaderB64())
	putChunk(initTTL.ItemID, initTTL.UploadToken, 0, 0, part0)
	putChunk(initTTL.ItemID, initTTL.UploadToken, 1, 0, part1c0)
	putChunk(initTTL.ItemID, initTTL.UploadToken, 1, 1, part1c1)
	_, _ = cli.do(http.MethodPost, "/v1/spool/"+initTTL.ItemID+"/commit", reqOpts{body: []byte(`{}`), uploadToken: initTTL.UploadToken})
	srv.spool.mu.Lock()
	itTTLRef := srv.spool.items[initTTL.ItemID]
	srv.spool.mu.Unlock()
	clk.Advance(601 * time.Second)
	srv.spool.SweepExpired(clk.Now())
	srv.spool.mu.Lock()
	zeroedOnTTL := itTTLRef.ephemeralWrapKey == ([32]byte{}) && itTTLRef.wrappedHeaderRaw == nil
	srv.spool.mu.Unlock()
	if !zeroedOnTTL {
		t.Fatal("SweepExpired failed to zero ephemeralWrapKey in RAM")
	}

	// --- 3. Restart Self-Cleaning: unread ephemeral_wrapped item on disk MUST be purged on loadFromDisk ---
	initPersist := initItem(makeValidSealedHeaderB64())
	putChunk(initPersist.ItemID, initPersist.UploadToken, 0, 0, part0)
	putChunk(initPersist.ItemID, initPersist.UploadToken, 1, 0, part1c0)
	putChunk(initPersist.ItemID, initPersist.UploadToken, 1, 1, part1c1)
	resp, _ = cli.do(http.MethodPost, "/v1/spool/"+initPersist.ItemID+"/commit", reqOpts{body: []byte(`{}`), uploadToken: initPersist.UploadToken})
	if resp.StatusCode != http.StatusOK {
		t.Fatal("commit initPersist failed")
	}
	persistDir := filepath.Join(dataDir, "spool", mbID[:2], mbID, initPersist.ItemID)
	if _, err := os.Stat(persistDir); err != nil {
		t.Fatalf("expected committed item on disk before restart: %v", err)
	}

	// Shut down server 1 without AckBurn (simulating VPS reboot / container restart).
	ts.Close()
	srv.Close()

	// Restart on the same dataDir (even with SpoolEphemeralWrap=false to verify unconditional cleanup!).
	_, _, cli2, clk2 := newTestServerAndClient(t, func(c *Config) {
		c.Profile = ProfileStandard
		c.Spool = SpoolDisk
		c.SpoolEphemeralWrap = false
		c.DataDir = dataDir
		c.AccessKey = accessKey
		c.NowFunc = clk.Now
	})
	clk2.Advance(601 * time.Second)
	if _, err := os.Stat(persistDir); !os.IsNotExist(err) {
		t.Fatalf("expected loadFromDisk to purge orphaned ephemeral_wrapped item directory, stat err=%v", err)
	}
	resp, body = cli2.do(http.MethodGet, "/v1/mailboxes/"+mbID+"/items", reqOpts{
		mailboxID: mbID,
		mailboxSK: privB,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list items after restart failed: %d %s", resp.StatusCode, body)
	}
	var afterRestart MailboxListResponse
	_ = json.Unmarshal(body, &afterRestart)
	if len(afterRestart.Items) != 0 || afterRestart.UsedBytes != 0 {
		t.Fatalf("expected empty mailbox and 0 used_bytes after restart purge, got %+v", afterRestart)
	}
}

type failingReader struct {
	prefix []byte
	sent   bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, errors.New("simulated network reset")
}

func TestSpoolMultiCycleAccountingRetriesPartialErrorsAndCloseZeroing(t *testing.T) {
	dataDir := t.TempDir()
	srv, ts, cli, clk := newTestServerAndClient(t, func(c *Config) {
		c.Profile = ProfileStandard
		c.Spool = SpoolDisk
		c.SpoolEphemeralWrap = true
		c.DataDir = dataDir
	})

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	mbID := DeriveMailboxID(pub)
	tok, _ := GenerateAccessKey()
	regBytes, _ := json.Marshal(map[string]any{
		"auth_pk_b64":    base64.RawURLEncoding.EncodeToString(pub),
		"deposit_tokens": []DepositTokenEntry{{TokenID: "dt_cycle_01", TokenHashHex: HashDepositToken(tok)}},
	})
	if r, b := cli.do(http.MethodPut, "/v1/mailboxes/"+mbID, reqOpts{body: regBytes, mailboxID: mbID, mailboxSK: priv}); r.StatusCode != 200 {
		t.Fatalf("register mailbox failed: %d %s", r.StatusCode, b)
	}

	p0 := bytes.Repeat([]byte("M"), 2048)
	p1a := bytes.Repeat([]byte("A"), 4096)
	p1b := bytes.Repeat([]byte("B"), 4096)

	for cycle := 0; cycle < 15; cycle++ {
		initBytes, _ := json.Marshal(SpoolInitRequest{
			MailboxID:          mbID,
			DeclaredTotalBytes: int64(len(p0) + len(p1a)),
			TTLSec:             120,
			SealedHeader:       makeValidSealedHeaderB64(),
			Parts: []SpoolPartSpec{
				{PartID: 0, TotalBytes: int64(len(p0)), ChunkCount: 1},
				{PartID: 1, TotalBytes: int64(len(p1a)), ChunkCount: 1},
			},
		})
		r, b := cli.do(http.MethodPost, "/v1/spool/init", reqOpts{body: initBytes, depositToken: tok})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("cycle %d init failed: %d %s", cycle, r.StatusCode, b)
		}
		var ir SpoolInitResponse
		_ = json.Unmarshal(b, &ir)

		// Upload p0, then overwrite p1 with p1a -> partial failed PutChunk -> overwrite with p1b.
		if pr, pb := cli.do(http.MethodPut, "/v1/spool/"+ir.ItemID+"/parts/0/chunks/0", reqOpts{body: p0, isStream: true, uploadToken: ir.UploadToken}); pr.StatusCode != 200 {
			t.Fatalf("cycle %d put p0 failed: %d %s", cycle, pr.StatusCode, pb)
		}
		if pr, pb := cli.do(http.MethodPut, "/v1/spool/"+ir.ItemID+"/parts/1/chunks/0", reqOpts{body: p1a, isStream: true, uploadToken: ir.UploadToken}); pr.StatusCode != 200 {
			t.Fatalf("cycle %d put p1a failed: %d %s", cycle, pr.StatusCode, pb)
		}
		if _, perr := srv.spool.PutChunk(t.Context(), ir.ItemID, ir.UploadToken, 1, 0, int64(len(p1b)), &failingReader{prefix: p1b[:512]}, nil, clk.Now()); perr == nil {
			t.Fatalf("cycle %d expected partial PutChunk failure", cycle)
		}
		if pr, pb := cli.do(http.MethodPut, "/v1/spool/"+ir.ItemID+"/parts/1/chunks/0", reqOpts{body: p1b, isStream: true, uploadToken: ir.UploadToken}); pr.StatusCode != 200 {
			t.Fatalf("cycle %d overwrite p1b failed: %d %s", cycle, pr.StatusCode, pb)
		}

		switch cycle % 3 {
		case 0: // Commit + AckBurn
			if cr, cb := cli.do(http.MethodPost, "/v1/spool/"+ir.ItemID+"/commit", reqOpts{body: []byte(`{}`), uploadToken: ir.UploadToken}); cr.StatusCode != 200 {
				t.Fatalf("cycle %d commit failed: %d %s", cycle, cr.StatusCode, cb)
			}
			r, got := cli.do(http.MethodGet, "/v1/spool/"+ir.ItemID+"/parts/1/chunks/0", reqOpts{mailboxID: mbID, mailboxSK: priv})
			if r.StatusCode != 200 || !bytes.Equal(got, p1b) {
				t.Fatalf("cycle %d expected overwritten p1b, got status=%d len=%d", cycle, r.StatusCode, len(got))
			}
			if ar, ab := cli.do(http.MethodPost, "/v1/spool/"+ir.ItemID+"/ack", reqOpts{body: []byte(`{}`), mailboxID: mbID, mailboxSK: priv}); ar.StatusCode != 200 {
				t.Fatalf("cycle %d ack failed: %d %s", cycle, ar.StatusCode, ab)
			}
		case 1: // Abort before Commit
			if dr, db := cli.do(http.MethodDelete, "/v1/spool/"+ir.ItemID, reqOpts{uploadToken: ir.UploadToken}); dr.StatusCode != 200 {
				t.Fatalf("cycle %d abort failed: %d %s", cycle, dr.StatusCode, db)
			}
		case 2: // Commit + TTL SweepExpired
			if cr, cb := cli.do(http.MethodPost, "/v1/spool/"+ir.ItemID+"/commit", reqOpts{body: []byte(`{}`), uploadToken: ir.UploadToken}); cr.StatusCode != 200 {
				t.Fatalf("cycle %d commit failed: %d %s", cycle, cr.StatusCode, cb)
			}
			clk.Advance(121 * time.Second)
			srv.spool.SweepExpired(clk.Now())
		}
	}

	// Verify exact zero accounting & zero orphan .tmp/item dirs after 15 cycles.
	srv.spool.mu.Lock()
	mb := srv.spool.mailboxes[mbID]
	if srv.spool.globalUsedBytes != 0 || mb.usedBytes != 0 || mb.itemCount != 0 || len(srv.spool.items) != 0 {
		srv.spool.mu.Unlock()
		t.Fatalf("spool accounting drift: global=%d mbUsed=%d mbCount=%d items=%d", srv.spool.globalUsedBytes, mb.usedBytes, mb.itemCount, len(srv.spool.items))
	}
	srv.spool.mu.Unlock()

	mbEntries, err := os.ReadDir(filepath.Join(dataDir, "spool", mbID[:2], mbID))
	if err != nil {
		t.Fatal(err)
	}
	if len(mbEntries) != 1 || mbEntries[0].Name() != "mailbox.json" {
		t.Fatalf("expected only mailbox.json remaining, found %v", mbEntries)
	}

	// Verify Server.Close() zeroes live item wrap keys on graceful shutdown.
	liveInit, _ := json.Marshal(SpoolInitRequest{
		MailboxID:          mbID,
		DeclaredTotalBytes: int64(len(p0)),
		SealedHeader:       makeValidSealedHeaderB64(),
		Parts:              []SpoolPartSpec{{PartID: 0, TotalBytes: int64(len(p0)), ChunkCount: 1}},
	})
	_, liveBody := cli.do(http.MethodPost, "/v1/spool/init", reqOpts{body: liveInit, depositToken: tok})
	var liveRes SpoolInitResponse
	_ = json.Unmarshal(liveBody, &liveRes)
	srv.spool.mu.Lock()
	liveItem := srv.spool.items[liveRes.ItemID]
	srv.spool.mu.Unlock()

	ts.Close()
	srv.Close()
	srv.spool.mu.Lock()
	shredded := liveItem.ephemeralWrapKey == ([32]byte{}) && liveItem.wrappedHeaderRaw == nil && liveItem.sealedHeader == ""
	srv.spool.mu.Unlock()
	if !shredded {
		t.Fatal("Server.Close() did not shred live spool item secrets")
	}
}
