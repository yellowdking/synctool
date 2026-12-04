package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

func TestV050_Mailbox404ScopeGuardAndSingleRetry(t *testing.T) {
	accessKey := "TEST-KEY-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	var putMailboxHits atomic.Int32
	var itemsHits atomic.Int32
	var eventsHits atomic.Int32
	var returnMailboxScope atomic.Bool
	returnMailboxScope.Store(true)
	var always404 atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/mailboxes/"):
			putMailboxHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"mailbox_id": "mb", "registered": true, "deposit_token_count": 0})
		case strings.HasSuffix(r.URL.Path, "/items"):
			hit := itemsHits.Add(1)
			if always404.Load() || hit == 1 {
				w.WriteHeader(http.StatusNotFound)
				if returnMailboxScope.Load() {
					_, _ = io.WriteString(w, `{"error":"ERR_NOT_FOUND","message":"mailbox missing","scope":"mailbox","retryable":false}`)
				} else {
					_, _ = io.WriteString(w, `{"error":"ERR_NOT_FOUND","message":"other missing","scope":"item","retryable":false}`)
				}
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		case strings.HasSuffix(r.URL.Path, "/events"):
			hit := eventsHits.Add(1)
			if always404.Load() || hit == 1 {
				w.WriteHeader(http.StatusNotFound)
				if returnMailboxScope.Load() {
					_, _ = io.WriteString(w, `{"error":"ERR_NOT_FOUND","message":"mailbox missing","scope":"mailbox","retryable":false}`)
				} else {
					_, _ = io.WriteString(w, `{"error":"ERR_NOT_FOUND","message":"other missing","retryable":false}`)
				}
				return
			}
			if r.URL.Query().Get("mode") == "sse" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}, "server_ts": time.Now().Unix()})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli, err := New(Config{
		Relay: &envelope.RelayProfile{
			Endpoint:  srv.URL,
			AccessKey: accessKey,
			TLSMode:   envelope.TLSModeSystemCA,
		},
		KeyStore: envelope.NewMemoryKeyStore(),
		TempDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx := context.Background()

	// 1. 404 WITHOUT scope="mailbox" must NOT trigger SyncMailbox!
	returnMailboxScope.Store(false)
	if _, err := cli.ListInbox(ctx, ""); !envelope.IsCode(err, envelope.ErrCodeNotFound) {
		t.Fatalf("expected ERR_NOT_FOUND, got %v", err)
	}
	if putMailboxHits.Load() != 0 {
		t.Fatalf("non-mailbox 404 triggered SyncMailbox (%d times)", putMailboxHits.Load())
	}

	// 2. 404 WITH scope="mailbox" triggers SyncMailbox once and succeeds on retry.
	returnMailboxScope.Store(true)
	itemsHits.Store(0)
	if items, err := cli.ListInbox(ctx, ""); err != nil || len(items) != 0 {
		t.Fatalf("expected self-heal on scope=mailbox 404, got items=%v err=%v", items, err)
	}
	if putMailboxHits.Load() != 1 {
		t.Fatalf("expected exactly 1 SyncMailbox heal, got %d", putMailboxHits.Load())
	}

	// 3. Persistent 404 scope="mailbox" in WatchInbox stops after a single retry guard.
	putMailboxHits.Store(0)
	always404.Store(true)
	if err := cli.WatchInbox(ctx, nil); !envelope.IsCode(err, envelope.ErrCodeNotFound) {
		t.Fatalf("expected persistent 404 to return ERR_NOT_FOUND, got %v", err)
	}
	if putMailboxHits.Load() != 1 {
		t.Fatalf("expected WatchInbox single-retry guard (1 SyncMailbox), got %d", putMailboxHits.Load())
	}
}

func TestV050_ClientCloseInterruptsBackoffImmediately(t *testing.T) {
	accessKey := "TEST-KEY-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"ERR_RATE_LIMITED","message":"slow down","retryable":true}`)
	}))
	defer srv.Close()

	cli, err := New(Config{
		Relay: &envelope.RelayProfile{
			Endpoint:  srv.URL,
			AccessKey: accessKey,
			TLSMode:   envelope.TLSModeSystemCA,
		},
		KeyStore: envelope.NewMemoryKeyStore(),
		TempDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- cli.WatchInbox(context.Background(), nil)
	}()
	time.Sleep(60 * time.Millisecond)

	start := time.Now()
	cli.Close()
	elapsed := time.Since(start)
	if elapsed > 800*time.Millisecond {
		t.Fatalf("Client.Close() stalled on backoff sleep (%v)", elapsed)
	}
	watchErr := <-errCh
	if !envelope.IsCode(watchErr, envelope.ErrCodeCancelled) {
		t.Fatalf("expected ERR_CANCELLED on Close() during backoff, got %v", watchErr)
	}
}

func TestV050_ModeAPartCleanupOnFailureAndTrackMsgDirPrune(t *testing.T) {
	accessKey := "TEST-KEY-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	_, srv, pinHex := newMockRelay(t, accessKey, false, 4)
	tempRoot := t.TempDir()
	cli := makeTestClient(t, srv.URL, pinHex, accessKey, "CleanupTest")
	cli.tempDir = tempRoot

	var bk [32]byte
	copy(bk[:], bytes.Repeat([]byte{0x22}, 32))
	var msgID [16]byte
	copy(msgID[:], bytes.Repeat([]byte{0x33}, 16))
	msgHex := hex.EncodeToString(msgID[:])
	payload := bytes.Repeat([]byte("Z"), 1024)
	sum := sha256.Sum256(payload)

	manifest := &envelope.Manifest{
		EnvelopeVersion: 1,
		MsgID:           msgHex,
		AppID:           "com.yellowdking.notes",
		Schema:          "note.v1",
		CreatedAt:       time.Now().Unix(),
		Sender:          envelope.SenderInfo{DeviceID: strings.Repeat("a", 32), Label: "Peer"},
		Blobs: []envelope.BlobDescriptor{{
			PartID: 1,
			Role:   "file",
			Name:   "fail.bin",
			MIME:   "application/octet-stream",
			Size:   int64(len(payload)),
			SHA256: hex.EncodeToString(sum[:]),
			Key:    base64.RawURLEncoding.EncodeToString(bk[:]),
		}},
	}
	partMap := map[uint32]envelope.PartLayout{
		0: {PartID: 0, TotalBytes: 4112, ChunkCount: 1},
		1: {PartID: 1, TotalBytes: synccrypto.EncryptedPartSize(int64(len(payload))), ChunkCount: 1},
	}

	// Mode A ("pipe") failure at tx=0 MUST immediately remove msgDir and .part file!
	var doneBytes int64
	_, err := cli.pullAndVerifyBlobs(context.Background(), "", msgID, manifest, partMap, 4, 4112+partMap[1].TotalBytes, &doneBytes, "pipe", func(partID uint32, txIdx int) ([]byte, error) {
		return nil, errors.New("simulated pipe drop")
	}, nil)
	if err == nil {
		t.Fatal("expected pipe pull failure")
	}
	if _, statErr := os.Stat(filepath.Join(tempRoot, msgHex)); !os.IsNotExist(statErr) {
		t.Fatalf("expected Mode A msgDir removed immediately on failure, statErr=%v", statErr)
	}

	// Mode B ("spool") failure at tx=0 (!resumed) MUST remove empty .part file!
	doneBytes = 0
	_, err = cli.pullAndVerifyBlobs(context.Background(), "itm_0", msgID, manifest, partMap, 4, 4112+partMap[1].TotalBytes, &doneBytes, "spool", func(partID uint32, txIdx int) ([]byte, error) {
		return nil, errors.New("simulated initial chunk error")
	}, nil)
	if err == nil {
		t.Fatal("expected spool tx=0 pull failure")
	}
	if _, statErr := os.Stat(filepath.Join(tempRoot, msgHex, "part_1.part")); !os.IsNotExist(statErr) {
		t.Fatalf("expected empty 0-byte .part removed on tx=0 failure, statErr=%v", statErr)
	}

	// trackMsgDir prunes deleted directories once count >= 256.
	for i := 0; i < 260; i++ {
		cli.trackMsgDir(filepath.Join(tempRoot, "gone_"+strconv.Itoa(i)))
	}
	cli.tempMu.Lock()
	tracked := len(cli.createdMsgDirs)
	cli.tempMu.Unlock()
	if tracked >= 16 {
		t.Fatalf("expected deleted msgDirs to be pruned in trackMsgDir, got %d", tracked)
	}
}

func TestV050_DoSignedOnceBoundedErrorDrain(t *testing.T) {
	accessKey := "TEST-KEY-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(bytes.Repeat([]byte("E"), 256*1024))
	}))
	defer srv.Close()

	cli, err := New(Config{
		Relay: &envelope.RelayProfile{
			Endpoint:  srv.URL,
			AccessKey: accessKey,
			TLSMode:   envelope.TLSModeSystemCA,
		},
		KeyStore: envelope.NewMemoryKeyStore(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if _, err := cli.Ping(context.Background()); !envelope.IsCode(err, envelope.ErrCodeRelayUnreachable) {
		t.Fatalf("expected ERR_RELAY_UNREACHABLE on 500 oversized error body, got %v", err)
	}
}
