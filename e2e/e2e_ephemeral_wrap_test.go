package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/synctool/internal/relay"
	"github.com/yellowdking/synctool/sdk/go/client"
	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

func doSignedRelayGET(
	t *testing.T,
	rr *runningRelay,
	pathAndQuery string,
	mailboxID string,
	mailboxAuthSK ed25519.PrivateKey,
) []byte {
	t.Helper()
	rawHTTP := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		},
	}
	defer rawHTTP.CloseIdleConnections()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce, err := synccrypto.GenerateNonceHex()
	if err != nil {
		t.Fatalf("GenerateNonceHex: %v", err)
	}
	bodyBind := synccrypto.BodyBindingControl(nil)
	sig := synccrypto.SignRelayRequest(rr.AccessKey, http.MethodGet, pathAndQuery, ts, nonce, bodyBind, "")

	req, err := http.NewRequest(http.MethodGet, rr.Origin+pathAndQuery, nil)
	if err != nil {
		t.Fatalf("NewRequest(%s): %v", pathAndQuery, err)
	}
	req.Header.Set(synccrypto.HeaderRelayTS, ts)
	req.Header.Set(synccrypto.HeaderRelayNonce, nonce)
	req.Header.Set(synccrypto.HeaderRelaySig, sig)
	if mailboxID != "" && len(mailboxAuthSK) == ed25519.PrivateKeySize {
		mbSig := synccrypto.SignMailboxRequest(mailboxAuthSK, http.MethodGet, pathAndQuery, mailboxID, ts, nonce, bodyBind)
		req.Header.Set(synccrypto.HeaderMailboxSig, mbSig)
	}

	resp, err := rawHTTP.Do(req)
	if err != nil {
		t.Fatalf("GET %s failed: %v", pathAndQuery, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read GET %s body: %v", pathAndQuery, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s unexpected status %d: %s", pathAndQuery, resp.StatusCode, body)
	}
	return body
}

func TestE2E_SpoolDisk_EphemeralWrap_CryptoShredding_And_RestartPurge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Control check: default --spool=disk reports spool_ephemeral_wrap=false.
	rrDefault := startRealRelay(t, func(cfg *relay.Config) {
		cfg.Profile = relay.ProfileNano
		cfg.Spool = relay.SpoolDisk
	})
	var defaultCaps struct {
		Features           []string `json:"features"`
		SpoolEphemeralWrap bool     `json:"spool_ephemeral_wrap"`
	}
	if err := json.Unmarshal(doSignedRelayGET(t, rrDefault, "/v1/caps", "", nil), &defaultCaps); err != nil {
		t.Fatalf("unmarshal default /v1/caps: %v", err)
	}
	if defaultCaps.SpoolEphemeralWrap || slices.Contains(defaultCaps.Features, "spool_ephemeral_wrap") {
		t.Fatalf("expected default spool=disk to report spool_ephemeral_wrap=false, got %+v", defaultCaps)
	}

	// Start Relay #1 with --profile=nano --spool=disk --spool-ephemeral-wrap (262,208 B transport chunks).
	relayDataDir := t.TempDir()
	rr1, boundAddr := startRelayWithState(t, "127.0.0.1:0", relayDataDir, func(cfg *relay.Config) {
		cfg.Profile = relay.ProfileNano
		cfg.Spool = relay.SpoolDisk
		cfg.SpoolEphemeralWrap = true
	})

	// 1. Verify /v1/caps advertises spool_ephemeral_wrap: true and features includes "spool_ephemeral_wrap".
	var wrapCaps struct {
		Features           []string `json:"features"`
		SpoolEphemeralWrap bool     `json:"spool_ephemeral_wrap"`
		Spool              struct {
			Enabled bool   `json:"enabled"`
			Backend string `json:"backend"`
		} `json:"spool"`
	}
	if err := json.Unmarshal(doSignedRelayGET(t, rr1, "/v1/caps", "", nil), &wrapCaps); err != nil {
		t.Fatalf("unmarshal wrapped /v1/caps: %v", err)
	}
	if !wrapCaps.SpoolEphemeralWrap || !slices.Contains(wrapCaps.Features, "spool_ephemeral_wrap") {
		t.Fatalf("expected /v1/caps spool_ephemeral_wrap=true and feature tag, got %+v", wrapCaps)
	}
	if !wrapCaps.Spool.Enabled || wrapCaps.Spool.Backend != "disk" {
		t.Fatalf("expected spool.enabled=true & backend=disk, got %+v", wrapCaps.Spool)
	}

	// Create unmodified Go SDK clients Alice & Bob and verify SDK Capabilities forward-compatibility.
	alice, _ := newSDKClient(t, rr1, "alice-wrap", nil)
	bob, bobKS := newSDKClient(t, rr1, "bob-wrap", nil)
	_, _, _, _, bobMailboxID := bob.Identity()

	sdkCaps, err := alice.Capabilities(ctx)
	if err != nil || !slices.Contains(sdkCaps.Features, "spool_ephemeral_wrap") {
		t.Fatalf("SDK Capabilities failed or missing feature: caps=%+v err=%v", sdkCaps, err)
	}

	aliceOfBob, _ := pairTwoClients(t, ctx, alice, bob, synccrypto.ModeQROOB)

	// Derive Bob's mailbox auth key so the test harness can inspect raw wire ciphertext vs on-disk wrapped files.
	bobSeed, err := bobKS.LoadOrCreateMasterSeed()
	if err != nil {
		t.Fatalf("bobKS.LoadOrCreateMasterSeed: %v", err)
	}
	defer synccrypto.ZeroBytes(bobSeed[:])
	bobDevKeys, err := synccrypto.DeriveDeviceKeys(bobSeed[:])
	if err != nil {
		t.Fatalf("DeriveDeviceKeys: %v", err)
	}
	defer bobDevKeys.Zero()
	canonOrigin, err := synccrypto.CanonicalRelayOrigin(rr1.Origin)
	if err != nil {
		t.Fatalf("CanonicalRelayOrigin: %v", err)
	}
	bobMbKeys, err := bobDevKeys.DeriveMailboxKeys(synccrypto.DeriveRelayID(canonOrigin))
	if err != nil {
		t.Fatalf("DeriveMailboxKeys: %v", err)
	}
	defer bobMbKeys.Zero()

	// 2. Parcel #1: Multi-chunk upload (700 KiB + 99 B => part 0 + 3 chunks in part 1), forensic disk check, pull & ACK burn.
	file1Path, rawBytes1, wantSHA1 := writeRandomFile(t, 700*1024+99)
	sendRes1, err := alice.SendToDevice(ctx, aliceOfBob.DeviceID, envelope.ParcelInput{
		AppID:         "com.yellowdking.notes",
		Schema:        "note.item.v1",
		InlinePayload: map[string]any{"title": "抗快照密码学粉碎验证", "seq": float64(1)},
		Blobs: []envelope.BlobInput{
			{Role: "attachment", Name: "snapshot_proof.bin", MIME: "application/octet-stream", FilePath: file1Path},
		},
	}, client.SendOptions{DeliveryMode: "auto"})
	if err != nil {
		t.Fatalf("Alice SendToDevice #1 failed: %v", err)
	}
	if sendRes1.Mode != "spool" || sendRes1.ItemID == "" {
		t.Fatalf("expected spool delivery for Parcel #1, got %+v", sendRes1)
	}

	item1Dir := filepath.Join(relayDataDir, "spool", bobMailboxID[:2], bobMailboxID, sendRes1.ItemID)
	rawItemJSON, err := os.ReadFile(filepath.Join(item1Dir, "item.json"))
	if err != nil {
		t.Fatalf("read on-disk item.json before pull: %v", err)
	}

	// Fetch unwrapped SealedHeader via authenticated mailbox list to compare against on-disk item.json.
	var listWire struct {
		Items []struct {
			ItemID       string                `json:"item_id"`
			SealedHeader string                `json:"sealed_header"`
			Parts        []envelope.PartLayout `json:"parts"`
		} `json:"items"`
	}
	listBytes := doSignedRelayGET(t, rr1, "/v1/mailboxes/"+bobMailboxID+"/items", bobMailboxID, bobMbKeys.AuthPriv)
	if err := json.Unmarshal(listBytes, &listWire); err != nil || len(listWire.Items) != 1 {
		t.Fatalf("unexpected raw mailbox items response: err=%v body=%s", err, listBytes)
	}
	wireSealedHdrB64 := listWire.Items[0].SealedHeader
	wireSealedHdrRaw, err := base64.RawURLEncoding.DecodeString(wireSealedHdrB64)
	if err != nil || len(wireSealedHdrRaw) != synccrypto.SealedHeaderSize {
		t.Fatalf("decode wire sealed_header: len=%d err=%v", len(wireSealedHdrRaw), err)
	}

	// Assert on-disk item.json has NO plaintext SealedHeader, NO magic "ST01", NO msg_id, and NO ephemeral E_A!
	var diskMeta struct {
		SealedHeader     string `json:"sealed_header"`
		EphemeralWrapped bool   `json:"ephemeral_wrapped"`
		WrappedHeaderB64 string `json:"wrapped_header_b64"`
	}
	if err := json.Unmarshal(rawItemJSON, &diskMeta); err != nil {
		t.Fatalf("unmarshal on-disk item.json: %v", err)
	}
	if !diskMeta.EphemeralWrapped || diskMeta.WrappedHeaderB64 == "" || diskMeta.SealedHeader != "" {
		t.Fatalf("expected ephemeral_wrapped=true, non-empty wrapped_header_b64, empty sealed_header; got %+v", diskMeta)
	}
	if strings.Contains(string(rawItemJSON), `"sealed_header"`) ||
		strings.Contains(string(rawItemJSON), wireSealedHdrB64) ||
		strings.Contains(string(rawItemJSON), diskMeta.WrappedHeaderB64) && diskMeta.WrappedHeaderB64 == wireSealedHdrB64 ||
		bytes.Contains(rawItemJSON, []byte("ST01")) ||
		bytes.Contains(rawItemJSON, wireSealedHdrRaw[8:24]) ||
		bytes.Contains(rawItemJSON, wireSealedHdrRaw[24:56]) {
		t.Fatalf("on-disk item.json leaked plaintext SealedHeader / msg_id / E_A: %s", rawItemJSON)
	}

	// Assert every on-disk chunk file (part 0 + 3 chunks of part 1) differs from raw client E2EE ciphertext!
	totalCheckedChunks := 0
	for _, p := range listWire.Items[0].Parts {
		for c := 0; c < p.ChunkCount; c++ {
			diskChunkPath := filepath.Join(item1Dir, fmt.Sprintf("p%d_c%d.enc", p.PartID, c))
			diskChunk, err := os.ReadFile(diskChunkPath)
			if err != nil {
				t.Fatalf("read on-disk chunk %s: %v", diskChunkPath, err)
			}
			wirePath := fmt.Sprintf("/v1/spool/%s/parts/%d/chunks/%d", sendRes1.ItemID, p.PartID, c)
			wireChunk := doSignedRelayGET(t, rr1, wirePath, bobMailboxID, bobMbKeys.AuthPriv)
			if len(diskChunk) != len(wireChunk) {
				t.Fatalf("chunk p%d_c%d size mismatch: disk=%d wire=%d", p.PartID, c, len(diskChunk), len(wireChunk))
			}
			if bytes.Equal(diskChunk, wireChunk) {
				t.Fatalf("on-disk chunk p%d_c%d equals raw client ciphertext (missing ephemeral CTR wrap!)", p.PartID, c)
			}
			totalCheckedChunks++
		}
	}
	if totalCheckedChunks < 4 {
		t.Fatalf("expected at least 4 multi-chunk files checked (1 manifest + 3 blob chunks), got %d", totalCheckedChunks)
	}

	// Unmodified Bob SDK lists, pulls, decrypts, verifies SHA-256, and sends signed ACK to physically burn directory!
	previews1, err := bob.ListInbox(ctx, "com.yellowdking.notes")
	if err != nil || len(previews1) != 1 || previews1[0].ItemID != sendRes1.ItemID {
		t.Fatalf("Bob ListInbox #1 failed: previews=%+v err=%v", previews1, err)
	}
	var gotTitle1, gotSafePath1 string
	if _, err := bob.FetchParcel(ctx, sendRes1.ItemID, func(p envelope.ReceivedParcel) error {
		gotTitle1, _ = p.Manifest.InlinePayload["title"].(string)
		if len(p.Blobs) != 1 || p.Blobs[0].SafeName != "snapshot_proof.bin" {
			return fmt.Errorf("unexpected blobs: %+v", p.Blobs)
		}
		gotSafePath1 = p.Blobs[0].SafePath
		return nil
	}, client.ReceiveOptions{}); err != nil {
		t.Fatalf("Bob FetchParcel #1 failed: %v", err)
	}
	gotBytes1, err := os.ReadFile(gotSafePath1)
	if err != nil || gotTitle1 != "抗快照密码学粉碎验证" || !bytes.Equal(gotBytes1, rawBytes1) {
		t.Fatalf("decrypted Parcel #1 mismatch (want sha=%s, title=%q, err=%v)", wantSHA1, gotTitle1, err)
	}
	if _, err := os.Stat(item1Dir); !os.IsNotExist(err) {
		t.Fatalf("expected item1Dir %s removed after ACK burn, stat err=%v", item1Dir, err)
	}

	// 3. Parcel #2: Upload without pulling, restart relay on same DataDir -> loadFromDisk purges orphaned wrapped item!
	file2Path, _, _ := writeRandomFile(t, 320*1024+17)
	sendRes2, err := alice.SendToDevice(ctx, aliceOfBob.DeviceID, envelope.ParcelInput{
		AppID:         "com.yellowdking.notes",
		Schema:        "note.item.v1",
		InlinePayload: map[string]any{"title": "重启前未领包裹", "seq": float64(2)},
		Blobs:         []envelope.BlobInput{{Role: "attachment", Name: "uncollected.bin", FilePath: file2Path}},
	}, client.SendOptions{DeliveryMode: "auto"})
	if err != nil {
		t.Fatalf("Alice SendToDevice #2 failed: %v", err)
	}
	item2Dir := filepath.Join(relayDataDir, "spool", bobMailboxID[:2], bobMailboxID, sendRes2.ItemID)
	if _, err := os.Stat(filepath.Join(item2Dir, "item.json")); err != nil {
		t.Fatalf("expected Parcel #2 item.json on disk before restart: %v", err)
	}

	// Stop Relay #1 and restart Relay #2 on the exact same DataDir and address.
	rr1.Cleanup()
	rr2, _ := startRelayWithState(t, boundAddr, relayDataDir, func(cfg *relay.Config) {
		cfg.Profile = relay.ProfileNano
		cfg.Spool = relay.SpoolDisk
		cfg.SpoolEphemeralWrap = true
	})
	defer rr2.Cleanup()

	if _, err := os.Stat(item2Dir); !os.IsNotExist(err) {
		t.Fatalf("expected loadFromDisk on restart to purge invalidated ephemeral_wrapped directory %s, stat err=%v", item2Dir, err)
	}
	afterRestartPreviews, err := bob.ListInbox(ctx, "")
	if err != nil || len(afterRestartPreviews) != 0 {
		t.Fatalf("expected empty inbox after relay restart, got len=%d err=%v", len(afterRestartPreviews), err)
	}

	// Verify mailbox registration & deposit_tokens survived restart with zero re-pairing needed!
	sendRes3, err := alice.SendToDevice(ctx, aliceOfBob.DeviceID, envelope.ParcelInput{
		AppID:         "com.yellowdking.notes",
		Schema:        "note.item.v1",
		InlinePayload: map[string]any{"title": "重启后免重绑续发", "seq": float64(3)},
	}, client.SendOptions{DeliveryMode: "auto"})
	if err != nil {
		t.Fatalf("Alice SendToDevice #3 after restart failed: %v", err)
	}
	var gotTitle3 string
	if _, err := bob.FetchParcel(ctx, sendRes3.ItemID, func(p envelope.ReceivedParcel) error {
		gotTitle3, _ = p.Manifest.InlinePayload["title"].(string)
		return nil
	}, client.ReceiveOptions{}); err != nil || gotTitle3 != "重启后免重绑续发" {
		t.Fatalf("Bob FetchParcel #3 after restart failed: title=%q err=%v", gotTitle3, err)
	}
}
