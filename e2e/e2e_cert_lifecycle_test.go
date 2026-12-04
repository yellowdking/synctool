package e2e

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/synctool/internal/relay"
	"github.com/yellowdking/synctool/sdk/go/client"
	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

type atomicClock struct {
	unixNano atomic.Int64
}

func newAtomicClock(t0 time.Time) *atomicClock {
	c := &atomicClock{}
	c.unixNano.Store(t0.UTC().UnixNano())
	return c
}

func (c *atomicClock) Now() time.Time {
	return time.Unix(0, c.unixNano.Load()).UTC()
}

func (c *atomicClock) Advance(d time.Duration) {
	c.unixNano.Add(int64(d))
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func startRelayWithTLS(t *testing.T, dataDir string, modify func(*relay.Config)) (*runningRelay, string) {
	t.Helper()
	return startRelayWithState(t, "127.0.0.1:0", dataDir, modify)
}

func newPinnedSDKClient(t *testing.T, origin, accessKey, label string, pins ...string) *client.Client {
	t.Helper()
	ks, err := envelope.NewFileKeyStore(t.TempDir())
	if err != nil {
		t.Fatalf("new keystore: %v", err)
	}
	prof := &envelope.RelayProfile{
		Endpoint:   origin,
		AccessKey:  accessKey,
		TLSMode:    envelope.TLSModeSPKIPin,
		SPKISHA256: pins[0],
		SPKIPins:   pins,
	}
	cli, err := client.New(client.Config{
		AppID:       "com.yellowdking.e2e",
		DeviceLabel: label,
		Relay:       prof,
		KeyStore:    ks,
		TempDir:     t.TempDir(),
	})
	if err != nil {
		t.Fatalf("new pinned client %s: %v", label, err)
	}
	t.Cleanup(cli.Close)
	return cli
}

func TestE2E_SelfSigned_AutoRenewal_PreservesSPKIPin_And_ClientSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Pre-seed a 730d cert generated at T-702d while relay clock starts at T-35d (63d left > 30d).
	// Both pre-renewal (T-35d) and post-renewal (T) keep real wall-clock T inside [NotBefore, NotAfter]
	// and keep clock skew within the SDK +/-365d auto-calibration limit.
	wallNow := time.Now().UTC()
	dataDir := t.TempDir()
	certPath := filepath.Join(dataDir, "cert.pem")
	keyPath := filepath.Join(dataDir, "key.pem")
	initCert, err := relay.GenerateSelfSignedCert("127.0.0.1", wallNow.Add(-702*24*time.Hour), certPath, keyPath)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	clk := newAtomicClock(wallNow.Add(-35 * 24 * time.Hour))
	rr, _ := startRelayWithTLS(t, dataDir, func(cfg *relay.Config) {
		cfg.Spool = relay.SpoolDisk
		cfg.TLSMode = relay.TLSSelfSigned
		cfg.TLSAutoRenew = true
		cfg.NowFunc = clk.Now
		cfg.CertCheckInterval = 30 * time.Millisecond
	})
	if rr.SPKIPin != initCert.SPKISHA256Hex {
		t.Fatalf("SPKI pin mismatch at startup: got %s want %s", rr.SPKIPin, initCert.SPKISHA256Hex)
	}

	alice, _ := newSDKClient(t, rr, "alice-renew", nil)
	bob, _ := newSDKClient(t, rr, "bob-renew", nil)
	aliceOfBob, _ := pairTwoClients(t, ctx, alice, bob, synccrypto.ModeQROOB)

	pingBefore, err := alice.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping before renewal: %v", err)
	}
	if pingBefore.CertExpiresAt != initCert.ExpiresAt {
		t.Fatalf("expected initial CertExpiresAt=%d, got %d", initCert.ExpiresAt, pingBefore.CertExpiresAt)
	}

	send1, err := alice.SendToDevice(ctx, aliceOfBob.DeviceID, envelope.ParcelText("com.yellowdking.e2e", "before-cert-renew"), client.SendOptions{})
	if err != nil {
		t.Fatalf("SendToDevice #1 failed: %v", err)
	}
	var got1 string
	if _, err := bob.FetchParcel(ctx, send1.ItemID, func(p envelope.ReceivedParcel) error {
		got1, _ = p.Manifest.InlinePayload["text"].(string)
		return nil
	}, client.ReceiveOptions{}); err != nil || got1 != "before-cert-renew" {
		t.Fatalf("FetchParcel #1 failed: got=%q err=%v", got1, err)
	}

	// Advance relay clock by +35d -> 28d remain (<30d threshold); janitorLoop renews leaf cert automatically!
	origSerial := rr.Server.Certs().Current().Leaf.SerialNumber
	clk.Advance(35 * 24 * time.Hour)
	waitForCondition(t, 5*time.Second, "self-signed cert auto-renewal", func() bool {
		cur := rr.Server.Certs().Current()
		return cur != nil && cur.Leaf.SerialNumber.Cmp(origSerial) != 0
	})

	renewed := rr.Server.Certs().Current()
	if renewed.SPKISHA256Hex != initCert.SPKISHA256Hex {
		t.Fatalf("SPKI pin changed across auto-renewal: got %s want %s", renewed.SPKISHA256Hex, initCert.SPKISHA256Hex)
	}
	if renewed.ExpiresAt <= initCert.ExpiresAt {
		t.Fatalf("expected renewed ExpiresAt > %d, got %d", initCert.ExpiresAt, renewed.ExpiresAt)
	}

	// Existing paired clients using the exact same SPKI pin seamlessly auto-calibrate & sync over TLS 1.3.
	pingAfter, err := alice.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping after renewal failed: %v", err)
	}
	if pingAfter.CertExpiresAt != renewed.ExpiresAt || pingAfter.CertRotateRecommended {
		t.Fatalf("unexpected Ping after renewal: %+v (want exp=%d)", pingAfter, renewed.ExpiresAt)
	}

	send2, err := alice.SendToDevice(ctx, aliceOfBob.DeviceID, envelope.ParcelText("com.yellowdking.e2e", "after-cert-renew-same-pin"), client.SendOptions{})
	if err != nil {
		t.Fatalf("SendToDevice #2 after renewal failed: %v", err)
	}
	var got2 string
	if _, err := bob.FetchParcel(ctx, send2.ItemID, func(p envelope.ReceivedParcel) error {
		got2, _ = p.Manifest.InlinePayload["text"].(string)
		return nil
	}, client.ReceiveOptions{}); err != nil || got2 != "after-cert-renew-same-pin" {
		t.Fatalf("FetchParcel #2 after renewal failed: got=%q err=%v", got2, err)
	}

	// Verify read-only persist failure swaps renewed cert into memory without crashing and keeps syncing.
	roDir := t.TempDir()
	roCert, err := relay.GenerateSelfSignedCert("127.0.0.1", wallNow.Add(-702*24*time.Hour), filepath.Join(roDir, "cert.pem"), filepath.Join(roDir, "key.pem"))
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert(ro): %v", err)
	}
	roClk := newAtomicClock(wallNow.Add(-35 * 24 * time.Hour))
	roRR, _ := startRelayWithTLS(t, roDir, func(cfg *relay.Config) {
		cfg.Spool = relay.SpoolMemory
		cfg.TLSMode = relay.TLSSelfSigned
		cfg.TLSAutoRenew = true
		cfg.NowFunc = roClk.Now
		cfg.CertCheckInterval = 30 * time.Millisecond
	})
	roAlice := newPinnedSDKClient(t, roRR.Origin, roRR.AccessKey, "ro-alice", roCert.SPKISHA256Hex)
	if _, err := roAlice.Ping(ctx); err != nil {
		t.Fatalf("roAlice initial Ping failed: %v", err)
	}
	if err := os.Remove(filepath.Join(roDir, "cert.pem")); err != nil {
		t.Fatalf("remove ro cert.pem: %v", err)
	}
	if err := os.Mkdir(filepath.Join(roDir, "cert.pem"), 0o700); err != nil {
		t.Fatalf("mkdir ro cert.pem blocker: %v", err)
	}
	roSerial := roRR.Server.Certs().Current().Leaf.SerialNumber
	roClk.Advance(35 * 24 * time.Hour)
	waitForCondition(t, 5*time.Second, "read-only in-memory cert renewal", func() bool {
		cur := roRR.Server.Certs().Current()
		return cur != nil && cur.Leaf.SerialNumber.Cmp(roSerial) != 0
	})
	if roRR.Server.Certs().Current().SPKISHA256Hex != roCert.SPKISHA256Hex {
		t.Fatalf("read-only renewal changed SPKI pin")
	}
	roPing, err := roAlice.Ping(ctx)
	if err != nil || roPing.CertExpiresAt <= roCert.ExpiresAt {
		t.Fatalf("roAlice Ping after read-only in-memory renewal failed: ping=%+v err=%v", roPing, err)
	}
}

func TestE2E_ExternalCert_AutoReload_WithoutSIGHUP_And_MidWriteResilience(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "ext.crt")
	keyPath := filepath.Join(dir, "ext.key")
	wallNow := time.Now().UTC()

	b1, err := relay.GenerateSelfSignedCert("127.0.0.1", wallNow.Add(-1*time.Hour), certPath, keyPath)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert b1: %v", err)
	}

	clk := newAtomicClock(wallNow)
	rr, _ := startRelayWithTLS(t, t.TempDir(), func(cfg *relay.Config) {
		cfg.Spool = relay.SpoolMemory
		cfg.TLSMode = relay.TLSCert
		cfg.TLSCertPath = certPath
		cfg.TLSKeyPath = keyPath
		cfg.NowFunc = clk.Now
		cfg.CertCheckInterval = 30 * time.Millisecond
	})
	if rr.SPKIPin != b1.SPKISHA256Hex {
		t.Fatalf("expected initial pin %s, got %s", b1.SPKISHA256Hex, rr.SPKIPin)
	}

	cli1 := newPinnedSDKClient(t, rr.Origin, rr.AccessKey, "cli-pin-b1", b1.SPKISHA256Hex)
	if _, err := cli1.Ping(ctx); err != nil {
		t.Fatalf("cli1 initial Ping failed: %v", err)
	}

	// Generate b2 on temp files, then overwrite ONLY certPath first (simulating transient mid-write mismatch).
	tmpCert2 := filepath.Join(dir, "next.crt")
	tmpKey2 := filepath.Join(dir, "next.key")
	b2, err := relay.GenerateSelfSignedCert("127.0.0.1", wallNow, tmpCert2, tmpKey2)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert b2: %v", err)
	}
	if b2.SPKISHA256Hex == b1.SPKISHA256Hex {
		t.Fatalf("expected distinct keypair for b2")
	}
	cert2PEM, err := os.ReadFile(tmpCert2)
	if err != nil {
		t.Fatal(err)
	}
	key2PEM, err := os.ReadFile(tmpKey2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, cert2PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Advance clock beyond CertCheckInterval while keyPath still holds key1 -> relay ignores mismatch and stays on b1.
	clk.Advance(50 * time.Millisecond)
	time.Sleep(120 * time.Millisecond)
	if rr.Server.Certs().Current().SPKISHA256Hex != b1.SPKISHA256Hex {
		t.Fatalf("expected mid-write mismatch to preserve b1")
	}
	// Use a fresh one-off client so a cached keep-alive connection does not mask TLS handshake state.
	cli1Mid := newPinnedSDKClient(t, rr.Origin, rr.AccessKey, "cli-mid-b1", b1.SPKISHA256Hex)
	if _, err := cli1Mid.Ping(ctx); err != nil {
		t.Fatalf("expected b1-pinned client to succeed during mid-write mismatch: %v", err)
	}

	// Complete disk replacement by writing matching key2 WITHOUT SIGHUP; advance clock and wait for hot-reload.
	if err := os.WriteFile(keyPath, key2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	var tickOnce sync.Once
	waitForCondition(t, 5*time.Second, "external tls=cert hot-reload without SIGHUP", func() bool {
		tickOnce.Do(func() { clk.Advance(50 * time.Millisecond) })
		clk.Advance(35 * time.Millisecond)
		cur := rr.Server.Certs().Current()
		return cur != nil && cur.SPKISHA256Hex == b2.SPKISHA256Hex
	})

	// Fresh client pinned only to b1 must fail TLS handshake; client pinned to b2 (or [b1,b2]) succeeds!
	cliOldFresh := newPinnedSDKClient(t, rr.Origin, rr.AccessKey, "cli-old-fresh", b1.SPKISHA256Hex)
	if _, err := cliOldFresh.Ping(ctx); !envelope.IsCode(err, envelope.ErrCodeTLSPinMismatch) {
		t.Fatalf("expected ERR_TLS_PIN_MISMATCH for stale pin b1 after reload, got %v", err)
	}
	cli2 := newPinnedSDKClient(t, rr.Origin, rr.AccessKey, "cli-pin-b2", b2.SPKISHA256Hex)
	ping2, err := cli2.Ping(ctx)
	if err != nil {
		t.Fatalf("cli2 Ping after hot-reload failed: %v", err)
	}
	if ping2.CertExpiresAt != b2.ExpiresAt {
		t.Fatalf("expected Ping CertExpiresAt=%d after reload, got %d", b2.ExpiresAt, ping2.CertExpiresAt)
	}

	// Verify raw TLS 1.3 connection directly observes b2 leaf certificate.
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", rr.Origin[len("https://"):], &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("raw tls.Dial after reload: %v", err)
	}
	defer conn.Close()
	if got := relay.SPKISHA256Hex(conn.ConnectionState().PeerCertificates[0]); got != b2.SPKISHA256Hex {
		t.Fatalf("live TLS handshake served wrong leaf SPKI: got %s want %s", got, b2.SPKISHA256Hex)
	}
}
