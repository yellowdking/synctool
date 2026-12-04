package relay

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertManagerSelfSignedAutoRenewalAndReadOnlyFallback(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1764246000, 0).UTC()
	clk := newTestClock(now)

	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "", 0)

	cfg := DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.PublicHost = "127.0.0.1,sync.example.com"
	cfg.Profile = ProfileNano
	cfg.Spool = SpoolOff
	cfg.TLSMode = TLSSelfSigned
	cfg.TLSAutoRenew = true
	cfg.DataDir = dir
	cfg.AccessKey = "auto_renew_test_access_key_32_characters_min_01"
	cfg.NowFunc = clk.Now
	cfg.CertCheckInterval = 30 * time.Millisecond
	cfg.DisableMemTune = true

	rc, err := cfg.Resolve()
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !rc.TLSAutoRenew {
		t.Fatal("expected DefaultConfig().TLSAutoRenew=true")
	}

	srv, err := NewServer(rc, logger)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	orig := srv.Certs().Current()
	if orig == nil {
		t.Fatal("expected initial self-signed cert")
	}
	origPin := orig.SPKISHA256Hex
	origSerial := orig.Leaf.SerialNumber

	// Advance clock to 20 days before expiry (<= 30d threshold) and let janitorLoop auto-renew!
	clk.Advance(710 * 24 * time.Hour)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur := srv.Certs().Current()
		if cur != nil && cur.Leaf.SerialNumber.Cmp(origSerial) != 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	renewed := srv.Certs().Current()
	if renewed.Leaf.SerialNumber.Cmp(origSerial) == 0 {
		t.Fatal("expected janitorLoop to auto-renew self-signed cert when <=30d remain")
	}
	if renewed.SPKISHA256Hex != origPin {
		t.Fatalf("expected reused SPKI pin %s after auto-renewal, got %s", origPin, renewed.SPKISHA256Hex)
	}
	if renewed.ExpiresAt <= orig.ExpiresAt || renewed.Leaf.NotAfter.Sub(clk.Now()) < 729*24*time.Hour {
		t.Fatalf("expected renewed 730d cert validity, got NotAfter=%s", renewed.Leaf.NotAfter)
	}
	diskBundle, err := LoadCertBundle(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil || diskBundle.Leaf.SerialNumber.Cmp(renewed.Leaf.SerialNumber) != 0 {
		t.Fatalf("expected renewed cert persisted to disk: err=%v", err)
	}

	// Startup auto-renewal when existing cert on disk is already expired.
	clk2 := newTestClock(renewed.Leaf.NotAfter.Add(48 * time.Hour))
	rc2 := rc
	rc2.NowFunc = clk2.Now
	cmExpired, err := NewCertManagerWithLogger(rc2, logger)
	if err != nil {
		t.Fatalf("startup NewCertManagerWithLogger on expired cert failed: %v", err)
	}
	afterExpired := cmExpired.Current()
	if afterExpired.SPKISHA256Hex != origPin {
		t.Fatalf("startup renewal changed SPKI pin: got %s want %s", afterExpired.SPKISHA256Hex, origPin)
	}
	if !clk2.Now().Before(afterExpired.Leaf.NotAfter) {
		t.Fatalf("expected startup auto-renewal to extend expired cert, NotAfter=%s", afterExpired.Leaf.NotAfter)
	}

	// Read-only persist failure fallback: block cert.pem path with a directory so rename fails on all OSes.
	roDir := t.TempDir()
	roNow := time.Unix(1764246000, 0).UTC()
	roClk := newTestClock(roNow)
	roCfg := cfg
	roCfg.DataDir = roDir
	roCfg.NowFunc = roClk.Now
	roCfg.CertCheckInterval = time.Minute
	roRC, _ := roCfg.Resolve()
	var roLog bytes.Buffer
	cmRO, err := NewCertManagerWithLogger(roRC, log.New(&roLog, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	roOrig := cmRO.Current()
	if err := os.Remove(filepath.Join(roDir, "cert.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(roDir, "cert.pem"), 0o700); err != nil {
		t.Fatal(err)
	}
	roClk.Advance(715 * 24 * time.Hour)
	cmRO.Maintain()
	roAfter := cmRO.Current()
	if roAfter.Leaf.SerialNumber.Cmp(roOrig.Leaf.SerialNumber) == 0 || roAfter.SPKISHA256Hex != roOrig.SPKISHA256Hex {
		t.Fatal("expected in-memory cert swap with identical SPKI pin even when disk persist fails")
	}
	if !strings.Contains(roLog.String(), "WARN:") {
		t.Fatalf("expected warning log on read-only persist failure, got %q", roLog.String())
	}

	// Verify TLSAutoRenew=false leaves expiring cert untouched.
	noRenewDir := t.TempDir()
	nrClk := newTestClock(roNow)
	nrCfg := cfg
	nrCfg.DataDir = noRenewDir
	nrCfg.TLSAutoRenew = false
	nrCfg.NowFunc = nrClk.Now
	nrRC, _ := nrCfg.Resolve()
	cmNoRenew, err := NewCertManagerWithLogger(nrRC, logger)
	if err != nil {
		t.Fatal(err)
	}
	nrOrigSerial := cmNoRenew.Current().Leaf.SerialNumber
	nrClk.Advance(715 * 24 * time.Hour)
	cmNoRenew.Maintain()
	if cmNoRenew.Current().Leaf.SerialNumber.Cmp(nrOrigSerial) != 0 {
		t.Fatal("TLSAutoRenew=false must not auto-renew certificate")
	}
}

func TestCertManagerExternalHotReloadAndMidWriteResilience(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ext.crt")
	keyPath := filepath.Join(dir, "ext.key")
	now := time.Unix(1764246000, 0).UTC()
	clk := newTestClock(now)

	b1, err := GenerateSelfSignedCert("127.0.0.1", now, certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	cfg := Config{
		ListenAddr:        "127.0.0.1:0",
		PublicHost:        "127.0.0.1",
		Profile:           ProfileNano,
		Spool:             SpoolOff,
		TLSMode:           TLSCert,
		TLSCertPath:       certPath,
		TLSKeyPath:        keyPath,
		AccessKey:         "hot_reload_test_access_key_32_characters_min_01",
		NowFunc:           clk.Now,
		CertCheckInterval: 60 * time.Second,
		DisableMemTune:    true,
	}
	rc, err := cfg.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(rc, log.New(&logBuf, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := srv.NewHTTPServer()
	tlsLn := tls.NewListener(srv.WrapListener(rawLn), httpSrv.TLSConfig)
	go func() { _ = httpSrv.Serve(tlsLn) }()
	defer httpSrv.Close()

	// Write mismatched cert2 + key1 to simulate mid-write atomic replacement race.
	tmpCert2 := filepath.Join(dir, "tmp2.crt")
	tmpKey2 := filepath.Join(dir, "tmp2.key")
	b2, err := GenerateSelfSignedCert("127.0.0.1", now.Add(time.Hour), tmpCert2, tmpKey2)
	if err != nil {
		t.Fatal(err)
	}
	cert2PEM, _ := os.ReadFile(tmpCert2)
	key2PEM, _ := os.ReadFile(tmpKey2)
	if err := atomicWriteFile(certPath, cert2PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Within 60s throttle window, Maintain() is skipped.
	clk.Advance(30 * time.Second)
	srv.Certs().Maintain()
	if srv.Certs().Current().SPKISHA256Hex != b1.SPKISHA256Hex {
		t.Fatal("expected Maintain() to be throttled before 60s")
	}

	// Past 60s, mismatched cert2 + key1 logs warning and keeps b1 active!
	clk.Advance(31 * time.Second)
	srv.Certs().Maintain()
	if srv.Certs().Current().SPKISHA256Hex != b1.SPKISHA256Hex {
		t.Fatal("expected mid-write cert/key mismatch to preserve active b1 cert")
	}
	if !strings.Contains(logBuf.String(), "WARN:") {
		t.Fatalf("expected warning on mid-write cert/key mismatch, got %q", logBuf.String())
	}

	// Complete replacement with matching key2; after 60s Maintain() hot-reloads b2 without SIGHUP!
	if err := atomicWriteFile(keyPath, key2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	clk.Advance(61 * time.Second)
	srv.Certs().Maintain()
	if srv.Certs().Current().SPKISHA256Hex != b2.SPKISHA256Hex {
		t.Fatalf("expected hot-reload to swap to b2 pin %s, got %s", b2.SPKISHA256Hex, srv.Certs().Current().SPKISHA256Hex)
	}

	// Verify live TLS handshake serves the newly reloaded b2 certificate.
	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					leaf, err := x509.ParseCertificate(rawCerts[0])
					if err != nil {
						return err
					}
					if SPKISHA256Hex(leaf) != b2.SPKISHA256Hex {
						return errors.New("expected hot-reloaded b2 SPKI pin")
					}
					return nil
				},
			},
		},
	}
	defer tlsClient.CloseIdleConnections()
	cli := &testClient{
		t:         t,
		baseURL:   "https://" + rawLn.Addr().String(),
		accessKey: rc.AccessKey,
		hmacKey:   DeriveRelayHMACKey(rc.AccessKey),
		http:      tlsClient,
		clock:     clk,
	}
	resp, body := cli.do(http.MethodGet, "/v1/ping", reqOpts{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after hot-reload, got %d %s", resp.StatusCode, body)
	}
	var ping map[string]any
	_ = json.Unmarshal(body, &ping)
	if int64(ping["cert_expires_at"].(float64)) != b2.ExpiresAt {
		t.Fatalf("expected ping cert_expires_at=%d, got %v", b2.ExpiresAt, ping["cert_expires_at"])
	}
}
