package relay

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBandwidthLimiterClockBackwardStepAndLargeN(t *testing.T) {
	if got := NewBandwidthLimiter(0); got != nil {
		t.Fatal("expected nil BandwidthLimiter when mbps <= 0")
	}

	clk := newTestClock(time.Unix(1764246000, 0).UTC())
	// 1 Mbps = 125,000 B/s; minimum burst = 65,536 B.
	bl := NewBandwidthLimiterWithClock(1.0, clk.Now)
	if bl == nil {
		t.Fatal("expected non-nil BandwidthLimiter")
	}

	// Drain initial burst (65,536 B) without sleeping.
	ctx := context.Background()
	if err := bl.WaitN(ctx, 65536); err != nil {
		t.Fatalf("initial burst WaitN failed: %v", err)
	}

	// Step clock backward (NTP adjustment) -> must not wedge bucket; subsequent forward advance refills normally.
	clk.Advance(-5 * time.Second)
	cancelCtx, cancel := context.WithTimeout(ctx, 5*time.Millisecond)
	defer cancel()
	if err := bl.WaitN(cancelCtx, 1024); err == nil {
		t.Fatal("expected WaitN on empty bucket to block until context cancellation")
	}

	// Advance fake clock by 2s (250,000 B refilled, capped at burst 65,536 B).
	clk.Advance(2 * time.Second)
	if err := bl.WaitN(ctx, 65536); err != nil {
		t.Fatalf("WaitN after backward step + forward refill failed: %v", err)
	}

	// n > burstBytes: must chunk safely when clock advances between steps instead of looping forever.
	clk.Advance(1 * time.Second)
	done := make(chan error, 1)
	go func() {
		done <- bl.WaitN(ctx, 90000)
	}()
	time.Sleep(15 * time.Millisecond)
	clk.Advance(1 * time.Second)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("large-n WaitN failed: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("large-n WaitN did not complete after fake clock advance")
	}
}

func TestServerShutdownDrainsSSEAndLongPollImmediately(t *testing.T) {
	clk := newTestClock(time.Unix(1764246000, 0).UTC())
	cfg := Config{
		ListenAddr:           "127.0.0.1:0",
		PublicHost:           "127.0.0.1",
		Profile:              ProfileNano,
		Spool:                SpoolMemory,
		TLSMode:              TLSOff,
		DataDir:              t.TempDir(),
		AccessKey:            "shutdown_drain_test_access_key_32_chars_min_001",
		NowFunc:              clk.Now,
		DisableMemTune:       true,
		SSEKeepaliveInterval: 10 * time.Second,
		SSEMaxDuration:       60 * time.Second,
	}
	rc, err := cfg.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(rc, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	httpSrv := srv.NewHTTPServer()
	ts := httptest.NewUnstartedServer(httpSrv.Handler)
	ts.Config = httpSrv
	ts.Start()
	defer ts.Close()

	cli := &testClient{
		t:         t,
		baseURL:   ts.URL,
		accessKey: rc.AccessKey,
		hmacKey:   DeriveRelayHMACKey(rc.AccessKey),
		http:      ts.Client(),
		clock:     clk,
	}

	// Create room so SSE and long-poll clients can subscribe.
	r, body := cli.do(http.MethodPost, "/v1/rooms", reqOpts{body: []byte(`{"room_id":"S2H4V6T8"}`)})
	if r.StatusCode != 201 {
		t.Fatalf("create room failed: %d %s", r.StatusCode, body)
	}
	var rm RoomCreateResult
	_ = json.Unmarshal(body, &rm)

	sseBodyCh := make(chan string, 1)
	go func() {
		evPath := "/v1/rooms/S2H4V6T8/events?mode=sse&since=0"
		req, _ := http.NewRequest(http.MethodGet, ts.URL+evPath, nil)
		tsStr := "1764246000"
		nonce := randNonceHex(t)
		req.Header.Set(HeaderSyncTS, tsStr)
		req.Header.Set(HeaderSyncNonce, nonce)
		req.Header.Set(HeaderSyncSig, ComputeRelaySig(cli.hmacKey, http.MethodGet, evPath, tsStr, nonce, EmptyBodySHA256Binding, ""))
		req.Header.Set(HeaderSyncRoomToken, rm.SenderToken)
		resp, gerr := ts.Client().Do(req)
		if gerr != nil {
			sseBodyCh <- ""
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		sseBodyCh <- string(b)
	}()

	pollDone := make(chan int, 1)
	go func() {
		pr, _ := cli.do(http.MethodGet, "/v1/rooms/S2H4V6T8/events?mode=poll&wait_sec=25&since=0", reqOpts{
			roomToken: rm.SenderToken,
		})
		pollDone <- pr.StatusCode
	}()

	// Give both SSE and long-poll requests a moment to park in select.
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(ctx); err != nil {
		t.Fatalf("expected immediate graceful shutdown with active SSE/poll, got err=%v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Shutdown took too long (%v); SSE/poll did not drain immediately", elapsed)
	}

	sseBody := <-sseBodyCh
	if !strings.Contains(sseBody, "event: reconnect") {
		t.Fatalf("expected SSE stream to emit event: reconnect on shutdown, got %q", sseBody)
	}
	if code := <-pollDone; code != 200 {
		t.Fatalf("expected parked long-poll to return 200 on shutdown, got %d", code)
	}

	srv.Close()
	if srv.hmacKey != ([32]byte{}) {
		t.Fatal("expected Server.Close to zero hmacKey")
	}
}
