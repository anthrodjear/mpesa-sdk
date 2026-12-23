package mpesa

// Client hardening regressions (1.0.0 review findings 4, 5, 8, 10, 11).

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Finding 4 (MEDIUM): emitting security events must be BOUNDED — a slow or
// blocking sink must not spawn an unbounded goroutine per event. Emissions are
// dispatched to a fixed-size worker pool fed by a bounded queue; when the
// queue is full new events are dropped (counted), never queued or blocked.
func TestSecurityEventEmitterIsBoundedAndDropsWhenFull(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	var once sync.Once
	var active, peak atomic.Int32
	sink := func(SecurityEvent) {
		n := active.Add(1)
		defer active.Add(-1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		once.Do(func() { close(entered) })
		<-release
	}
	c := eventTestClient(t, sink, nil)

	const total = 1000
	for i := 0; i < total; i++ {
		c.VerifyCallbackToken("expected-token", "wrong-token")
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("sink was never invoked")
	}
	// Caller path must remain non-blocking even while the sink is blocked.
	start := time.Now()
	for i := 0; i < 100; i++ {
		c.VerifyCallbackToken("expected-token", "wrong-token")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Errorf("emit blocked caller for %v while sink blocked", elapsed)
	}
	// The worker pool must be bounded.
	if got := peak.Load(); got > int32(securityEventMaxWorkers) {
		t.Errorf("concurrent sink invocations peaked at %d, want <= %d (bounded workers)", got, securityEventMaxWorkers)
	}
	// The queue must be bounded: excess events are dropped and counted.
	if got := atomic.LoadUint64(&c.events.dropped); got == 0 {
		t.Errorf("dropped events = 0, want > 0 when sink is blocked and %d events emitted", total)
	}
	close(release)

	// After the sink is released, the dispatcher drains and winds down.
	deadline := time.Now().Add(3 * time.Second)
	for {
		c.events.mu.Lock()
		pending := len(c.events.queue)
		workers := c.events.workers
		c.events.mu.Unlock()
		if pending == 0 && workers == 0 && active.Load() == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dispatcher did not wind down: pending=%d workers=%d active=%d", pending, workers, active.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Finding 4: a panicking sink still leaves the worker pool healthy for later
// events, and sequence numbers stay strictly increasing per event.
func TestSecurityEventEmitterRecoversPanicAndKeepsDelivering(t *testing.T) {
	var seenSeq []uint64
	var mu sync.Mutex
	sink := func(ev SecurityEvent) {
		mu.Lock()
		seenSeq = append(seenSeq, ev.Sequence)
		mu.Unlock()
		if ev.Sequence == 1 {
			panic("boom")
		}
	}
	c := eventTestClient(t, sink, nil)
	c.VerifyCallbackToken("a", "b")
	c.VerifyCallbackToken("a", "b")
	c.VerifyCallbackToken("a", "b")
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		count := len(seenSeq)
		mu.Unlock()
		if count >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("delivered %d events, want 3 after a panicking sink", count)
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	// Delivery order is not guaranteed with the bounded worker pool; the
	// contract is that every event is delivered exactly once with a unique
	// monotonic sequence (Python/TS parity for concurrent sinks).
	seen := map[uint64]bool{}
	for _, seq := range seenSeq {
		if seen[seq] {
			t.Errorf("duplicate sequence %d in %v", seq, seenSeq)
		}
		seen[seq] = true
	}
	for _, want := range []uint64{1, 2, 3} {
		if !seen[want] {
			t.Errorf("missing sequence %d in %v", want, seenSeq)
		}
	}
	if len(seenSeq) != 3 {
		t.Errorf("delivered %d events, want exactly 3: %v", len(seenSeq), seenSeq)
	}
}

// Finding 4: Client.Close must call CloseIdleConnections on the transport it
// holds (via interface assertion, no deadlock with the client mutex).
var closeIdleCalls atomic.Int32

type closeTrackingTransport struct {
	inner http.RoundTripper
}

func (w closeTrackingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return w.inner.RoundTrip(r)
}
func (w closeTrackingTransport) Unwrap() http.RoundTripper { return w.inner }
func (w closeTrackingTransport) CloseIdleConnections()     { closeIdleCalls.Add(1) }

// Panic-safety: a hostile transport whose CloseIdleConnections panics must not
// crash Client.Close(); a hostile Unwrap panic must also be contained.
type panicCloseTransport struct{}

func (panicCloseTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, nil }
func (panicCloseTransport) CloseIdleConnections()                           { panic("close boom") }

type panicUnwrapTransport struct{}

func (panicUnwrapTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, nil }
func (panicUnwrapTransport) Unwrap() http.RoundTripper                       { panic("unwrap boom") }

func TestClientCloseSurvivesPanickingCloseIdleConnections(t *testing.T) {
	for name, root := range map[string]http.RoundTripper{
		"close panics":  panicCloseTransport{},
		"unwrap panics": panicUnwrapTransport{},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := NewClient(Config{
				ConsumerKey: "test-key", ConsumerSecret: "test-secret",
				Shortcode: testShortcode, Passkey: testPasskey,
				Environment: Sandbox,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			// Swap in the hostile transport after construction: NewClient's
			// inspection walk would (correctly) refuse it; Close's own
			// bounded, panic-safe walk must survive it.
			c.http.Transport = root
			done := make(chan struct{})
			go func() {
				c.Close()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("Close hung on a panicking transport")
			}
		})
	}
}

func TestClientCloseCallsCloseIdleConnections(t *testing.T) {
	closeIdleCalls.Store(0)
	rt := closeTrackingTransport{inner: &http.Transport{}}
	c, err := NewClient(Config{
		ConsumerKey: "test-key", ConsumerSecret: "test-secret",
		Shortcode: testShortcode, Passkey: testPasskey,
		Environment: Sandbox,
		HTTPClient:  &http.Client{Transport: rt},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.Close()
	if got := closeIdleCalls.Load(); got != 1 {
		t.Errorf("CloseIdleConnections calls after Close = %d, want 1", got)
	}
	// Close must be idempotent and deadlock-free when called again.
	done := make(chan struct{})
	go func() {
		c.Close()
		c.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("second Close deadlocked")
	}
	if got := closeIdleCalls.Load(); got < 1 {
		t.Errorf("CloseIdleConnections never called: %d", got)
	}
}

// Finding 5 (MEDIUM): an injected *http.Transport with a custom DialTLS or
// DialTLSContext performs its own handshake and bypasses TLSClientConfig
// inspection. Refused by default; allowed only with AllowOpaqueHTTPTransport;
// InsecureSkipVerify and SPKI pinning remain fail-closed.
func TestInjectedTransportCustomDialTLSIsRefusedByDefault(t *testing.T) {
	dialErr := func(network, addr string) (net.Conn, error) {
		return nil, errors.New("custom dial should not be called")
	}
	ctxDialErr := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("custom dial should not be called")
	}
	baseCfg := func(tr http.RoundTripper) Config {
		return Config{
			ConsumerKey: "test-key", ConsumerSecret: "test-secret",
			Shortcode: testShortcode, Passkey: testPasskey,
			Environment: Sandbox,
			HTTPClient:  &http.Client{Transport: tr},
		}
	}

	for name, tr := range map[string]*http.Transport{
		"DialTLS":        {DialTLS: dialErr},
		"DialTLSContext": {DialTLSContext: ctxDialErr},
	} {
		t.Run(name+"/refused by default", func(t *testing.T) {
			_, err := NewClient(baseCfg(tr))
			if err == nil {
				t.Fatal("NewClient accepted a custom-DialTLS transport by default, want refusal")
			}
			for _, want := range []string{"DialTLS", "AllowOpaqueHTTPTransport"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err.Error(), want)
				}
			}
		})
		t.Run(name+"/allowed with opt-in", func(t *testing.T) {
			cfg := baseCfg(tr)
			cfg.AllowOpaqueHTTPTransport = true
			if _, err := NewClient(cfg); err != nil {
				t.Fatalf("NewClient with AllowOpaqueHTTPTransport: %v", err)
			}
		})
		t.Run(name+"/opt-in keeps InsecureSkipVerify refusal", func(t *testing.T) {
			bad := tr.Clone()
			bad.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			cfg := baseCfg(bad)
			cfg.AllowOpaqueHTTPTransport = true
			_, err := NewClient(cfg)
			if err == nil || !strings.Contains(err.Error(), "InsecureSkipVerify") {
				t.Fatalf("NewClient error = %v, want InsecureSkipVerify refusal even with opt-in", err)
			}
		})
		t.Run(name+"/wrapper around DialTLS refused as opaque", func(t *testing.T) {
			wrapped := verifiedChainTransport{inner: tr}
			_, err := NewClient(baseCfg(wrapped))
			if err == nil || !strings.Contains(err.Error(), "cannot be inspected") {
				t.Fatalf("NewClient error = %v, want opaque-transport refusal for wrapper around DialTLS", err)
			}
		})
		t.Run(name+"/pinning still refused with opt-in", func(t *testing.T) {
			resetPinnedSPKIHashes(t)
			_, hash := generatePinnedCert(t)
			if err := PinSPKI(hostnameFromURL(Sandbox.BaseURL()), hash); err != nil {
				t.Fatalf("PinSPKI: %v", err)
			}
			cfg := baseCfg(tr)
			cfg.AllowOpaqueHTTPTransport = true
			cfg.TLSPinningEnabled = true
			_, err := NewClient(cfg)
			if err == nil {
				t.Fatal("NewClient pinned a custom-DialTLS transport, want refusal")
			}
			if !strings.Contains(err.Error(), "SPKIVerifier") {
				t.Errorf("error %q does not mention SPKIVerifier", err.Error())
			}
		})
	}
}

// Finding 5 defense-in-depth: a process-wide http.DefaultTransport carrying a
// custom DialTLS must be refused by the SDK's checked default transport path.
func TestNewClientRejectsDefaultTransportCustomDialTLS(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	dt, ok := original.(*http.Transport)
	if !ok {
		t.Skip("default transport is not *http.Transport")
	}
	bad := dt.Clone()
	bad.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("custom dial")
	}
	http.DefaultTransport = bad

	_, err := NewClient(Config{
		ConsumerKey: "test-key", ConsumerSecret: "test-secret",
		Shortcode: testShortcode, Passkey: testPasskey,
		Environment: Sandbox,
	})
	if err == nil || !strings.Contains(err.Error(), "DialTLS") {
		t.Fatalf("NewClient error = %v, want DialTLS refusal for default transport", err)
	}
	// Even the opaque opt-in must not accept a process-wide custom dialer: the
	// default transport is not a single Config's transport.
	_, err = NewClient(Config{
		ConsumerKey: "test-key", ConsumerSecret: "test-secret",
		Shortcode: testShortcode, Passkey: testPasskey,
		Environment:              Sandbox,
		AllowOpaqueHTTPTransport: true,
	})
	if err == nil || !strings.Contains(err.Error(), "DialTLS") {
		t.Fatalf("NewClient error with opt-in = %v, want DialTLS refusal for default transport", err)
	}
}

// Finding 8 (LOW-MEDIUM): the 401 retry probe keys only on errorCode, so a
// non-scalar sibling member (requestId/errorMessage array/object) must not
// prevent the retry-once. Error-envelope parsing itself is unchanged.
func TestUnauthorizedRetryProbeIgnoresNonScalarSiblings(t *testing.T) {
	oauthHits, pushHits := 0, 0
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
		oauthHits++
		writeJSON(t, w, http.StatusOK, map[string]any{"access_token": "tok-retry-sibling", "expires_in": "3599"})
	})
	mux.HandleFunc(stkPushPath, func(w http.ResponseWriter, r *http.Request) {
		pushHits++
		if pushHits == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"requestId":[],"errorCode":"401.003.01","errorMessage":{"nested":true}}`))
			return
		}
		writeJSON(t, w, http.StatusOK, STKPushResponse{CheckoutRequestID: "ws_CO_retry_sibling", ResponseCode: "0"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := testClient(t, srv.URL)
	resp, err := c.STKPush(context.Background(), validSTKPushRequest())
	if err != nil {
		t.Fatalf("STKPush with non-scalar 401 siblings failed: %v", err)
	}
	if resp.CheckoutRequestID != "ws_CO_retry_sibling" {
		t.Fatalf("CheckoutRequestID = %q", resp.CheckoutRequestID)
	}
	if pushHits != 2 || oauthHits != 2 {
		t.Errorf("pushHits=%d oauthHits=%d, want 2/2 (one forced refresh + one retry)", pushHits, oauthHits)
	}
}

// Finding 10 (LOW): a 2xx ACK body must be a non-empty JSON object. `null`,
// empty bodies, arrays and HTML-ish text must be rejected instead of decoding
// into a zero-value success. A JSON object (including {}) stays accepted, and
// OAuth decode is unaffected.
func TestSuccessResponseBodyMustBeJSONObject(t *testing.T) {
	ctx := context.Background()
	rejected := []struct {
		name string
		body string
	}{
		{"null", "null"},
		{"empty", ""},
		{"whitespace only", "   \n\t "},
		{"empty array", "[]"},
		{"array with fields", `[{"ResponseCode":"0"}]`},
		{"html", "<html>gateway</html>"},
		{"string", `"ok"`},
		{"number", "123"},
		{"bool", "true"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
			mux.HandleFunc(stkQueryPath, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.body))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			c := hardeningClient(t, srv.URL, nil)
			resp, err := c.STKQuery(ctx, STKQueryRequest{CheckoutRequestID: "ws_CO_1"})
			if err == nil {
				t.Fatalf("STKQuery accepted 200 body %q: %+v", tc.body, resp)
			}
			if !strings.Contains(err.Error(), "decode") {
				t.Errorf("error %q lacks decode-stage prefix", err.Error())
			}
		})
	}

	t.Run("empty object accepted", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
		mux.HandleFunc(stkQueryPath, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		c := hardeningClient(t, srv.URL, nil)
		if _, err := c.STKQuery(ctx, STKQueryRequest{CheckoutRequestID: "ws_CO_1"}); err != nil {
			t.Fatalf("200 {} rejected: %v", err)
		}
	})

	t.Run("oauth null still fails on missing access_token", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("null"))
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		c := hardeningClient(t, srv.URL, nil)
		if _, err := c.Token(ctx); err == nil || !strings.Contains(err.Error(), "access_token") {
			t.Fatalf("oauth null error = %v, want missing access_token", err)
		}
	})
}

// A 401 whose errorCode itself is non-scalar is still not retryable (the probe
// only reads errorCode): control for finding 8.
func TestUnauthorizedRetryProbeNonScalarErrorCodeDoesNotRetry(t *testing.T) {
	oauthHits, pushHits := 0, 0
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
		oauthHits++
		writeJSON(t, w, http.StatusOK, map[string]any{"access_token": "tok-x", "expires_in": "3599"})
	})
	mux.HandleFunc(stkPushPath, func(w http.ResponseWriter, r *http.Request) {
		pushHits++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errorCode":[],"errorMessage":"bad"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := testClient(t, srv.URL)
	if _, err := c.STKPush(context.Background(), validSTKPushRequest()); err == nil {
		t.Fatal("STKPush succeeded on 401 with array errorCode")
	}
	if pushHits != 1 || oauthHits != 1 {
		t.Errorf("pushHits=%d oauthHits=%d, want 1/1 (no retry for non-401.003.01)", pushHits, oauthHits)
	}
}

// Finding 11 (LOW): an injected HTTPClient with a positive Timeout overrides
// Config.Timeout (documented precedence, no behavior change).
func TestInjectedHTTPClientPositiveTimeoutOverridesConfigTimeout(t *testing.T) {
	injected := &http.Client{Timeout: 5 * time.Second}
	c, err := NewClient(Config{
		ConsumerKey: "test-key", ConsumerSecret: "test-secret",
		Shortcode: testShortcode, Passkey: testPasskey,
		Environment: Sandbox,
		Timeout:     17 * time.Second,
		HTTPClient:  injected,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c.http.Timeout != 5*time.Second {
		t.Errorf("client timeout = %v, want injected 5s to override Config.Timeout 17s", c.http.Timeout)
	}
	if injected.Timeout != 5*time.Second {
		t.Errorf("injected client mutated: timeout = %v", injected.Timeout)
	}

	// Without an injected positive timeout, Config.Timeout is used.
	c2, err := NewClient(Config{
		ConsumerKey: "test-key", ConsumerSecret: "test-secret",
		Shortcode: testShortcode, Passkey: testPasskey,
		Environment: Sandbox,
		Timeout:     17 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient without injection: %v", err)
	}
	if c2.http.Timeout != 17*time.Second {
		t.Errorf("client timeout = %v, want Config.Timeout 17s", c2.http.Timeout)
	}

	// A zero (or non-positive) injected Timeout falls back to Config.Timeout.
	c3, err := NewClient(Config{
		ConsumerKey: "test-key", ConsumerSecret: "test-secret",
		Shortcode: testShortcode, Passkey: testPasskey,
		Environment: Sandbox,
		Timeout:     17 * time.Second,
		HTTPClient:  &http.Client{},
	})
	if err != nil {
		t.Fatalf("NewClient zero injection: %v", err)
	}
	if c3.http.Timeout != 17*time.Second {
		t.Errorf("client timeout = %v, want fallback Config.Timeout 17s", c3.http.Timeout)
	}
}
