// Tests for the opt-in, dependency-free security event sink. Every event
// delivered to a sink must carry only the fixed non-secret field set, and a
// broken sink must never affect the request that detected the condition.
package mpesa

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// eventRecorder is a concurrency-safe sink: emit runs the sink on its own
// goroutine, so a buffered channel is both the handoff and the synchroniser.
type eventRecorder struct {
	ch chan SecurityEvent
}

func newEventRecorder() *eventRecorder {
	return &eventRecorder{ch: make(chan SecurityEvent, 64)}
}

func (r *eventRecorder) sink(ev SecurityEvent) { r.ch <- ev }

func (r *eventRecorder) next(t *testing.T) SecurityEvent {
	t.Helper()
	select {
	case ev := <-r.ch:
		return ev
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for security event")
		return SecurityEvent{}
	}
}

func (r *eventRecorder) expectEmpty(t *testing.T) {
	t.Helper()
	select {
	case ev := <-r.ch:
		t.Fatalf("unexpected security event %q", ev.Event)
	default:
	}
}

func eventTestConfig(sink SecurityEventSink) Config {
	return Config{
		ConsumerKey: "test-key", ConsumerSecret: "test-secret",
		Shortcode: testShortcode, Passkey: testPasskey,
		Environment:       Sandbox,
		Now:               func() time.Time { return fixedClock },
		SecurityEventSink: sink,
	}
}

func eventTestClient(t *testing.T, sink SecurityEventSink, edit func(*Config)) *Client {
	t.Helper()
	cfg := eventTestConfig(sink)
	if edit != nil {
		edit(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

// The struct field set is the security boundary: reflection pins BOTH the
// exact names and the exact types, so adding a free-form field (e.g. a
// "Details any" bag that could carry a body) fails this test at review time.
func TestSecurityEventHasOnlyFixedNonSecretFields(t *testing.T) {
	want := map[string]reflect.Kind{
		"Event":            reflect.String,
		"SDK":              reflect.String,
		"SDKVersion":       reflect.String,
		"TimestampUTC":     reflect.String,
		"Sequence":         reflect.Uint64,
		"Service":          reflect.String,
		"Outcome":          reflect.String,
		"StatusCode":       reflect.Int,
		"GatewayErrorCode": reflect.String,
		"Generation":       reflect.Uint64,
		"AmountBucket":     reflect.String,
	}
	rt := reflect.TypeOf(SecurityEvent{})
	if rt.NumField() != len(want) {
		t.Fatalf("SecurityEvent has %d fields, want exactly %d: %v", rt.NumField(), len(want), rt)
	}
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		kind, ok := want[f.Name]
		if !ok {
			t.Errorf("unexpected field %q (no new field may be added without a secret review)", f.Name)
			continue
		}
		if f.Type.Kind() != kind {
			t.Errorf("field %q has kind %s, want %s", f.Name, f.Type.Kind(), kind)
		}
	}

	// Explicit deny-list of secret/PII field names. AmountBucket is the one
	// amount-derived field and is asserted to be coarse in the next test.
	forbidden := map[string]bool{
		"body": true, "url": true, "rawurl": true, "token": true,
		"accesstoken": true, "refreshtoken": true, "key": true,
		"consumerkey": true, "secret": true, "password": true,
		"passkey": true, "credential": true, "securitycredential": true,
		"msisdn": true, "phonenumber": true, "phone": true,
		"receipt": true, "amount": true, "cookie": true,
		"authorization": true, "header": true, "payload": true,
		"request": true, "response": true, "pii": true,
	}
	for i := 0; i < rt.NumField(); i++ {
		name := strings.ToLower(rt.Field(i).Name)
		if forbidden[name] {
			t.Errorf("field %q is a forbidden secret/PII field", rt.Field(i).Name)
		}
	}

	// The Config hook must be an optional function field, defaulting to nil.
	f, ok := reflect.TypeOf(Config{}).FieldByName("SecurityEventSink")
	if !ok || f.Type.Kind() != reflect.Func {
		t.Fatalf("Config.SecurityEventSink must be a func field, got %v", f.Type)
	}
	if got := (Config{}).SecurityEventSink; got != nil {
		t.Fatal("zero Config must have a nil SecurityEventSink (opt-in)")
	}
}

func TestAmountBucketIsCoarseNeverExact(t *testing.T) {
	cases := map[int64]string{
		-1: "0", 0: "0", 1: "1e0", 9: "1e0", 10: "1e1", 99: "1e1",
		100: "1e2", 250000: "1e5", 999999: "1e5", 1000000: "1e6",
	}
	for amount, want := range cases {
		if got := amountBucket(amount); got != want {
			t.Errorf("amountBucket(%d) = %q, want %q", amount, got, want)
		}
		if got := amountBucket(amount); strings.Contains(got, "250000") || strings.Contains(got, "999999") {
			t.Errorf("amountBucket(%d) leaked an exact amount: %q", amount, got)
		}
	}
}

func TestSecurityEventsFixedFieldsSequenceAndTriggers(t *testing.T) {
	rec := newEventRecorder()
	c := eventTestClient(t, rec.sink, nil)

	// callback_token_mismatch: the constant-time comparison stays authoritative.
	if c.VerifyCallbackToken("expected-token", "wrong-token") {
		t.Fatal("mismatched callback token must be rejected")
	}
	ev := rec.next(t)
	if ev.Event != "callback_token_mismatch" {
		t.Errorf("Event = %q", ev.Event)
	}
	if ev.SDK != "go" || ev.SDKVersion != Version {
		t.Errorf("SDK = %q version = %q, want go/%s", ev.SDK, ev.SDKVersion, Version)
	}
	ts, err := time.Parse(time.RFC3339, ev.TimestampUTC)
	if err != nil {
		t.Errorf("TimestampUTC %q is not RFC3339: %v", ev.TimestampUTC, err)
	} else if ts.Location() != time.UTC {
		t.Errorf("TimestampUTC location = %v, want UTC", ts.Location())
	}
	if ev.Sequence != 1 {
		t.Errorf("Sequence = %d, want 1", ev.Sequence)
	}
	if ev.Service != "Callback" || ev.Outcome != "mismatch" {
		t.Errorf("Service/Outcome = %q/%q", ev.Service, ev.Outcome)
	}
	if ev.StatusCode != 0 || ev.GatewayErrorCode != "" || ev.Generation != 0 || ev.AmountBucket != "0" {
		t.Errorf("unexpected fields: %+v", ev)
	}

	// Sequence is monotonic per client, one increment per emitted event.
	c.VerifyCallbackToken("expected-token", "wrong-token")
	if ev = rec.next(t); ev.Sequence != 2 {
		t.Errorf("second Sequence = %d, want 2", ev.Sequence)
	}

	// The two parser wrappers emit callback_parse_rejected at the exact
	// rejection decision, without forwarding the body.
	if _, err := c.ParseSTKCallback([]byte("{not-json")); err == nil {
		t.Fatal("malformed callback unexpectedly parsed")
	}
	ev = rec.next(t)
	if ev.Event != "callback_parse_rejected" || ev.Sequence != 3 || ev.Service != "Callback" {
		t.Errorf("callback parse event = %+v", ev)
	}
	oversized := make([]byte, maxAsyncResultBodyBytes+1)
	if _, err := c.ParseAsyncResultBody(oversized); err == nil {
		t.Fatal("oversized async result unexpectedly parsed")
	}
	ev = rec.next(t)
	if ev.Event != "callback_parse_rejected" || ev.Sequence != 4 {
		t.Errorf("async parse event = %+v", ev)
	}
	rec.expectEmpty(t)
}

func TestSecurityEventSinkPanicAndBlockAreNonBlocking(t *testing.T) {
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	sink := func(SecurityEvent) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release             // deliberately slow: must never delay the caller
		panic("sink failure") // must be recovered inside the sink goroutine
	}
	c := eventTestClient(t, sink, nil)

	start := time.Now()
	if c.VerifyCallbackToken("a", "b") {
		t.Fatal("mismatch accepted")
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Errorf("caller blocked on sink for %v", elapsed)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("sink was never invoked")
	}

	// A second emission still reaches a panicking sink; the caller's decision
	// and error are untouched.
	req := validSTKPushRequest()
	req.Amount = 300000 // over the default per-transaction ceiling
	if _, err := c.STKPush(context.Background(), req); err == nil {
		t.Fatal("over-limit STKPush unexpectedly succeeded")
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("second sink invocation never happened")
	}
	close(release)
}

func TestSecurityEventTriggers(t *testing.T) {
	ctx := context.Background()

	t.Run("transaction_limit_rejected", func(t *testing.T) {
		rec := newEventRecorder()
		c := eventTestClient(t, rec.sink, nil)
		req := validSTKPushRequest()
		req.Amount = 300000
		if _, err := c.STKPush(ctx, req); err == nil {
			t.Fatal("over-limit request accepted")
		}
		ev := rec.next(t)
		if ev.Event != "transaction_limit_rejected" || ev.Service != string(ServiceSTK) ||
			ev.Outcome != "rejected" || ev.GatewayErrorCode != "MaxPerTransaction" ||
			ev.AmountBucket != "1e5" {
			t.Errorf("event = %+v", ev)
		}
		rec.expectEmpty(t)
	})

	t.Run("daily_limit_rejected", func(t *testing.T) {
		rec := newEventRecorder()
		c := eventTestClient(t, rec.sink, func(cfg *Config) {
			cfg.TrackDaily = true
			cfg.Limits = &TransactionLimits{
				STK: ServiceLimits{MaxPerTransaction: Limit(1_000_000), MaxPerDay: Limit(100)},
			}
		})
		// Call the ledger gate directly: the first call succeeds and would
		// otherwise dispatch a network request, which is not what this
		// detection site is about.
		if day, err := c.checkDaily(ServiceSTK, 60); err != nil || day == "" {
			t.Fatalf("first in-limit accrual: day=%q err=%v", day, err)
		}
		if _, err := c.checkDaily(ServiceSTK, 60); err == nil {
			t.Fatal("daily-limit request accepted")
		}
		ev := rec.next(t)
		if ev.Event != "daily_limit_rejected" || ev.Service != string(ServiceSTK) ||
			ev.GatewayErrorCode != "MaxPerDay" || ev.AmountBucket != "1e1" {
			t.Errorf("event = %+v", ev)
		}
		rec.expectEmpty(t)
	})

	t.Run("refresh_rate_limited", func(t *testing.T) {
		rec := newEventRecorder()
		c := eventTestClient(t, rec.sink, nil)
		c.mu.Lock()
		c.refreshFailures = 3
		c.lastRefreshFailureMono = time.Now()
		c.mu.Unlock()
		if _, err := c.Token(ctx); err == nil || !strings.Contains(err.Error(), "rate limited") {
			t.Fatalf("Token err = %v, want rate-limit error", err)
		}
		ev := rec.next(t)
		if ev.Event != "refresh_rate_limited" || ev.Service != "OAuth" || ev.Outcome != "limited" {
			t.Errorf("event = %+v", ev)
		}
		rec.expectEmpty(t)
	})

	t.Run("oversize_rejected_oauth", func(t *testing.T) {
		rec := newEventRecorder()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("x", maxResponseLen+1)))
		}))
		defer srv.Close()
		c := eventTestClient(t, rec.sink, nil)
		c.baseURL = srv.URL
		if _, err := c.Token(ctx); err == nil {
			t.Fatal("oversized OAuth response accepted")
		}
		ev := rec.next(t)
		if ev.Event != "oversize_rejected" || ev.Service != "OAuth" ||
			ev.Outcome != "rejected" || ev.StatusCode != http.StatusOK {
			t.Errorf("event = %+v", ev)
		}
		rec.expectEmpty(t)
	})

	t.Run("oversize_rejected_business", func(t *testing.T) {
		rec := newEventRecorder()
		mux := http.NewServeMux()
		mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, http.StatusOK, map[string]any{"access_token": "tok-oversize", "expires_in": "3599"})
		})
		mux.HandleFunc(stkPushPath, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("x", maxResponseLen+1)))
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()
		c := eventTestClient(t, rec.sink, nil)
		c.baseURL = srv.URL
		if _, err := c.STKPush(ctx, validSTKPushRequest()); err == nil {
			t.Fatal("oversized business response accepted")
		}
		ev := rec.next(t)
		if ev.Event != "oversize_rejected" || ev.Service != string(ServiceSTK) {
			t.Errorf("event = %+v", ev)
		}
		rec.expectEmpty(t)
	})

	t.Run("unauthorized_retry_and_refresh_forced", func(t *testing.T) {
		rec := newEventRecorder()
		var businessHits atomic.Int32
		mux := http.NewServeMux()
		mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, http.StatusOK, map[string]any{"access_token": "tok-retry", "expires_in": "3599"})
		})
		mux.HandleFunc(stkPushPath, func(w http.ResponseWriter, r *http.Request) {
			if businessHits.Add(1) == 1 {
				writeJSON(t, w, http.StatusUnauthorized,
					errorEnvelope{ErrorCode: "401.003.01", ErrorMessage: "Invalid access token"})
				return
			}
			writeJSON(t, w, http.StatusOK,
				STKPushResponse{MerchantRequestID: "mr", CheckoutRequestID: "ws_CO_1", ResponseCode: "0"})
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()
		c := eventTestClient(t, rec.sink, nil)
		c.baseURL = srv.URL
		if _, err := c.STKPush(ctx, validSTKPushRequest()); err != nil {
			t.Fatalf("STKPush with one retry: %v", err)
		}
		// The sink runs on its own goroutine per event, so delivery order is
		// not guaranteed; assert by event name and check the sequence set.
		events := map[string]SecurityEvent{}
		for i := 0; i < 2; i++ {
			ev := rec.next(t)
			events[ev.Event] = ev
		}
		retry, ok := events["unauthorized_retry"]
		if !ok {
			t.Fatalf("missing unauthorized_retry event: %+v", events)
		}
		forced, ok := events["refresh_forced"]
		if !ok {
			t.Fatalf("missing refresh_forced event: %+v", events)
		}
		if retry.StatusCode != http.StatusUnauthorized || retry.GatewayErrorCode != errCodeInvalidToken ||
			retry.Service != string(ServiceSTK) {
			t.Errorf("retry event = %+v", retry)
		}
		if forced.Service != "OAuth" || forced.GatewayErrorCode != errCodeInvalidToken {
			t.Errorf("forced event = %+v", forced)
		}
		lo, hi := retry.Sequence, forced.Sequence
		if lo > hi {
			lo, hi = hi, lo
		}
		if lo != 1 || hi != 2 {
			t.Errorf("sequences = %d/%d, want {1,2}", retry.Sequence, forced.Sequence)
		}
		if retry.Generation == 0 || retry.Generation != forced.Generation {
			t.Errorf("generations = %d/%d, want equal non-zero", retry.Generation, forced.Generation)
		}
		rec.expectEmpty(t)
	})

	t.Run("url_rejected", func(t *testing.T) {
		rec := newEventRecorder()
		c := eventTestClient(t, rec.sink, nil)
		if err := c.ValidateCallbackURL("CallBackURL", "ftp://example.com/hook"); err == nil {
			t.Fatal("non-http callback URL accepted")
		}
		ev := rec.next(t)
		if ev.Event != "url_rejected" || ev.Outcome != "rejected" {
			t.Errorf("event = %+v", ev)
		}
		if strings.Contains(ev.Service, "example.com") || strings.Contains(ev.Outcome, "ftp") {
			t.Errorf("URL text leaked into event: %+v", ev)
		}
		if err := c.ValidateCallbackURL("CallBackURL", "https://example.com/hook"); err != nil {
			t.Fatalf("valid callback URL rejected: %v", err)
		}
		rec.expectEmpty(t)
	})

	t.Run("tls_pin_failed_no_pins", func(t *testing.T) {
		pinnedSPKIMutex.Lock()
		saved := pinnedSPKIHashes
		pinnedSPKIHashes = make(map[string][][]byte)
		pinnedSPKIMutex.Unlock()
		defer func() {
			pinnedSPKIMutex.Lock()
			pinnedSPKIHashes = saved
			pinnedSPKIMutex.Unlock()
		}()

		rec := newEventRecorder()
		cfg := eventTestConfig(rec.sink)
		cfg.TLSPinningEnabled = true
		if _, err := NewClient(cfg); err == nil {
			t.Fatal("pinning with no registered pin must fail closed")
		}
		ev := rec.next(t)
		if ev.Event != "tls_pin_failed" || ev.Service != "TLS" || ev.Outcome != "no_pins_registered" {
			t.Errorf("event = %+v", ev)
		}
		rec.expectEmpty(t)
	})

	t.Run("tls_pin_failed_runtime_mismatch", func(t *testing.T) {
		certPEM, err := os.ReadFile("testdata/SandboxCertificate.cer")
		if err != nil {
			t.Fatalf("read testdata cert: %v", err)
		}
		block, _ := pem.Decode(certPEM)
		if block == nil {
			t.Fatal("testdata cert is not PEM")
		}
		rec := newEventRecorder()
		c := eventTestClient(t, rec.sink, nil)
		verify := c.SPKIVerifierWithEvents("sandbox.safaricom.co.ke", [][]byte{make([]byte, 32)})
		if err := verify([][]byte{block.Bytes}, nil); err == nil {
			t.Fatal("wrong SPKI pin accepted")
		}
		ev := rec.next(t)
		if ev.Event != "tls_pin_failed" || ev.Outcome != "spki_mismatch" {
			t.Errorf("event = %+v", ev)
		}
		rec.expectEmpty(t)
	})
}

func TestNilSinkEmitsNothing(t *testing.T) {
	c := eventTestClient(t, nil, nil)
	if c.events.sink != nil {
		t.Fatal("nil config sink must leave the client sink nil")
	}
	// Exercise every wrapper that emits; none may allocate an event or bump
	// the sequence when no sink is configured.
	c.VerifyCallbackToken("a", "b")
	_, _ = c.ParseSTKCallback([]byte("{bad"))
	_, _ = c.ParseAsyncResultBody([]byte("{bad"))
	_ = c.ValidateCallbackURL("CallBackURL", "ftp://example.com/hook")
	_, _ = c.checkDaily(ServiceSTK, 60)
	req := validSTKPushRequest()
	req.Amount = 300000
	_, _ = c.STKPush(context.Background(), req)
	if got := atomic.LoadUint64(&c.events.seq); got != 0 {
		t.Fatalf("sequence = %d with nil sink, want 0 (no event built)", got)
	}
}

func TestSecurityEventSequenceIsAtomicAndUnique(t *testing.T) {
	rec := newEventRecorder()
	c := eventTestClient(t, rec.sink, nil)

	const n = 64
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.VerifyCallbackToken("expected-token", "wrong-token")
		}()
	}
	wg.Wait()

	seen := make(map[uint64]bool, n)
	for i := 0; i < n; i++ {
		ev := rec.next(t)
		if ev.Event != "callback_token_mismatch" {
			t.Errorf("event %d = %q", i, ev.Event)
		}
		if seen[ev.Sequence] {
			t.Errorf("duplicate sequence %d", ev.Sequence)
		}
		seen[ev.Sequence] = true
	}
	for want := uint64(1); want <= n; want++ {
		if !seen[want] {
			t.Errorf("missing sequence %d", want)
		}
	}
	if got := atomic.LoadUint64(&c.events.seq); got != n {
		t.Errorf("final sequence = %d, want %d", got, n)
	}
	rec.expectEmpty(t)
}

// Guard the wire payload itself: the JSON serialisation of a SecurityEvent
// must contain exactly the fixed keys, so a sink that logs JSON cannot emit a
// field that was not reviewed.
func TestSecurityEventJSONHasOnlyFixedKeys(t *testing.T) {
	b, err := json.Marshal(SecurityEvent{Event: "url_rejected", SDK: "go"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(m) != 11 {
		t.Fatalf("JSON keys = %d (%v), want 11", len(m), m)
	}
	for _, key := range []string{"Event", "SDK", "SDKVersion", "TimestampUTC", "Sequence", "Service", "Outcome", "StatusCode", "GatewayErrorCode", "Generation", "AmountBucket"} {
		if _, ok := m[key]; !ok {
			t.Errorf("missing JSON key %q", key)
		}
	}
}
