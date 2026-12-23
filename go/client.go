// Client: concurrency-safe Daraja transport with generation-guarded token
// caching, redirect refusal and typed error surfacing.
package mpesa

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Documented endpoint paths (docs/apis/*). Casing and version segments are
// contractual.
const (
	oauthPath          = "/oauth/v1/generate?grant_type=client_credentials"
	stkPushPath        = "/mpesa/stkpush/v1/processrequest"
	stkQueryPath       = "/mpesa/stkpushquery/v1/query"
	b2cPath            = "/mpesa/b2c/v3/paymentrequest"
	c2bRegisterPath    = "/mpesa/c2b/v2/registerurl"
	c2bSimulatePath    = "/mpesa/c2b/v2/simulate"
	txStatusPath       = "/mpesa/transactionstatus/v1/query"
	reversalPath       = "/mpesa/reversal/v1/request"
	accountBalancePath = "/mpesa/accountbalance/v1/query"
	qrCodePath         = "/mpesa/qrcode/v1/generate"
	b2bPaymentPath     = "/mpesa/b2b/v3/paymentrequest"
	taxRemittancePath  = "/mpesa/b2b/v1/remittax"
	billRegisterPath   = "/mpesa/billmanager/v1/register"
	billQueryPath      = "/mpesa/billmanager/v1/query"
	billUpdatePath     = "/mpesa/billmanager/v1/update"
	billDeletePath     = "/mpesa/billmanager/v1/delete"

	errCodeInvalidToken = "401.003.01"

	defaultTimeout   = 30 * time.Second
	maxResponseLen   = 1 << 20
	refreshRateLimit = 5 * time.Second // minimum time between OAuth refresh attempts

	// oversizeDrainLimit bounds how many leftover bytes are drained from an
	// oversize response body before the connection is abandoned.
	oversizeDrainLimit = 64 << 10

	// Idle-connection budget of the transport the SDK owns (#14).
	//
	// http.DefaultTransport keeps only DefaultMaxIdleConnsPerHost (2) idle
	// connections PER HOST -- a browser-ish default that starves a
	// server-side client: at a few hundred requests/second the pool
	// cannot retain idle connections, so every burst re-dials TLS (an
	// extra round-trip plus certificate verification) and can exhaust
	// the ephemeral port range. The SDK therefore owns its transport
	// instead of inheriting that cap.
	//
	// Only the PER-HOST cap is raised (2 -> 32). The total (MaxIdleConns)
	// and the idle timeout are set to the values http.DefaultTransport
	// already uses (100 / 90s) and are pinned explicitly, so the SDK's
	// budget cannot drift if a program mutates the package-level
	// DefaultTransport before the SDK clones it.
	idleConnsTotal   = 100
	idleConnsPerHost = 32
	idleConnTimeout  = 90 * time.Second
)

// pinnedSPKIHashes maps hostnames to their expected SPKI SHA-256 hashes.
// A hostname may have multiple pins (e.g. current + backup key).
//
// The map is a process-global registry read ONCE per NewClient (see
// pinnedPinsSnapshot). Handshake callbacks never read it: a pin registered
// after a client was built must not silently change the trust decision of a
// client that is already serving traffic, and reading shared state from the
// TLS handshake goroutine would make that decision depend on call ordering
// rather than on configuration.
var (
	pinnedSPKIHashes = make(map[string][][]byte)
	pinnedSPKIMutex  sync.RWMutex
)

// PinSPKI registers an expected SPKI SHA-256 hash for a hostname. When TLS
// pinning is enabled and the client connects to this hostname, the server's
// certificate SPKI hash must match one of the registered pins or the
// connection is rejected.
//
// The hash is the SHA-256 of the DER-encoded SubjectPublicKeyInfo (SPKI)
// of the server's RSA public key. Users should fetch the actual hash from
// the live endpoint before pinning.
//
// The hash must be exactly sha256.Size (32) bytes: a shorter or longer value
// can never match a SHA-256 digest, so accepting it would turn pinning into
// a permanent connection failure (or, worse, into a silently accepted
// misconfiguration if a future comparison ever used prefix matching).
// Identical hashes are de-duplicated — registering the same pin twice must
// not grow the pin set, so operators can call PinSPKI defensively from
// multiple initialization paths.
func PinSPKI(hostname string, spkiHash []byte) error {
	if len(spkiHash) != sha256.Size {
		return fmt.Errorf("mpesa: PinSPKI hash must be %d bytes (SHA-256), got %d", sha256.Size, len(spkiHash))
	}
	pinnedSPKIMutex.Lock()
	defer pinnedSPKIMutex.Unlock()
	for _, existing := range pinnedSPKIHashes[hostname] {
		if bytes.Equal(existing, spkiHash) {
			return nil // already registered
		}
	}
	// Clone the caller's slice: storing it as-is would let a later caller
	// mutation move the live pin set (and every snapshot taken from it).
	pinnedSPKIHashes[hostname] = append(pinnedSPKIHashes[hostname], bytes.Clone(spkiHash))
	return nil
}

// pinnedPinsSnapshot copies the pin set registered for hostname so the
// caller owns an immutable view. The copy is taken under the registry mutex
// and never aliases the live map, which keeps every later read lock-free and
// immune to concurrent PinSPKI calls. Each entry is deep-cloned: a shallow
// outer copy would still share the inner 32-byte arrays with the registry,
// so mutating a snapshot entry (or the caller's original slice) would move
// the live pins.
func pinnedPinsSnapshot(hostname string) [][]byte {
	pinnedSPKIMutex.RLock()
	defer pinnedSPKIMutex.RUnlock()
	live := pinnedSPKIHashes[hostname]
	if len(live) == 0 {
		return nil
	}
	out := make([][]byte, len(live))
	for i, pin := range live {
		out[i] = bytes.Clone(pin)
	}
	return out
}

// SPKIVerifier returns a tls.Config.VerifyPeerCertificate callback that
// checks the server's SPKI hash against a caller-supplied pin set.
//
// Export it so users can pin transports this SDK does not own — a
// tracing/retry/logging wrapper chain, an http2.Transport, or a transport
// shared with other components:
//
//	tr := &http.Transport{TLSClientConfig: &tls.Config{
//		VerifyPeerCertificate: mpesa.SPKIVerifier(host, pins),
//	}}
//
// The returned closure fails closed. An empty pin set is an error rather than
// an allow, because "pinning requested but nothing to compare against" is a
// configuration mistake that must not degrade into unauthenticated TLS.
//
// The pin set is deep-cloned at construction: the closure must enforce the
// pins as registered, not whatever the caller's slice (or its inner arrays)
// happens to hold when a handshake runs.
func SPKIVerifier(hostname string, pins [][]byte) func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	cloned := make([][]byte, len(pins))
	for i, pin := range pins {
		cloned[i] = bytes.Clone(pin)
	}
	return func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("mpesa: no certificates presented by server")
		}

		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("mpesa: failed to parse server certificate: %w", err)
		}

		spkiDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
		if err != nil {
			return fmt.Errorf("mpesa: failed to marshal server public key: %w", err)
		}

		hash := sha256.Sum256(spkiDER)

		// Defense in depth: NewClient already refuses to build a pinned
		// client from an empty pin set, so reaching this point means the
		// closure was reached through a hand-built transport. Never allow
		// on an empty set.
		if len(cloned) == 0 {
			return fmt.Errorf("mpesa: TLS pinning enabled for %s with no SPKI pins registered; refusing connection", hostname)
		}

		for _, pin := range cloned {
			if bytes.Equal(hash[:], pin) {
				return nil // Pin matches
			}
		}

		return fmt.Errorf("mpesa: TLS certificate pinning failed for %s: SPKI hash mismatch", hostname)
	}
}

// SPKIVerifierWithEvents is the Client-scoped form of SPKIVerifier. The
// package-level verifier is a pure function with no Client and therefore no
// sink; this wrapper emits tls_pin_failed at the SAME mismatch decision the
// package verifier already makes. It is for callers who install a verifier on
// their own *http.Transport (the only supported path for custom transports)
// and still want the refusal to be observable. The decision and error are the
// verifier's own — observability never turns a rejection into an allow.
func (c *Client) SPKIVerifierWithEvents(hostname string, pins [][]byte) func([][]byte, [][]*x509.Certificate) error {
	verify := SPKIVerifier(hostname, pins)
	return func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		err := verify(rawCerts, verifiedChains)
		if err != nil {
			c.events.emit("tls_pin_failed", "TLS", "spki_mismatch", 0, "", 0, 0)
		}
		return err
	}
}

// hostnameFromURL extracts the hostname from a URL string.
func hostnameFromURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// Client is a concurrency-safe Daraja API engine. Create one per environment
// and share it; the OAuth token cache is guarded internally.
//
// Token refresh is single-flight and runs OUTSIDE the client mutex: exactly
// one goroutine performs the OAuth round-trip while every other caller waits
// on a completion channel and then re-checks freshness under double-checked
// locking. A slow or hung OAuth endpoint therefore stalls only the token
// path — it never pins c.mu for the whole round-trip, so readers of a cached
// token keep being served.
//
// Cross-replica note: requesting a token invalidates every previously issued
// one (docs/apis/oauth.md), so sibling replicas refreshing the same credential
// invalidate each other's cached tokens by design; the 401.003.01 generation
// guard below absorbs that cross-owner case without a refresh stampede.
type Client struct {
	// clientRedactor is embedded as a POINTER so its fmt hooks are promoted
	// into BOTH the Client and *Client method sets (see its doc comment).
	*clientRedactor
	cfg     Config
	baseURL string
	http    *http.Client

	mu          sync.RWMutex
	tokenBytes  []byte    // cached OAuth bearer token; zeroed on refresh/Close
	tokenExpiry time.Time // now + eager refresh cadence (see refreshCadence); zero until first fetch
	gen         uint64    // bumped on every successful refresh

	// lastRefreshFailureMono is a time.Now() reading — with its MONOTONIC
	// component — stamped at the instant a refresh FAILS. It drives ONLY the
	// 3-failures/5s gate: an NTP step must not re-arm or extend that gate.
	// Token expiry deliberately stays on the wall clock (cfg.Now, below).
	lastRefreshFailureMono time.Time
	refreshFailures        int // consecutive refresh failures; reset on success

	// refreshing is true while a refresh leader is performing its OAuth
	// round-trip WITHOUT holding mu; refreshDone is closed when that leader
	// finishes (success or failure) so waiters can re-check freshness.
	// Together they implement single-flight without holding the lock across
	// network I/O.
	refreshing  bool
	refreshDone chan struct{}

	// limits is the resolved per-service ceiling set (Config.Limits or the
	// Safaricom baseline), frozen at construction so a request can never be
	// validated against a different policy than the one the Client reports.
	limits TransactionLimits
	// daily accumulates per-service totals for the current Africa/Nairobi
	// day. It is only consulted when cfg.TrackDaily is set: an unused
	// accumulator is a silent under-count (see Config.TrackDaily).
	daily dailyLedger
	// closed is set by Close(). When true, all operations return ErrClientClosed.
	closed bool

	// events is the opt-in security event sink plus its sequence counter.
	// A nil sink makes emit a single branch — no clock read, no atomic bump,
	// no goroutine — so an unconfigured client pays nothing for this feature.
	events securityEventEmitter
}

// Bounds for the security-event dispatcher. A blocking sink (or a flood on a
// public callback endpoint) must never spawn an unbounded number of
// goroutines: events are handed to a small fixed worker pool fed by a bounded
// queue, and events that arrive when the queue is full are DROPPED (counted,
// never queued or blocking the request path).
const (
	securityEventQueueSize  = 64
	securityEventMaxWorkers = 4
)

// securityEventEmitter owns the sink and the atomic, per-client sequence. It
// is copied never (Client is always used through a pointer).
//
// Dispatch model: emit appends to a bounded in-memory queue (size
// securityEventQueueSize) and ensures workers are running, up to
// securityEventMaxWorkers concurrent sink invocations. Workers exit when the
// queue empties, so an idle client holds no goroutines. Concurrent sink calls
// and total goroutines are therefore both bounded regardless of how many
// events are emitted or how long the sink blocks. The panic is recovered
// INSIDE the worker — an unrecovered panic in any goroutine kills the
// process — and the panic value is discarded without formatting or logging:
// it is arbitrary caller data and must never reach a log stream. Only the
// value-typed SecurityEvent crosses the boundary.
type securityEventEmitter struct {
	sink SecurityEventSink
	// 64-bit atomic fields first (before the pointer/func fields): keeps
	// them 8-byte aligned on 32-bit platforms (atomic.Uint64 is always
	// aligned; this layout matches that guarantee without changing the
	// package-internal test field access).
	seq     uint64 // accessed atomically (first word: 8-byte aligned)
	dropped uint64 // events dropped because the bounded queue was full (atomic)

	mu      sync.Mutex
	queue   []SecurityEvent
	workers int
}

// emit publishes one fixed-field event. The sink is invoked on a worker
// goroutine so even a blocking sink cannot delay the request that detected
// the condition, and the worker count plus queue length are both bounded.
func (e *securityEventEmitter) emit(event, service, outcome string, statusCode int, gatewayErrorCode string, generation uint64, amount int64) {
	sink := e.sink
	if sink == nil {
		return
	}
	ev := SecurityEvent{
		Event:            event,
		SDK:              "go",
		SDKVersion:       Version,
		TimestampUTC:     time.Now().UTC().Format(time.RFC3339),
		Sequence:         atomic.AddUint64(&e.seq, 1),
		Service:          service,
		Outcome:          outcome,
		StatusCode:       statusCode,
		GatewayErrorCode: gatewayErrorCode,
		Generation:       generation,
		AmountBucket:     amountBucket(amount),
	}
	e.mu.Lock()
	if len(e.queue) >= securityEventQueueSize {
		e.mu.Unlock()
		atomic.AddUint64(&e.dropped, 1)
		return
	}
	e.queue = append(e.queue, ev)
	if e.workers < securityEventMaxWorkers {
		e.workers++
		go e.worker(sink)
	}
	e.mu.Unlock()
}

// worker drains the bounded queue until it is empty, then exits. The number
// of live workers never exceeds securityEventMaxWorkers, so sink concurrency
// is bounded: a blocked sink can occupy at most that many goroutines while
// further events wait in the bounded queue and are dropped when it is full.
func (e *securityEventEmitter) worker(sink SecurityEventSink) {
	for {
		e.mu.Lock()
		if len(e.queue) == 0 {
			e.workers--
			e.mu.Unlock()
			return
		}
		ev := e.queue[0]
		e.queue = e.queue[1:]
		e.mu.Unlock()
		func() {
			defer func() { _ = recover() }()
			sink(ev)
		}()
	}
}

// serviceForPath maps a documented endpoint path to a coarse service name.
// The path itself is never stored in an event: endpoint paths are public, but
// "no URL in an event" is a simpler invariant to audit than "no URL with a
// query string in an event".
func serviceForPath(path string) string {
	switch path {
	case stkPushPath, stkQueryPath:
		return string(ServiceSTK)
	case b2cPath:
		return string(ServiceB2C)
	case c2bRegisterPath, c2bSimulatePath:
		return string(ServiceC2B)
	case reversalPath:
		return string(ServiceReversal)
	case qrCodePath:
		return string(ServiceQR)
	case b2bPaymentPath:
		return string(ServiceB2B)
	case taxRemittancePath:
		return string(ServiceTax)
	case billRegisterPath, billQueryPath, billUpdatePath, billDeletePath:
		return string(ServiceBill)
	default:
		return string(ServiceDefault)
	}
}

// clientRedactor carries the credential-free fmt hooks for Client. It is
// embedded as a POINTER (see Client.clientRedactor) so its pointer-receiver
// methods are promoted into BOTH the Client and *Client method sets.
//
// Why a pointer carrier: fmt only calls Formatter/GoStringer when they are in
// the value's own method set. Hooks declared with a *Client receiver are
// invisible to a bare Client — fmt.Sprintf("%v", *c), or a struct embedding
// Client by value — so fmt walks the raw struct fields and prints the nested
// Config's cleartext ConsumerKey, ConsumerSecret, Passkey and cached bearer
// token. Declaring the hooks with a VALUE receiver instead would copy
// Client's sync.RWMutex (a data race that vet's copylocks flags at every
// call site). Embedding a pointer to this tiny carrier promotes the hooks to
// both method sets WITHOUT ever copying the lock: fmt intercepts the value
// form before it can walk a single field.
type clientRedactor struct {
	// owner points back to the client being rendered. Set once in NewClient
	// and never mutated; a zero-value Client has a nil owner and still
	// renders safely.
	owner *Client
}

// GoString renders a credential-free summary of the owning client.
//
// The rendering carries NO credential: not the consumer key, not the
// consumer secret, not the passkey, not the token bytes, not the resolved
// limits and not the injected *http.Client (whose transport can carry
// proxy/TLS internals). It keeps only the operational facts a log line
// needs — which host, whether the client is closed, and whether a token
// is cached.
//
// The mutable fields are read under owner.mu.RLock(). The mutex is shared,
// never copied, so concurrent refresh cannot race with a render.
func (r *clientRedactor) GoString() string {
	if r == nil || r.owner == nil {
		return "mpesa.Client{redacted}"
	}
	c := r.owner
	c.mu.RLock()
	defer c.mu.RUnlock()
	return fmt.Sprintf("mpesa.Client{baseURL:%q closed:%t cached:%t}",
		c.baseURL, c.closed, len(c.tokenBytes) > 0)
}

// Format routes EVERY fmt verb (%v, %+v, %s, %q, ...) through the
// credential-free form. Promoted onto both Client and *Client by the
// embedded pointer, so every value form whose fields fmt can reach through
// an interface is redacted. (A Client value held in an UNEXPORTED field of
// a third-party struct is skipped by fmt's method dispatch and is outside
// this guarantee — keep Client in exported or local positions.)
func (r *clientRedactor) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// transportDisablesVerification walks the RoundTripper chain looking for any
// *http.Transport with TLSClientConfig.InsecureSkipVerify=true.
//
// Why the walk (Context7 net/http baseline): http.Client.Transport is an
// interface — production tracing/retry/logging wrappers commonly embed a
// *http.Transport behind Unwrap() http.RoundTripper. Checking only the
// outermost type with `tr, ok := rt.(*http.Transport)` misses an insecure
// inner transport entirely. The walk descends through both the standard
// `interface{ Unwrap() http.RoundTripper }` convention AND, by reflection,
// embedded/exported fields whose type implements http.RoundTripper — a
// wrapper that hides an insecure *http.Transport in a named field — exported
// OR unexported — without implementing Unwrap would otherwise slip through.
// Fail-closed: any reachable insecure *http.Transport is enough to reject the
// client, as is an Unwrap that panics or a chain deeper than the bound.
//
// A nil Transport means http.DefaultTransport (verification on) → safe; a
// *http.Transport with nil TLSClientConfig also verifies → safe. The walk is
// depth-bounded and cycle-guarded so a self-referential wrapper cannot hang
// NewClient; exceeding the bound refuses rather than allows.
func transportDisablesVerification(rt http.RoundTripper) bool {
	budget := maxTransportWalkVisits
	return transportWalk(reflect.ValueOf(rt), 0, make(map[transportVisit]bool), &budget)
}

// maxTransportWalkDepth bounds the wrapper walk (defense against cycles in
// hand-built chains); real tracing/retry stacks are a handful deep. A chain
// deeper than this is UNKNOWN, so the walk fails closed rather than allow.
const maxTransportWalkDepth = 32

// maxTransportWalkVisits bounds the TOTAL number of nodes inspected, not just
// the depth. Depth alone permits O(k^32) work for a wrapper whose fields hold
// k candidate transports; exhausting the budget fails closed (UNKNOWN chain).
const maxTransportWalkVisits = 4096

var (
	// roundTripperType is the reflect type of http.RoundTripper, used to decide
	// whether a struct field can hide a transport via Type().Implements()
	// WITHOUT calling Interface() (which panics on unexported-field values).
	roundTripperType = reflect.TypeOf((*http.RoundTripper)(nil)).Elem()
	// httpTransportType is the concrete struct type whose TLS config decides
	// the verdict.
	httpTransportType = reflect.TypeOf(http.Transport{})
)

// transportVisit identifies a concrete pointer value for cycle detection.
type transportVisit struct {
	typ reflect.Type
	ptr uintptr
}

// transportWalk inspects v — a RoundTripper or any value reachable from one —
// for an insecure *http.Transport, and FAILS CLOSED: anything it cannot fully
// account for (a chain deeper than maxTransportWalkDepth, or a custom Unwrap
// that panics) is reported as insecure so NewClient refuses the client.
//
// It descends through BOTH the standard Unwrap() http.RoundTripper convention
// AND struct fields whose type can hold a RoundTripper — INCLUDING UNEXPORTED
// fields, which are inspected purely via reflect.Value. Interface() is never
// called on a value obtained through an unexported field (it would panic); the
// field's type is checked with Type().Implements() and the Field value is
// recursed on directly. Exported fields such as TLSClientConfig remain
// readable on such read-only values, so a hidden insecure transport is found.
func transportWalk(v reflect.Value, depth int, visited map[transportVisit]bool, budget *int) bool {
	if *budget <= 0 {
		return true // fail closed: too many nodes to inspect safely
	}
	*budget--
	if depth > maxTransportWalkDepth {
		return true // fail closed: an unbounded/unknown wrapper chain
	}
	if !v.IsValid() {
		return false
	}

	// Cycle guard on pointer identity before dereferencing: re-inspecting the
	// same concrete value cannot reveal anything new.
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		key := transportVisit{typ: v.Type(), ptr: v.Pointer()}
		if visited[key] {
			return false
		}
		visited[key] = true
	}

	// Reach the concrete value through interface/pointer layers.
	current := v
	for current.Kind() == reflect.Interface || current.Kind() == reflect.Pointer {
		if current.IsNil() {
			return false
		}
		current = current.Elem()
	}
	if !current.IsValid() {
		return false
	}

	// Concrete transport: the verdict is its TLS config. Every field read here
	// is exported, so this also works on a read-only value reached through an
	// unexported field.
	if current.Type() == httpTransportType {
		tc := current.FieldByName("TLSClientConfig")
		if !tc.IsValid() || tc.IsNil() {
			return false // nil TLS config verifies by default
		}
		skip := tc.Elem().FieldByName("InsecureSkipVerify")
		return skip.IsValid() && skip.Bool()
	}

	// Standard Unwrap() chain, including through unexported fields where Go
	// reflection permits the call. A panicking Unwrap is UNKNOWN → refuse.
	// A reflection-BLOCKED Unwrap cannot be seen by either traversal, so the
	// inspectability check in NewClient marks that shape opaque (opt-in).
	unwrapped, called, panicked, _ := unwrapViaReflect(v)
	if panicked {
		return true
	}
	if called && transportWalk(reflect.ValueOf(unwrapped), depth+1, visited, budget) {
		return true
	}

	// Reflection descent over fields that can hold a RoundTripper, including
	// UNEXPORTED ones. We recurse on the Field value and rely on the field's
	// declared type — never Interface() — so private fields are safe to walk.
	if current.Kind() == reflect.Struct {
		t := current.Type()
		for i := 0; i < current.NumField(); i++ {
			if fieldMayHoldRoundTripper(t.Field(i).Type) {
				if transportWalk(current.Field(i), depth+1, visited, budget) {
					return true
				}
			}
		}
	}
	return false
}

// fieldMayHoldRoundTripper reports whether a struct field's declared type can
// carry a RoundTripper: either it implements the interface outright, or it is
// an interface whose dynamic value might.
func fieldMayHoldRoundTripper(ft reflect.Type) bool {
	return ft.Kind() == reflect.Interface || ft.Implements(roundTripperType)
}

// callUnwrap invokes rt.Unwrap() when available, recovering a panic so a
// hostile custom wrapper cannot crash NewClient. A panic is reported as
// "panicked" and the caller fails closed.
func callUnwrap(rt http.RoundTripper) (unwrapped http.RoundTripper, called, panicked bool) {
	u, ok := rt.(interface{ Unwrap() http.RoundTripper })
	if !ok {
		return nil, false, false
	}
	defer func() {
		if recover() != nil {
			unwrapped, called, panicked = nil, false, true
		}
	}()
	return u.Unwrap(), true, false
}

// unwrapViaReflect follows an Unwrap() http.RoundTripper chain from v. It is
// shared by transportWalk and valueVerificationInspectable so the two
// traversals see exactly the same keys. Four outcomes are distinguished:
//
//	called   — Unwrap was invoked; unwrapped holds its result (possibly nil).
//	panicked — the Unwrap BODY panicked: UNKNOWN, so both traversals fail
//	           closed without any opt-in.
//	blocked  — Unwrap exists (exported method), but Go reflection refuses to
//	           CALL it on a read-only value obtained from an unexported field.
//	           Neither traversal can see the inner transport, so inspection
//	           treats this exact shape as opaque and requires the opt-in.
//
// When v is interfaceable the ordinary type assertion is used; otherwise the
// exported method is located by index on the concrete value. MethodByName on
// an interface-typed field does not expose the dynamic type's methods, so the
// interface/pointer layers are stripped first. Structural checks alone are
// not enough: we ATTEMPT the call, then classify a reflection refusal
// separately from a panic raised inside Unwrap.
func unwrapViaReflect(v reflect.Value) (unwrapped http.RoundTripper, called, panicked, blocked bool) {
	if !v.IsValid() {
		return nil, false, false, false
	}
	if v.CanInterface() {
		if rt, ok := v.Interface().(http.RoundTripper); ok && rt != nil {
			u, c, p := callUnwrap(rt)
			return u, c, p, false
		}
		return nil, false, false, false
	}

	concrete := v
	for concrete.Kind() == reflect.Interface || concrete.Kind() == reflect.Pointer {
		if concrete.IsNil() {
			return nil, false, false, false
		}
		concrete = concrete.Elem()
	}
	if !concrete.IsValid() {
		return nil, false, false, false
	}
	m, ok := concrete.Type().MethodByName("Unwrap")
	// Type.MethodByName reports the receiver as the first input (NumIn==1)
	// and Unwrap() http.RoundTripper as the single output.
	if !ok || m.Type.NumIn() != 1 || m.Type.NumOut() != 1 || m.Type.Out(0) != roundTripperType {
		return nil, false, false, false
	}
	defer func() {
		if r := recover(); r != nil {
			unwrapped, called = nil, false
			// reflect rejects calls on values obtained from unexported
			// fields; that is an inspection LIMIT, not a hostile Unwrap.
			if s, ok := r.(string); ok && strings.Contains(s, "unexported field") {
				blocked = true
			} else {
				panicked = true
			}
		}
	}()
	res := concrete.Method(m.Index).Call(nil)
	if len(res) == 0 || res[0].IsNil() {
		return nil, true, false, false
	}
	rt, _ := res[0].Interface().(http.RoundTripper)
	return rt, true, false, false
}

// transportVerificationInspectable reports whether transportWalk can actually
// SEE every RoundTripper held by a custom transport. "Inspectable" must mean
// exactly "the verification walk traverses it", not merely "reflection could
// reach it": the walk descends only through Unwrap() http.RoundTripper and
// struct fields whose DECLARED type is an interface or implements
// http.RoundTripper (fieldMayHoldRoundTripper). A transport that stores an
// inner RoundTripper through any OTHER shape — a nested non-RoundTripper
// struct, a slice/array/map, a func/chan/unsafe.Pointer — puts it where the
// walk never looks, so an insecure *http.Transport there would walk as "safe".
// Such a transport is opaque and needs Config.AllowOpaqueHTTPTransport.
//
// Nil means http.DefaultTransport (the SDK substitutes a checked transport)
// and a concrete *http.Transport is the terminal the walk reads directly;
// both are trivially inspectable. Depth and cycle bounds match the walk's and
// fail closed when a chain cannot be fully accounted for.
func transportVerificationInspectable(rt http.RoundTripper) bool {
	if rt == nil {
		return true
	}
	return valueVerificationInspectable(reflect.ValueOf(rt), 0, make(map[transportVisit]bool))
}

// valueVerificationInspectable is the recursive half of
// transportVerificationInspectable. It mirrors transportWalk's traversal
// exactly, including never calling Interface() on a value obtained through an
// unexported field (which would panic). Only scalar fields — which provably
// cannot hold a RoundTripper — are safe to ignore; every other field the walk
// does not descend into makes the whole transport opaque.
func valueVerificationInspectable(v reflect.Value, depth int, visited map[transportVisit]bool) bool {
	if depth > maxTransportWalkDepth {
		return false // fail closed: an unbounded chain cannot be fully inspected
	}
	if !v.IsValid() {
		return true
	}
	// Cycle guard on pointer identity before dereferencing, as in transportWalk.
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		key := transportVisit{typ: v.Type(), ptr: v.Pointer()}
		if visited[key] {
			return true
		}
		visited[key] = true
	}
	// Reach the concrete value through interface/pointer layers, as the walk does.
	current := v
	for current.Kind() == reflect.Interface || current.Kind() == reflect.Pointer {
		if current.IsNil() {
			return true
		}
		current = current.Elem()
	}
	if !current.IsValid() {
		return true
	}
	// The walk reads TLS verification directly off a concrete *http.Transport.
	// A custom DialTLS / DialTLSContext performs its own handshake, so
	// TLSClientConfig (and its InsecureSkipVerify flag) may never be used:
	// that transport is OPAQUE and requires Config.AllowOpaqueHTTPTransport.
	if current.Type() == httpTransportType {
		return !transportHasCustomDialTLS(current)
	}

	// The same Unwrap() chain the walk follows must also be fully inspectable.
	// A reflection-blocked Unwrap (unexported read-only field) hides its inner
	// transport from BOTH traversals, so that exact shape is opaque: the flag
	// is required even though ordinary unexported-field wrappers stay valid.
	unwrapped, called, panicked, blocked := unwrapViaReflect(v)
	if panicked || blocked {
		return false
	}
	if called && !valueVerificationInspectable(reflect.ValueOf(unwrapped), depth+1, visited) {
		return false
	}

	// Only struct fields whose declared type the walk descends into are
	// supported paths. Any other non-scalar shape can hide a transport from
	// the walk and therefore makes this custom transport opaque.
	if current.Kind() != reflect.Struct {
		return false
	}
	for i := 0; i < current.NumField(); i++ {
		ft := current.Type().Field(i).Type
		if fieldMayHoldRoundTripper(ft) {
			if !valueVerificationInspectable(current.Field(i), depth+1, visited) {
				return false
			}
			continue
		}
		if !fieldTypeCannotHoldRoundTripper(ft) {
			return false
		}
	}
	return true
}

// transportHasCustomDialTLS reports whether a reflected *http.Transport value
// sets DialTLS or DialTLSContext. Those hooks replace net/http's TLS dial
// path entirely and can negotiate/verify certificates however they like, so
// TLSClientConfig no longer describes the transport's verification behavior.
// Only exported fields are read, so this works on read-only reflected values.
func transportHasCustomDialTLS(v reflect.Value) bool {
	for _, name := range []string{"DialTLS", "DialTLSContext"} {
		f := v.FieldByName(name)
		if f.IsValid() && f.Kind() == reflect.Func && !f.IsNil() {
			return true
		}
	}
	return false
}

// fieldTypeCannotHoldRoundTripper reports whether a declared field type is a
// scalar that provably cannot store an http.RoundTripper. Everything else —
// nested structs, slices, arrays, maps, funcs, channels, unsafe pointers and
// pointers to non-RoundTripper structs — is treated as opaque because
// transportWalk never descends into it.
func fieldTypeCannotHoldRoundTripper(ft reflect.Type) bool {
	switch ft.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.String:
		return true
	default:
		return false
	}
}

// tunedTransport returns the transport the SDK owns: a clone of the
// process default transport (so the system proxy, the dialer and the
// root-CA configuration survive) carrying a real idle-connection budget.
//
// CLONING rather than building from scratch matters: http.DefaultTransport
// is where the machine's proxy configuration, its dialer and its root CA
// set live, and a hand-built transport would silently drop all three.
// Only the idle-connection fields are set: the PER-HOST cap is raised
// (2 -> 32); the total and the idle timeout are pinned to the default
// transport's own values.
//
// The fallback covers a program that replaced the package-level
// http.DefaultTransport with something that is not an *http.Transport:
// rather than inherit an unknown connection budget, the SDK builds an
// equivalent explicit transport.
//
// FAIL CLOSED: cloning preserves http.DefaultTransport's TLSClientConfig,
// including InsecureSkipVerify. A process-wide override that disables
// verification must not silently become the SDK's transport (it would
// MITM the OAuth Basic credential, bearer tokens and PII), so the built
// transport is checked and an insecure config is refused. Every caller
// must handle the returned error.
func tunedTransport() (*http.Transport, error) {
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = dt.Clone()
		tr.MaxIdleConns = idleConnsTotal
		tr.MaxIdleConnsPerHost = idleConnsPerHost
		tr.IdleConnTimeout = idleConnTimeout
	} else {
		tr = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          idleConnsTotal,
			MaxIdleConnsPerHost:   idleConnsPerHost,
			IdleConnTimeout:       idleConnTimeout,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	if transportDisablesVerification(tr) {
		return nil, fmt.Errorf("mpesa: refusing to clone http.DefaultTransport with InsecureSkipVerify (would disable TLS verification)")
	}
	// A process-wide default transport carrying a custom DialTLS performs its
	// own handshake and bypasses TLSClientConfig verification — fail closed
	// rather than silently inherit an uninspectable default.
	if tr.DialTLS != nil || tr.DialTLSContext != nil { //nolint:staticcheck // intentional detection: a set DialTLS makes the transport opaque
		return nil, fmt.Errorf("mpesa: refusing to clone http.DefaultTransport with a custom DialTLS/DialTLSContext (TLS verification cannot be inspected)")
	}
	return tr, nil
}

// drainOversize consumes the leftover bytes of an oversize response so
// net/http can REUSE the connection.
//
// WHY: the capped read stops with bytes still unread on the socket, and a
// connection with unread bytes can never go back to the idle pool -- so
// every oversize response cost a fresh TLS handshake (two extra
// round-trips plus certificate verification) and could exhaust the
// ephemeral port range.
//
// The drain is BOUNDED: a server that keeps streaming must not be able to
// pin the connection (and the goroutine reading it) indefinitely. The bytes
// are discarded as they arrive, never buffered, so the memory bound of the
// size cap still holds.
func drainOversize(r io.Reader) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r, oversizeDrainLimit))
}

// readCapped reads at most limit bytes from r, growing the buffer
// incrementally instead of preallocating the full limit. The old code made a
// single cap(limit) buffer (~1 MiB per response here), which wasted memory on
// the common small-JSON path. Growth starts small and is capped at limit, so
// the exact "at most limit bytes, plus a read error" contract is unchanged:
// callers still detect oversize with len(body) > maxResponseLen and drain the
// rest via drainOversize.
func readCapped(r io.Reader, limit int) ([]byte, error) {
	const initialCap = 32 << 10 // 32 KiB covers virtually every Daraja response
	capHint := initialCap
	if capHint > limit {
		capHint = limit
	}
	buf := make([]byte, 0, capHint)
	// Zero-progress guard: a Reader returning (0, nil) forever would spin
	// this loop indefinitely (no growth, no EOF). io.ReadFull-style guards
	// (io.ErrNoProgress) exist for exactly this; a short burst of zero
	// reads is tolerated — only CONSECUTIVE zeros with no progress trip it.
	const maxConsecutiveZeros = 8
	zeros := 0
	for len(buf) < limit {
		// Grow before reading into a full buffer, never past limit.
		if len(buf) == cap(buf) {
			grown := cap(buf) * 2
			if grown > limit {
				grown = limit
			}
			next := make([]byte, len(buf), grown)
			copy(next, buf)
			buf = next
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if n > 0 {
			zeros = 0
		} else if err == nil {
			zeros++
			if zeros >= maxConsecutiveZeros {
				return buf, io.ErrNoProgress
			}
		}
		if err != nil {
			if err == io.EOF {
				return buf, nil
			}
			return buf, err
		}
	}
	return buf, nil
}

// NewClient returns a Client for cfg. Timeout defaults to 30s and Now to
// time.Now when unset. An injected Config.HTTPClient is cloned (never
// mutated) and always gets the never-follow-redirects policy: Daraja never
// legitimately redirects, and following 307/308 would replay request bodies
// against an arbitrary Location host.
//
// The SDK-owned transport is NOT http.DefaultTransport: it is a clone of it
// with a real idle-connection budget (see tunedTransport), because the
// default's 2-idle-connections-per-host cap re-dials TLS under load.
//
// Security: an injected Transport with InsecureSkipVerify=true is refused
// outright (fail-closed, Python verify=True parity), including when hidden
// behind wrapper RoundTrippers (tracing, retry, logging) — whether they
// implement Unwrap() http.RoundTripper or keep the inner transport in an
// embedded/exported field (transportDisablesVerification checks both). A
// test-only insecure transport accidentally wired in production would
// otherwise MITM the OAuth Basic credential, bearer tokens,
// SecurityCredential and PII. Custom RoundTrippers must preserve TLS
// verification — never set InsecureSkipVerify, even on an inner
// *http.Transport. An injected *http.Transport is deep-cloned (TLS config
// included) so a caller mutating InsecureSkipVerify after NewClient cannot
// change the SDK's live transport; and a custom RoundTripper whose inner
// state cannot be inspected — e.g. a func/closure field hiding an inner
// transport from the walk — is refused by default rather than trusted. The
// power-user Config.AllowOpaqueHTTPTransport opt-in accepts such a transport
// (the caller then guarantees TLS verification), but never excuses an
// inspectable transport with verification disabled or an insecure process-
// wide http.DefaultTransport. A nil Transport never inherits a possibly-
// insecure http.DefaultTransport: the SDK's checked transport is substituted.
//
// TLS pinning (cfg.TLSPinningEnabled) is enforced, never simulated: the pin
// set for the configured host is snapshotted once here, and NewClient fails
// closed when no pin is registered. Pinning is installed by cloning the
// concrete *http.Transport (nil Transport ⇒ a pinned clone of the SDK's
// tuned transport), which preserves Proxy/DialContext/RootCAs and any
// pre-existing VerifyPeerCertificate. A wrapper chain or an opaque custom
// RoundTripper CANNOT be pinned — replacing it would silently discard the
// caller's tracing/retry/logging behaviour, and leaving it in place would
// silently disable pinning — so NewClient returns an actionable error and
// tells the caller to install the verifier themselves (see SPKIVerifier).
func NewClient(cfg Config) (*Client, error) {
	// Build the emitter BEFORE validation: the trusted-base-URL and pinning
	// gates below reject the config, so no Client survives to carry the sink.
	// Emission stays per-attempt (atomic sequence starts at 1), which is the
	// only meaningful scope for a client that was never returned.
	c := &Client{clientRedactor: &clientRedactor{}, events: securityEventEmitter{sink: cfg.SecurityEventSink}}
	c.owner = c
	if err := cfg.Validate(); err != nil {
		if untrustedBaseURL(cfg) {
			c.events.emit("url_rejected", "", "rejected", 0, "", 0, 0)
		}
		return nil, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	// The SDK-owned transport is built ONLY on the path that uses it: an
	// injected HTTPClient replaces it wholesale, so cloning
	// http.DefaultTransport first was pure waste (a clone allocates a
	// transport, its TLS config and its connection pools).
	var hc *http.Client
	if cfg.HTTPClient != nil {
		if transportDisablesVerification(cfg.HTTPClient.Transport) {
			return nil, fmt.Errorf("mpesa: refusing HTTPClient with InsecureSkipVerify (would disable TLS verification)")
		}
		cloned := *cfg.HTTPClient
		if cloned.Timeout <= 0 {
			cloned.Timeout = cfg.Timeout
		}
		switch tr := cloned.Transport.(type) {
		case nil:
			// A nil Transport on an injected http.Client means "inherit
			// http.DefaultTransport" — which may have been overridden with
			// an insecure config. Use the SDK's CHECKED transport instead so
			// that fail-open path is closed (and the client gets the same
			// idle-connection budget as the non-injected path).
			checked, err := tunedTransport()
			if err != nil {
				return nil, err
			}
			cloned.Transport = checked
		case *http.Transport:
			// A custom DialTLS / DialTLSContext performs its own handshake and
			// bypasses TLSClientConfig verification entirely — the inspection
			// cannot see whether certificates are checked. Treat it as opaque:
			// refuse by default, opt in with AllowOpaqueHTTPTransport.
			if (tr.DialTLS != nil || tr.DialTLSContext != nil) && !cfg.AllowOpaqueHTTPTransport { //nolint:staticcheck // intentional detection: a set DialTLS makes the transport opaque
				return nil, fmt.Errorf("mpesa: refusing HTTPClient with a custom DialTLS/DialTLSContext whose TLS verification cannot be inspected (*http.Transport); set Config.AllowOpaqueHTTPTransport only if your DialTLS guarantees TLS verification itself (it does not permit disabling verification on an inspectable transport); with pinning enabled, install mpesa.SPKIVerifier(hostname, pins) on your own *http.Transport instead")
			}
			// The shallow http.Client copy would otherwise ALIAS the
			// caller's transport (and its TLSClientConfig): the caller could
			// flip InsecureSkipVerify after NewClient and silently turn the
			// live SDK client into a fail-open one. Deep-clone both and run
			// the check on the snapshot the SDK will actually use.
			safe := tr.Clone()
			if safe.TLSClientConfig != nil {
				safe.TLSClientConfig = safe.TLSClientConfig.Clone()
			}
			if transportDisablesVerification(safe) {
				return nil, fmt.Errorf("mpesa: refusing HTTPClient with InsecureSkipVerify (would disable TLS verification)")
			}
			cloned.Transport = safe
		default:
			// A custom RoundTripper may hide an insecure *http.Transport in
			// a func/closure that the verification walk cannot reach. Fail
			// CLOSED by default; the caller may explicitly take responsibility
			// for TLS verification via Config.AllowOpaqueHTTPTransport. That
			// opt-in does NOT excuse an INSPECTABLE transport with verification
			// disabled (already refused above), and does not excuse an
			// insecure process-wide http.DefaultTransport (tunedTransport
			// still fails closed below). Legitimate wrappers that expose
			// their inner *http.Transport via Unwrap()/a field stay accepted;
			// SPKI pinning still refuses custom transports further down.
			if !cfg.AllowOpaqueHTTPTransport && !transportVerificationInspectable(tr) {
				return nil, fmt.Errorf("mpesa: refusing custom HTTPClient transport whose TLS verification cannot be inspected (%T); set Config.AllowOpaqueHTTPTransport only if your RoundTripper guarantees TLS verification itself (it does not permit disabling verification on an inspectable transport); with pinning enabled, install mpesa.SPKIVerifier(hostname, pins) on your own *http.Transport instead", tr)
			}
		}
		hc = &cloned
	} else {
		tr, err := tunedTransport()
		if err != nil {
			return nil, err
		}
		hc = &http.Client{Timeout: cfg.Timeout, Transport: tr}
	}
	if cfg.TLSPinningEnabled {
		hostname := hostnameFromURL(cfg.Environment.BaseURL())
		// Snapshot ONCE at construction. The verify closure reads only this
		// copy: pins registered after NewClient must not retroactively change
		// a live client, and an empty set is a fail-closed configuration
		// error rather than "allow everything".
		pins := pinnedPinsSnapshot(hostname)
		if len(pins) == 0 {
			c.events.emit("tls_pin_failed", "TLS", "no_pins_registered", 0, "", 0, 0)
			return nil, fmt.Errorf("mpesa: TLSPinningEnabled for %s but PinSPKI registered no pin; refusing to build an unpinned client (fail closed): register the SPKI SHA-256 before NewClient", hostname)
		}
		verify := SPKIVerifier(hostname, pins)
		// applyPinning clones tr (preserving Proxy, DialContext,
		// MaxIdleConns, RootCAs, etc.) and only installs the pinning
		// callback, chaining any pre-existing VerifyPeerCertificate.
		applyPinning := func(tr *http.Transport) *http.Transport {
			cloned := tr.Clone()
			if cloned.TLSClientConfig == nil {
				cloned.TLSClientConfig = &tls.Config{}
			}
			if prev := cloned.TLSClientConfig.VerifyPeerCertificate; prev != nil {
				cloned.TLSClientConfig.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
					if err := prev(rawCerts, verifiedChains); err != nil {
						return err
					}
					return verify(rawCerts, verifiedChains)
				}
			} else {
				cloned.TLSClientConfig.VerifyPeerCertificate = verify
			}
			return cloned
		}
		switch concrete, _ := hc.Transport.(*http.Transport); {
		case hc.Transport == nil:
			// No transport injected: pin the SDK's OWN checked, tuned
			// transport so the pinned client inherits the same
			// idle-connection budget (a clone of http.DefaultTransport would
			// re-introduce the 2-per-host cap on the pinned client) while
			// keeping the system Proxy/DialContext/RootCAs tuning. The
			// checked tuned transport also refuses an insecure global
			// default, so pinning cannot silently become a fail-open path.
			tr, err := tunedTransport()
			if err != nil {
				return nil, err
			}
			hc.Transport = applyPinning(tr)
		case concrete != nil:
			// A custom DialTLS performs its own handshake, so the pinning
			// callback installed on TLSClientConfig may never run — that
			// would silently skip pinning, so refuse and point at the
			// caller-mounted verifier.
			if concrete.DialTLS != nil || concrete.DialTLSContext != nil { //nolint:staticcheck // intentional detection: a set DialTLS makes the transport opaque
				c.events.emit("tls_pin_failed", "TLS", "custom_transport", 0, "", 0, 0)
				return nil, fmt.Errorf("mpesa: TLSPinningEnabled cannot be enforced on an *http.Transport with a custom DialTLS/DialTLSContext (%T): install mpesa.SPKIVerifier(hostname, pins) in your own DialTLS instead of letting the SDK silently skip pinning", hc.Transport)
			}
			// Exactly an *http.Transport: pin its clone, keeping every tuned
			// field (Proxy, DialContext, MaxIdleConns, RootCAs...).
			hc.Transport = applyPinning(concrete)
		default:
			// Wrapper chain (tracing/retry) or a fully custom RoundTripper.
			// There is no way to enforce pinning here without either
			// discarding the caller's middleware or silently skipping the
			// check — both are security failures, so refuse and point at
			// SPKIVerifier, which lets callers pin their own transport.
			c.events.emit("tls_pin_failed", "TLS", "custom_transport", 0, "", 0, 0)
			return nil, fmt.Errorf("mpesa: TLSPinningEnabled cannot be enforced on a custom/wrapped RoundTripper (%T): set VerifyPeerCertificate via mpesa.SPKIVerifier(hostname, pins) on your own *http.Transport instead of letting the SDK silently skip pinning", hc.Transport)
		}
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	c.cfg = cfg
	c.baseURL = cfg.Environment.BaseURL()
	c.http = hc
	c.limits = cfg.resolvedLimits()
	return c, nil
}

// checkDaily records amount against service's daily ceiling and reports
// whether it fits. It is a no-op unless Config.TrackDaily is set, so the
// opt-in semantics of the accumulator are enforced at the single point every
// dispatched amount flows through.
//
// It returns the Africa/Nairobi day the amount was charged on ("" when
// nothing was charged), which the caller hands back to rollbackDaily: a
// refund may only credit the bucket the amount was actually charged against.
func (c *Client) checkDaily(service Service, amount int64) (string, error) {
	if !c.cfg.TrackDaily {
		return "", nil
	}
	day, err := c.daily.consume(service, amount, c.limits, nairobiDay(c.cfg.Now()))
	if err != nil {
		// The ledger already identified the exact ceiling; emit only its KIND,
		// never the amount or the cumulative total. A nil sink skips the
		// errors.As entirely on the failure path.
		kind := ""
		if c.events.sink != nil {
			var le *LimitError
			if errors.As(err, &le) {
				kind = le.Kind
			}
		}
		c.events.emit("daily_limit_rejected", string(service), "rejected", 0, kind, 0, amount)
	}
	return day, err
}

// checkRequestLimits emits transaction_limit_rejected when a request's
// client-side per-transaction ceiling refused it. The error is returned
// unchanged — observability never alters the decision or the caller's error.
func (c *Client) checkRequestLimits(service Service, amount int64, err error) error {
	if err != nil && c.events.sink != nil {
		var le *LimitError
		if errors.As(err, &le) && le.Kind == "MaxPerTransaction" {
			c.events.emit("transaction_limit_rejected", string(service), "rejected", 0, le.Kind, 0, amount)
		}
	}
	return err
}

// ValidateCallbackURL is the Client-scoped form of the package's requireURL
// gate (requests.go). It emits url_rejected on the exact condition the gate
// already refuses — SSRF shapes, embedded credentials, bad schemes/ports —
// without carrying the URL text into the event. Automatic request validation
// still calls requireURL directly; this wrapper is the opt-in observable
// entry point for callers constructing callback URLs themselves.
func (c *Client) ValidateCallbackURL(field, value string) error {
	err := requireURLPolicy(field, value, c.cfg.Environment == Production)
	if err != nil && c.events.sink != nil {
		c.events.emit("url_rejected", "", "rejected", 0, "", 0, 0)
	}
	return err
}

// enforceProductionHTTPS applies the Production HTTPS callback policy at the
// dispatch path, not just in the opt-in public gate above. A blank value is
// skipped: optional callback fields are validated (or omitted) by the
// request's own Validate method, and there is nothing to check when absent.
// It runs BEFORE any network use, so a rejected URL never reaches a resolver.
func (c *Client) enforceProductionHTTPS(fields ...[2]string) error {
	if c.cfg.Environment != Production {
		return nil
	}
	for _, f := range fields {
		if f[1] == "" {
			continue
		}
		if err := requireURLPolicy(f[0], f[1], true); err != nil {
			return err
		}
	}
	return nil
}

// rollbackDaily returns amount to the daily accumulator after a transport-
// class failure (the request never received a gateway answer). It is a
// no-op unless TrackDaily is on. Gateway responses — success or *MpesaError
// — keep the spend: only errors that mean "never reached Daraja" roll back,
// matching the Python client's transport-error semantics.
//
// accrualDay is the Nairobi day the amount was charged on: a refund that
// lands on a DIFFERENT day is skipped, because the amount was never counted
// against the current day's bucket, so crediting it there would hand back
// quota the payment never consumed (Python _rollback_daily parity). The
// ledger re-checks its own current day under the lock, so a concurrent day
// roll cannot redirect the refund to a new bucket.
func (c *Client) rollbackDaily(service Service, amount int64, accrualDay string) {
	if !c.cfg.TrackDaily {
		return
	}
	c.daily.rollback(service, amount, accrualDay)
}

// Token returns the cached Bearer token, refreshing it single-flight before
// expiry (cadence derived from expires_in minus a 60s safety margin, clamped
// to at most 50 minutes — a fresh fetch invalidates the previous token).
// See docs/apis/oauth.md for the full lifecycle rules.
func (c *Client) Token(ctx context.Context) (string, error) {
	tok, _, err := c.tokenWithGen(ctx)
	return tok, err
}

// setTokenLocked securely replaces the cached token, zeroing the old value
// first to minimise the window where the credential resides in memory.
// Callers must hold c.mu.
func (c *Client) setTokenLocked(newToken string) {
	c.zeroTokenLocked()
	c.tokenBytes = []byte(newToken)
}

// zeroTokenLocked overwrites the cached token bytes with zeros. Callers must
// hold c.mu.
func (c *Client) zeroTokenLocked() {
	for i := range c.tokenBytes {
		c.tokenBytes[i] = 0
	}
	c.tokenBytes = nil
}

// Close zeros the cached token and marks the client as closed. After Close
// the client must not be reused.
//
// Close WINS over a refresh that was already in flight: the OAuth round-trip
// runs lock-free, so it can start before Close() and land after it. The
// commit phase refuses to write into a closed client, so a closed client
// holds no bearer at all.
//
// Close also REFUSES any refresh that starts after it: a refresh attempt on
// a closed client returns ErrClientClosed and issues NO OAuth request at
// all — the Basic-auth credential is never put on the wire again.
//
// Close releases idle keep-alive connections on the transport it holds (via
// the net/http CloseIdleConnections interface) so a long-lived but closed
// client does not pin pooled sockets. The call runs AFTER releasing the
// client mutex, so a transport whose CloseIdleConnections calls back into the
// client can never deadlock.
func (c *Client) Close() {
	c.mu.Lock()
	c.zeroTokenLocked()
	c.tokenExpiry = time.Time{}
	c.closed = true
	hc := c.http
	c.mu.Unlock()
	if hc != nil {
		closeIdleConnections(hc.Transport)
	}
}

// closeIdleConnections calls CloseIdleConnections on rt or the first inner
// transport reachable through Unwrap() http.RoundTripper that offers it. The
// walk is bounded and panic-safe (a hostile wrapper cannot crash Close).
func closeIdleConnections(rt http.RoundTripper) {
	for depth := 0; rt != nil && depth <= maxTransportWalkDepth; depth++ {
		if closer, ok := rt.(interface{ CloseIdleConnections() }); ok {
			func() {
				defer func() { _ = recover() }()
				closer.CloseIdleConnections()
			}()
			return
		}
		next, called, panicked := callUnwrap(rt)
		if panicked || !called {
			return
		}
		rt = next
	}
}

// waitCancelled wraps a single-flight waiter's context cancellation so it
// joins ErrNotDispatched (while preserving errors.Is(err, ctx.Err())): the
// waiter never dispatched anything, so the daily ledger must refund its
// reservation exactly as it does for a leader-side transport failure — a
// bare ctx.Err() kept the quota spent on a request that never left.
func waitCancelled(err error) error {
	return &notDispatchedError{msg: fmt.Sprintf("mpesa: token refresh wait cancelled: %v", err), err: err}
}

// tokenWithGen pairs the cached bearer with its generation so callers can
// detect a concurrent refresh later.
func (c *Client) tokenWithGen(ctx context.Context) (string, uint64, error) {
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return "", 0, ErrClientClosed
	}
	tok, gen, fresh := string(c.tokenBytes), c.gen, c.tokenFresh()
	c.mu.RUnlock()
	if fresh {
		return tok, gen, nil
	}
	return c.leadRefresh(ctx)
}

// leadRefresh refreshes the token single-flight without holding c.mu across
// network I/O.
//
// The fast path is a double-checked read under the write lock: a concurrent
// leader may have committed a fresh token between the optimistic read in
// tokenWithGen and acquiring the lock, and spinning up another OAuth
// round-trip would then be pure waste (plus a token that invalidates the one
// we just adopted).
//
// When a refresh is already in flight the caller waits on the leader's
// completion channel instead of blocking the whole client on c.mu, then loops
// back into the double check. Only the leader touches the network; everyone
// else either adopts its result or becomes the next leader after a failure.
func (c *Client) leadRefresh(ctx context.Context) (string, uint64, error) {
	for {
		c.mu.Lock()
		// A closed client must not issue another OAuth round-trip.
		//
		// The waiter path makes this necessary: a caller that was already
		// inside this loop when Close() ran wakes up, finds `refreshing`
		// cleared by the leader it was waiting on, and would become the NEXT
		// leader — putting the Basic-auth credential (consumer key +
		// consumer secret) on the wire one more time after the client was
		// closed. Nothing would be committed or served (the commit phase
		// refuses), but Close() advertises that the client must not be
		// reused, and a closed client has no business talking to the
		// gateway at all.
		if c.closed {
			c.mu.Unlock()
			return "", 0, ErrClientClosed
		}
		if c.tokenFresh() {
			tok, gen := string(c.tokenBytes), c.gen
			c.mu.Unlock()
			return tok, gen, nil
		}
		if c.refreshing {
			done := c.refreshDone
			c.mu.Unlock()
			// Wait for the leader WITHOUT holding mu (or blocking traffic),
			// but stay cancellable: a hung OAuth endpoint must not pin a
			// waiter past its own context deadline.
			select {
			case <-done: // leader finished; loop back into the double check
			case <-ctx.Done():
				return "", 0, waitCancelled(ctx.Err())
			}
			continue
		}
		c.refreshing = true
		c.refreshDone = make(chan struct{})
		done := c.refreshDone
		c.mu.Unlock()

		return c.runRefresh(ctx, done, false)
	}
}

// leadForcedRefresh discards the cached token and runs exactly one OAuth
// round-trip for all concurrent callers. Used after a 401.003.01, where the
// cached value cannot be trusted even if fresh by wall clock.
func (c *Client) leadForcedRefresh(ctx context.Context) (string, error) {
	return c.leadForcedRefreshWithGen(ctx, 0, false)
}

// leadForcedRefreshAfterGen is the generation-guarded entry point used by
// refreshAfterInvalidToken. myGen is the generation of the token the gateway
// rejected with 401.003.01.
//
// The guard MUST live in the same critical section that claims leadership.
// Doing it outside (in refreshAfterInvalidToken) left a TOCTOU: a caller read
// a stale gen, a peer committed a new token and cleared `refreshing`, and
// then the stale caller saw no in-flight refresh and issued a SECOND forced
// OAuth round-trip — three fetches for two concurrent 401s.
func (c *Client) leadForcedRefreshAfterGen(ctx context.Context, myGen uint64) (string, error) {
	return c.leadForcedRefreshWithGen(ctx, myGen, true)
}

// leadForcedRefreshWithGen implements both forced-refresh entries. When
// guard is true, a peer commit since myGen (with a still-fresh token) is
// adopted instead of starting another round-trip. The unguarded form keeps
// the historical "force unconditionally" semantics for direct callers.
func (c *Client) leadForcedRefreshWithGen(ctx context.Context, myGen uint64, guard bool) (string, error) {
	for {
		c.mu.Lock()
		// Same refusal as leadRefresh: a closed client issues no further
		// OAuth request, forced or not. A forced refresh (401.003.01) would
		// otherwise re-put the Basic-auth credential on the wire after
		// Close() — the credential is long-lived and authenticates every
		// token request, so it must not outlive the client.
		if c.closed {
			c.mu.Unlock()
			return "", ErrClientClosed
		}
		// Generation guard, under the SAME lock that claims leadership:
		// a peer may have committed a fresh token between our 401 and this
		// point. Adopt it rather than invalidating it with another fetch.
		// A bumped gen whose token is stale by wall clock is NOT adopted —
		// it must be refreshed (TestRefreshAfterInvalidTokenRejectsStalePeerToken).
		if guard && c.gen != myGen && c.tokenFresh() {
			tok := string(c.tokenBytes)
			c.mu.Unlock()
			return tok, nil
		}
		if c.refreshing {
			done := c.refreshDone
			c.mu.Unlock()
			// Cancellable like leadRefresh: a stalled leader must not pin
			// a waiter past its own context deadline.
			select {
			case <-done:
			case <-ctx.Done():
				return "", waitCancelled(ctx.Err())
			}
			// A peer completed a forced refresh: adopt its token rather
			// than issuing a second one (generation guard).
			c.mu.RLock()
			tok, fresh := string(c.tokenBytes), c.tokenFresh()
			c.mu.RUnlock()
			if fresh {
				return tok, nil
			}
			continue
		}
		c.refreshing = true
		c.refreshDone = make(chan struct{})
		done := c.refreshDone
		c.mu.Unlock()

		tok, _, err := c.runRefresh(ctx, done, true)
		return tok, err
	}
}

// runRefresh performs the OAuth round-trip for the elected leader and then
// clears the single-flight bookkeeping, publishing the result to waiters.
// The bookkeeping is cleared BEFORE the channel is closed so every waiter
// observes a consistent (refreshing=false) state after waking.
func (c *Client) runRefresh(ctx context.Context, done chan struct{}, force bool) (string, uint64, error) {
	tok, err := c.refresh(ctx, force)
	c.mu.Lock()
	c.refreshing = false
	c.refreshDone = nil
	gen := c.gen
	c.mu.Unlock()
	close(done)
	return tok, gen, err
}

func (c *Client) tokenFresh() bool {
	return len(c.tokenBytes) > 0 && c.cfg.Now().Before(c.tokenExpiry)
}

// refreshCadence converts the OAuth TTL into an eager refresh window:
// TTL minus a 60s safety margin, clamped to [60s, 50min]. For TTLs at or
// below the 60s margin the window is half the TTL (1s floor) instead — a
// 60s floor there would serve the bearer past its real expiry. Unknown/zero
// TTLs fall back to the 50-minute cadence. Python and TypeScript apply the
// same short-TTL rule, so all three engines agree.
func refreshCadence(expiresIn FlexInt64) time.Duration {
	const (
		maxCadence = 50 * time.Minute
		minCadence = time.Minute
		safety     = time.Minute
	)
	secs := int64(expiresIn)
	if secs <= 0 {
		return maxCadence
	}
	// Guard against integer overflow: time.Duration is int64 nanoseconds,
	// so secs * time.Second overflows when secs > math.MaxInt64 / 1e9.
	// Clamp to a safe maximum to prevent a negative duration that would
	// bypass the minCadence floor and cause a refresh DoS.
	const maxSecs = math.MaxInt64 / int64(time.Second)
	if secs > maxSecs {
		secs = maxSecs
	}
	d := time.Duration(secs)*time.Second - safety
	if secs <= int64(safety/time.Second) {
		// A TTL at or below the safety margin cannot support a 60s floor:
		// clamping to it would serve the bearer PAST its real expiry.
		// Refresh at half the TTL instead (1s floor) so the cached token
		// is always replaced while it is still valid.
		d = time.Duration(secs) * time.Second / 2
		if d < time.Second {
			d = time.Second
		}
	} else if d < minCadence {
		d = minCadence
	}
	if d > maxCadence {
		d = maxCadence
	}
	return d
}

// refresh performs one OAuth round-trip in three phases so the network leg
// runs without c.mu held:
//
//  1. pre-flight under the write lock (closed-client refusal + credential
//     and rate-limit gates)
//  2. the OAuth HTTP round-trip, lock-free
//  3. commit under the write lock (zero the old token, set the new one,
//     bump the generation LAST so a reader never sees a bumped generation
//     with unset fields)
//
// Splitting the phases is what keeps a hung OAuth endpoint from stalling
// every caller: previously the whole round-trip ran under the client write
// lock, so a 30s timeout froze 100% of traffic. The lock is re-acquired only
// for the cheap, CPU-bound work.
func (c *Client) refresh(ctx context.Context, force bool) (string, error) {
	if c.cfg.ConsumerKey == "" || c.cfg.ConsumerSecret == "" {
		return "", fmt.Errorf("mpesa: Config.ConsumerKey and Config.ConsumerSecret are required before calling any endpoint")
	}

	// Rate limit: only apply to non-forced refreshes after consecutive failures.
	// 401-triggered refreshes (force=true) bypass the rate limit entirely —
	// they are expected behavior when tokens are invalidated.
	//
	// The gate reads MONOTONIC time (time.Since of a time.Now() reading),
	// never cfg.Now(): an NTP step backwards must not make an old failure
	// look recent again and spuriously throttle callers. Token expiry below
	// deliberately stays on the wall clock (cfg.Now).
	//
	// lastRefreshFailureMono is advanced ONLY by recordRefreshFailure, so the
	// window is measured from the last FAILURE instant, not an attempt's
	// start: a slow in-flight refresh no longer extends the gate past the
	// 5s window (a caller checking while it hangs sees the previous failure
	// timestamp, not the hung attempt's start). Forced failures still
	// count through recordRefreshFailure, so a burst of consecutive forced
	// failures gates the next non-forced refresh as before.
	c.mu.Lock()
	closed := c.closed
	failures := c.refreshFailures
	var since time.Duration
	limited := !force && failures >= 3 && !c.lastRefreshFailureMono.IsZero()
	if limited {
		since = time.Since(c.lastRefreshFailureMono)
		limited = since < refreshRateLimit
	}
	c.mu.Unlock()
	// A closed client must not reach the OAuth endpoint. This is a PRE-FLIGHT
	// snapshot, not an atomic "last gate": the network leg below is
	// deliberately lock-free, so Close() can still land after this check. A
	// best-effort re-check immediately before Do shrinks that window, and the
	// commit phase is the authoritative refusal — no credential is ever
	// cached or served in a closed client.
	if closed {
		return "", ErrClientClosed
	}
	if limited {
		c.events.emit("refresh_rate_limited", "OAuth", "limited", 0, "", 0, 0)
		// %w joins ErrRefreshRateLimited so errors.Is can classify a refused
		// refresh; the format string below has CHANGED, so the message keeps
		// its historical prefix byte-for-byte (log parsers and pinned tests
		// depend on it) but the format gains ): %w, and fmt.Errorf appends
		// the ": mpesa: refresh rate limited" suffix.
		return "", fmt.Errorf("mpesa: refresh rate limited after %d consecutive failures (last attempt %v ago, need %v): %w",
			failures, since.Round(time.Millisecond), refreshRateLimit, ErrRefreshRateLimited)
	}

	// A failed refresh must never leave a token the gateway has already
	// invalidated in the cache: zero it before returning so the next caller
	// refetches instead of replaying a dead credential.
	fail := func(err error) (string, error) {
		c.mu.Lock()
		c.zeroTokenLocked()
		c.mu.Unlock()
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+oauthPath, nil)
	if err != nil {
		c.recordRefreshFailure()
		return fail(err)
	}
	req.SetBasicAuth(c.cfg.ConsumerKey, c.cfg.ConsumerSecret)
	// Best-effort re-check of the close flag right before the wire call
	// (under RLock so the race detector sees a synchronised read). This is
	// NOT a guarantee — Close can still land between here and Do — but it
	// keeps a client closed well before the request from issuing one more
	// OAuth round-trip; the commit-phase refusal remains authoritative.
	c.mu.RLock()
	justClosed := c.closed
	c.mu.RUnlock()
	if justClosed {
		return "", ErrClientClosed
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.recordRefreshFailure()
		// The OAuth leg never got an answer, so any business request waiting
		// on this token was never dispatched either — mark it so the daily
		// ledger refunds (Python's RequestException parity).
		return fail(&notDispatchedError{msg: fmt.Sprintf("mpesa: oauth request: %v", err), err: err})
	}
	// The body is always closed on return; a Close error here cannot change the
	// outcome of a request whose response we have already read in full, so it is
	// discarded explicitly rather than left unchecked.
	defer func() { _ = resp.Body.Close() }()
	contentType := resp.Header.Get("Content-Type")
	body, err := readCapped(resp.Body, maxResponseLen+1)
	if err != nil {
		c.recordRefreshFailure()
		return fail(fmt.Errorf("mpesa: read oauth response: %w", err))
	}
	if len(body) > maxResponseLen {
		// Drain the leftover bytes so the connection can go back to the
		// idle pool instead of being dropped (#13). The size cap and the
		// error the caller sees are unchanged.
		drainOversize(resp.Body)
		c.events.emit("oversize_rejected", "OAuth", "rejected", resp.StatusCode, "", 0, 0)
		err := &OversizeError{Path: oauthPath}
		c.recordRefreshFailure()
		return fail(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		c.recordRefreshFailure()
		return fail(parseError(resp.StatusCode, contentType, body, c.cfg.ErrorLogger))
	}
	var tok oauthTokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		c.recordRefreshFailure()
		return fail(fmt.Errorf("mpesa: decode oauth response: %w", err))
	}
	if tok.AccessToken == "" {
		c.recordRefreshFailure()
		return fail(fmt.Errorf("mpesa: oauth response missing access_token"))
	}
	// A bearer carrying control or format characters (CR/LF header
	// injection, NUL, BEL, ZWSP/BOM Cf, Zl/Zp separators) is a corrupted or
	// hostile token response: refuse to cache or send it. Comparing
	// against the sanitizeWireString strip covers Cc+Cf+Zl/Zp in one rule;
	// the error is value-free — it never echoes token bytes.
	if sanitizeWireString(tok.AccessToken, len(tok.AccessToken)) != tok.AccessToken {
		c.recordRefreshFailure()
		return fail(fmt.Errorf("mpesa: oauth response access_token contains control characters"))
	}

	// Commit: zero the previous value first to minimise the window where the
	// credential sits in memory, then set the new token and expiry, and bump
	// the generation LAST — a reader that observes the new generation must
	// also observe the token and expiry written before it.
	c.mu.Lock()
	defer c.mu.Unlock()
	// Close() wins over a refresh that was already in flight. The round-trip
	// runs lock-free, so a refresh can START before Close() and land after
	// it; committing here would resurrect a bearer inside a closed client
	// and break the absolute zeroing guarantee Close() advertises. No token
	// would be SERVED (every entry point re-checks c.closed), so this is
	// memory hygiene, not credential use — but a closed client must hold no
	// credential at all, so the commit is refused and the cache re-zeroed.
	if c.closed {
		c.zeroTokenLocked()
		c.tokenExpiry = time.Time{}
		return "", ErrClientClosed
	}
	now := c.cfg.Now() // wall clock: token expiry, NOT the rate-limit gate
	c.setTokenLocked(tok.AccessToken)
	c.tokenExpiry = now.Add(refreshCadence(FlexInt64(tok.ExpiresIn)))
	c.gen++
	c.refreshFailures = 0
	return string(c.tokenBytes), nil
}

// recordRefreshFailure counts a failed refresh attempt (drives the rate
// limiter) under the lock. It also advances lastRefreshFailureMono to the
// monotonic failure instant, so consecutive forced (401-triggered) failures —
// which bypass the gate check but still fail — keep the clock fresh; otherwise
// a following non-forced refresh would escape the "3 failures within 5s" gate
// on a stale timestamp. Denied (rate-limited) attempts return before any
// failure is recorded, so they never extend the window.
//
// This MUST be a time.Now() reading, not cfg.Now(): the latter is the
// injectable wall clock used for token expiry, and a backward step of it
// (NTP correction) would spuriously re-arm the gate.
func (c *Client) recordRefreshFailure() {
	c.mu.Lock()
	c.refreshFailures++
	c.lastRefreshFailureMono = time.Now() // monotonic reading; never cfg.Now()
	c.mu.Unlock()
}

// forceRefresh discards the cached token unconditionally before refetching.
// After a 401.003.01 the cached value cannot be trusted even if fresh by
// wall-clock: Daraja invalidates ALL previously issued tokens the moment ANY
// holder requests a new one (docs/apis/oauth.md) — including sibling replicas
// sharing the credential.
//
// The discard happens on the failure/progress paths rather than eagerly
// before the round-trip: waiting for the leader to finish is what lets
// concurrent business calls keep being served from an already-cached token
// while a forced refresh is in flight (setTokenLocked still zeroes the
// replaced value, and every failure path zeroes the cache), and a reader that
// does replay the old token simply gets another 401 and adopts the new one
// through the generation guard.
func (c *Client) forceRefresh(ctx context.Context) (string, error) {
	return c.leadForcedRefresh(ctx)
}

// refreshAfterInvalidToken resolves a 401.003.01 under the generation guard.
// If a concurrent caller already refreshed past myGen, we adopt its token;
// otherwise we lead one hard refresh. Both decisions are made under the same
// lock in leadForcedRefreshAfterGen, so a peer commit that lands between our
// 401 and the leadership claim cannot cause a redundant third OAuth fetch.
func (c *Client) refreshAfterInvalidToken(ctx context.Context, myGen uint64) (string, error) {
	// The 401.003.01 detection happened in post(). Emit at the decision to
	// force-refresh; the GENERATION is the rejected token's generation, never
	// a token value. The gateway error code is the fixed constant, not wire
	// text, so a hostile gateway cannot inject data into the event.
	c.events.emit("refresh_forced", "OAuth", "invalid_token", http.StatusUnauthorized, errCodeInvalidToken, myGen, 0)
	return c.leadForcedRefreshAfterGen(ctx, myGen)
}

func (c *Client) attempt(ctx context.Context, token, path string, payload any) (status int, contentType string, body []byte, err error) {
	buf, err := json.Marshal(payload)
	if err != nil {
		return 0, "", nil, fmt.Errorf("mpesa: encode %s request: %w", path, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(buf))
	if err != nil {
		return 0, "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, "", nil, notDispatched(path, err)
	}
	// Explicit discard for the same reason as refreshLocked: the body is drained
	// and closed before every return, and a Close error cannot affect the status,
	// content type or bytes already returned to the caller.
	defer func() { _ = resp.Body.Close() }()
	ct := resp.Header.Get("Content-Type")
	body, err = readCapped(resp.Body, maxResponseLen+1)
	if err != nil {
		return 0, ct, nil, fmt.Errorf("mpesa: read %s response: %w", path, err)
	}
	if len(body) > maxResponseLen {
		// Drain the leftover bytes so the connection can go back to the
		// idle pool instead of being dropped (#13). The size cap and the
		// error the caller sees are unchanged.
		drainOversize(resp.Body)
		c.events.emit("oversize_rejected", serviceForPath(path), "rejected", resp.StatusCode, "", 0, 0)
		return 0, ct, nil, &OversizeError{Path: path}
	}
	return resp.StatusCode, ct, body, nil
}

// isJSONObjectBody reports whether body's first non-ASCII-space byte is '{'.
// Used to reject null/empty/array/scalar 2xx ACK bodies before decoding.
func isJSONObjectBody(body []byte) bool {
	for _, b := range body {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return b == '{'
		}
	}
	return false
}

// post performs an authenticated business call. On HTTP 401 carrying
// errorCode 401.003.01 (invalid/expired token) it force-refreshes the token
// once under the generation guard and retries the business call exactly once
// before surfacing errors — unless Config.DisableRetryOnUnauthorized is set.
//
// Refund classification: failures before the first business attempt (closed
// client, initial token acquisition) and a transport failure of the FIRST
// business attempt carry ErrNotDispatched, so endpoints refund the daily
// reservation. Once the gateway has answered 401.003.01, failures on the retry
// leg (forced-refresh failure or retry-attempt transport failure) are wrapped
// in postDispatchError, which preserves the message and cause while hiding
// ErrNotDispatched so the reservation sticks.
func (c *Client) post(ctx context.Context, path string, payload any, out any) error {
	tok, gen, err := c.tokenWithGen(ctx)
	if err != nil {
		// Anything that failed on the client-closed check or the OAuth token
		// leg happened BEFORE the business request could leave the process:
		// nothing was dispatched, so the daily ledger must refund the
		// reservation exactly as it does for a business-leg transport error.
		// Endpoints refund only errors.Is(err, ErrNotDispatched), and these
		// pre-dispatch legs surface bare ErrClientClosed, ErrRefreshRateLimited,
		// an OAuth *MpesaError, an OAuth *OversizeError or decode errors.
		// Wrap any not-already-classified error so ErrNotDispatched joins the
		// chain while the visible message and original cause are preserved
		// (notDispatchedError implements Unwrap() []error, so errors.Is/As
		// still match ErrClientClosed, ErrRefreshRateLimited, *MpesaError, ...).
		if errors.Is(err, ErrNotDispatched) {
			return err
		}
		return &notDispatchedError{msg: err.Error(), err: err}
	}
	status, contentType, body, err := c.attempt(ctx, tok, path, payload)
	if err != nil {
		return err
	}

	if status == http.StatusUnauthorized {
		// Probe errorCode ALONE via a raw map: a non-scalar sibling
		// (requestId/errorMessage as an array/object) must not make the probe
		// fail and suppress the retry-once. The full error-envelope parse
		// (parseError below) is unchanged.
		var probe map[string]json.RawMessage
		if json.Unmarshal(body, &probe) == nil && probe != nil && !c.cfg.DisableRetryOnUnauthorized {
			if rawCode, ok := probe["errorCode"]; ok {
				var code FlexString
				if json.Unmarshal(rawCode, &code) == nil && code == errCodeInvalidToken {
					c.events.emit("unauthorized_retry", serviceForPath(path), "retry", status, errCodeInvalidToken, gen, 0)
					freshTok, ferr := c.refreshAfterInvalidToken(ctx, gen)
					if ferr != nil {
						// The first business attempt already reached the gateway
						// and got 401.003.01, so this is POST-DISPATCH: mask
						// ErrNotDispatched (forced-refresh transport failure or
						// a cancelled refresh waiter) while preserving the
						// message/cause, so the daily reservation is not
						// refunded.
						return postDispatch(ferr)
					}
					status, contentType, body, err = c.attempt(ctx, freshTok, path, payload)
					if err != nil {
						// Same post-dispatch rule: a transport failure on the
						// RETRY attempt comes back as notDispatched(path, err),
						// but the first attempt already answered 401.003.01, so
						// the daily reservation must be kept.
						return postDispatch(err)
					}
				}
			}
		}
	}

	if status < 200 || status > 299 {
		return parseError(status, contentType, body, c.cfg.ErrorLogger)
	}
	if out == nil {
		return nil
	}
	// A 2xx ACK must be a non-empty JSON OBJECT. json.Unmarshal alone accepts
	// `null`, an array or a bare scalar into a struct without error, turning a
	// garbage body into a zero-value success. Require the first non-ASCII-space
	// byte to be '{'; trailing garbage is still rejected by json.Unmarshal.
	if !isJSONObjectBody(body) {
		return fmt.Errorf("mpesa: decode %s response: expected a JSON object", path)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("mpesa: decode %s response: %w", path, err)
	}
	// Cap every decoded scalar at 4096 bytes before the value reaches a
	// caller, a log line or an error. Python caps the same fields through
	// coerce_str; Go previously returned them verbatim.
	capWireStrings(out)
	return nil
}

// STKPush sends a payment prompt to the customer's phone. Password and
// Timestamp derive from ONE shared EAT instant per call. Injected defaults:
// BusinessShortCode ← cfg.Shortcode and PartyB ← BusinessShortCode when
// empty; TransactionType has NO default and must be set explicitly.
// See docs/apis/stk-push.md for field constraints and the ResultCode catalog.
func (c *Client) STKPush(ctx context.Context, r STKPushRequest) (*STKPushResponse, error) {
	// The STK password is base64(shortcode + passkey + timestamp). An empty
	// Passkey still produces a perfectly well-formed base64 blob, so the only
	// place the mistake is detectable is before the round-trip: validate here
	// (not in Config.Validate) so non-STK users without a passkey are
	// unaffected, and the caller gets a client-side error instead of a
	// 500.001.1001 gateway rejection.
	if strings.TrimSpace(c.cfg.Passkey) == "" {
		return nil, fmt.Errorf("mpesa: Config.Passkey is required for STK Push (it is bound into the request Password)")
	}
	if r.BusinessShortCode == "" {
		r.BusinessShortCode = c.cfg.Shortcode
	}
	if r.PartyB == "" {
		r.PartyB = r.BusinessShortCode
	}
	if err := c.checkRequestLimits(ServiceSTK, r.Amount, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"CallBackURL", r.CallBackURL}); err != nil {
		return nil, err
	}
	// Password binds to the shortcode actually sent — divergent values cause
	// 500.001.1001 credential mismatches. It is derived BEFORE the daily
	// accrual below: GeneratePassword can still fail (e.g. a zero injected
	// clock), and a failure after checkDaily would strand the reservation
	// with no dispatch and no refund path.
	password, timestamp, err := GeneratePassword(r.BusinessShortCode, c.cfg.Passkey, c.cfg.Now())
	if err != nil {
		return nil, err
	}
	// Daily ceiling is checked LAST, immediately before dispatch: it must run
	// after every other validation (and after the defaults injection above)
	// so a rejected request never consumes accumulator budget.
	accrualDay, err := c.checkDaily(ServiceSTK, r.Amount)
	if err != nil {
		return nil, err
	}
	payload := stkPushPayload{
		STKPushRequest: r,
		Password:       password,
		Timestamp:      timestamp,
	}

	var out STKPushResponse
	if err := c.post(ctx, stkPushPath, payload, &out); err != nil {
		// Refund ONLY when the request provably never reached a gateway
		// answer (ErrNotDispatched). A gateway non-2xx (*MpesaError), an
		// oversize body (*OversizeError) and an undecodable 2xx all PROVE
		// the gateway answered, so the reservation is kept — the old
		// negative classifier refunded those two and let day-spend pass
		// MaxPerDay. Python parity: refund on RequestException only.
		if errors.Is(err, ErrNotDispatched) {
			c.rollbackDaily(ServiceSTK, r.Amount, accrualDay)
		}
		return nil, err
	}
	return &out, nil
}

// STKQuery checks the outcome of a push; the fallback when callbacks are late.
// BusinessShortCode ← cfg.Shortcode when empty; the injected Password binds
// to the EFFECTIVE shortcode either way. See docs/apis/stk-query.md.
func (c *Client) STKQuery(ctx context.Context, r STKQueryRequest) (*STKQueryResponse, error) {
	// Same contract as STKPush: the password is derived from the passkey, so
	// an empty one can only fail server-side. Validate at the request level
	// (not in Config.Validate) to keep non-STK users unaffected.
	if strings.TrimSpace(c.cfg.Passkey) == "" {
		return nil, fmt.Errorf("mpesa: Config.Passkey is required for STK Query (it is bound into the request Password)")
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	effectiveShortcode := r.BusinessShortCode
	if effectiveShortcode == "" {
		effectiveShortcode = c.cfg.Shortcode
	}
	// Validate the EFFECTIVE shortcode (override else cfg.Shortcode). The
	// request-level Validate() treats an absent BusinessShortCode as
	// "client will inject", but once the default is resolved an empty or
	// malformed configured shortcode must fail locally: deriving the
	// password from "" would ship an empty wire BusinessShortCode and a
	// bogus password instead of a clear configuration error. requireShortcode
	// trims first and returns the trimmed value (padded request or cfg
	// shortcodes are accepted and bound/sent trimmed, Python/TS parity).
	effectiveShortcode, err := requireShortcode("BusinessShortCode", effectiveShortcode)
	if err != nil {
		return nil, err
	}
	password, timestamp, err := GeneratePassword(effectiveShortcode, c.cfg.Passkey, c.cfg.Now())
	if err != nil {
		return nil, err
	}
	payload := stkQueryPayload{
		BusinessShortCode: effectiveShortcode,
		Password:          password,
		Timestamp:         timestamp,
		CheckoutRequestID: r.CheckoutRequestID,
	}

	var out STKQueryResponse
	if err := c.post(ctx, stkQueryPath, payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// stkPushPayload is the exact wire shape dispatched by STKPush: the
// STKPushRequest fields plus the injected Password and Timestamp. It is a
// NAMED type (rather than an inline anonymous struct) so it can carry the
// redaction hooks below — Password is base64(shortcode+passkey+timestamp),
// so rendering the payload in cleartext hands back Config.Passkey itself,
// which authorizes every STK call until rotated. Without GoString/Format an
// anonymous struct embeds STKPushRequest and promotes its own redacting
// hooks, which render only the embedded fields and miss Password entirely;
// every fmt verb on the value and the pointer must instead route through
// redactCredentials(payload, "Password"), exactly like stkQueryPayload.
type stkPushPayload struct {
	STKPushRequest
	Password  string `json:"Password"`
	Timestamp string `json:"Timestamp"`
}

func (p stkPushPayload) GoString() string {
	// CallBackURL is redacted by NAME: the rendered payload is the request
	// the dispatcher actually sent, and the URL may carry the callback
	// capability token in its path or query. PartyA/PhoneNumber are the
	// customer MSISDN — STKPushRequest.GoString already redacts all three,
	// but this type does NOT promote the embedded hooks, so the dispatched
	// wire value has to name them itself.
	return redactCredentials(p, "Password", "CallBackURL", "PartyA", "PhoneNumber")
}

func (p stkPushPayload) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, p.GoString())
}

// stkQueryPayload mirrors the documented STK Query wire shape; STKQueryRequest
// cannot be embedded here because its BusinessShortCode participates in
// password derivation alongside the injected fields.
type stkQueryPayload struct {
	BusinessShortCode string `json:"BusinessShortCode"`
	Password          string `json:"Password"`
	Timestamp         string `json:"Timestamp"`
	CheckoutRequestID string `json:"CheckoutRequestID"`
}

// Redaction hooks (redactCredentials — the pattern every other credential
// carrier in the package uses). Without them this type is the ONE
// credential-carrying value that renders in cleartext at every fmt verb:
// Password is base64(shortcode+passkey+timestamp), so a rendered payload
// hands back Config.Passkey itself, and the passkey authorizes every STK
// call for that shortcode until rotated — a longer-lived secret than the
// per-request bearer. SECURITY.md: never log a passkey.
func (p stkQueryPayload) GoString() string {
	return redactCredentials(p, "Password")
}

func (p stkQueryPayload) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, p.GoString())
}

// echoOriginatorID restores the effective async idempotency key into an ACK
// when Daraja omits the field. The key is generated on a VALUE COPY of the
// request (the caller's struct is never mutated), so without this echo a
// timeout after dispatch leaves the caller with no key to persist: a retry
// mints a NEW key and the gateway may pay twice. Caller-supplied keys are
// echoed too -- always return the key that was actually sent. A non-empty
// gateway echo is preserved as-is (it is the processor's own value).
func echoOriginatorID(out *ConversationResponse, effective string) {
	if effective == "" || out.OriginatorConversationID != "" {
		return
	}
	out.OriginatorConversationID = effective
}

// B2CPayout pays a registered shortcode out to a customer MSISDN (async).
// Injected defaults: OriginatorConversationID auto-generated (16 lowercase
// hex chars, ≤20 per Daraja constraint, idempotency key for retries),
// PartyA ← cfg.Shortcode when empty. SecurityCredential must come from
// mpesa.SecurityCredential(). The ACK always carries the effective
// OriginatorConversationID: persist it and reuse it on every retry.
// See docs/apis/b2c.md.
func (c *Client) B2CPayout(ctx context.Context, r B2CPayoutRequest) (*B2CResponse, error) {
	if r.OriginatorConversationID == "" {
		ocid, oerr := newOriginatorID()
		if oerr != nil {
			return nil, fmt.Errorf("mpesa: generate OriginatorConversationID: %w", oerr)
		}
		r.OriginatorConversationID = ocid
	}
	if r.PartyA == "" {
		r.PartyA = c.cfg.Shortcode
	}
	if err := c.checkRequestLimits(ServiceB2C, r.Amount, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"ResultURL", r.ResultURL}, [2]string{"QueueTimeOutURL", r.QueueTimeOutURL}); err != nil {
		return nil, err
	}
	accrualDay, err := c.checkDaily(ServiceB2C, r.Amount)
	if err != nil {
		return nil, err
	}
	var out B2CResponse
	if err := c.post(ctx, b2cPath, r, &out); err != nil {
		if errors.Is(err, ErrNotDispatched) {
			c.rollbackDaily(ServiceB2C, r.Amount, accrualDay)
		}
		return nil, err
	}
	echoOriginatorID(&out, r.OriginatorConversationID)
	return &out, nil
}

// TransactionStatus queries any transaction by receipt XOR conversation ID.
// Injected defaults: CommandID ← TransactionStatusQuery, IdentifierType ← "4"
// (organization shortcode). See docs/apis/transaction-status.md.
func (c *Client) TransactionStatus(ctx context.Context, r TransactionStatusRequest) (*ConversationResponse, error) {
	if r.CommandID == "" {
		r.CommandID = CommandTransactionStatusQuery
	}
	if r.IdentifierType == "" {
		r.IdentifierType = IdentifierOrgShortcode
	}
	if err := c.checkRequestLimits(ServiceDefault, 0, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"ResultURL", r.ResultURL}, [2]string{"QueueTimeOutURL", r.QueueTimeOutURL}); err != nil {
		return nil, err
	}
	var out ConversationResponse
	if err := c.post(ctx, txStatusPath, r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Reversal reverses a recent C2B transaction — C2B ONLY: B2C payouts cannot
// be reversed through this API and must be handled manually via the M-PESA
// portal. Injected defaults: CommandID ← TransactionReversal,
// ReceiverIdentifierType ← "11" (wire key stays Safaricom's misspelled
// RecieverIdentifierType). See docs/apis/reversal.md.
func (c *Client) Reversal(ctx context.Context, r ReversalRequest) (*ConversationResponse, error) {
	if r.CommandID == "" {
		r.CommandID = CommandTransactionReversal
	}
	if r.ReceiverIdentifierType == "" {
		r.ReceiverIdentifierType = ReceiverIdentifierOrg
	}
	if err := c.checkRequestLimits(ServiceReversal, r.Amount, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"ResultURL", r.ResultURL}, [2]string{"QueueTimeOutURL", r.QueueTimeOutURL}); err != nil {
		return nil, err
	}
	accrualDay, err := c.checkDaily(ServiceReversal, r.Amount)
	if err != nil {
		return nil, err
	}
	var out ConversationResponse
	if err := c.post(ctx, reversalPath, r, &out); err != nil {
		if errors.Is(err, ErrNotDispatched) {
			c.rollbackDaily(ServiceReversal, r.Amount, accrualDay)
		}
		return nil, err
	}
	return &out, nil
}

// AccountBalance queries organization shortcode balances (async). Injected
// defaults: CommandID ← AccountBalance, IdentifierType ← "4". See
// docs/apis/account-balance.md for the balance-blob format.
func (c *Client) AccountBalance(ctx context.Context, r AccountBalanceRequest) (*ConversationResponse, error) {
	if r.CommandID == "" {
		r.CommandID = CommandAccountBalance
	}
	if r.IdentifierType == "" {
		r.IdentifierType = IdentifierOrgShortcode
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"ResultURL", r.ResultURL}, [2]string{"QueueTimeOutURL", r.QueueTimeOutURL}); err != nil {
		return nil, err
	}
	var out ConversationResponse
	if err := c.post(ctx, accountBalancePath, r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// C2BRegisterURL registers validation/confirmation callback URLs (v2).
// ShortCode ← cfg.Shortcode when empty. Production registration is
// effectively one-shot. See docs/apis/c2b.md.
func (c *Client) C2BRegisterURL(ctx context.Context, r C2BRegisterRequest) (*C2BAckResponse, error) {
	if r.ShortCode == "" {
		r.ShortCode = c.cfg.Shortcode
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"ConfirmationURL", r.ConfirmationURL}, [2]string{"ValidationURL", r.ValidationURL}); err != nil {
		return nil, err
	}
	var out C2BAckResponse
	if err := c.post(ctx, c2bRegisterPath, r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// C2BSimulate fakes an inbound payment (sandbox only). ShortCode ←
// cfg.Shortcode when empty. See docs/apis/c2b.md.
func (c *Client) C2BSimulate(ctx context.Context, r C2BSimulateRequest) (*C2BAckResponse, error) {
	if r.ShortCode == "" {
		r.ShortCode = c.cfg.Shortcode
	}
	if err := c.checkRequestLimits(ServiceC2B, r.Amount, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	accrualDay, err := c.checkDaily(ServiceC2B, r.Amount)
	if err != nil {
		return nil, err
	}
	var out C2BAckResponse
	if err := c.post(ctx, c2bSimulatePath, r, &out); err != nil {
		if errors.Is(err, ErrNotDispatched) {
			c.rollbackDaily(ServiceC2B, r.Amount, accrualDay)
		}
		return nil, err
	}
	return &out, nil
}

// GenerateQRCode creates a dynamic M-PESA QR image payload (fully
// synchronous). See docs/apis/dynamic-qr.md.
func (c *Client) GenerateQRCode(ctx context.Context, r QRCodeRequest) (*QRCodeResponse, error) {
	if err := c.checkRequestLimits(ServiceQR, r.Amount, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	accrualDay, err := c.checkDaily(ServiceQR, r.Amount)
	if err != nil {
		return nil, err
	}
	var out QRCodeResponse
	if err := c.post(ctx, qrCodePath, r, &out); err != nil {
		if errors.Is(err, ErrNotDispatched) {
			c.rollbackDaily(ServiceQR, r.Amount, accrualDay)
		}
		return nil, err
	}
	return &out, nil
}

// B2BPayment settles a B2B Express Checkout between two organization
// shortcodes (async). Injected defaults: OriginatorConversationID
// auto-generated (16 lowercase hex chars, ≤20 per Daraja constraint,
// idempotency key for retries), SenderIdentifierType and
// ReceiverIdentifierType ← "4" (organization shortcode). CommandID MUST be
// BusinessPayBill or BusinessBuyGoods — anything else is refused client-side.
// The ACK reuses ConversationResponse: every v3 B2B async API answers with
// the same OriginatorConversationID/ConversationID envelope B2C does, so no
// separate B2B response type exists. The ACK always carries the effective
// OriginatorConversationID: persist it and reuse it on every retry. An
// attempt that receives no ACK at all (a timeout after dispatch) leaves a
// minted key unrecoverable; a retry without reusing the same key can pay
// twice. See docs/apis/b2b.md.
func (c *Client) B2BPayment(ctx context.Context, r B2BRequest) (*ConversationResponse, error) {
	// Defaults are injected on the CALLER'S COPY (r is a value parameter):
	// mutating the caller's request would surprise them and would make a
	// retry with the same struct produce a different OriginatorConversationID.
	if r.OriginatorConversationID == "" {
		ocid, oerr := newOriginatorID()
		if oerr != nil {
			return nil, fmt.Errorf("mpesa: generate OriginatorConversationID: %w", oerr)
		}
		r.OriginatorConversationID = ocid
	}
	if r.SenderIdentifierType == "" {
		r.SenderIdentifierType = IdentifierOrgShortcode
	}
	if r.ReceiverIdentifierType == "" {
		r.ReceiverIdentifierType = IdentifierOrgShortcode
	}
	if err := c.checkRequestLimits(ServiceB2B, r.Amount, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"ResultURL", r.ResultURL}, [2]string{"QueueTimeOutURL", r.QueueTimeOutURL}); err != nil {
		return nil, err
	}
	accrualDay, err := c.checkDaily(ServiceB2B, r.Amount)
	if err != nil {
		return nil, err
	}
	// ConversationResponse is the shared async ACK (see the doc comment).
	var out ConversationResponse
	if err := c.post(ctx, b2bPaymentPath, r, &out); err != nil {
		if errors.Is(err, ErrNotDispatched) {
			c.rollbackDaily(ServiceB2B, r.Amount, accrualDay)
		}
		return nil, err
	}
	echoOriginatorID(&out, r.OriginatorConversationID)
	return &out, nil
}

// TaxRemittance remits PAYE/VAT to KRA over the B2B rail (async). Injected
// defaults: OriginatorConversationID auto-generated (16 lowercase hex chars),
// SenderIdentifierType and ReceiverIdentifierType ← "4". CommandID MUST be
// TaxRemittance. The ACK reuses ConversationResponse (see B2BPayment). The
// ACK always carries the effective OriginatorConversationID: persist it
// and reuse it on every retry. An attempt that receives no ACK at all (a
// timeout after dispatch) leaves a minted key unrecoverable; a retry without
// reusing the same key can pay twice. See docs/apis/tax-remittance.md.
func (c *Client) TaxRemittance(ctx context.Context, r TaxRemittanceRequest) (*ConversationResponse, error) {
	if r.OriginatorConversationID == "" {
		ocid, oerr := newOriginatorID()
		if oerr != nil {
			return nil, fmt.Errorf("mpesa: generate OriginatorConversationID: %w", oerr)
		}
		r.OriginatorConversationID = ocid
	}
	if r.SenderIdentifierType == "" {
		r.SenderIdentifierType = IdentifierOrgShortcode
	}
	if r.ReceiverIdentifierType == "" {
		r.ReceiverIdentifierType = IdentifierOrgShortcode
	}
	if err := c.checkRequestLimits(ServiceTax, r.Amount, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"ResultURL", r.ResultURL}, [2]string{"QueueTimeOutURL", r.QueueTimeOutURL}); err != nil {
		return nil, err
	}
	accrualDay, err := c.checkDaily(ServiceTax, r.Amount)
	if err != nil {
		return nil, err
	}
	var out ConversationResponse
	if err := c.post(ctx, taxRemittancePath, r, &out); err != nil {
		if errors.Is(err, ErrNotDispatched) {
			c.rollbackDaily(ServiceTax, r.Amount, accrualDay)
		}
		return nil, err
	}
	echoOriginatorID(&out, r.OriginatorConversationID)
	return &out, nil
}

// BillRegister onboards a bill on the Bill Manager (synchronous). It carries
// NO initiator and NO SecurityCredential: the bearer token alone
// authenticates it, exactly like C2B URL registration. ShortCode ←
// cfg.Shortcode when empty. See docs/apis/bill-manager.md.
func (c *Client) BillRegister(ctx context.Context, r BillRegisterRequest) (*BillAckResponse, error) {
	// Defaults are injected on the CALLER'S COPY (r is a value parameter).
	if r.ShortCode == "" {
		r.ShortCode = c.cfg.Shortcode
	}
	if err := c.checkRequestLimits(ServiceBill, r.Amount, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"CallBackURL", r.CallBackURL}); err != nil {
		return nil, err
	}
	accrualDay, err := c.checkDaily(ServiceBill, r.Amount)
	if err != nil {
		return nil, err
	}
	var out BillAckResponse
	if err := c.post(ctx, billRegisterPath, r, &out); err != nil {
		if errors.Is(err, ErrNotDispatched) {
			c.rollbackDaily(ServiceBill, r.Amount, accrualDay)
		}
		return nil, err
	}
	return &out, nil
}

// BillQuery asks for the state of one registered bill (synchronous, no
// credential). ShortCode ← cfg.Shortcode when empty. It moves no money, so
// it carries no limits and no daily accrual. See
// docs/apis/bill-manager.md.
func (c *Client) BillQuery(ctx context.Context, r BillQueryRequest) (*BillAckResponse, error) {
	if r.ShortCode == "" {
		r.ShortCode = c.cfg.Shortcode
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	var out BillAckResponse
	if err := c.post(ctx, billQueryPath, r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// BillUpdate amends an existing bill (synchronous, no credential). ShortCode
// ← cfg.Shortcode when empty. Amount is OPTIONAL: 0 means "leave the amount
// alone", so nothing is accrued or ceiling-checked when it is absent — a
// partial update spends nothing. See docs/apis/bill-manager.md.
func (c *Client) BillUpdate(ctx context.Context, r BillUpdateRequest) (*BillAckResponse, error) {
	if r.ShortCode == "" {
		r.ShortCode = c.cfg.Shortcode
	}
	if err := c.checkRequestLimits(ServiceBill, r.Amount, r.ValidateWithLimits(c.limits)); err != nil {
		return nil, err
	}
	if err := c.enforceProductionHTTPS([2]string{"CallBackURL", r.CallBackURL}); err != nil {
		return nil, err
	}
	var accrualDay string
	if r.Amount > 0 {
		day, err := c.checkDaily(ServiceBill, r.Amount)
		if err != nil {
			return nil, err
		}
		accrualDay = day
	}
	var out BillAckResponse
	if err := c.post(ctx, billUpdatePath, r, &out); err != nil {
		if r.Amount > 0 && errors.Is(err, ErrNotDispatched) {
			c.rollbackDaily(ServiceBill, r.Amount, accrualDay)
		}
		return nil, err
	}
	return &out, nil
}

// BillDelete drops a registered bill (synchronous, no credential). ShortCode
// ← cfg.Shortcode when empty. It moves no money, so it carries no limits and
// no daily accrual. See docs/apis/bill-manager.md.
func (c *Client) BillDelete(ctx context.Context, r BillDeleteRequest) (*BillAckResponse, error) {
	if r.ShortCode == "" {
		r.ShortCode = c.cfg.Shortcode
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	var out BillAckResponse
	if err := c.post(ctx, billDeletePath, r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
