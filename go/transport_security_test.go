// Transport-security regressions for the client constructor: a process-wide
// http.DefaultTransport that disables TLS verification must never leak into
// the SDK (fail closed on every construction path).
package mpesa

import (
	"crypto/tls"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// insecureDefaultTransport installs a clone of the current default transport
// with InsecureSkipVerify set, returning a cleanup that restores the global.
// Callers MUST NOT use t.Parallel: http.DefaultTransport is process-global.
func insecureDefaultTransport(t *testing.T) {
	t.Helper()
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })

	var insecure *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		insecure = dt.Clone()
	} else {
		insecure = &http.Transport{}
	}
	if insecure.TLSClientConfig == nil {
		insecure.TLSClientConfig = &tls.Config{}
	}
	insecure.TLSClientConfig.InsecureSkipVerify = true
	http.DefaultTransport = insecure
}

// tunedTransport clones http.DefaultTransport, so an override carrying
// InsecureSkipVerify=true used to be preserved and handed to the SDK: a
// fail-open that would MITM the OAuth Basic credential, bearer tokens,
// SecurityCredential and PII. NewClient must refuse it with an error.
func TestNewClientRejectsInsecureDefaultTransport(t *testing.T) {
	insecureDefaultTransport(t)

	_, err := NewClient(Config{
		ConsumerKey:    "test-key",
		ConsumerSecret: "test-secret",
		Shortcode:      testShortcode,
		Passkey:        testPasskey,
		Environment:    Sandbox,
	})
	if err == nil {
		t.Fatal("NewClient succeeded with an insecure http.DefaultTransport; want a fail-closed error")
	}
	if !strings.Contains(err.Error(), "InsecureSkipVerify") {
		t.Errorf("NewClient error = %q; want it to explain the InsecureSkipVerify refusal", err)
	}
}

// An injected http.Client with a nil Transport used to inherit
// http.DefaultTransport verbatim (and skip the SDK's idle-connection tuning).
// It must instead receive SDK-owned transport that has verification enabled.
func TestNewClientInjectedNilTransportUsesVerifiedTransport(t *testing.T) {
	c, err := NewClient(Config{
		ConsumerKey:    "test-key",
		ConsumerSecret: "test-secret",
		Shortcode:      testShortcode,
		Passkey:        testPasskey,
		Environment:    Sandbox,
		HTTPClient:     &http.Client{},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport = %T, want *http.Transport (nil must no longer inherit http.DefaultTransport)", c.http.Transport)
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Error("injected client with nil Transport uses an insecure transport; want TLS verification enabled")
	}
}

// The injected-client-with-nil-Transport path is the subtle fail-open: the
// injected client's own Transport is nil (so the existing check passes), yet
// the effective transport is the insecure global default. Replacement with
// the checked SDK transport must close that path too.
func TestNewClientRejectsInsecureDefaultViaInjectedNilTransport(t *testing.T) {
	insecureDefaultTransport(t)

	_, err := NewClient(Config{
		ConsumerKey:    "test-key",
		ConsumerSecret: "test-secret",
		Shortcode:      testShortcode,
		Passkey:        testPasskey,
		Environment:    Sandbox,
		HTTPClient:     &http.Client{},
	})
	if err == nil {
		t.Fatal("NewClient succeeded with an injected nil Transport over an insecure http.DefaultTransport; want a fail-closed error")
	}
	if !strings.Contains(err.Error(), "InsecureSkipVerify") {
		t.Errorf("NewClient error = %q; want it to explain the InsecureSkipVerify refusal", err)
	}
}

// opaqueClosureTransport keeps its inner RoundTripper inside a func field.
// fieldMayHoldRoundTripper does not match a func, so the verification walk
// cannot see the transport captured by the closure: an insecure inner
// transport walks as "safe". NewClient must refuse such a transport by
// default, and accept it only on the explicit opt-in.
type opaqueClosureTransport struct {
	roundTrip func(*http.Request) (*http.Response, error)
}

func (o opaqueClosureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return o.roundTrip(r)
}

func newOpaqueClosureTransport() http.RoundTripper {
	insecure := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return opaqueClosureTransport{roundTrip: func(r *http.Request) (*http.Response, error) {
		return insecure.RoundTrip(r)
	}}
}

func TestNewClientOpaqueClosureTransportOptIn(t *testing.T) {
	rt := newOpaqueClosureTransport()
	// Confirm the premise: the walk cannot reach behind the func field, so
	// this case is caught by the inspectability check, not by the walk.
	if transportDisablesVerification(rt) {
		t.Fatal("walk saw the closure-captured transport; test premise invalid")
	}
	if transportVerificationInspectable(rt) {
		t.Fatal("opaque closure transport reported inspectable; want false")
	}

	cfg := Config{
		ConsumerKey:    "test-key",
		ConsumerSecret: "test-secret",
		Shortcode:      testShortcode,
		Passkey:        testPasskey,
		Environment:    Sandbox,
		HTTPClient:     &http.Client{Transport: rt},
	}
	if _, err := NewClient(cfg); err == nil {
		t.Fatal("NewClient accepted an opaque closure RoundTripper by default; want fail-closed refusal")
	} else {
		for _, want := range []string{"cannot be inspected", "Config.AllowOpaqueHTTPTransport"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("NewClient error = %q; want it to name %q", err, want)
			}
		}
	}

	// The power-user opt-in accepts the SAME transport: the caller takes
	// responsibility for TLS verification.
	cfg.AllowOpaqueHTTPTransport = true
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient with AllowOpaqueHTTPTransport: %v", err)
	}
	if _, ok := c.http.Transport.(opaqueClosureTransport); !ok {
		t.Fatalf("SDK Transport = %T, want the caller's opaqueClosureTransport", c.http.Transport)
	}
}

// assertOpaqueRequiresOptIn checks a custom transport that hides an insecure
// *http.Transport in a shape transportWalk never descends into: refused by
// default with an actionable error, accepted only with the explicit opt-in.
func assertOpaqueRequiresOptIn(t *testing.T, rt http.RoundTripper) {
	t.Helper()
	if transportDisablesVerification(rt) {
		t.Fatal("walk saw the hidden transport; test premise invalid")
	}
	if transportVerificationInspectable(rt) {
		t.Fatal("transport with a walk-invisible inner RoundTripper reported inspectable; want false")
	}

	cfg := Config{
		ConsumerKey:    "test-key",
		ConsumerSecret: "test-secret",
		Shortcode:      testShortcode,
		Passkey:        testPasskey,
		Environment:    Sandbox,
		HTTPClient:     &http.Client{Transport: rt},
	}
	if _, err := NewClient(cfg); err == nil {
		t.Fatal("NewClient accepted a walk-invisible transport by default; want fail-closed refusal")
	} else {
		for _, want := range []string{"cannot be inspected", "Config.AllowOpaqueHTTPTransport"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("NewClient error = %q; want it to name %q", err, want)
			}
		}
	}
	cfg.AllowOpaqueHTTPTransport = true
	if _, err := NewClient(cfg); err != nil {
		t.Fatalf("NewClient with AllowOpaqueHTTPTransport: %v", err)
	}
}

// nestedFieldTransport hides its inner transport in a nested struct whose
// declared type does not implement http.RoundTripper. fieldMayHoldRoundTripper
// rejects that shape, so the walk never descends into the holder — the same
// fail-open as a func field.
type nestedFieldTransport struct {
	holder struct{ Inner http.RoundTripper }
}

func (n nestedFieldTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return n.holder.Inner.RoundTrip(r)
}

func TestNewClientNestedStructFieldTransportRequiresOptIn(t *testing.T) {
	rt := nestedFieldTransport{}
	rt.holder.Inner = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	assertOpaqueRequiresOptIn(t, rt)
}

// sliceFieldTransport keeps its inner transports in a []http.RoundTripper.
// A slice field is neither an interface nor a RoundTripper-implementing type,
// so transportWalk skips it entirely.
type sliceFieldTransport struct {
	chain []http.RoundTripper
}

func (s sliceFieldTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return s.chain[0].RoundTrip(r)
}

func TestNewClientSliceFieldTransportRequiresOptIn(t *testing.T) {
	rt := sliceFieldTransport{chain: []http.RoundTripper{
		&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}}
	assertOpaqueRequiresOptIn(t, rt)
}

// verifiedChainTransport is a legitimate tracing-style wrapper: a real
// Unwrap() chain ending in a verified *http.Transport. It is fully visible to
// transportWalk, so it must remain accepted with NO opt-in.
type verifiedChainTransport struct{ inner http.RoundTripper }

func (w verifiedChainTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return w.inner.RoundTrip(r)
}
func (w verifiedChainTransport) Unwrap() http.RoundTripper { return w.inner }

func TestNewClientAcceptsVerifiedUnwrapChainWithoutOptIn(t *testing.T) {
	inner := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: false}}
	rt := verifiedChainTransport{inner: inner}
	if !transportVerificationInspectable(rt) {
		t.Fatal("verified Unwrap chain reported uninspectable; want true")
	}
	c, err := NewClient(Config{
		ConsumerKey:    "test-key",
		ConsumerSecret: "test-secret",
		Shortcode:      testShortcode,
		Passkey:        testPasskey,
		Environment:    Sandbox,
		HTTPClient:     &http.Client{Transport: rt},
	})
	if err != nil {
		t.Fatalf("NewClient with a verified Unwrap chain: %v", err)
	}
	if _, ok := c.http.Transport.(verifiedChainTransport); !ok {
		t.Fatalf("SDK Transport = %T, want the caller's verifiedChainTransport", c.http.Transport)
	}
}

// stateBackedUnwrap keeps its inner transport in package-level state, so it
// has NO fields for the walk to descend into: the insecure *http.Transport is
// reachable only through its exported Unwrap() method.
var stateBackedInsecureInner http.RoundTripper = &http.Transport{
	TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
}

type stateBackedUnwrap struct{}

func (stateBackedUnwrap) RoundTrip(r *http.Request) (*http.Response, error) {
	return stateBackedInsecureInner.RoundTrip(r)
}
func (stateBackedUnwrap) Unwrap() http.RoundTripper { return stateBackedInsecureInner }

// unexportedFieldOverlay holds that state-backed wrapper in an unexported
// interface-typed field. The walk descends into the field, but Go reflection
// refuses to CALL Unwrap on the resulting read-only value — so neither the
// walk nor inspectability can see the insecure inner transport. That exact
// shape must be opaque, not silently "safe".
type unexportedFieldOverlay struct {
	inner http.RoundTripper
}

func (o unexportedFieldOverlay) RoundTrip(r *http.Request) (*http.Response, error) {
	return o.inner.RoundTrip(r)
}

func TestNewClientUnexportedFieldUnwrapOverlayRequiresOptIn(t *testing.T) {
	rt := unexportedFieldOverlay{inner: stateBackedUnwrap{}}
	// Reflection finds the exported method but cannot invoke it on a value
	// obtained from an unexported field: only "blocked", not a hostile panic.
	_, called, panicked, blocked := unwrapViaReflect(reflect.ValueOf(rt).Field(0))
	if called || panicked || !blocked {
		t.Fatalf("unwrapViaReflect = called:%v panicked:%v blocked:%v; want only blocked", called, panicked, blocked)
	}
	assertOpaqueRequiresOptIn(t, rt)
}

// The opt-in is narrow: it never excuses an INSPECTABLE transport with TLS
// verification disabled.
func TestNewClientOptInStillRejectsInspectableInsecureTransport(t *testing.T) {
	_, err := NewClient(Config{
		ConsumerKey:              "test-key",
		ConsumerSecret:           "test-secret",
		Shortcode:                testShortcode,
		Passkey:                  testPasskey,
		Environment:              Sandbox,
		AllowOpaqueHTTPTransport: true,
		HTTPClient:               &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}},
	})
	if err == nil || !strings.Contains(err.Error(), "InsecureSkipVerify") {
		t.Fatalf("NewClient error = %v; want the InsecureSkipVerify refusal even with the opt-in", err)
	}
}

// Nor does the opt-in excuse a process-wide insecure http.DefaultTransport:
// that mutation is never something a single Config can opt out of.
func TestNewClientOptInStillRejectsInsecureDefaultTransport(t *testing.T) {
	insecureDefaultTransport(t)

	_, err := NewClient(Config{
		ConsumerKey:              "test-key",
		ConsumerSecret:           "test-secret",
		Shortcode:                testShortcode,
		Passkey:                  testPasskey,
		Environment:              Sandbox,
		AllowOpaqueHTTPTransport: true,
	})
	if err == nil || !strings.Contains(err.Error(), "InsecureSkipVerify") {
		t.Fatalf("NewClient error = %v; want the insecure-default refusal even with the opt-in", err)
	}
}

// The opt-in is NOT a pinning bypass: a custom RoundTripper still cannot be
// pinned without discarding the caller's middleware or silently skipping the
// check, so it is refused with the SPKIVerifier guidance even when opaque
// transports are opted into.
func TestNewClientOptInDoesNotBypassSPKIPinning(t *testing.T) {
	resetPinnedSPKIHashes(t)
	_, hash := generatePinnedCert(t)
	if err := PinSPKI(hostnameFromURL(Sandbox.BaseURL()), hash); err != nil {
		t.Fatalf("PinSPKI: %v", err)
	}

	_, err := NewClient(Config{
		ConsumerKey:              "test-key",
		ConsumerSecret:           "test-secret",
		Shortcode:                testShortcode,
		Passkey:                  testPasskey,
		Environment:              Sandbox,
		TLSPinningEnabled:        true,
		AllowOpaqueHTTPTransport: true,
		HTTPClient:               &http.Client{Transport: newOpaqueClosureTransport()},
	})
	if err == nil || !strings.Contains(err.Error(), "SPKIVerifier") {
		t.Fatalf("NewClient error = %v; want the SPKIVerifier pinning refusal even with the opt-in", err)
	}
}

// NewClient shallow-copies an injected http.Client, so without a deep clone
// cloned.Transport (and its TLSClientConfig) aliases the caller's objects:
// the caller could flip InsecureSkipVerify after construction and turn the
// live SDK client into a fail-open one. Mutating the caller's config must not
// change the SDK's transport.
func TestNewClientDeepClonesInjectedTransport(t *testing.T) {
	caller := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: false}}
	c, err := NewClient(Config{
		ConsumerKey:    "test-key",
		ConsumerSecret: "test-secret",
		Shortcode:      testShortcode,
		Passkey:        testPasskey,
		Environment:    Sandbox,
		HTTPClient:     &http.Client{Transport: caller},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	sdk, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("SDK Transport = %T, want *http.Transport", c.http.Transport)
	}
	if sdk == caller {
		t.Error("SDK transport aliases the caller's transport; want an independent clone")
	}
	if sdk.TLSClientConfig == caller.TLSClientConfig {
		t.Error("SDK TLSClientConfig aliases the caller's TLSClientConfig; want an independent clone")
	}

	// Mutate both the config contents and the config pointer on the caller.
	caller.TLSClientConfig.InsecureSkipVerify = true
	caller.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	if sdk.TLSClientConfig == nil || sdk.TLSClientConfig.InsecureSkipVerify {
		t.Error("SDK transport inherited caller's InsecureSkipVerify mutation; want verification still enabled")
	}
}
