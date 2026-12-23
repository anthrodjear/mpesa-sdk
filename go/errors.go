// Errors: the typed surface for Daraja's standard error envelope.
package mpesa

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrNotDispatched marks a request that provably never received a gateway
// ANSWER: the transport refused the connection, the context was cancelled,
// or the OAuth leg failed before any business request left the process.
//
// The daily ledger refunds a reservation ONLY for these errors (see
// Client.rollbackDaily and its five call sites). An OversizeError and a
// 2xx-decode failure both PROVE the gateway answered, so their quota is
// KEPT — refunding it would let real day-spend exceed MaxPerDay without
// bound, which is the opposite of what the ledger exists to enforce.
//
// Python's parity rule is the same positive classifier: its refund is keyed
// on requests.exceptions.RequestException ("never answered"), and an
// oversize body (MpesaError 413) or a decode failure (ValueError) keeps
// the reservation. A NEW error type added later therefore also fails closed
// in the keep direction.
//
// NOTE — answer-based, not payment-based: "never received a gateway answer"
// does NOT prove nothing was paid. A timeout or cancellation after the
// request left this process produces ErrNotDispatched while Safaricom may
// still process the payout. Never retry B2C/B2B/Tax on ErrNotDispatched
// without reusing the same OriginatorConversationID. One cancelled call can
// satisfy both errors.Is(err, ErrNotDispatched) and
// errors.Is(err, context.DeadlineExceeded); use the latter to distinguish an
// ambiguous timeout from a provable pre-send failure. (The error NAME
// "request was never dispatched" refers to the client-side dispatch answer,
// not to gateway-side processing.)
var ErrNotDispatched = errors.New("mpesa: request was never dispatched")

// notDispatchedError preserves the caller-visible message of a transport
// failure byte-for-byte (so no log parser or test pinned on the old text
// breaks) while joining ErrNotDispatched and the cause into the Unwrap
// chain, so errors.Is(err, ErrNotDispatched) AND
// errors.Is(err, context.DeadlineExceeded) both hold.
type notDispatchedError struct {
	msg string
	err error
}

func (e *notDispatchedError) Error() string { return e.msg }

func (e *notDispatchedError) Unwrap() []error { return []error{ErrNotDispatched, e.err} }

// notDispatched wraps a pre-answer failure. The message keeps the historical
// "mpesa: POST %s: %v" rendering of the wrapped cause.
func notDispatched(path string, err error) error {
	return &notDispatchedError{msg: fmt.Sprintf("mpesa: POST %s: %v", path, err), err: err}
}

// postDispatchError wraps a failure on the 401.003.01 retry leg — a forced
// OAuth refresh failure or a retry-attempt failure — AFTER the first business
// request already reached the gateway and answered 401.003.01. Such failures
// are NOT pre-dispatch even when their inner cause is a notDispatchedError (an
// OAuth transport failure, a cancelled refresh waiter, or a retry-attempt
// transport error): the gateway already answered the first attempt, so the
// daily reservation must stick instead of being refunded.
//
// The wrapper preserves the caller-visible Error() message and every other
// cause for errors.Is/errors.As (ErrClientClosed, ErrRefreshRateLimited,
// *MpesaError, context.DeadlineExceeded, *OversizeError, *url.Error, ...)
// while deliberately keeping ErrNotDispatched out of the Unwrap chain.
type postDispatchError struct {
	msg string
	err error
}

func (e *postDispatchError) Error() string { return e.msg }

// Unwrap exposes the wrapped error's non-sentinel causes so callers can still
// classify them with errors.Is/errors.As while errors.Is(err, ErrNotDispatched)
// stays false. Endpoints key their daily-ledger refund on ErrNotDispatched.
func (e *postDispatchError) Unwrap() []error {
	return causesWithoutNotDispatched(e.err, 0)
}

// maxPostDispatchUnwrapDepth bounds the chain walk; real error chains are
// shallow, and the bound keeps a pathological self-referential error from
// recursing forever.
const maxPostDispatchUnwrapDepth = 32

// causesWithoutNotDispatched flattens err's chain into the subset of causes
// that do not match ErrNotDispatched. A *notDispatchedError carries the
// sentinel plus the original cause; it is replaced by its cause so typed
// errors (and context deadlines) survive. Any other wrapper that transitively
// wraps ErrNotDispatched (fmt.Errorf("%w"), errors.Join, ...) is skipped and
// its children are walked so the sentinel cannot leak through.
func causesWithoutNotDispatched(err error, depth int) []error {
	if err == nil || depth > maxPostDispatchUnwrapDepth {
		return nil
	}
	if err == ErrNotDispatched {
		return nil
	}
	if nd, ok := err.(*notDispatchedError); ok {
		return causesWithoutNotDispatched(nd.err, depth+1)
	}
	if !errors.Is(err, ErrNotDispatched) {
		return []error{err}
	}
	var out []error
	switch w := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range w.Unwrap() {
			out = append(out, causesWithoutNotDispatched(child, depth+1)...)
		}
	case interface{ Unwrap() error }:
		out = append(out, causesWithoutNotDispatched(w.Unwrap(), depth+1)...)
	}
	return out
}

// postDispatch wraps a 401-retry-leg failure in postDispatchError. The
// visible message is preserved byte-for-byte; nil stays nil.
func postDispatch(err error) error {
	if err == nil {
		return nil
	}
	return &postDispatchError{msg: err.Error(), err: err}
}

// MpesaError is the typed surface for non-2xx Daraja responses carrying the
// standard {requestId, errorCode, errorMessage} envelope.
type MpesaError struct {
	StatusCode   int
	RequestID    string
	ErrorCode    string
	ErrorMessage string
}

// OversizeError is returned when a Daraja response exceeds maxResponseLen
// (1 MiB). It carries HTTP 413 semantics so callers can detect it via
// errors.As(*OversizeError). The path identifies which endpoint was oversized.
type OversizeError struct {
	Path string
}

func (e *OversizeError) Error() string {
	return fmt.Sprintf("mpesa: %s response exceeds %d bytes", e.Path, maxResponseLen)
}

// ErrClientClosed is returned by operations on a closed Client.
var ErrClientClosed = errors.New("mpesa: client is closed")

// ErrRefreshRateLimited marks a refused non-forced OAuth refresh: the client
// already has 3 consecutive refresh failures on record (hardcoded
// `failures >= 3`, no named threshold constant) inside the refreshRateLimit
// window (refreshRateLimit = 5 s), so another unforced attempt would only
// hammer a failing token endpoint. A 401-triggered forced refresh always
// bypasses the gate, and a refused attempt neither counts as a failure nor
// extends the window.
//
// This was the one failure shape with no sentinel: callers had to string-match
// the message. It is now joined into the error's Unwrap chain with %w, so
// errors.Is(err, ErrRefreshRateLimited) works while the historical
// "mpesa: refresh rate limited after N consecutive failures ..." message
// PREFIX is kept byte-for-byte and only a ": mpesa: refresh rate limited"
// suffix is appended (see Client.refresh); match with errors.Is, not full
// rendering byte-for-byte.
var ErrRefreshRateLimited = errors.New("mpesa: refresh rate limited")

// Error is a deprecated alias for MpesaError, kept for backward compatibility.
// Existing code using mpesa.Error continues to compile; new code should use
// MpesaError for cross-language consistency (Python MpesaError, TypeScript MpesaError).
//
// Deprecated: use MpesaError instead.
type Error = MpesaError

// Error renders the envelope scrubbed at the render boundary: parseError
// already sanitizes+scrubs, but a DIRECTLY constructed MpesaError (fields
// are exported) must not be able to smuggle an MSISDN, receipt or control
// rune into a log line through Error() either.
func (e *MpesaError) Error() string {
	parts := []string{fmt.Sprintf("HTTP %d", e.StatusCode)}
	if e.ErrorMessage != "" {
		parts = append(parts, scrubPII(sanitizeWireString(e.ErrorMessage, maxWireFieldBytes)))
	}
	if e.ErrorCode != "" {
		parts = append(parts, "["+scrubPII(sanitizeWireString(e.ErrorCode, maxWireFieldBytes))+"]")
	}
	if e.RequestID != "" {
		parts = append(parts, "requestId="+scrubPII(sanitizeWireString(e.RequestID, maxWireFieldBytes)))
	}
	return "mpesa: " + strings.Join(parts, " ")
}

// errorEnvelope is the wire shape of Daraja's synchronous error body.
//
// Every field is a FlexString rather than a string: json.Unmarshal into a
// struct aborts and discards ALL fields on the FIRST type mismatch, so a
// gateway that sends `"errorCode": 401` as a bare number used to flatten the
// whole envelope into "unexpected error response from gateway" — losing the
// requestId, the errorMessage and, critically, the errorCode the 401 retry
// probe in Client.post keys on. FlexString coerces strings, numbers, booleans
// and null, so a single mistyped field can no longer erase the others.
type errorEnvelope struct {
	RequestID    FlexString `json:"requestId"`
	ErrorCode    FlexString `json:"errorCode"`
	ErrorMessage FlexString `json:"errorMessage"`
}

const (
	maxWireFieldBytes = 512
	maxSnippetBytes   = 200
)

// ErrorLogger receives detailed diagnostic information about non-standard
// error responses (WAF pages, HTML errors, etc.). Implementations must be
// safe for concurrent use. When nil, detailed diagnostics are discarded.
type ErrorLogger interface {
	LogError(status int, contentType string, body []byte)
}

// parseError converts a non-2xx response into the typed surface. Envelope
// fields are sanitized (control runes stripped, byte-capped) so hostile or
// corrupted gateway output can never inject newlines/escapes into logs, then
// scrubbed for MSISDNs and receipt-like tokens so a gateway echo cannot write
// customer PII into an error a caller logs — ErrorCode included (C9). The
// 401 retry probe is unaffected: Client.post keys on a SEPARATE raw decode
// of the body, never on this scrubbed field, and the dotted diagnostic
// codes themselves ("401.003.01") survive scrubPII byte-for-byte.
//
// Two distinct failure modes are handled separately:
//
//   - "not JSON at all" (WAF pages, HTML, truncated bodies, bare scalars,
//     arrays) — json.Unmarshal into errorEnvelope fails and the caller sees a
//     generic message, while detailed diagnostics (content-type, byte length,
//     ASCII snippet) are forwarded to the optional logger. The logger body is
//     the ONE surface that sees raw gateway bytes, so it is sanitized, PII-
//     scrubbed and byte-capped first (see errorLogSnippet) — a hostile page
//     cannot use it to forge log lines or leak customer PII.
//   - "JSON with wrong types" — the tolerant FlexString fields absorb the
//     mismatch, so whatever survived decoding still reaches the caller. Only a
//     body that decodes as JSON but carries NO envelope field at all ("null",
//     "{}") falls back to the generic message.
func parseError(status int, contentType string, body []byte, logger ErrorLogger) error {
	var env errorEnvelope
	notJSON := json.Unmarshal(body, &env) != nil
	e := &MpesaError{
		StatusCode:   status,
		RequestID:    scrubPII(sanitizeWireString(string(env.RequestID), maxWireFieldBytes)),
		ErrorCode:    scrubPII(sanitizeWireString(string(env.ErrorCode), maxWireFieldBytes)),
		ErrorMessage: scrubPII(sanitizeWireString(string(env.ErrorMessage), maxWireFieldBytes)),
	}
	if notJSON || (env.ErrorCode == "" && env.ErrorMessage == "" && env.RequestID == "") {
		e.ErrorMessage = "unexpected error response from gateway"
		if logger != nil {
			// The logger is the ONE surface that sees raw gateway bytes, so
			// it is the surface that needs the most protection: hand it a
			// sanitized, scrubbed, byte-capped snippet, never the raw body.
			callErrorLogger(logger, status, sanitizeWireString(contentType, maxWireFieldBytes), errorLogSnippet(body))
		}
	}
	return e
}

// callErrorLogger invokes the diagnostic sink with panic recovery: a
// panicking ErrorLogger must never crash the request path that merely
// observed a gateway error. The panic value is discarded unformatted —
// it is arbitrary caller data.
func callErrorLogger(logger ErrorLogger, status int, contentType string, body []byte) {
	defer func() { _ = recover() }()
	logger.LogError(status, contentType, body)
}

// errorLogSnippet renders a non-envelope body for the optional ErrorLogger.
// The logger is the only surface that receives raw gateway bytes, so it goes
// through the SAME defences the envelope fields get — control-rune and
// Unicode format stripping (so a WAF page cannot inject newlines or terminal
// escapes into an operator's log), PII scrubbing (so a gateway echo cannot
// write an MSISDN or receipt token into the sink) — and then a hard cap at
// maxSnippetBytes, so neither a hostile nor merely huge body can flood it.
//
// Order is strip → scrub → final sanitize+cap: stripping first rejoins a token
// split by an invisible character (so `2547\u200b05912645` is scrubbed, not
// reconstituted by the sanitizer), scrubbing next masks the token, and the
// final pass enforces the byte cap on rune boundaries. The [REDACTED] marker is
// printable ASCII, so it survives the cap unchanged.
func errorLogSnippet(body []byte) []byte {
	stripped := sanitizeWireString(string(body), maxResponseLen)
	scrubbed := scrubPII(stripped)
	return []byte(sanitizeWireString(scrubbed, maxSnippetBytes))
}

// containsStripRune reports whether s carries any rune sanitizeWireString
// would strip (Cc, Cf, Zl/Zp). It is the allocation-free guard letting
// scrubPII skip the builder on the common clean-string path.
func containsStripRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// sanitizeWireString strips control runes — the C0 range and DEL, plus the
// C1 range (U+0080–U+009F) — Unicode Cf format characters (zero-width
// spaces, BOM, directional marks), and the Zl/Zp line/paragraph separators
// (U+2028/U+2029), which many log viewers render as real newlines.
// It then truncates to limit bytes on a rune boundary. Tri-language parity
// with the Python/TypeScript sanitizer engines: hostile gateway output cannot
// smuggle invisible or log-injecting characters into diagnostics through any
// binding.
func sanitizeWireString(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		// utf8.RuneLen(r) rather than len(string(r)): the latter allocates a
		// fresh string for every rune on a path that runs over every error
		// field the gateway ever returns.
		size := utf8.RuneLen(r)
		if size < 0 || n+size > limit {
			break
		}
		b.WriteRune(r)
		n += size
	}
	return b.String()
}
