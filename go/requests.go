// Requests: outgoing payloads for every business endpoint, with their
// exported Validate() guardrails and shared validation primitives.

package mpesa

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// STKPushRequest is the Lipa na M-Pesa Online prompt request. The client
// injects Password/Timestamp from ONE shared EAT timestamp at call time —
// callers must never manage clocks themselves (two-clock bug ⇒ 500.001.1001).
// Contains credentials — never log directly; GoString/Format redact.
type STKPushRequest struct {
	BusinessShortCode string `json:"BusinessShortCode"`
	TransactionType   string `json:"TransactionType,omitempty"`
	Amount            int64  `json:"Amount"`
	PartyA            string `json:"PartyA"`
	PartyB            string `json:"PartyB,omitempty"`
	PhoneNumber       string `json:"PhoneNumber"`
	CallBackURL       string `json:"CallBackURL"`
	AccountReference  string `json:"AccountReference"`
	TransactionDesc   string `json:"TransactionDesc"`
}

// GoString redacts CallBackURL and the two customer MSISDN fields for %#v
// formatting. PartyB stays visible: on STK Push it is the merchant shortcode,
// not a phone number (value-based scrubbing still catches any real MSISDN).
func (r STKPushRequest) GoString() string {
	return redactCredentials(r, "CallBackURL", "PartyA", "PhoneNumber")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r STKPushRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with CallBackURL
// replaced by "[REDACTED]" for structured logging.
//
// Security: never json.Marshal(req) for logging — use LogSafe().
// json.Marshal emits CallBackURL in cleartext and bypasses the
// GoString/Format redaction hooks (which only cover fmt verbs), so logging
// the raw struct or its JSON bytes leaks the callback URL to log
// aggregators. That URL may embed the 128-bit capability token Daraja
// hands out for callback authentication, so a leaked callback URL is a
// leaked callback credential. LogSafe preserves every other wire key
// verbatim for debuggability while redacting only the URL.
func (r STKPushRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "CallBackURL", "PartyA", "PhoneNumber")
}

// STKQueryRequest checks an existing push outcome. Password and Timestamp
// are injected by the client; BusinessShortCode defaults to cfg.Shortcode
// when empty but may be overridden (the password then binds to it).
type STKQueryRequest struct {
	BusinessShortCode string `json:"BusinessShortCode,omitempty"`
	CheckoutRequestID string `json:"CheckoutRequestID"`
}

// B2CPayoutRequest pays out to a customer MSISDN (v3 API). JSON keys follow
// Safaricom exactly, including the double-s Occassion and InitiatorName.
// Contains credentials — never log directly; GoString/Format redact.
type B2CPayoutRequest struct {
	OriginatorConversationID string `json:"OriginatorConversationID,omitempty"`
	InitiatorName            string `json:"InitiatorName"`
	// Build via mpesa.SecurityCredential() — see docs/apis/getting-started.md.
	SecurityCredential string    `json:"SecurityCredential"`
	CommandID          CommandID `json:"CommandID"`
	Amount             int64     `json:"Amount"`
	PartyA             string    `json:"PartyA"`
	PartyB             string    `json:"PartyB"`
	Remarks            string    `json:"Remarks"`
	QueueTimeOutURL    string    `json:"QueueTimeOutURL"`
	ResultURL          string    `json:"ResultURL"`
	Occassion          string    `json:"Occassion,omitempty"`
}

// GoString redacts SecurityCredential, both callback URLs and PartyB (the
// customer MSISDN) for %#v formatting. PartyA stays visible: on B2C it is the
// paying organization's shortcode, not PII.
func (r B2CPayoutRequest) GoString() string {
	return redactCredentials(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL", "PartyB")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r B2CPayoutRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with SecurityCredential,
// ResultURL and QueueTimeOutURL replaced by "[REDACTED]" for structured logging.
//
// Security: never json.Marshal(req) for logging — use LogSafe().
// json.Marshal emits SecurityCredential in cleartext and bypasses the
// GoString/Format redaction hooks (which only cover fmt verbs), so logging
// the raw struct or its JSON bytes leaks the bearer credential to log
// aggregators. LogSafe preserves every other wire key verbatim for
// debuggability while redacting only the secret.
func (r B2CPayoutRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL", "PartyB")
}

// TransactionStatusRequest queries by receipt XOR original conversation ID.
// A SUPPLIED IdentifierType must be "4" (organization shortcode); an empty one
// keeps meaning "use the client default". Contains credentials — never log
// directly; GoString/Format redact.
type TransactionStatusRequest struct {
	Initiator string `json:"Initiator"`
	// Build via mpesa.SecurityCredential() — see docs/apis/getting-started.md.
	SecurityCredential     string    `json:"SecurityCredential"`
	CommandID              CommandID `json:"CommandID,omitempty"`
	TransactionID          string    `json:"TransactionID,omitempty"`
	OriginalConversationID string    `json:"OriginalConversationID,omitempty"`
	PartyA                 string    `json:"PartyA"`
	IdentifierType         string    `json:"IdentifierType,omitempty"`
	ResultURL              string    `json:"ResultURL"`
	QueueTimeOutURL        string    `json:"QueueTimeOutURL"`
	Remarks                string    `json:"Remarks"`
	Occasion               string    `json:"Occasion,omitempty"`
}

// GoString redacts SecurityCredential, ResultURL and QueueTimeOutURL for %#v formatting.
func (r TransactionStatusRequest) GoString() string {
	return redactCredentials(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r TransactionStatusRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with SecurityCredential,
// ResultURL and QueueTimeOutURL replaced by "[REDACTED]" for structured logging.
//
// Security: never json.Marshal(req) for logging — use LogSafe().
// json.Marshal emits SecurityCredential in cleartext and bypasses the
// GoString/Format redaction hooks (which only cover fmt verbs), so logging
// the raw struct or its JSON bytes leaks the bearer credential to log
// aggregators. LogSafe preserves every other wire key verbatim for
// debuggability while redacting only the secret.
func (r TransactionStatusRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL")
}

// ReversalRequest reverses a recent C2B transaction. A SUPPLIED
// ReceiverIdentifierType must be "11"; an empty one keeps meaning "use the
// client default". The wire field stays Safaricom's misspelled
// "RecieverIdentifierType" while the Go field is spelled correctly.
// Contains credentials — never log directly; GoString/Format redact.
type ReversalRequest struct {
	Initiator string `json:"Initiator"`
	// Build via mpesa.SecurityCredential() — see docs/apis/getting-started.md.
	SecurityCredential     string    `json:"SecurityCredential"`
	CommandID              CommandID `json:"CommandID,omitempty"`
	TransactionID          string    `json:"TransactionID"`
	Amount                 int64     `json:"Amount"`
	ReceiverParty          string    `json:"ReceiverParty"`
	ReceiverIdentifierType string    `json:"RecieverIdentifierType,omitempty"`
	ResultURL              string    `json:"ResultURL"`
	QueueTimeOutURL        string    `json:"QueueTimeOutURL"`
	Remarks                string    `json:"Remarks"`
}

// GoString redacts SecurityCredential, ResultURL and QueueTimeOutURL for %#v formatting.
func (r ReversalRequest) GoString() string {
	return redactCredentials(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r ReversalRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with SecurityCredential,
// ResultURL and QueueTimeOutURL replaced by "[REDACTED]" for structured logging.
//
// Security: never json.Marshal(req) for logging — use LogSafe().
// json.Marshal emits SecurityCredential in cleartext and bypasses the
// GoString/Format redaction hooks (which only cover fmt verbs), so logging
// the raw struct or its JSON bytes leaks the bearer credential to log
// aggregators. LogSafe preserves every other wire key verbatim for
// debuggability while redacting only the secret.
func (r ReversalRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL")
}

// AccountBalanceRequest queries organization shortcode balances. A SUPPLIED
// IdentifierType must be "4" (organization shortcode); an empty one keeps
// meaning "use the client default".
// Contains credentials — never log directly; GoString/Format redact.
type AccountBalanceRequest struct {
	Initiator string `json:"Initiator"`
	// Build via mpesa.SecurityCredential() — see docs/apis/getting-started.md.
	SecurityCredential string    `json:"SecurityCredential"`
	CommandID          CommandID `json:"CommandID,omitempty"`
	PartyA             string    `json:"PartyA"`
	IdentifierType     string    `json:"IdentifierType,omitempty"`
	Remarks            string    `json:"Remarks"`
	QueueTimeOutURL    string    `json:"QueueTimeOutURL"`
	ResultURL          string    `json:"ResultURL"`
}

// GoString redacts SecurityCredential, ResultURL and QueueTimeOutURL for %#v formatting.
func (r AccountBalanceRequest) GoString() string {
	return redactCredentials(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r AccountBalanceRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with SecurityCredential,
// ResultURL and QueueTimeOutURL replaced by "[REDACTED]" for structured logging.
//
// Security: never json.Marshal(req) for logging — use LogSafe().
// json.Marshal emits SecurityCredential in cleartext and bypasses the
// GoString/Format redaction hooks (which only cover fmt verbs), so logging
// the raw struct or its JSON bytes leaks the bearer credential to log
// aggregators. LogSafe preserves every other wire key verbatim for
// debuggability while redacting only the secret.
func (r AccountBalanceRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL")
}

// logSafeRedacted renders v through its JSON tags into a map and replaces
// the named secret fields with "[REDACTED]". It operates on serialized
// bytes so the returned map always mirrors the exact wire shape (including
// omitempty behavior) without duplicating struct tags. On marshal failure
// it returns a minimal redacted marker rather than leaking partial state.
//
// Cost: a full marshal + unmarshal on EVERY call. Fine for log lines; do not
// call LogSafe() in tight loops or hot request paths.
func logSafeRedacted(v any, secretFields ...string) map[string]any {
	m := redactedWireMap(v, secretFields...)
	if m == nil {
		return map[string]any{"redacted": redactedMarker}
	}
	return m
}

// C2BRegisterRequest registers validation/confirmation callback URLs (v2).
// Contains credentials — never log directly; GoString/Format redact.
type C2BRegisterRequest struct {
	ShortCode       string       `json:"ShortCode,omitempty"`
	ResponseType    ResponseType `json:"ResponseType"`
	ConfirmationURL string       `json:"ConfirmationURL"`
	ValidationURL   string       `json:"ValidationURL"`
}

// GoString redacts ConfirmationURL and ValidationURL for %#v formatting.
func (r C2BRegisterRequest) GoString() string {
	return redactCredentials(r, "ConfirmationURL", "ValidationURL")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r C2BRegisterRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with ConfirmationURL
// and ValidationURL replaced by "[REDACTED]" for structured logging.
//
// Security: never json.Marshal(req) for logging — use LogSafe().
// json.Marshal emits ConfirmationURL and ValidationURL in cleartext and
// bypasses the GoString/Format redaction hooks (which only cover fmt
// verbs), so logging the raw struct or its JSON bytes leaks the callback
// URLs to log aggregators. Those URLs may embed the 128-bit capability
// token Daraja hands out for callback authentication, so a leaked callback
// URL is a leaked callback credential. LogSafe preserves every other wire
// key verbatim for debuggability while redacting only the URLs.
func (r C2BRegisterRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "ConfirmationURL", "ValidationURL")
}

// C2BSimulateRequest fakes an inbound payment (sandbox only). Msisdn is the
// test customer's phone number (PII) and is redacted at every render.
type C2BSimulateRequest struct {
	ShortCode     string    `json:"ShortCode,omitempty"`
	CommandID     CommandID `json:"CommandID"`
	Amount        int64     `json:"Amount"`
	Msisdn        string    `json:"Msisdn"`
	BillRefNumber string    `json:"BillRefNumber,omitempty"`
}

// GoString redacts Msisdn for %#v formatting.
func (r C2BSimulateRequest) GoString() string {
	return redactCredentials(r, "Msisdn")
}

// Format routes EVERY fmt verb through the redacted form: %+v on a struct
// without Format prints raw fields, so GoString alone is not enough.
func (r C2BSimulateRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with Msisdn replaced by
// "[REDACTED]" for structured logging. Never json.Marshal(req) for logging:
// that bypasses these hooks and writes the test number in cleartext.
func (r C2BSimulateRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "Msisdn")
}

// QRCodeRequest generates a dynamic M-PESA QR image. RefNo must stay un-aliased.
type QRCodeRequest struct {
	MerchantName string  `json:"MerchantName"`
	RefNo        string  `json:"RefNo"`
	Amount       int64   `json:"Amount"`
	TrxCode      TrxCode `json:"TrxCode"`
	CPI          string  `json:"CPI"`
	Size         string  `json:"Size"`
}

func requireNonEmpty(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("mpesa: %s is required", field)
	}
	return nil
}

func requireMaxLen(field string, v string, max int) error {
	if len(v) > max {
		return fmt.Errorf("mpesa: %s exceeds %d bytes (got %d)", field, max, len(v))
	}
	return nil
}

// requireMaxLenIfSet applies requireMaxLen only when v is non-empty, so an
// OPTIONAL field can be capped without turning "not supplied" into an error
// (the D4 lesson: an optional field must not reject the empty value). Used
// for the client-defaulted identifier types, where an empty string means
// "leave it alone", not "invalid".
func requireMaxLenIfSet(field, v string, max int) error {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return requireMaxLen(field, v, max)
}

// requirePrintable rejects control characters in a free-text wire field.
//
// A NUL, a newline or a bell is accepted by neither Python's
// `_printable`/`_free_text` nor TypeScript's `requirePrintableMaxLen`, so
// Go rejecting them here is parity, not a new rule: a control rune could
// forge a log line or corrupt the gateway's parser, and every other
// engine already refuses it on the NEW (0.7.0) request types.
//
// unicode.IsPrint is Go's own "printable" definition — letters, marks,
// numbers, punctuation, symbols and the ASCII space, which is exactly the
// set CPython's str.isprintable accepts — so the two engines agree on what
// is rejected without a bespoke table here.
func requirePrintable(field, v string) error {
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("mpesa: %s contains non-printable characters", field)
		}
	}
	return nil
}

// requirePrintableIfSet applies requirePrintable only to a SUPPLIED value,
// mirroring requireMaxLenIfSet: an empty string means "leave it alone",
// not "invalid" (the D4 lesson — an optional field must not reject the
// empty value).
func requirePrintableIfSet(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return requirePrintable(field, v)
}

// Identifier-type allowlists. Safaricom documents exactly ONE accepted wire
// value per identifier-type field; the legacy codes ("1" MSISDN, "2" Till) are
// flagged as unverified in the current docs and treated as unsupported (see
// docs/apis/transaction-status.md). A SUPPLIED value outside its field's set
// used to be forwarded to the gateway verbatim, so the only failure available
// was a remote 500.001.1001/500.002.1001-style rejection instead of a local one
// naming the field and the valid set. Mirrors c2bResponseTypes / qrTrxCodes.
var (
	orgShortcodeIdentifierTypes = map[string]bool{IdentifierOrgShortcode: true}
	reversalReceiverIdentTypes  = map[string]bool{ReceiverIdentifierOrg: true}
)

// requireIdentifierType allowlists a SUPPLIED identifier-type value.
//
// An EMPTY string means "not supplied": every client method that injects an
// identifier-type default substitutes it BEFORE it calls the validator (see
// Client.TransactionStatus, .AccountBalance, .Reversal, .B2BPayment and
// .TaxRemittance), so empty must stay accepted here — the D4 lesson still
// holds, an optional field must not reject the empty value.
//
// The comparison is EXACT: "4 ", " 4" and "4x" are not the documented wire
// code, so they are refused rather than trimmed into it (fail closed — a value
// that has to be guessed into shape is not a value the gateway will accept).
func requireIdentifierType(field, v string, allowed map[string]bool, validSet string) error {
	if v == "" {
		return nil
	}
	if !allowed[v] {
		// Length only, never the value (C9): a validation echo must not
		// hand caller-supplied text back into logs.
		return fmt.Errorf("mpesa: %s not in {%s} (got %d bytes)", field, validSet, len(v))
	}
	return nil
}

// requireOrgIdentifierType validates ONE supplied B2B/Tax identifier-type
// field with the three gates both validators used inline, in the same
// order: allowlist ("4"), printable, 12-byte cap. Extracted
// behaviour-preserving — B2B and Tax shared the blocks verbatim.
func requireOrgIdentifierType(field, v string) error {
	if err := requireIdentifierType(field, v, orgShortcodeIdentifierTypes, IdentifierOrgShortcode); err != nil {
		return err
	}
	if err := requirePrintableIfSet(field, v); err != nil {
		return err
	}
	return requireMaxLenIfSet(field, v, 12)
}

// inetATonPartRe matches one inet_aton component: decimal ("127"),
// octal (leading zero, "0177") or 0x-hex ("0x7f"). Anything else means the
// host is a DNS name, not a numeric literal.
var inetATonPartRe = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]+|[0-9]+)$`)

// numericHostShapeRe matches a WHOLE host that is unmistakably an attempt to
// write an IP by value rather than a DNS name: a bare decimal ("4294967295"),
// a signed decimal ("-1", "+1") or a 0x-prefixed token without dots
// ("0xzz"). Dotted forms are already covered part-by-part by
// inetATonPartRe above; this catches the no-dot aliases so they fail closed
// in normalizeNumericHost instead of falling through to the resolver as
// (almost certainly unresolvable) DNS names.
var numericHostShapeRe = regexp.MustCompile(`^(?:[0-9]+|0[xX][^.]*|[+-][0-9][^.]*)$`)

// inetATonPartsMax is inet_aton's documented maximum of four dot-separated
// components.
const inetATonPartsMax = 4

// looksLikeNumericHost reports whether every dot-separated component of host
// is an inet_aton-style number (decimal/octal/hex). Such a host is ALWAYS an
// attempt to name an IPv4 address by value, so it must be normalised before
// the blocklist runs — see normalizeNumericHost. The part count is NOT capped
// here: a five-part numeric host is numeric-looking and must be rejected by
// normalizeNumericHost, not waved through as an ordinary DNS name.
//
// Empty-hex shorthands ("127.0.0x.0.1", "0x.0.0.1", "10.0X.0.1"): WHATWG
// URL parsers treat a component that STARTS with 0x/0X as a hex number even
// with no digits (0x == 0), so those hosts resolve to loopback/link-local.
// inetATonPartRe requires at least one hex digit, which let such a host fall
// through to the DNS branch where it is a valid-looking LDH label. A part
// starting with 0x/0X is therefore numeric-shaped regardless of digit count,
// routing it to normalizeNumericHost where the empty hex fails closed.
func looksLikeNumericHost(host string) bool {
	if host == "" {
		return false
	}
	// No-dot aliases ("4294967295", "-1", "0xzz") are numeric-shaped for the
	// whole host even though no single inet_aton component regex matches the
	// sign/prefix variants — route them to normalizeNumericHost so a bad
	// value fails closed instead of being handed to the resolver.
	if numericHostShapeRe.MatchString(host) {
		return true
	}
	for _, p := range strings.Split(host, ".") {
		if p == "" {
			return false
		}
		if !inetATonPartRe.MatchString(p) && !hasHexPrefix(p) {
			return false
		}
	}
	return true
}

// hasHexPrefix reports whether a host component starts with 0x/0X. Such a
// component is an inet_aton/WHATWG hex-number attempt even when the hex
// digits are empty ("0x") or invalid ("0xzz"): route it to
// normalizeNumericHost, which fails closed on anything that is not a valid
// IPv4 literal, instead of letting it fall through as a DNS label.
func hasHexPrefix(part string) bool {
	return strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X")
}

// inetATonPartValue parses one inet_aton component in decimal, octal (leading
// 0) or 0x-hex. strconv is used with an explicit base rather than
// ParseUint's base-detection so a leading "0" is treated as octal — the
// inet_aton behaviour that makes "017700000001" resolve to 127.0.0.1.
func inetATonPartValue(s string) (uint64, bool) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, err := strconv.ParseUint(s[2:], 16, 32)
		return v, err == nil
	}
	if len(s) > 1 && s[0] == '0' {
		v, err := strconv.ParseUint(s, 8, 32)
		return v, err == nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	return v, err == nil
}

// normalizeNumericHost converts an inet_aton-style literal to its dotted-quad
// form, or reports that it cannot be a valid IPv4 address.
//
// The blocklist below used to test the raw host with net.ParseIP, which
// returns nil for every alternative inet_aton spelling — "2852039166",
// "0x7f000001", "2130706433", "017700000001" and the short form "127.1" all
// slipped through and were sent straight to the resolver, which happily
// connects to 169.254.169.254 (the cloud metadata service) or 127.0.0.1.
//
// inet_aton's part-to-byte mapping, verified against glibc/Python:
//
//	n=4 "a.b.c.d" → a<<24 | b<<16 | c<<8 | d
//	n=3 "a.b.c"   → a<<24 | b<<16 | c        (c owns the low 8 bits)
//	n=2 "a.b"     → a<<24 | b                (b owns the low 24 bits)
//	n=1 "a"       → a                        (a full 32-bit value)
//
// So every part before the LAST is top-aligned at 8*(3-i) bits and always
// gets the widest slot available to it, while the last part never shifts.
// That is why "127.1" is 127.0.0.1 and "2130706433" is 127.0.0.1 too.
//
// Numeric host but no valid IPv4 → (nil, false): fail closed. A host that
// tries hard to look like an IP literal and still fails (e.g. "1.2.3.4.5",
// "999.1.1.1", "0xzz") is far more likely an SSRF obfuscation attempt than a
// misconfigured callback, so it is rejected rather than allowed.
func normalizeNumericHost(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > inetATonPartsMax {
		return nil, false
	}
	var value uint64
	for i, p := range parts {
		v, valid := inetATonPartValue(p)
		if !valid {
			return nil, false
		}
		// Byte slot for this part (see the doc comment for the mapping):
		// a lone part IS the whole 32-bit value; every part before the last
		// is a top-aligned byte; the last part fills the lowest remaining
		// bits (24/16/8 for n=2/3/4 parts).
		var shift, width int
		switch {
		case len(parts) == 1:
			shift, width = 0, 32
		case i == len(parts)-1:
			shift, width = 0, 32-8*(len(parts)-1)
		default:
			shift, width = 8*(inetATonPartsMax-1-i), 8
		}
		if v >= uint64(1)<<width {
			return nil, false // does not fit the bytes this part owns
		}
		value |= v << shift
	}
	return net.IPv4(byte(value>>24), byte(value>>16), byte(value>>8), byte(value)), true
}

// Additional SSRF ranges added in Phase 6.4. Each is a distinct reason so a
// refusal can be diagnosed without echoing the address back into the error
// text. Parsed once at init; net.ParseCIDR returns an error only for a typo
// in these constants, so a panic here is a programming error caught by tests.
func mustIPNet(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic("mpesa: invalid blocklist CIDR constant " + cidr)
	}
	return n
}

var (
	nat64WellKnownNet = mustIPNet("64:ff9b::/96")   // RFC 6052 well-known prefix
	nat64LocalUseNet  = mustIPNet("64:ff9b:1::/48") // RFC 8215 local-use prefix
	siteLocalIPv6Net  = mustIPNet("fec0::/10")      // deprecated RFC 3513 site-local
	cgnatNet          = mustIPNet("100.64.0.0/10")  // RFC 6598 shared address space
	reservedIPv4Net   = mustIPNet("240.0.0.0/4")    // RFC 6890 reserved / class E
)

// nonRoutableIPReason reports why ip must not be used as a callback target,
// or "" when it is publicly routable. Loopback, RFC1918, unspecified,
// link-local (unicast + multicast), interface-local, multicast, NAT64
// (well-known and local-use), IPv6 site-local, CGNAT and the 240.0.0.0/4
// reserved block are all SSRF sinks. NAT64 matters because a public-looking
// IPv4 literal can be embedded in a 64:ff9b:: prefix and resolved to an
// internal host by a NAT64 resolver. Still intentionally allowed (documented
// cross-language decision): 2001:db8::/32 (documentation) and 198.18.0.0/15
// (benchmarking).
// isIPv4Translated reports the ::ffff:0:a.b.c.d form (IPv4-translated
// ::ffff:0:0/96): bytes 0-7 zero, 0xffff, 0x0000, then the embedded IPv4.
// Go's To4() does NOT unwrap it (only the mapped ::ffff:a.b.c.d form), so
// without this check the embedded address — loopback or private — sails
// past every IPv4 guard. TypeScript blocks the whole shape; so do we,
// unconditionally.
func isIPv4Translated(ip net.IP) bool {
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	for _, b := range ip16[:8] {
		if b != 0 {
			return false
		}
	}
	return ip16[8] == 0xff && ip16[9] == 0xff && ip16[10] == 0 && ip16[11] == 0
}

func nonRoutableIPReason(ip net.IP) string {
	switch {
	case isIPv4Translated(ip):
		return "ipv4-translated"
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate():
		return "private"
	case ip.IsUnspecified():
		return "unspecified"
	case ip.To4() != nil && ip.To4()[0] == 0:
		return "0.0.0.0/8"
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return "link-local"
	case ip.IsInterfaceLocalMulticast():
		return "interface-local"
	case ip.IsMulticast():
		return "multicast"
	case nat64WellKnownNet.Contains(ip):
		return "nat64-well-known"
	case nat64LocalUseNet.Contains(ip):
		return "nat64-local-use"
	case siteLocalIPv6Net.Contains(ip):
		return "site-local"
	case cgnatNet.Contains(ip):
		return "cgnat"
	case reservedIPv4Net.Contains(ip):
		return "reserved"
	}
	return ""
}

// maxURLLen caps callback URL length before url.Parse. Unbounded URLs make
// the parser (and the host normalisation below) do work proportional to input
// size, so reject oversized values cheaply. The error reports only lengths —
// never the URL text, which may carry a callback capability token or control
// runes.
const maxURLLen = 8192

// requireURL is the package-level URL gate: scheme, shape, embedded
// credentials, SSRF blocklist. Sandbox semantics are unchanged (http is
// accepted). Callers that know the environment use requireURLPolicy.
func requireURL(field, v string) error {
	return requireURLPolicy(field, v, false)
}

// requireURLPolicy is requireURL with an optional PRODUCTION HTTPS gate.
// Daraja production callbacks carry customer PII over the public internet; a
// plaintext http callback exposes that PII in transit, so production refuses
// it at the same point every other URL rule is enforced — before any DNS or
// network use. The base-URL allowlist in Config.Validate is untouched by
// this policy.
func requireURLPolicy(field, v string, production bool) error {
	if err := requireNonEmpty(field, v); err != nil {
		return err
	}
	if len(v) > maxURLLen {
		return fmt.Errorf("mpesa: %s exceeds %d bytes (got %d)", field, maxURLLen, len(v))
	}
	// Unicode Cf gate: a zero-width/BOM/soft-hyphen rune is invisible to
	// TrimSpace and to unicode.IsSpace alike, so a trailing one survived the
	// shape gates below and made a blocked literal parse as a DNS name.
	// Runs before the parser (Python parity: the same check precedes the
	// shape gate in requests_sync.py). The error is value-free — a callback
	// URL can carry a signed token.
	if stripUnicodeCf(v) != v {
		return fmt.Errorf("mpesa: %s must not contain Unicode format characters", field)
	}
	// Whitespace gate: TrimSpace-detecting leading/trailing whitespace before
	// the parser, plus an any-position check so an internal space cannot ride
	// through in a URL path (TS/Python already reject it). Errors report only
	// the field, never the URL text, which may carry a capability token.
	if v != strings.TrimSpace(v) {
		return fmt.Errorf("mpesa: %s must not contain leading or trailing whitespace", field)
	}
	if strings.IndexFunc(v, unicode.IsSpace) >= 0 {
		return fmt.Errorf("mpesa: %s must not contain whitespace", field)
	}
	// Control-character gate: C0 controls (NUL/BEL/ESC/US), DEL, and the C1
	// range (U+0080–U+009F, e.g. U+009B CSI) are rejected anywhere in the URL.
	// url.Parse silently accepts several of them in path/query/fragment, and
	// net/http would carry them onto the wire (or a resolver would strip them),
	// where they can forge log lines or alter parsing downstream. The error is
	// value-free: a callback URL can carry a signed capability token.
	if strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return fmt.Errorf("mpesa: %s must not contain control characters", field)
	}
	// The parse error is deliberately value-free. `%w` on a *url.Error echoes
	// the whole parsed URL back — including any capability token in its path
	// or query — into whatever log or APM trace surfaces the validation error.
	// Field name only, exactly like the length and zone-identifier messages
	// above.
	u, err := url.Parse(v)
	if err != nil {
		return fmt.Errorf("mpesa: %s is not a valid URL", field)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("mpesa: %s must use http or https scheme, got %q", field, u.Scheme)
	}
	if production && u.Scheme != "https" {
		return fmt.Errorf("mpesa: %s must use https when Environment is Production", field)
	}
	if u.User != nil {
		return fmt.Errorf("mpesa: %s must not contain embedded credentials", field)
	}
	if u.Host == "" {
		return fmt.Errorf("mpesa: %s must have a non-empty host", field)
	}
	// Strip port for IP validation
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("mpesa: %s must have a valid host", field)
	}
	// The root label is optional in DNS ("localhost." is the same name as
	// "localhost"), so strip trailing dots before every host comparison —
	// url.Parse keeps them, and an FQDN with a trailing dot would otherwise
	// sail past the localhost guard. Python (host.rstrip(".")) and
	// TypeScript already do this.
	host = strings.TrimRight(host, ".")
	if host == "" {
		return fmt.Errorf("mpesa: %s must have a valid host", field)
	}
	// net.ParseIP never accepts zone identifiers ("fe80::1%eth0"), so a
	// scoped literal would slip past every IP guard below and reach the
	// resolver. Reject the zone form outright — Python/TS parity.
	if i := strings.IndexByte(host, '%'); i >= 0 {
		// Length only, never the zone text: an address is caller-supplied and
		// must not travel into a log through a validation error.
		return fmt.Errorf("mpesa: %s must not contain an IPv6 zone identifier (got %d bytes)", field, len(host[i:]))
	}
	// Port bounds (Python/TypeScript parity): an out-of-range port is a
	// malformed URL, and Go's url.Parse happily accepts one — shipping it
	// to http.Client moves the failure to dial time, after validation has
	// already said yes. Python rejects 0 and >65535 here
	// (requests_sync.py `0 < port <= 65535`); TypeScript's URL does the
	// same for >65535. An empty port is fine (no port given).
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n <= 0 || n > 65535 {
			return fmt.Errorf("mpesa: %s has an invalid port %q (want 1-65535)", field, p)
		}
	}
	// Reject localhost by name (SSRF protection), including every
	// *.localhost subdomain (C12): resolvers may map them to loopback.
	if lower := strings.ToLower(host); lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return fmt.Errorf("mpesa: %s must not point to localhost", field)
	}
	// Reject internal/private IP addresses (SSRF protection).
	//
	// net.ParseIP alone is not enough: it only understands dotted-quad and
	// (compressed) IPv6 text, so it returns nil for every inet_aton alias of
	// an IPv4 address. Normalise first — see normalizeNumericHost — and run
	// the blocklist on the RESULT, never on the raw host.
	ip := net.ParseIP(host)
	if looksLikeNumericHost(host) {
		normalized, ok := normalizeNumericHost(host)
		if !ok {
			// Numeric-looking host that is not a valid IPv4 literal: reject
			// (fail closed) instead of letting the resolver interpret it.
			// Report the LENGTH only — never echo the address into an error
			// a caller may log. "bytes" matches the URL length-cap wording.
			return fmt.Errorf("mpesa: %s host is not a valid IP address (got %d bytes)", field, len(host))
		}
		ip = normalized
	}
	if ip != nil {
		if reason := nonRoutableIPReason(ip); reason != "" {
			return fmt.Errorf("mpesa: %s must not point to an internal or private IP address (%s)", field, reason)
		}
	}
	// DNS-name branch fails closed: a host that is neither an IP literal
	// (judged above) nor a valid DNS name must never reach the resolver —
	// that fall-through is how a decorated or malformed host slipped to
	// getaddrinfo. Python parity: requests_sync.py:_is_valid_dns_name, with
	// the root-dot strip already applied above.
	if ip == nil && !isValidDNSHostname(host) {
		return fmt.Errorf("mpesa: %s must have a valid host", field)
	}
	return nil
}

// stripUnicodeCf removes Unicode Cf (format) runes — zero-width space, word
// joiner, BOM, soft hyphen — which neither TrimSpace nor unicode.IsSpace
// detects. requireURLPolicy rejects any value this helper changes.
func stripUnicodeCf(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// isValidDNSHostname reports whether host is a well-formed DNS name: at most
// 253 bytes, every label 1-63 bytes of strict ASCII letters, digits and
// hyphens with no leading or trailing hyphen, and no empty label.
//
// Port of python/mpesa/requests_sync.py:_is_valid_dns_name. Its IDNA
// encode-then-LDH step has no stdlib equivalent (net/idna is not stdlib and
// x/net is not a dependency), so it is implemented as the strict ASCII LDH
// requirement itself: an already-encoded "xn--" label passes, while a raw
// non-ASCII label fails closed (rejected) instead of reaching the resolver.
func isValidDNSHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func requireMSISDN(field, v string) (string, error) {
	norm, err := NormalizePhone(v)
	if err != nil {
		return "", fmt.Errorf("mpesa: invalid %s: %w", field, err)
	}
	return norm, nil
}

var b2cCommands = map[CommandID]bool{
	CommandSalaryPayment: true, CommandBusinessPayment: true, CommandPromotionPayment: true,
}

// shortcodeRe matches the shortcode shape Daraja documents for STK Push
// PartyB/BusinessShortCode (stk-push.md): a numeric receiving shortcode,
// 5-10 digits. Same shape as Config.Validate's Shortcode gate.
var shortcodeRe = regexp.MustCompile(`^\d{5,10}$`)

// requireShortcode trims v, enforces the documented shortcode shape, and
// returns the trimmed value so callers persist and send exactly what was
// validated (Python `_shortcode` / TypeScript `requireShortcode` parity).
// Used for every shortcode-bearing field: STK Push BusinessShortCode/PartyB,
// STK Query BusinessShortCode, B2C/TransactionStatus/AccountBalance PartyA,
// B2B/Tax PartyA/PartyB, Bill/C2B ShortCode.
//
// Why validate it here: PartyB used to reach the wire unvalidated, so a typo
// surfaced as the gateway's generic 500.001.1001 "wrong credentials" (which
// reads like a password/timestamp problem) instead of a clear client-side
// error naming the field.
//
// An empty or whitespace-only value fails the "is required" gate (Python/TS
// parity). The malformed-shape message reports the byte LENGTH, never the
// value: Python's `_shortcode` and TypeScript's `requireShortcode` deliberately
// name only "got N characters", because a caller who echoes a validation error
// into a log must not be handed a megabyte-scale copy of the input that
// produced it.
func requireShortcode(field, v string) (string, error) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return "", fmt.Errorf("mpesa: %s is required", field)
	}
	if !shortcodeRe.MatchString(trimmed) {
		return "", fmt.Errorf("mpesa: %s must be a numeric shortcode of 5-10 digits (got %d bytes)", field, len(trimmed))
	}
	return trimmed, nil
}

// Validate checks every documented STK Push constraint (amount, MSISDNs,
// PartyB shortcode, length caps, callback URL, transaction-type enum) — safe
// to call before hand-marshalling. TransactionType has NO default: callers
// must choose.
//
// Validate delegates to ValidateWithLimits with DefaultTransactionLimits so
// the behaviour of a direct call is unchanged; the Client calls the
// limits-aware variant with the caller's resolved Config.Limits.
func (r *STKPushRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits is Validate with a configurable per-transaction ceiling.
// Every other check is identical. Existing minimums are preserved (Amount
// must be positive); only the maximum now comes from Config.
//
// The limits are a PARTIAL OVERLAY: any nil field inherits the Safaricom
// baseline (DefaultTransactionLimits), exactly like Config.Limits. Pass the
// Client's resolved limits (idempotent: an already-resolved set keeps its
// explicit 0/negative "unlimited" markers) or a partial TransactionLimits.
func (r *STKPushRequest) ValidateWithLimits(limits TransactionLimits) error {
	limits = resolveTransactionLimits(limits)
	businessShortCode, err := requireShortcode("BusinessShortCode", r.BusinessShortCode)
	if err != nil {
		return err
	}
	r.BusinessShortCode = businessShortCode
	partyB, err := requireShortcode("PartyB", r.PartyB)
	if err != nil {
		return err
	}
	r.PartyB = partyB
	if r.TransactionType == "" {
		return fmt.Errorf("mpesa: TransactionType is required (CustomerPayBillOnline | CustomerBuyGoodsOnline)")
	}
	switch r.TransactionType {
	case TransactionTypePayBillOnline, TransactionTypeBuyGoodsOnline:
	default:
		return fmt.Errorf("mpesa: TransactionType not in {CustomerPayBillOnline, CustomerBuyGoodsOnline} (got %d bytes)", len(r.TransactionType))
	}
	if r.Amount <= 0 {
		return fmt.Errorf("mpesa: Amount must be a positive whole number, got %d", r.Amount)
	}
	if err := checkPerTransaction(ServiceSTK, r.Amount, limits.limitsFor(ServiceSTK)); err != nil {
		return err
	}
	partyA, err := requireMSISDN("PartyA", r.PartyA)
	if err != nil {
		return err
	}
	r.PartyA = partyA
	phoneNumber, err := requireMSISDN("PhoneNumber", r.PhoneNumber)
	if err != nil {
		return err
	}
	r.PhoneNumber = phoneNumber
	if err := requireURL("CallBackURL", r.CallBackURL); err != nil {
		return err
	}
	if err := requireNonEmpty("AccountReference", r.AccountReference); err != nil {
		return err
	}
	if err := requireMaxLen("AccountReference", r.AccountReference, 12); err != nil {
		return err
	}
	// These fields are echoed by Daraja and copied into application logs.
	// Python rejects non-printable text here; do the same so a caller
	// cannot forge log lines through AccountReference/TransactionDesc.
	if err := requirePrintable("AccountReference", r.AccountReference); err != nil {
		return err
	}
	if err := requireNonEmpty("TransactionDesc", r.TransactionDesc); err != nil {
		return err
	}
	if err := requireMaxLen("TransactionDesc", r.TransactionDesc, 13); err != nil {
		return err
	}
	return requirePrintable("TransactionDesc", r.TransactionDesc)
}

// Validate requires a CheckoutRequestID and validates BusinessShortCode
// when present (5-10 digits, Python parity) — safe to call before
// hand-marshalling.
func (r *STKQueryRequest) Validate() error {
	if err := requireNonEmpty("CheckoutRequestID", r.CheckoutRequestID); err != nil {
		return err
	}
	// CheckoutRequestID is echoed into logs/join keys: printable + <=64
	// chars (Python `_printable(..., 64)` / TS requirePrintableMaxLen parity).
	if err := requirePrintable("CheckoutRequestID", r.CheckoutRequestID); err != nil {
		return err
	}
	if err := requireMaxLen("CheckoutRequestID", r.CheckoutRequestID, 64); err != nil {
		return err
	}
	if r.BusinessShortCode != "" {
		shortcode, err := requireShortcode("BusinessShortCode", r.BusinessShortCode)
		if err != nil {
			return err
		}
		r.BusinessShortCode = shortcode
	}
	return nil
}

// Validate checks every documented constraint (amount bounds, remarks length,
// command enum, URL shape) and normalizes PartyB — safe to call before
// hand-marshalling.
//
// Validate delegates to ValidateWithLimits with DefaultTransactionLimits;
// the Client calls the limits-aware variant with its resolved Config.Limits.
// B2C defaults to the standard Safaricom cap (250000 KES per transaction,
// 500000 KES per day, docs/apis/b2c.md); Safaricom-approved higher tiers
// are raised explicitly via Config.Limits.B2C.
//
// OriginatorConversationID bound: Daraja requires <20 chars (1..19 bytes).
// Client.B2CPayout auto-generates a 16-char lowercase-hex idempotency key
// when empty, so direct Validate() rejects empty (callers must either set
// one or go through the client) and rejects longer than 19 chars to fail
// fast instead of surfacing a gateway rejection.
func (r *B2CPayoutRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits is Validate with a configurable per-transaction ceiling
// (B2C). The documented B2C MINIMUM of 10 KES is preserved verbatim; only the
// maximum comes from Config. The limits are a PARTIAL OVERLAY: any nil field
// inherits the Safaricom baseline (DefaultTransactionLimits), exactly like
// Config.Limits.
func (r *B2CPayoutRequest) ValidateWithLimits(limits TransactionLimits) error {
	limits = resolveTransactionLimits(limits)
	// OriginatorConversationID is the async idempotency key: contract <20
	// chars, generated IDs are 16 lowercase-hex chars (see newOriginatorID).
	if err := requireNonEmpty("OriginatorConversationID", r.OriginatorConversationID); err != nil {
		return err
	}
	if err := requireMaxLen("OriginatorConversationID", r.OriginatorConversationID, 19); err != nil {
		return err
	}
	if err := requireNonEmpty("InitiatorName", r.InitiatorName); err != nil {
		return err
	}
	if err := requireNonEmpty("SecurityCredential", r.SecurityCredential); err != nil {
		return err
	}
	if !b2cCommands[r.CommandID] {
		return fmt.Errorf("mpesa: B2C CommandID not in {SalaryPayment, BusinessPayment, PromotionPayment} (got %d bytes)", len(r.CommandID))
	}
	if r.Amount < 10 {
		return fmt.Errorf("mpesa: B2C Amount %d outside [10,...] KES (below the documented minimum)", r.Amount)
	}
	if err := checkPerTransaction(ServiceB2C, r.Amount, limits.limitsFor(ServiceB2C)); err != nil {
		return err
	}
	partyA, err := requireShortcode("PartyA", r.PartyA)
	if err != nil {
		return err
	}
	r.PartyA = partyA
	partyB, err := requireMSISDN("PartyB", r.PartyB)
	if err != nil {
		return err
	}
	r.PartyB = partyB
	if err := requirePrintable("Remarks", r.Remarks); err != nil {
		return err
	}
	// C7: assign the trimmed value that is measured, so the wire carries
	// exactly what was validated (Py parity).
	r.Remarks = strings.TrimSpace(r.Remarks)
	if n := len(r.Remarks); n < 2 || n > 100 {
		return fmt.Errorf("mpesa: B2C Remarks must be 2-100 characters, got %d", n)
	}
	if err := requireURL("QueueTimeOutURL", r.QueueTimeOutURL); err != nil {
		return err
	}
	return requireURL("ResultURL", r.ResultURL)
}

// Validate enforces the exactly-one-of TransactionID XOR OriginalConversationID
// rule plus credential/URL/remarks constraints; fills IdentifierType default
// expectations — safe to call before hand-marshalling.
//
// Validate delegates to ValidateWithLimits with DefaultTransactionLimits;
// TransactionStatus carries no Amount, so no ceiling gates it.
func (r *TransactionStatusRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits is Validate. The limits argument is accepted for
// symmetry with the amount-bearing requests but gates nothing here:
// TransactionStatus carries no Amount, so there is no per-transaction
// ceiling to apply.
func (r *TransactionStatusRequest) ValidateWithLimits(_ TransactionLimits) error {
	switch {
	case r.TransactionID == "" && r.OriginalConversationID == "":
		return fmt.Errorf("mpesa: exactly one of TransactionID or OriginalConversationID is required")
	case r.TransactionID != "" && r.OriginalConversationID != "":
		return fmt.Errorf("mpesa: exactly one of TransactionID or OriginalConversationID must be set, got both")
	}
	if r.CommandID != "" && r.CommandID != CommandTransactionStatusQuery {
		return fmt.Errorf("mpesa: TransactionStatus CommandID must be TransactionStatusQuery")
	}
	if err := requireNonEmpty("Initiator", r.Initiator); err != nil {
		return err
	}
	if err := requireNonEmpty("SecurityCredential", r.SecurityCredential); err != nil {
		return err
	}
	partyA, err := requireShortcode("PartyA", r.PartyA)
	if err != nil {
		return err
	}
	r.PartyA = partyA
	if err := requireIdentifierType("IdentifierType", r.IdentifierType, orgShortcodeIdentifierTypes, IdentifierOrgShortcode); err != nil {
		return err
	}
	if err := requirePrintable("Remarks", r.Remarks); err != nil {
		return err
	}
	r.Remarks = strings.TrimSpace(r.Remarks) // C7: assign what is measured
	if n := len(r.Remarks); n < 1 || n > 100 {
		return fmt.Errorf("mpesa: Remarks must be 1-100 characters, got %d", n)
	}
	// TransactionStatusRequest carries NO Amount, so there is nothing to
	// gate here; the Default ceiling exists for symmetry with the other
	// requests and for the other language bindings.
	if err := requireURL("ResultURL", r.ResultURL); err != nil {
		return err
	}
	return requireURL("QueueTimeOutURL", r.QueueTimeOutURL)
}

// Validate checks reversal constraints; RecieverIdentifierType defaulting to
// "11" is applied by the client — safe to call before hand-marshalling.
//
// Validate delegates to ValidateWithLimits with DefaultTransactionLimits;
// Reversal is bounded by TransactionLimits.Reversal.
func (r *ReversalRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits is Validate with the Reversal ceiling applied to Amount.
func (r *ReversalRequest) ValidateWithLimits(limits TransactionLimits) error {
	limits = resolveTransactionLimits(limits)
	if r.CommandID != "" && r.CommandID != CommandTransactionReversal {
		return fmt.Errorf("mpesa: Reversal CommandID must be TransactionReversal")
	}
	if err := requireNonEmpty("Initiator", r.Initiator); err != nil {
		return err
	}
	if err := requireNonEmpty("SecurityCredential", r.SecurityCredential); err != nil {
		return err
	}
	if err := requireNonEmpty("TransactionID", r.TransactionID); err != nil {
		return err
	}
	if r.Amount <= 0 {
		return fmt.Errorf("mpesa: Reversal Amount must be positive, got %d", r.Amount)
	}
	if err := checkPerTransaction(ServiceReversal, r.Amount, limits.limitsFor(ServiceReversal)); err != nil {
		return err
	}
	if err := requireNonEmpty("ReceiverParty", r.ReceiverParty); err != nil {
		return err
	}
	if err := requireIdentifierType("ReceiverIdentifierType", r.ReceiverIdentifierType, reversalReceiverIdentTypes, ReceiverIdentifierOrg); err != nil {
		return err
	}
	if err := requirePrintable("Remarks", r.Remarks); err != nil {
		return err
	}
	r.Remarks = strings.TrimSpace(r.Remarks) // C7: assign what is measured
	if n := len(r.Remarks); n < 2 || n > 100 {
		return fmt.Errorf("mpesa: Reversal Remarks must be 2-100 characters, got %d", n)
	}
	if err := requireURL("ResultURL", r.ResultURL); err != nil {
		return err
	}
	return requireURL("QueueTimeOutURL", r.QueueTimeOutURL)
}

// Validate checks balance-query constraints — safe to call before
// hand-marshalling.
func (r *AccountBalanceRequest) Validate() error {
	if r.CommandID != "" && r.CommandID != CommandAccountBalance {
		return fmt.Errorf("mpesa: AccountBalance CommandID must be AccountBalance")
	}
	if err := requireNonEmpty("Initiator", r.Initiator); err != nil {
		return err
	}
	if err := requireNonEmpty("SecurityCredential", r.SecurityCredential); err != nil {
		return err
	}
	partyA, err := requireShortcode("PartyA", r.PartyA)
	if err != nil {
		return err
	}
	r.PartyA = partyA
	if err := requireIdentifierType("IdentifierType", r.IdentifierType, orgShortcodeIdentifierTypes, IdentifierOrgShortcode); err != nil {
		return err
	}
	if err := requirePrintable("Remarks", r.Remarks); err != nil {
		return err
	}
	r.Remarks = strings.TrimSpace(r.Remarks) // C7: assign what is measured
	if n := len(r.Remarks); n < 1 || n > 100 {
		return fmt.Errorf("mpesa: Remarks must be 1-100 characters, got %d", n)
	}
	if err := requireURL("QueueTimeOutURL", r.QueueTimeOutURL); err != nil {
		return err
	}
	return requireURL("ResultURL", r.ResultURL)
}

var c2bResponseTypes = map[ResponseType]bool{ResponseTypeCompleted: true, ResponseTypeCancelled: true}

// Validate checks response-type enum and callback URL shapes — safe to call
// before hand-marshalling.
func (r *C2BRegisterRequest) Validate() error {
	if !c2bResponseTypes[r.ResponseType] {
		return fmt.Errorf("mpesa: ResponseType must be Completed or Cancelled (got %d bytes)", len(r.ResponseType))
	}
	// ShortCode is optional at the model layer (the Client injects
	// Config.Shortcode when empty), but a supplied value is trimmed and
	// shape-checked like every other shortcode gate (Python _shortcode /
	// TS requireShortcode parity; the trimmed value is what is sent).
	if r.ShortCode != "" {
		shortcode, err := requireShortcode("ShortCode", r.ShortCode)
		if err != nil {
			return err
		}
		r.ShortCode = shortcode
	}
	if err := requireURL("ConfirmationURL", r.ConfirmationURL); err != nil {
		return err
	}
	return requireURL("ValidationURL", r.ValidationURL)
}

// Validate checks simulation constraints and normalizes Msisdn — safe to call
// before hand-marshalling.
//
// Validate delegates to ValidateWithLimits with DefaultTransactionLimits;
// C2BSimulate is bounded by TransactionLimits.C2B.
func (r *C2BSimulateRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits is Validate with the C2B ceiling applied to Amount.
func (r *C2BSimulateRequest) ValidateWithLimits(limits TransactionLimits) error {
	limits = resolveTransactionLimits(limits)
	switch r.CommandID {
	case TransactionTypePayBillOnline, TransactionTypeBuyGoodsOnline:
	default:
		return fmt.Errorf("mpesa: simulate CommandID not in {CustomerPayBillOnline, CustomerBuyGoodsOnline} (got %d bytes)", len(r.CommandID))
	}
	// ShortCode is optional at the model layer (the Client injects
	// Config.Shortcode when empty), but a supplied value is trimmed and
	// shape-checked (Python _shortcode parity).
	if r.ShortCode != "" {
		shortcode, err := requireShortcode("ShortCode", r.ShortCode)
		if err != nil {
			return err
		}
		r.ShortCode = shortcode
	}
	if r.Amount <= 0 {
		return fmt.Errorf("mpesa: simulate Amount must be positive, got %d", r.Amount)
	}
	if err := checkPerTransaction(ServiceC2B, r.Amount, limits.limitsFor(ServiceC2B)); err != nil {
		return err
	}
	msisdn, err := requireMSISDN("Msisdn", r.Msisdn)
	if err != nil {
		return err
	}
	r.Msisdn = msisdn
	// BillRefNumber is free text validated like the Bill Manager endpoints
	// (trimmed, printable, <= 32 bytes) when supplied; Buy Goods may omit it
	// and the omitempty tag then drops the key from the wire, while PayBill
	// requires a non-blank value (Python _free_text(..., 32, minimum=0)
	// parity: trim first, so surrounding whitespace/newlines never trip the
	// printable or length gates).
	r.BillRefNumber = strings.TrimSpace(r.BillRefNumber)
	if r.BillRefNumber != "" {
		if err := requirePrintable("BillRefNumber", r.BillRefNumber); err != nil {
			return err
		}
		if err := requireMaxLen("BillRefNumber", r.BillRefNumber, 32); err != nil {
			return err
		}
	}
	if r.CommandID == TransactionTypePayBillOnline && r.BillRefNumber == "" {
		return fmt.Errorf("mpesa: BillRefNumber is required for CustomerPayBillOnline simulation")
	}
	return nil
}

var qrTrxCodes = map[TrxCode]bool{QRTrxBuyGoods: true, QRTrxWithdrawAtAgentTill: true, QRTrxPaybill: true, QRTrxSendMoney: true, QRTrxSendToBusiness: true}

// Validate checks merchant/reference presence, amount positivity, TrxCode
// whitelist, CPI digit-shape and Size — safe to call before hand-marshalling.
//
// Validate delegates to ValidateWithLimits with DefaultTransactionLimits; the
// QR flow is bounded by TransactionLimits.QR.
func (r *QRCodeRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits is Validate with the QR ceiling applied to Amount.
func (r *QRCodeRequest) ValidateWithLimits(limits TransactionLimits) error {
	limits = resolveTransactionLimits(limits)
	if err := requireNonEmpty("MerchantName", r.MerchantName); err != nil {
		return err
	}
	if err := requirePrintable("MerchantName", r.MerchantName); err != nil {
		return err
	}
	if err := requireMaxLen("MerchantName", r.MerchantName, 100); err != nil {
		return err
	}
	if err := requireNonEmpty("RefNo", r.RefNo); err != nil {
		return err
	}
	if err := requirePrintable("RefNo", r.RefNo); err != nil {
		return err
	}
	if err := requireMaxLen("RefNo", r.RefNo, 64); err != nil {
		return err
	}
	if r.Amount <= 0 {
		return fmt.Errorf("mpesa: QR Amount must be positive, got %d", r.Amount)
	}
	if err := checkPerTransaction(ServiceQR, r.Amount, limits.limitsFor(ServiceQR)); err != nil {
		return err
	}
	if !qrTrxCodes[r.TrxCode] {
		return fmt.Errorf("mpesa: TrxCode not in {BG, WA, PB, SM, SB} (got %d bytes)", len(r.TrxCode))
	}
	cpi := strings.TrimSpace(r.CPI)
	if len(cpi) < 5 || len(cpi) > 12 {
		return fmt.Errorf("mpesa: CPI must be 5-12 digits (got %d bytes)", len(cpi))
	}
	for _, ch := range cpi {
		if ch < '0' || ch > '9' {
			return fmt.Errorf("mpesa: CPI must be digits only (got %d bytes)", len(cpi))
		}
	}
	size := strings.TrimSpace(r.Size)
	if len(size) == 0 || len(size) > 12 {
		return fmt.Errorf("mpesa: Size must be 1-12 ASCII digits (got %d bytes)", len(r.Size))
	}
	for _, ch := range size {
		if ch < '0' || ch > '9' {
			return fmt.Errorf("mpesa: Size must be ASCII digits only (got %d bytes)", len(r.Size))
		}
	}
	n, err := strconv.Atoi(size)
	if err != nil || n <= 0 {
		return fmt.Errorf("mpesa: Size must be a positive integer (got %d bytes)", len(r.Size))
	}
	r.CPI = cpi
	r.Size = size
	return nil
}

// B2BRequest is the B2B Express Checkout payment request (v3): a credentialed
// business-to-business settlement between two organization shortcodes. A
// SUPPLIED SenderIdentifierType/ReceiverIdentifierType must be "4" (organization
// shortcode); an empty one keeps meaning "use the client default".
// Contains credentials — never log directly; GoString/Format redact.
type B2BRequest struct {
	OriginatorConversationID string `json:"OriginatorConversationID,omitempty"`
	Initiator                string `json:"Initiator"`
	// Build via mpesa.SecurityCredential() — see docs/apis/getting-started.md.
	SecurityCredential     string    `json:"SecurityCredential"`
	CommandID              CommandID `json:"CommandID"`
	SenderIdentifierType   string    `json:"SenderIdentifierType,omitempty"`
	ReceiverIdentifierType string    `json:"ReceiverIdentifierType,omitempty"`
	Amount                 int64     `json:"Amount"`
	PartyA                 string    `json:"PartyA"`
	PartyB                 string    `json:"PartyB"`
	AccountReference       string    `json:"AccountReference"`
	Remarks                string    `json:"Remarks"`
	QueueTimeOutURL        string    `json:"QueueTimeOutURL"`
	ResultURL              string    `json:"ResultURL"`
}

// GoString redacts SecurityCredential, ResultURL and QueueTimeOutURL for %#v formatting.
func (r B2BRequest) GoString() string {
	return redactCredentials(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r B2BRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with SecurityCredential,
// ResultURL and QueueTimeOutURL replaced by "[REDACTED]" for structured logging.
//
// Security: never json.Marshal(req) for logging — use LogSafe().
// json.Marshal emits SecurityCredential in cleartext and bypasses the
// GoString/Format redaction hooks (which only cover fmt verbs), so logging
// the raw struct or its JSON bytes leaks the bearer credential to log
// aggregators. LogSafe preserves every other wire key verbatim for
// debuggability while redacting only the secrets.
func (r B2BRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "SecurityCredential", "ResultURL", "QueueTimeOutURL")
}

var b2bCommands = map[CommandID]bool{
	CommandBusinessPayBill: true, CommandBusinessBuyGoods: true,
}

// Validate checks every documented B2B Express Checkout constraint and
// normalizes nothing — safe to call before hand-marshalling.
//
// Validate delegates to ValidateWithLimits with DefaultTransactionLimits so
// the behaviour of a direct call is unchanged; the Client calls the
// limits-aware variant with the caller's resolved Config.Limits.
//
// OriginatorConversationID bound: Daraja requires <20 chars (1..19 bytes).
// Client.B2BPayment auto-generates a 16-char lowercase-hex idempotency key
// when empty, so direct Validate() rejects empty.
func (r *B2BRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits is Validate with a configurable per-transaction ceiling
// (B2B). The limits are a PARTIAL OVERLAY: any nil field inherits the
// Safaricom baseline (DefaultTransactionLimits), exactly like Config.Limits.
func (r *B2BRequest) ValidateWithLimits(limits TransactionLimits) error {
	limits = resolveTransactionLimits(limits)
	// OriginatorConversationID is the async idempotency key: contract <20
	// chars, generated IDs are 16 lowercase-hex chars (see newOriginatorID).
	if err := requireNonEmpty("OriginatorConversationID", r.OriginatorConversationID); err != nil {
		return err
	}
	if err := requireMaxLen("OriginatorConversationID", r.OriginatorConversationID, 19); err != nil {
		return err
	}
	if err := requireNonEmpty("Initiator", r.Initiator); err != nil {
		return err
	}
	if err := requireNonEmpty("SecurityCredential", r.SecurityCredential); err != nil {
		return err
	}
	if !b2bCommands[r.CommandID] {
		return fmt.Errorf("mpesa: B2B CommandID not in {BusinessPayBill, BusinessBuyGoods} (got %d bytes)", len(r.CommandID))
	}
	if r.Amount <= 0 {
		return fmt.Errorf("mpesa: B2B Amount must be a positive whole number, got %d", r.Amount)
	}
	if err := checkPerTransaction(ServiceB2B, r.Amount, limits.limitsFor(ServiceB2B)); err != nil {
		return err
	}
	// Both parties are organization shortcodes (5-10 digits), never MSISDNs.
	partyA, err := requireShortcode("PartyA", r.PartyA)
	if err != nil {
		return err
	}
	r.PartyA = partyA
	partyB, err := requireShortcode("PartyB", r.PartyB)
	if err != nil {
		return err
	}
	r.PartyB = partyB
	if err := requireNonEmpty("AccountReference", r.AccountReference); err != nil {
		return err
	}
	if err := requirePrintable("AccountReference", r.AccountReference); err != nil {
		return err
	}
	if err := requireMaxLen("AccountReference", r.AccountReference, 64); err != nil {
		return err
	}
	if err := requireNonEmpty("Remarks", r.Remarks); err != nil {
		return err
	}
	if err := requirePrintable("Remarks", r.Remarks); err != nil {
		return err
	}
	if err := requireMaxLen("Remarks", r.Remarks, 100); err != nil {
		return err
	}
	// Identifier types are client-defaulted, so only a SUPPLIED value is
	// allowlisted (an empty one is not an error here): the client injects
	// "4" before this runs, and an undocumented supplied value must fail
	// locally rather than reach the gateway for a 500.001.1001-style answer.
	if err := requireOrgIdentifierType("SenderIdentifierType", r.SenderIdentifierType); err != nil {
		return err
	}
	if err := requireOrgIdentifierType("ReceiverIdentifierType", r.ReceiverIdentifierType); err != nil {
		return err
	}
	if err := requireURL("QueueTimeOutURL", r.QueueTimeOutURL); err != nil {
		return err
	}
	return requireURL("ResultURL", r.ResultURL)
}

// TaxRemittanceRequest remits PAYE/VAT to KRA through the B2B rail. The wire
// shape is the B2B core plus the three tax fields. A SUPPLIED
// SenderIdentifierType/ReceiverIdentifierType must be "4" (organization
// shortcode); an empty one keeps meaning "use the client default".
// TaxPayerPIN is a SECRET: it is redacted alongside SecurityCredential and both
// callback URLs.
// Contains credentials — never log directly; GoString/Format redact.
type TaxRemittanceRequest struct {
	OriginatorConversationID string `json:"OriginatorConversationID,omitempty"`
	Initiator                string `json:"Initiator"`
	// Build via mpesa.SecurityCredential() — see docs/apis/getting-started.md.
	SecurityCredential     string    `json:"SecurityCredential"`
	CommandID              CommandID `json:"CommandID"`
	SenderIdentifierType   string    `json:"SenderIdentifierType,omitempty"`
	ReceiverIdentifierType string    `json:"ReceiverIdentifierType,omitempty"`
	Amount                 int64     `json:"Amount"`
	PartyA                 string    `json:"PartyA"`
	PartyB                 string    `json:"PartyB"`
	AccountReference       string    `json:"AccountReference"`
	Remarks                string    `json:"Remarks"`
	QueueTimeOutURL        string    `json:"QueueTimeOutURL"`
	ResultURL              string    `json:"ResultURL"`
	TaxPeriod              string    `json:"TaxPeriod"`
	TaxObligation          string    `json:"TaxObligation"`
	// TaxPayerPIN is the KRA PIN of the taxpayer. SECRET — redacted at every
	// fmt verb and by LogSafe; build it from your secrets store, never a literal.
	TaxPayerPIN string `json:"TaxPayerPIN"`
}

// GoString redacts SecurityCredential, TaxPayerPIN, ResultURL and
// QueueTimeOutURL for %#v formatting.
func (r TaxRemittanceRequest) GoString() string {
	return redactCredentials(r, "SecurityCredential", "TaxPayerPIN", "ResultURL", "QueueTimeOutURL")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r TaxRemittanceRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with SecurityCredential,
// TaxPayerPIN, ResultURL and QueueTimeOutURL replaced by "[REDACTED]" for
// structured logging.
//
// Security: never json.Marshal(req) for logging — use LogSafe().
// json.Marshal emits SecurityCredential and TaxPayerPIN in cleartext and
// bypasses the GoString/Format redaction hooks (which only cover fmt verbs),
// so logging the raw struct or its JSON bytes leaks the bearer credential
// and the taxpayer PIN to log aggregators. LogSafe preserves every other
// wire key verbatim for debuggability while redacting only the secrets.
func (r TaxRemittanceRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "SecurityCredential", "TaxPayerPIN", "ResultURL", "QueueTimeOutURL")
}

// Validate checks every documented Tax Remittance constraint — safe to call
// before hand-marshalling.
//
// Validate delegates to ValidateWithLimits with DefaultTransactionLimits so
// the behaviour of a direct call is unchanged; the Client calls the
// limits-aware variant with the caller's resolved Config.Limits.
//
// OriginatorConversationID bound: Daraja requires <20 chars (1..19 bytes).
// Client.TaxRemittance auto-generates a 16-char lowercase-hex idempotency key
// when empty, so direct Validate() rejects empty.
func (r *TaxRemittanceRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits is Validate with a configurable per-transaction ceiling
// (Tax). The limits are a PARTIAL OVERLAY: any nil field inherits the
// Safaricom baseline (DefaultTransactionLimits), exactly like Config.Limits.
func (r *TaxRemittanceRequest) ValidateWithLimits(limits TransactionLimits) error {
	limits = resolveTransactionLimits(limits)
	if err := requireNonEmpty("OriginatorConversationID", r.OriginatorConversationID); err != nil {
		return err
	}
	if err := requireMaxLen("OriginatorConversationID", r.OriginatorConversationID, 19); err != nil {
		return err
	}
	if err := requireNonEmpty("Initiator", r.Initiator); err != nil {
		return err
	}
	if err := requireNonEmpty("SecurityCredential", r.SecurityCredential); err != nil {
		return err
	}
	if r.CommandID != CommandTaxRemittance {
		return fmt.Errorf("mpesa: TaxRemittance CommandID must be TaxRemittance (got %d bytes)", len(r.CommandID))
	}
	if r.Amount <= 0 {
		return fmt.Errorf("mpesa: TaxRemittance Amount must be a positive whole number, got %d", r.Amount)
	}
	if err := checkPerTransaction(ServiceTax, r.Amount, limits.limitsFor(ServiceTax)); err != nil {
		return err
	}
	partyA, err := requireShortcode("PartyA", r.PartyA)
	if err != nil {
		return err
	}
	r.PartyA = partyA
	partyB, err := requireShortcode("PartyB", r.PartyB)
	if err != nil {
		return err
	}
	r.PartyB = partyB
	if err := requireNonEmpty("AccountReference", r.AccountReference); err != nil {
		return err
	}
	if err := requirePrintable("AccountReference", r.AccountReference); err != nil {
		return err
	}
	if err := requireMaxLen("AccountReference", r.AccountReference, 64); err != nil {
		return err
	}
	if err := requireNonEmpty("Remarks", r.Remarks); err != nil {
		return err
	}
	if err := requirePrintable("Remarks", r.Remarks); err != nil {
		return err
	}
	if err := requireMaxLen("Remarks", r.Remarks, 100); err != nil {
		return err
	}
	if err := requireNonEmpty("TaxPeriod", r.TaxPeriod); err != nil {
		return err
	}
	if err := requirePrintable("TaxPeriod", r.TaxPeriod); err != nil {
		return err
	}
	if err := requireMaxLen("TaxPeriod", r.TaxPeriod, 16); err != nil {
		return err
	}
	if err := requireNonEmpty("TaxObligation", r.TaxObligation); err != nil {
		return err
	}
	// Free text, NOT an enum: Safaricom's obligation set (VAT, PAYE, ...) is
	// not closed, so a bespoke allow-list would reject a valid new one.
	if err := requirePrintable("TaxObligation", r.TaxObligation); err != nil {
		return err
	}
	if err := requireMaxLen("TaxObligation", r.TaxObligation, 32); err != nil {
		return err
	}
	if err := requireNonEmpty("TaxPayerPIN", r.TaxPayerPIN); err != nil {
		return err
	}
	if err := requirePrintable("TaxPayerPIN", r.TaxPayerPIN); err != nil {
		return err
	}
	if err := requireMaxLen("TaxPayerPIN", r.TaxPayerPIN, 64); err != nil {
		return err
	}
	// Identifier types are client-defaulted, so only a SUPPLIED value is
	// allowlisted (an empty one is not an error here): the client injects
	// "4" before this runs, and an undocumented supplied value must fail
	// locally rather than reach the gateway for a 500.001.1001-style answer.
	if err := requireOrgIdentifierType("SenderIdentifierType", r.SenderIdentifierType); err != nil {
		return err
	}
	if err := requireOrgIdentifierType("ReceiverIdentifierType", r.ReceiverIdentifierType); err != nil {
		return err
	}
	if err := requireURL("QueueTimeOutURL", r.QueueTimeOutURL); err != nil {
		return err
	}
	return requireURL("ResultURL", r.ResultURL)
}

// BillRegisterRequest is the synchronous Bill Manager onboarding call. Unlike
// B2B/Tax it carries NO initiator and NO SecurityCredential — it is
// authenticated by the bearer token alone, like C2B URL registration.
// Contains PII — never log directly; GoString/Format redact.
type BillRegisterRequest struct {
	ShortCode     string `json:"ShortCode"`
	BillRefNumber string `json:"BillRefNumber"`
	BillName      string `json:"BillName"`
	Amount        int64  `json:"Amount"`
	ExpiryDate    string `json:"ExpiryDate"`
	CallBackURL   string `json:"CallBackURL"`
	// PayerNumber is the optional MSISDN of the expected payer, normalized to
	// 2547XXXXXXXX form by Validate.
	PayerNumber string `json:"PayerNumber,omitempty"`
	// PayerName is the optional display name of the expected payer. PII.
	PayerName string `json:"PayerName,omitempty"`
}

// GoString redacts CallBackURL, PayerNumber and PayerName for %#v formatting.
// BillRefNumber is deliberately NOT redacted: it is a business reference the
// caller chose, not a secret and not PII, and support needs it to identify
// the bill.
func (r BillRegisterRequest) GoString() string {
	return redactCredentials(r, "CallBackURL", "PayerNumber", "PayerName")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r BillRegisterRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with CallBackURL, PayerNumber
// and PayerName replaced by "[REDACTED]" for structured logging.
//
// Security: never json.Marshal(req) for logging — use LogSafe().
// json.Marshal emits those fields in cleartext and bypasses the GoString/
// Format redaction hooks (which only cover fmt verbs). The callback URL may
// embed the capability token Daraja hands out for callback authentication,
// and PayerNumber/PayerName identify a natural person.
func (r BillRegisterRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "CallBackURL", "PayerNumber", "PayerName")
}

// Validate checks bill identity, amount positivity, expiry presence and
// callback URL shape, and normalizes PayerNumber when present — safe to call
// before hand-marshalling.
//
// Validate delegates to ValidateWithLimits with DefaultTransactionLimits;
// the Client calls the limits-aware variant with its resolved Config.Limits.
func (r *BillRegisterRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits is Validate with a configurable per-transaction ceiling
// (Bill). The limits are a PARTIAL OVERLAY: any nil field inherits the
// Safaricom baseline (DefaultTransactionLimits), exactly like Config.Limits.
func (r *BillRegisterRequest) ValidateWithLimits(limits TransactionLimits) error {
	limits = resolveTransactionLimits(limits)
	shortcode, err := requireShortcode("ShortCode", r.ShortCode)
	if err != nil {
		return err
	}
	r.ShortCode = shortcode
	if err := requireNonEmpty("BillRefNumber", r.BillRefNumber); err != nil {
		return err
	}
	// Python _bill_ref_number trims via _free_text and persists the trimmed
	// value (same 32-cap; Go keeps byte units).
	r.BillRefNumber = strings.TrimSpace(r.BillRefNumber)
	if err := requirePrintable("BillRefNumber", r.BillRefNumber); err != nil {
		return err
	}
	if err := requireMaxLen("BillRefNumber", r.BillRefNumber, 32); err != nil {
		return err
	}
	if err := requireNonEmpty("BillName", r.BillName); err != nil {
		return err
	}
	if err := requirePrintable("BillName", r.BillName); err != nil {
		return err
	}
	if err := requireMaxLen("BillName", r.BillName, 64); err != nil {
		return err
	}
	if r.Amount <= 0 {
		return fmt.Errorf("mpesa: Bill Amount must be a positive whole number, got %d", r.Amount)
	}
	if err := checkPerTransaction(ServiceBill, r.Amount, limits.limitsFor(ServiceBill)); err != nil {
		return err
	}
	if err := requireNonEmpty("ExpiryDate", r.ExpiryDate); err != nil {
		return err
	}
	// Shape only (length-capped): a strict YYYY-MM-DD parse is deliberately
	// NOT here — the gateway owns the date format, and rejecting a valid but
	// unusual spelling would be a local guess.
	if err := requirePrintable("ExpiryDate", r.ExpiryDate); err != nil {
		return err
	}
	if err := requireMaxLen("ExpiryDate", r.ExpiryDate, 10); err != nil {
		return err
	}
	if err := requireURL("CallBackURL", r.CallBackURL); err != nil {
		return err
	}
	// Optional payer fields: absent is legal, present must be well-formed.
	// A whitespace-only value counts as ABSENT: it is blanked here so
	// `omitempty` drops the key entirely, instead of travelling as spaces
	// (Python `_optional_free_text`/`_clean` parity).
	if strings.TrimSpace(r.PayerNumber) != "" {
		payerNumber, err := requireMSISDN("PayerNumber", r.PayerNumber)
		if err != nil {
			return err
		}
		r.PayerNumber = payerNumber
	} else {
		r.PayerNumber = ""
	}
	if strings.TrimSpace(r.PayerName) != "" {
		if err := requirePrintable("PayerName", r.PayerName); err != nil {
			return err
		}
		if err := requireMaxLen("PayerName", r.PayerName, 64); err != nil {
			return err
		}
	} else {
		r.PayerName = ""
	}
	return nil
}

// BillQueryRequest asks for the state of one registered bill. Synchronous,
// no initiator, no credential.
type BillQueryRequest struct {
	ShortCode     string `json:"ShortCode"`
	BillRefNumber string `json:"BillRefNumber"`
}

// Validate checks that both bill identifiers are present and well-shaped —
// safe to call before hand-marshalling. BillRefNumber is a logged identifier,
// so control runes are refused (log-line forgery) just as on register/update.
func (r *BillQueryRequest) Validate() error {
	shortcode, err := requireShortcode("ShortCode", r.ShortCode)
	if err != nil {
		return err
	}
	r.ShortCode = shortcode
	if err := requireNonEmpty("BillRefNumber", r.BillRefNumber); err != nil {
		return err
	}
	// Python _bill_ref_number trims via _free_text and persists the trimmed
	// value (same 32-cap; Go keeps byte units).
	r.BillRefNumber = strings.TrimSpace(r.BillRefNumber)
	if err := requirePrintable("BillRefNumber", r.BillRefNumber); err != nil {
		return err
	}
	return requireMaxLen("BillRefNumber", r.BillRefNumber, 32)
}

// BillUpdateRequest amends an existing bill. Every field except the two
// identifiers is optional: an absent field leaves the stored value untouched,
// which is why Amount is 0 rather than a sentinel.
// Contains PII — never log directly; GoString/Format redact.
type BillUpdateRequest struct {
	ShortCode     string `json:"ShortCode"`
	BillRefNumber string `json:"BillRefNumber"`
	Amount        int64  `json:"Amount,omitempty"`
	ExpiryDate    string `json:"ExpiryDate,omitempty"`
	CallBackURL   string `json:"CallBackURL,omitempty"`
	PayerNumber   string `json:"PayerNumber,omitempty"`
	PayerName     string `json:"PayerName,omitempty"`
}

// GoString redacts CallBackURL, PayerNumber and PayerName for %#v formatting.
// BillRefNumber is deliberately NOT redacted (see BillRegisterRequest).
func (r BillUpdateRequest) GoString() string {
	return redactCredentials(r, "CallBackURL", "PayerNumber", "PayerName")
}

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v, while %+v prints raw struct fields).
func (r BillUpdateRequest) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.GoString())
}

// LogSafe returns the JSON wire shape as a map with CallBackURL, PayerNumber
// and PayerName replaced by "[REDACTED]" for structured logging.
func (r BillUpdateRequest) LogSafe() map[string]any {
	return logSafeRedacted(r, "CallBackURL", "PayerNumber", "PayerName")
}

// Validate is ValidateWithLimits with DefaultTransactionLimits.
func (r *BillUpdateRequest) Validate() error {
	return r.ValidateWithLimits(DefaultTransactionLimits())
}

// ValidateWithLimits validates the identifiers, the optional amount against
// the Bill per-transaction ceiling (only when an amount IS supplied) and the
// optional URL/MSISDN shapes, normalizing PayerNumber when present.
//
// Amount is OPTIONAL on update: 0 means "leave the amount alone", so it is
// not rejected for being non-positive — but a NEGATIVE amount is a mistake
// and is refused.
func (r *BillUpdateRequest) ValidateWithLimits(limits TransactionLimits) error {
	limits = resolveTransactionLimits(limits)
	shortcode, err := requireShortcode("ShortCode", r.ShortCode)
	if err != nil {
		return err
	}
	r.ShortCode = shortcode
	if err := requireNonEmpty("BillRefNumber", r.BillRefNumber); err != nil {
		return err
	}
	// Python _bill_ref_number trims via _free_text and persists the trimmed
	// value (same 32-cap; Go keeps byte units).
	r.BillRefNumber = strings.TrimSpace(r.BillRefNumber)
	if err := requirePrintable("BillRefNumber", r.BillRefNumber); err != nil {
		return err
	}
	if err := requireMaxLen("BillRefNumber", r.BillRefNumber, 32); err != nil {
		return err
	}
	if r.Amount < 0 {
		return fmt.Errorf("mpesa: Bill Update Amount must be positive when supplied, got %d", r.Amount)
	}
	if r.Amount > 0 {
		if err := checkPerTransaction(ServiceBill, r.Amount, limits.limitsFor(ServiceBill)); err != nil {
			return err
		}
	}
	// ExpiryDate and CallBackURL are optional here, and a whitespace-only
	// value counts as UNSET for both: it is blanked so `omitempty` drops the
	// key, instead of travelling to the gateway as "   ". Same blanking rule
	// the optional payer fields already apply below (Python/TS refuse or
	// omit these).
	if strings.TrimSpace(r.ExpiryDate) != "" {
		if err := requirePrintable("ExpiryDate", r.ExpiryDate); err != nil {
			return err
		}
		if err := requireMaxLen("ExpiryDate", r.ExpiryDate, 10); err != nil {
			return err
		}
	} else {
		r.ExpiryDate = ""
	}
	if strings.TrimSpace(r.CallBackURL) != "" {
		if err := requireURL("CallBackURL", r.CallBackURL); err != nil {
			return err
		}
	} else {
		r.CallBackURL = ""
	}
	// Optional payer fields: same rule as BillRegisterRequest — a
	// whitespace-only value is ABSENT, so it is blanked and omitted from the
	// wire rather than sent as spaces.
	if strings.TrimSpace(r.PayerNumber) != "" {
		payerNumber, err := requireMSISDN("PayerNumber", r.PayerNumber)
		if err != nil {
			return err
		}
		r.PayerNumber = payerNumber
	} else {
		r.PayerNumber = ""
	}
	if strings.TrimSpace(r.PayerName) != "" {
		if err := requirePrintable("PayerName", r.PayerName); err != nil {
			return err
		}
		if err := requireMaxLen("PayerName", r.PayerName, 64); err != nil {
			return err
		}
	} else {
		r.PayerName = ""
	}
	return nil
}

// BillDeleteRequest drops a registered bill. Synchronous, no initiator, no
// credential.
type BillDeleteRequest struct {
	ShortCode     string `json:"ShortCode"`
	BillRefNumber string `json:"BillRefNumber"`
}

// Validate checks that both bill identifiers are present and well-shaped —
// safe to call before hand-marshalling. BillRefNumber is a logged identifier,
// so control runes are refused (log-line forgery) just as on register/update.
func (r *BillDeleteRequest) Validate() error {
	shortcode, err := requireShortcode("ShortCode", r.ShortCode)
	if err != nil {
		return err
	}
	r.ShortCode = shortcode
	if err := requireNonEmpty("BillRefNumber", r.BillRefNumber); err != nil {
		return err
	}
	// Python _bill_ref_number trims via _free_text and persists the trimmed
	// value (same 32-cap; Go keeps byte units).
	r.BillRefNumber = strings.TrimSpace(r.BillRefNumber)
	if err := requirePrintable("BillRefNumber", r.BillRefNumber); err != nil {
		return err
	}
	return requireMaxLen("BillRefNumber", r.BillRefNumber, 32)
}
