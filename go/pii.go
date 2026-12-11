// PII hygiene: the single set of scrubbers every rendered surface shares.
//
// A rendered surface is anything that leaves the process through a formatter
// (fmt verbs via GoString/Format), a structured-log helper (LogSafe), a parsed
// callback/result object (its safe render), or an error envelope. Routing all
// of them through these helpers means a new field added to a request or
// callback cannot silently reintroduce an MSISDN or receipt leak: the value
// scrub is independent of the field-name redaction sets.

package mpesa

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strconv"
	"unicode/utf8"
)

const (
	// redactedMarker is the single marker written into every redacted render.
	redactedMarker = "[REDACTED]"

	// maxScalarLen is the 4096-byte cap on scalar strings decoded from
	// gateway callbacks/results and synchronous ACKs. It matches Python's
	// coercion._MAX_STR_LEN (4096 characters) and TypeScript's callback
	// scalar caps. "bytes" is the unit used consistently in Go error text.
	maxScalarLen = 4096

	// piiSeparatorClass is the BODY of the character class of separators a
	// malformed, log-formatted or lossy-decoded gateway echo can insert
	// INSIDE an identifier: Unicode whitespace (including the C1 NEL, the
	// \x1c-\x1f information separators and the U+2000–U+200A / U+3000 space
	// runs), soft hyphen (U+00AD), zero-width characters (ZWSP/ZWNJ/ZWJ),
	// word joiner (U+2060) and BOM (U+FEFF), the Unicode replacement
	// character (U+FFFD — what a lossy UTF-8 decode emits for invalid
	// bytes) and hyphen variants (ASCII "-" plus U+2010/U+2011/U+2013
	// en dash/U+2014 em dash).
	//
	// Character-for-character the set inside Python's _SEPARATORS class
	// (python/mpesa/_redaction.py) and TypeScript's PII_SEPARATOR_CLASS
	// (typescript/src/errors.ts): Go's RE2 \s is ASCII-only, so the Unicode
	// whitespace Python's \s covers is enumerated here instead. A separator
	// is never PII itself — an MSISDN or receipt SPLIT by one is still one
	// identifier ("2547 05912645", "NLJ7-RT61SV") — but it is not part of
	// the identifier either: the compacted token must still satisfy the
	// full digit, letter and length rules below, so "254 379", a 14-digit
	// timestamp, a service name or an opaque lowercase key never masks.
	// (RE2 hex escapes are \x{...}; there is no \uXXXX form.)
	piiSeparatorClass = `\t\n\v\f\r \x1c-\x1f\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{ad}\x{fffd}\x{200b}\x{200c}\x{200d}\x{2060}\x{feff}\x{2010}\x{2011}\x{2013}\x{2014}-`
)

var (
	// msisdnPattern matches a Kenyan MSISDN in every spelling a gateway or a
	// caller may use: 2547XXXXXXXX (normalized wire form), 07XXXXXXXX and
	// +2547XXXXXXXX (caller shorthand), for both the 7 and 1 mobile prefixes.
	// It is deliberately value-based: PartyA/PartyB are MSISDNs in STK/B2C
	// but organization shortcodes in B2B/Tax/Status.
	// No word-boundary anchors: a number embedded in a longer caller string
	// ("ref254712345678", "x0712345678") is still PII and must be masked
	// there too. The preceding character is captured (and preserved) only to
	// avoid cutting a 10-digit slice out of a longer digit run such as a
	// 14-digit Timestamp; letters and symbols are valid boundaries.
	//
	// Separator tolerance (python/mpesa/_redaction.py and
	// typescript/src/errors.ts parity): ZERO OR MORE piiSeparatorClass
	// characters are allowed between any two digits — including inside the
	// prefixes themselves ("2 5 4 7...", "25\u200b47...") — so a token the
	// gateway split on its way through a log-formatting or broken-UTF-8 hop
	// ("2547 05912645", "2547\u200b05912645", "2547\ufffd05912645") is
	// masked, not left in cleartext. Separators are not digits: the
	// compacted token is still exactly TEN ASCII digits (0-form) or TWELVE
	// (254-form), so "254 379" and timestamps never mask. Every digit class
	// is ASCII ([0-9]): a full-width MSISDN stays unredacted by design, the
	// same rejection Python and TypeScript implement.
	msisdnPattern = regexp.MustCompile(
		`(^|[^0-9])((?:\+[` + piiSeparatorClass + `]*2[` + piiSeparatorClass + `]*5[` + piiSeparatorClass + `]*4[` + piiSeparatorClass + `]*[17](?:[` + piiSeparatorClass + `]*[0-9]){8})` +
			`|(?:0[` + piiSeparatorClass + `]*[17](?:[` + piiSeparatorClass + `]*[0-9]){8})` +
			`|(?:2[` + piiSeparatorClass + `]*5[` + piiSeparatorClass + `]*4[` + piiSeparatorClass + `]*[17](?:[` + piiSeparatorClass + `]*[0-9]){8}))`)

	// receiptPattern is a deliberately WIDE candidate, not the receipt rule:
	// an uppercase-alphanumeric run of 6-20 characters with zero or more
	// piiSeparatorClass characters between any two characters (NLJ7RT61SV,
	// NLJ7-RT61SV, NLJ7\u200bRT61SV). scrubReceipt compacts the candidate and
	// applies the real rules — 7-20 characters carrying at least two ASCII
	// letters AND one ASCII digit AND letter-dominant (python _mask_receipt
	// parity plus the letter-dominance guard isReceiptShaped documents) — so
	// plain uppercase words, short service names, quarter values ("2024Q3"),
	// all-digit runs (shortcodes, amounts, timestamps), amount+currency text
	// ("250000 KES") and dotted error codes (401.003.01) are returned
	// verbatim. The class is uppercase-only, so the lowercase/digit segments
	// of opaque keys ("AG_20191219_000043f") keep their existing safe-render
	// behaviour.
	receiptPattern = regexp.MustCompile(`[A-Z0-9](?:[` + piiSeparatorClass + `]*[A-Z0-9]){5,19}`)

	// separatorPattern strips the separator class from a receipt candidate
	// so its compacted length and letter/digit mix can be checked.
	separatorPattern = regexp.MustCompile("[" + piiSeparatorClass + "]")

	// correlationKeys are documented join keys intentionally visible in logs
	// so support can correlate a line to an order; only the MSISDN scrub is
	// applied to them. Receipt-shaped values in FREE-TEXT fields are still
	// redacted.
	correlationKeys = map[string]bool{
		"TransactionID":            true,
		"CheckoutRequestID":        true,
		"MerchantRequestID":        true,
		"OriginatorConversationID": true,
		"ConversationID":           true,
		"RequestID":                true,
	}
)

// scrubMSISDN redacts every Kenyan MSISDN in s, leaving all other text (in
// particular shortcodes, amounts and error codes) byte-for-byte intact.
// Both patterns require an ASCII digit, so a digit-free string returns
// immediately — this keeps the common error/callback text path cheap.
func scrubMSISDN(s string) string {
	if !hasDigit(s) {
		return s
	}
	return msisdnPattern.ReplaceAllString(s, "${1}"+redactedMarker)
}

// hasDigit reports whether s contains an ASCII digit.
func hasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

// scrubReceipt redacts receipt-like tokens in s. Error codes/status text are
// preserved: dotted numerics and short words either cannot match the wide
// candidate pattern at all, or do not compact to the receipt shape
// (isReceiptShaped).
func scrubReceipt(s string) string {
	return receiptPattern.ReplaceAllStringFunc(s, func(m string) string {
		if isReceiptShaped(m) {
			return redactedMarker
		}
		return m
	})
}

// isReceiptShaped reports whether a separator-joined candidate compacts to a
// real M-Pesa receipt token: 7-20 characters carrying at least two ASCII
// letters AND one ASCII digit, and LETTER-DOMINANT (more letters than
// digits). Mirrors python _mask_receipt, plus one guard Python does not (yet)
// apply: the letter dominance keeps an amount with a currency word glued on
// by a separator ("250000 KES" → 3 letters, 6 digits) out of the redactor.
// Python never sees that text — its limit diagnostics are not routed through
// scrub_text — while THIS engine's MpesaError does scrub hand-raised
// messages, and the limit ceilings are the diagnostic value of those
// messages. Letter-dominant is also what every historical rule in the three
// engines enforced (Go's 2-4 leading letters, TypeScript's 2-6 leading
// letters): a receipt is a letter-led token, never a bare digit run.
func isReceiptShaped(candidate string) bool {
	compact := separatorPattern.ReplaceAllString(candidate, "")
	if len(compact) < 7 || len(compact) > 20 {
		return false
	}
	letters, digits := 0, 0
	for i := 0; i < len(compact); i++ {
		switch c := compact[i]; {
		case c >= 'A' && c <= 'Z':
			letters++
		case c >= '0' && c <= '9':
			digits++
		default:
			// The candidate class is [A-Z0-9] + separators, so a compacted
			// anything-else cannot occur; fail closed anyway.
			return false
		}
	}
	return letters >= 2 && digits >= 1 && letters > digits
}

// scrubPII redacts both MSISDNs and receipt-like tokens. Use it for strings
// that have no field context (error-envelope text, safe callback renders).
// Control classes (Cc/Cf/Zl/Zp) are stripped FIRST — the same strip the
// error path already applies — so a token split by a BEL/ESC/ZWSP rejoins
// and masks whole instead of leaking around the separator grammar, and no
// render can carry log-injecting runes. The strip never truncates
// (limit = len(s)); digit-free strings without strip runes keep the
// allocation-free fast path.
func scrubPII(s string) string {
	if containsStripRune(s) {
		s = sanitizeWireString(s, len(s))
	}
	if !hasDigit(s) {
		return s
	}
	return scrubReceipt(scrubMSISDN(s))
}

// scrubPIIValue is scrubPII for an already-decoded value. Callback metadata
// decodes integral MSISDNs as int64/int, so a string-only scrub would miss
// the most common wire encoding. It recurses into decoded containers:
// map keys AND values are scrubbed, slice elements likewise, and a
// json.RawMessage (decodedValue's fallback for composite tokens) is decoded
// and scrubbed — or replaced by the marker when it will not decode
// (decode-or-redact). Depth is capped so a pathological nest degrades to
// the marker instead of unbounded recursion.
func scrubPIIValue(v any) any { return scrubPIIValueDepth(v, 0) }

const maxScrubDepth = 100

func scrubPIIValueDepth(v any, depth int) any {
	if depth > maxScrubDepth {
		return redactedMarker
	}
	switch x := v.(type) {
	case string:
		return scrubPII(x)
	case int64:
		s := strconv.FormatInt(x, 10)
		if scrubMSISDN(s) != s {
			return redactedMarker
		}
		return x
	case int:
		s := strconv.Itoa(x)
		if scrubMSISDN(s) != s {
			return redactedMarker
		}
		return x
	case float64:
		s := strconv.FormatFloat(x, 'f', -1, 64)
		if scrubMSISDN(s) != s {
			return redactedMarker
		}
		return x
	case json.Number:
		s := string(x)
		if scrubMSISDN(s) != s {
			return redactedMarker
		}
		return x
	case json.RawMessage:
		var decoded any
		if err := json.Unmarshal(x, &decoded); err != nil {
			return redactedMarker
		}
		return scrubPIIValueDepth(decoded, depth+1)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[scrubPII(k)] = scrubPIIValueDepth(val, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = scrubPIIValueDepth(val, depth+1)
		}
		return out
	default:
		return v
	}
}

// scrubRenderMap applies value-based redaction to a decoded render map after
// the field-name redaction pass. Correlation keys keep their receipt-shaped
// values (documented join keys); every other string value is scrubbed for
// both patterns. Numbers are checked for MSISDN shape and replaced when they
// match. Nested values are not expected in request wire shapes; parsed
// callback/result objects use their own whitelist renders instead.
func scrubRenderMap(m map[string]any) {
	for k, v := range m {
		switch x := v.(type) {
		case string:
			if correlationKeys[k] {
				m[k] = scrubMSISDN(x)
			} else {
				m[k] = scrubPII(x)
			}
		case float64:
			s := strconv.FormatFloat(x, 'f', -1, 64)
			if scrubMSISDN(s) != s {
				m[k] = redactedMarker
			}
		}
	}
}

// capScalar truncates s to maxScalarLen bytes on a UTF-8 rune boundary.
func capScalar(s string) string {
	if len(s) <= maxScalarLen {
		return s
	}
	cut := maxScalarLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// capWireStrings bounds every exported string field of a decoded gateway
// object to maxScalarLen bytes. It is called by the central decode path and
// by the callback/result parsers. json.RawMessage fields are left untouched:
// truncating raw JSON mid-token would corrupt the decode rather than merely
// shorten a diagnostic (a divergence called out in the report).
func capWireStrings(v any) {
	capWireStringsValue(reflect.ValueOf(v), 0)
}

func capWireStringsValue(rv reflect.Value, depth int) {
	if !rv.IsValid() || depth > 4 {
		return
	}
	switch rv.Kind() {
	case reflect.Pointer:
		if !rv.IsNil() {
			capWireStringsValue(rv.Elem(), depth+1)
		}
	case reflect.Struct:
		for i := 0; i < rv.NumField(); i++ {
			f := rv.Field(i)
			if !f.CanSet() {
				continue
			}
			switch f.Kind() {
			case reflect.String:
				if s := f.String(); len(s) > maxScalarLen {
					f.SetString(capScalar(s))
				}
			case reflect.Pointer, reflect.Struct:
				capWireStringsValue(f, depth+1)
			case reflect.Slice:
				// Slice of structs (metadata items, result parameters):
				// recurse into each settable element. Raw byte slices
				// (json.RawMessage) are intentionally skipped.
				if f.Type().Elem().Kind() != reflect.Uint8 {
					for j := 0; j < f.Len(); j++ {
						capWireStringsValue(f.Index(j), depth+1)
					}
				}
			}
		}
	}
}

// redactedWireMap renders v through its wire tags and returns the decoded
// map with both named-field redaction and value-based scrubbing applied. It
// is the common tail of redactCredentials and logSafeRedacted.
func redactedWireMap(v any, fields ...string) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	for _, k := range fields {
		if _, ok := m[k]; ok {
			m[k] = redactedMarker
		}
	}
	scrubRenderMap(m)
	return m
}
