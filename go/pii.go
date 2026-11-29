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
	"strings"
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
	msisdnPattern = regexp.MustCompile(`(^|[^0-9])(0[17]\d{8}|254[17]\d{8}|\+254[17]\d{8})`)

	// receiptPattern matches Safaricom receipt-like tokens: 2-4 leading
	// uppercase letters followed by 5-10 alphanumerics with at least one
	// digit (e.g. NLJ7RT61SV, QLD7F1A2B4). The digit requirement keeps plain
	// uppercase words out of the redactor; the bounded length keeps short
	// error codes (401.003.01) and 3-letter service names intact.
	receiptPattern = regexp.MustCompile(`[A-Z]{2,4}[0-9A-Z]{5,10}`)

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
// preserved: they are dotted numerics or short words that cannot match the
// pattern.
func scrubReceipt(s string) string {
	return receiptPattern.ReplaceAllStringFunc(s, func(m string) string {
		if hasDigit(m) {
			return redactedMarker
		}
		return m
	})
}

// scrubPII redacts both MSISDNs and receipt-like tokens. Use it for strings
// that have no field context (error-envelope text, safe callback renders).
func scrubPII(s string) string {
	if !hasDigit(s) {
		return s
	}
	return scrubReceipt(scrubMSISDN(s))
}

// scrubPIIValue is scrubPII for an already-decoded value. Callback metadata
// decodes integral MSISDNs as int64/int, so a string-only scrub would miss
// the most common wire encoding.
func scrubPIIValue(v any) any {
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

// safeJoined joins parts with a single space after scrubbing each one. Used
// by the whitelist renders on parsed callback/result objects.
func safeJoined(parts ...string) string {
	for i := range parts {
		parts[i] = scrubPII(parts[i])
	}
	return strings.Join(parts, " ")
}
