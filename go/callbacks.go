// Callbacks: payloads Safaricom POSTs to CallBackURL (STK family).

package mpesa

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// maxCallbackBodyBytes caps the accepted callback body size at 1 MiB to
// prevent memory exhaustion from oversized or malicious POSTs.
const maxCallbackBodyBytes = 1 << 20

// STKCallback is the top-level envelope POSTed to CallBackURL.
//
// Safaricom callbacks carry NO HMAC signature, so ingestion endpoints must
// harden themselves. Ranked controls: settle ONLY via STKQuery with
// ResultCode==0 bound to YOUR CheckoutRequestID record (a body that parses
// is never proof of payment — forged callbacks parse fine); gate the
// endpoint with callbacktoken.go's bearer-capability URL tokens;
// CheckoutRequestID binding is a DEDUP/IDEMPOTENCY control, not origin
// authentication — a forged body carries whatever IDs its author likes.
// Validate amount/phone against the original request and wrap bodies in
// http.MaxBytesReader (recommend >=1 MiB cap) before unmarshalling.
type STKCallback struct {
	Body STKCallbackBody `json:"Body"`
}

// STKCallbackBody wraps the inner stkCallback object.
type STKCallbackBody struct {
	STKCallback STKCallbackResult `json:"stkCallback"`
}

// String/GoString/Format on the two envelope wrappers delegate to the
// whitelist render of the inner result, so formatting ANY level of a parsed
// callback — value or pointer, %v/%+v/%#v — is PII-safe. Without these, the
// outer structs would fall back to the default printer and expose the raw
// inner fields under %+v.
func (c STKCallback) String() string   { return c.Body.STKCallback.redactedCallback() }
func (c STKCallback) GoString() string { return c.Body.STKCallback.redactedCallback() }
func (c STKCallback) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, c.Body.STKCallback.redactedCallback())
}
func (b STKCallbackBody) String() string   { return b.STKCallback.redactedCallback() }
func (b STKCallbackBody) GoString() string { return b.STKCallback.redactedCallback() }
func (b STKCallbackBody) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, b.STKCallback.redactedCallback())
}

// STKCallbackResult is the transaction outcome. CallbackMetadata is absent on
// failures — parse defensively via MetadataMap.
type STKCallbackResult struct {
	MerchantRequestID string            `json:"MerchantRequestID"`
	CheckoutRequestID string            `json:"CheckoutRequestID"`
	ResultCode        FlexString        `json:"ResultCode"`
	ResultDesc        string            `json:"ResultDesc"`
	CallbackMetadata  *CallbackMetadata `json:"CallbackMetadata,omitempty"`

	// metaCache is built once by UnmarshalJSON (a pointer so value copies of
	// the result share it). It is nil for hand-built values, which fall back
	// to computing the view on demand in the accessors below.
	metaCache *stkMetadataCache
}

// stkMetadataCache is the flattened, first-wins view of a callback's metadata,
// built at parse time so repeated accessor calls do not re-decode every item.
type stkMetadataCache struct {
	values map[string]any
	dupes  int
}

// buildSTKMetadataCache flattens items with first-wins semantics and counts
// shadowed duplicates. It is the single source of truth for both accessors.
func buildSTKMetadataCache(items []MetadataItem) *stkMetadataCache {
	values := make(map[string]any)
	seen := make(map[string]bool)
	dupes := 0
	for _, item := range items {
		if seen[item.Name] {
			dupes++
			continue
		}
		seen[item.Name] = true
		values[item.Name] = item.decodedValue()
	}
	return &stkMetadataCache{values: values, dupes: dupes}
}

// stkCallbackScalars is the scalar-only decode shape for STKCallbackResult.
// CallbackMetadata is deliberately NOT a field: encoding/json matches struct
// tags case-insensitively, so a "callbackmetadata" key would otherwise
// populate the section (or fail on a malformed value) instead of being
// treated as absent, as Python/TS exact dict lookups do.
type stkCallbackScalars struct {
	MerchantRequestID string     `json:"MerchantRequestID"`
	CheckoutRequestID string     `json:"CheckoutRequestID"`
	ResultCode        FlexString `json:"ResultCode"`
	ResultDesc        string     `json:"ResultDesc"`
}

// UnmarshalJSON decodes the wire shape and eagerly builds the flattened
// metadata view. Decoded scalars are capped at maxScalarLen bytes (Python
// coerce_str parity) before the cache is built, so no oversized gateway
// string reaches a render. The section is decoded from an exact-case key
// probe only (see stkCallbackScalars).
func (r *STKCallbackResult) UnmarshalJSON(b []byte) error {
	var s stkCallbackScalars
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	out := STKCallbackResult{
		MerchantRequestID: s.MerchantRequestID,
		CheckoutRequestID: s.CheckoutRequestID,
		ResultCode:        s.ResultCode,
		ResultDesc:        s.ResultDesc,
	}
	// Exact-case section probe: only the exact "CallbackMetadata" key is
	// decoded (Python/TS exact dict lookups treat a case-variant section key
	// as absent → empty metadata). An exact-case malformed value (non-object)
	// still fails loudly via CallbackMetadata.UnmarshalJSON.
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) == nil {
		if metaRaw, ok := raw["CallbackMetadata"]; ok && string(metaRaw) != "null" {
			var meta CallbackMetadata
			if err := json.Unmarshal(metaRaw, &meta); err != nil {
				return err
			}
			out.CallbackMetadata = &meta
		}
	}
	capWireStrings(&out)
	*r = out
	r.normalizeCallbackIDs()
	r.metaCache = buildSTKMetadataCache(r.metadataItems())
	return nil
}

// redactedCallback is the whitelist render for a parsed callback. Only the
// coarse outcome fields are shown: CallbackMetadata values (the customer
// MSISDN and the M-Pesa receipt) are deliberately excluded, so no fmt verb on
// a parsed callback can leak PII even if the gateway echoed hostile values.
func (r STKCallbackResult) redactedCallback() string {
	return fmt.Sprintf("STKCallbackResult{ResultCode:%q ResultDesc:%q MerchantRequestID:%q CheckoutRequestID:%q DuplicateKeys:%d HasMetadata:%t}",
		scrubPII(r.ResultCode.String()), scrubPII(r.ResultDesc),
		scrubPII(r.MerchantRequestID), scrubPII(r.CheckoutRequestID),
		r.DuplicateKeys(), r.CallbackMetadata != nil)
}

// String/GoString/Format route EVERY fmt verb (%v, %+v, %#v, %s) through the
// whitelist render. A bare struct without Format would print raw metadata
// values under %+v, which is exactly the leak this closes.
func (r STKCallbackResult) String() string   { return r.redactedCallback() }
func (r STKCallbackResult) GoString() string { return r.redactedCallback() }
func (r STKCallbackResult) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.redactedCallback())
}

// LogSafe returns a whitelist map safe for structured logging. It contains
// no metadata values — use SafeMetadataMap when advisory values are needed.
func (r STKCallbackResult) LogSafe() map[string]any {
	return map[string]any{
		"ResultCode":        scrubPII(r.ResultCode.String()),
		"ResultDesc":        scrubPII(r.ResultDesc),
		"MerchantRequestID": scrubPII(r.MerchantRequestID),
		"CheckoutRequestID": scrubPII(r.CheckoutRequestID),
		"DuplicateKeys":     r.DuplicateKeys(),
		"HasMetadata":       r.CallbackMetadata != nil,
	}
}

// SafeMetadataMap is the log-safe form of MetadataMap: the same flattened,
// first-wins values with every MSISDN and receipt-like token replaced by
// [REDACTED] — in KEYS as well as values, recursively through decoded
// containers (see scrubPIIValue). MetadataMap itself stays raw for callers
// that display wire values to an authorised operator; this is the form for
// logs and errors.
func (r STKCallbackResult) SafeMetadataMap() map[string]any {
	md := r.MetadataMap()
	out := make(map[string]any, len(md))
	for k, v := range md {
		out[scrubPII(k)] = scrubPIIValue(v)
	}
	return out
}

func (r STKCallbackResult) metadataItems() []MetadataItem {
	if r.CallbackMetadata == nil {
		return nil
	}
	return r.CallbackMetadata.Item
}

// MetadataMap flattens callback metadata items, tolerating absent metadata;
// integral values decode as int64, decimals as float64. On duplicate names
// the FIRST item wins — check DuplicateKeys to detect lossy collisions.
//
// The flattened view is built once at parse time; each call returns a fresh
// map (a shallow copy of the cached view), so callers may freely mutate the
// result without affecting later calls.
func (r STKCallbackResult) MetadataMap() map[string]any {
	cache := r.metaCache
	if cache == nil {
		cache = buildSTKMetadataCache(r.metadataItems())
	}
	out := make(map[string]any, len(cache.values))
	for k, v := range cache.values {
		out[k] = v
	}
	return out
}

// DuplicateKeys reports how many metadata items were shadowed by an earlier
// same-named item (Safaricom duplicates have been observed on retries).
func (r STKCallbackResult) DuplicateKeys() int {
	if r.metaCache != nil {
		return r.metaCache.dupes
	}
	return buildSTKMetadataCache(r.metadataItems()).dupes
}

// maxCallbackAmount is the largest whole-KES amount the strict accessor will
// accept from a callback. It bounds every accepted representation so a single
// forged token cannot claim an unbounded payment.
const maxCallbackAmount int64 = 1_000_000_000_000

// callbackAmountStringRE is ^[0-9]{1,12}(\.0{1,2})?$: canonical unsigned decimal
// text, no sign, no whitespace, no exponent, at most 12 integer digits. An
// all-zero fraction ("100.00") is the same whole KES as "100"; a non-zero
// fraction is never valid M-Pesa money.
var callbackAmountStringRE = regexp.MustCompile(`^[0-9]{1,12}(\.0{1,2})?$`)

// Amount returns the callback's Amount as a positive whole-KES int64, and
// reports whether that value is safe to use for verification. MetadataMap is
// deliberately left mixed-type for wire parity; this accessor is the strict
// view callers should use instead.
//
// Accepted: int64 > 0, integral float64 that is exactly representable (via
// floatToInt64), and digit strings of 1-12 digits with an optional 1-2 digit
// all-zero fraction ("100.00" is 100 KES, "1.0" is 1 KES). Rejected: bool, nil,
// json.RawMessage, non-positive/fractional/oversized values, and ANY callback
// with DuplicateKeys() > 0 — first-wins metadata is ambiguous, so the amount
// must not be trusted even when the surviving item looks valid.
//
// Note: integral exponent-form tokens (e.g. `1e3` → 1000.0) decode as float64
// in MetadataMap and are therefore accepted by the float64 branch — they are
// still positive and bounded, so they never power settlement unless the caller
// compares them to the stored order amount via AmountMatches.
func (r STKCallbackResult) Amount() (int64, bool) {
	if r.DuplicateKeys() > 0 {
		return 0, false
	}
	switch v := r.MetadataMap()["Amount"].(type) {
	case int64:
		if v > 0 && v <= maxCallbackAmount {
			return v, true
		}
	case float64:
		// Truncation guard first: floatToInt64 checks RANGE and finiteness,
		// but int64(f) would silently discard a fractional part.
		if v <= 0 || v > float64(maxCallbackAmount) || v != math.Trunc(v) {
			return 0, false
		}
		if n, err := floatToInt64(v); err == nil && n > 0 && n <= maxCallbackAmount {
			return n, true
		}
	case string:
		if !callbackAmountStringRE.MatchString(v) {
			return 0, false
		}
		if i := strings.IndexByte(v, '.'); i >= 0 {
			v = v[:i]
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 && n <= maxCallbackAmount {
			return n, true
		}
	}
	return 0, false
}

// AmountMatches reports whether the callback carries exactly the expected
// whole-KES amount in an unambiguous, valid shape. It is safe to gate
// settlement on this method: every rejection path returns false, including a
// missing Amount, a hostile type, duplicates, and any mismatch.
func (r STKCallbackResult) AmountMatches(expected int64) bool {
	v, ok := r.Amount()
	return ok && v == expected
}

// MpesaReceiptNumber returns the trimmed M-Pesa receipt, or "" when the
// callback carries none. It is the Go parity spelling of Python's
// `mpesa_receipt()` / TypeScript's `mpesaReceiptNumber()`, and it is what a
// dedup key must be built from: a gateway (or an intermediary) that pads the
// receipt with whitespace would otherwise produce a SECOND key for the same
// payment, which is exactly the double-settlement asymmetry the append-only
// dedup key has to collapse. Amount is deliberately NOT normalised here — a
// whitespace-padded Amount is refused by the strict accessor, not trimmed.
func (r STKCallbackResult) MpesaReceiptNumber() string {
	v, _ := r.MetadataMap()["MpesaReceiptNumber"].(string)
	return strings.TrimSpace(v)
}

// normalizeCallbackIDs trims the identity fields callers dedup and replay on.
// Safaricom's JSON is not guaranteed to be whitespace-clean: the same callback
// re-delivered (or one passed through a logging proxy) can arrive as
// " RCPT1 "/" ws-CO_1 "/ 1032 instead of "RCPT1"/"ws_CO_1"/"1032". Those spell
// all denote ONE transaction, but Go decoded them verbatim, so the
// CheckoutRequestID a caller bound its order to, the ResultCode it classified
// on and the receipt it built a dedup key from each had two spellings. Python's
// `coerce_str` and TypeScript's `coerceWireString` already trim every metadata
// and ID scalar; this method brings the callback's own ID fields to parity.
//
// It is called from BOTH decode paths (UnmarshalJSON and the bare-shape
// assembly in ParseSTKCallback) so a hand-assembled result cannot drift.
// Metadata VALUES are untouched: the strict Amount accessor keeps rejecting
// whitespace-padded money rather than silently trimming it.
func (r *STKCallbackResult) normalizeCallbackIDs() {
	r.MerchantRequestID = strings.TrimSpace(r.MerchantRequestID)
	r.CheckoutRequestID = strings.TrimSpace(r.CheckoutRequestID)
	r.ResultCode = FlexString(strings.TrimSpace(r.ResultCode.String()))
	// Python coerce_str / TypeScript coerceWireString trim ResultDesc too;
	// bring the callback scalar to parity (sync ACK descriptions stay verbatim).
	r.ResultDesc = strings.TrimSpace(r.ResultDesc)
}

// stkScalarKeys are the four wire scalars every real Daraja callback
// carries (Python StkCallbackResult.from_json parity).
var stkScalarKeys = []string{"MerchantRequestID", "CheckoutRequestID", "ResultCode", "ResultDesc"}

// missingExactKeys names every key in keys absent from obj (exact case).
func missingExactKeys(obj map[string]json.RawMessage, keys []string) []string {
	var missing []string
	for _, k := range keys {
		if _, ok := obj[k]; !ok {
			missing = append(missing, k)
		}
	}
	return missing
}

// caseVariantScalars names every scalar that ALSO appears under a
// case-variant key. encoding/json matches struct fields case-insensitively,
// so without this probe a "resultcode" spelling decodes silently into
// ResultCode — a shape Python (exact dict keys) refuses.
func caseVariantScalars(obj map[string]json.RawMessage, keys []string) []string {
	var variants []string
	for _, k := range keys {
		for present := range obj {
			if present != k && strings.EqualFold(present, k) {
				variants = append(variants, k)
				break
			}
		}
	}
	return variants
}

// probeSTKCallbackInner resolves the inner outcome object's exact-case keys
// BEFORE the typed decode, mirroring the async wrapper probe: Go's
// case-insensitive field matching cannot be trusted to enforce the wire
// shape. ok=false means "not probed" (unparseable or non-object shapes) and
// the legacy decode below owns the error. envelope=true with inner=nil
// means a Body object without stkCallback. variant names the wrapper key
// ("Body" or "stkCallback") that appeared under a case-variant spelling —
// Go's union decode would let the LAST such key win, so a variant beside
// (or instead of) the exact key must reject outright.
func probeSTKCallbackInner(body []byte) (inner map[string]json.RawMessage, envelope bool, variant string, ok bool) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, false, "", false
	}
	if len(caseVariantScalars(top, []string{"Body"})) > 0 {
		return nil, false, "Body", true
	}
	if rawBody, hasBody := top["Body"]; hasBody {
		var bodyObj map[string]json.RawMessage
		if err := json.Unmarshal(rawBody, &bodyObj); err != nil {
			return nil, false, "", false
		}
		if len(caseVariantScalars(bodyObj, []string{"stkCallback"})) > 0 {
			return nil, true, "stkCallback", true
		}
		rawInner, hasInner := bodyObj["stkCallback"]
		if !hasInner {
			return nil, true, "", true
		}
		var innerObj map[string]json.RawMessage
		if err := json.Unmarshal(rawInner, &innerObj); err != nil {
			return nil, false, "", false
		}
		return innerObj, true, "", true
	}
	if len(top) == 0 {
		return nil, false, "", false // {} / null: legacy path owns the message
	}
	return top, false, "", true
}

// ParseSTKCallback decodes a raw callback POST body into its outcome,
// accepting EITHER Safaricom's full envelope {"Body":{"stkCallback":{…}}}
// OR a bare stkCallback result object (fixtures, replayed captures).
// Shape problems are loud errors; absent CallbackMetadata stays tolerated —
// read values defensively via MetadataMap. Bodies carry NO signature: cap
// them upstream (http.MaxBytesReader ≥ 1 MiB). Binding on CheckoutRequestID
// against your own request record dedups/idempotency-guards processing —
// it is NOT origin authentication; settle via STKQuery before any
// irreversible action.
//
// Decode runs in two stages on EVERY valid callback: (1) the exact-case
// probe above resolves the inner object's keys (top-level / Body /
// stkCallback maps) and enforces the wrapper and four-scalar rules Go's
// case-insensitive struct matching cannot; (2) one union decode handles
// either shape. The probe's extra passes are bounded by the same 1 MiB
// body cap, and callbacks are a low-frequency ingestion path, so the
// cost is accepted for exact-case correctness. On the rare decode-error
// path the old envelope probe is replayed so both prior outcomes are
// preserved: a valid envelope still wins, and error text keeps its
// original stage attribution.

func ParseSTKCallback(body []byte) (*STKCallbackResult, error) {
	if len(body) > maxCallbackBodyBytes {
		return nil, fmt.Errorf("mpesa: callback body too large (%d bytes, max %d)", len(body), maxCallbackBodyBytes)
	}
	// C1: require all four scalars under exact-case keys (probe before
	// decode). An empty inner envelope, a missing scalar, or a case-variant
	// key rejects fail-closed, matching Python/TypeScript.
	inner, envelope, variant, probed := probeSTKCallbackInner(body)
	if probed {
		if variant != "" {
			return nil, fmt.Errorf("mpesa: unexpected stk callback shape: "+
				"case-variant key for %s", variant)
		}
		if envelope && inner == nil {
			return nil, fmt.Errorf("mpesa: unexpected stk callback shape: " +
				"missing Body.stkCallback")
		}
		if variants := caseVariantScalars(inner, stkScalarKeys); len(variants) > 0 {
			return nil, fmt.Errorf("mpesa: unexpected stk callback shape: "+
				"case-variant key for %s", strings.Join(variants, ", "))
		}
		if missing := missingExactKeys(inner, stkScalarKeys); len(missing) > 0 {
			return nil, fmt.Errorf("mpesa: unexpected stk callback shape: "+
				"missing %s", strings.Join(missing, ", "))
		}
	}
	var union struct {
		Body *struct {
			StkCallback *STKCallbackResult `json:"stkCallback"`
		} `json:"Body"`
		// Bare-shape outcome fields (the same keys as STKCallbackResult).
		// CallbackMetadata is deliberately NOT a struct field here: bare
		// sections are decoded from the exact-case probe map below, because
		// encoding/json would match a case-variant key case-insensitively.
		MerchantRequestID string     `json:"MerchantRequestID"`
		CheckoutRequestID string     `json:"CheckoutRequestID"`
		ResultCode        FlexString `json:"ResultCode"`
		ResultDesc        string     `json:"ResultDesc"`
	}
	if err := json.Unmarshal(body, &union); err != nil {
		// Replay the original envelope-first probe on the error path only.
		// It can still find a valid envelope that a stray bare-side field
		// made the union reject (the old code ignored such extra keys), and
		// it tells a stage-1 "parse ... body" failure from a stage-2
		// "unexpected ... shape" failure exactly as before.
		res, probeOK := replayEnvelopeProbe(body)
		if probeOK && res != nil {
			return res, nil
		}
		if !probeOK {
			return nil, fmt.Errorf("mpesa: parse stk callback body: %w", err)
		}
		return nil, fmt.Errorf("mpesa: unexpected stk callback shape: "+
			"want {\"Body\":{\"stkCallback\":{…}}} or a bare result object: %w", err)
	}
	if union.Body != nil && union.Body.StkCallback != nil {
		return union.Body.StkCallback, nil
	}
	if union.ResultCode.String() == "" && union.MerchantRequestID == "" &&
		union.CheckoutRequestID == "" {
		return nil, fmt.Errorf("mpesa: unexpected stk callback shape: " +
			"missing Body.stkCallback")
	}
	// A bare body was decoded straight into the union fields; assemble the
	// result and build its metadata view so accessors stay cached, exactly as
	// they are on the envelope path (where UnmarshalJSON built it).
	res := &STKCallbackResult{
		MerchantRequestID: union.MerchantRequestID,
		CheckoutRequestID: union.CheckoutRequestID,
		ResultCode:        union.ResultCode,
		ResultDesc:        union.ResultDesc,
	}
	// Decode a bare CallbackMetadata section from the exact-case probe map
	// (a case-variant section key yields empty metadata, Python/TS parity).
	if probed {
		if metaRaw, ok := inner["CallbackMetadata"]; ok && string(metaRaw) != "null" {
			var meta CallbackMetadata
			if err := json.Unmarshal(metaRaw, &meta); err != nil {
				return nil, fmt.Errorf("mpesa: unexpected stk callback shape: "+
					"want {\"Body\":{\"stkCallback\":{\u2026}}} or a bare result object: %w", err)
			}
			res.CallbackMetadata = &meta
		}
	}
	// The bare-shape path does not go through STKCallbackResult.UnmarshalJSON,
	// so cap its scalars here to keep the two paths identical, and normalise
	// the identity fields for the same reason the envelope path does.
	capWireStrings(res)
	res.normalizeCallbackIDs()
	res.metaCache = buildSTKMetadataCache(res.metadataItems())
	return res, nil
}

// replayEnvelopeProbe re-runs the original first-stage decode (envelope only)
// on the error path. It returns (result, true) when that probe found a valid
// envelope, (nil, true) when it succeeded with no stkCallback (the old code
// then fell through to the bare decode), and (nil, false) when the probe
// itself failed — which decides the original error message's stage.
func replayEnvelopeProbe(body []byte) (*STKCallbackResult, bool) {
	var envelope struct {
		Body *struct {
			StkCallback *STKCallbackResult `json:"stkCallback"`
		} `json:"Body"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, false
	}
	if envelope.Body != nil && envelope.Body.StkCallback != nil {
		return envelope.Body.StkCallback, true
	}
	return nil, true
}

// CallbackMetadata holds the Item list Safaricom sends on success.
type CallbackMetadata struct {
	Item []MetadataItem `json:"Item,omitempty"`
}

// UnmarshalJSON decodes CallbackMetadata with EXACT-CASE keys only. A
// case-variant "item" key is ignored (empty list) matching Python/TS exact
// dict lookups; an exact-case non-object value is a loud shape error.
func (m *CallbackMetadata) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	itemRaw, ok := raw["Item"]
	if !ok || string(itemRaw) == "null" {
		m.Item = nil
		return nil
	}
	var items []MetadataItem
	if err := json.Unmarshal(itemRaw, &items); err != nil {
		return err
	}
	m.Item = items
	return nil
}

// MetadataItem is one named metadata value; Value stays raw because Safaricom
// mixes numeric and string encodings.
type MetadataItem struct {
	Name  string          `json:"Name"`
	Value json.RawMessage `json:"Value,omitempty"`
}

// UnmarshalJSON decodes an item with EXACT-CASE "Name"/"Value" keys only, so
// a case-variant key cannot populate metadata (Python/TS exact lookups treat
// it as absent: Name "" and Value nil).
func (m *MetadataItem) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	m.Name = ""
	m.Value = nil
	if nameRaw, ok := raw["Name"]; ok {
		if err := json.Unmarshal(nameRaw, &m.Name); err != nil {
			return err
		}
	}
	if valRaw, ok := raw["Value"]; ok {
		m.Value = append(json.RawMessage(nil), valRaw...)
	}
	return nil
}

// GoString/Format render a metadata item with its NAME and a scrubbed value,
// never the raw MSISDN or receipt. decodedValue is what MetadataMap exposes;
// this render is for the fmt path, which otherwise prints Value verbatim.
func (m MetadataItem) GoString() string {
	return fmt.Sprintf("MetadataItem{Name:%q Value:%q}", scrubPII(m.Name), scrubPII(string(m.Value)))
}

// String matches GoString for %v/%s.
func (m MetadataItem) String() string { return m.GoString() }

// Format routes every fmt verb through the scrubbed render.
func (m MetadataItem) Format(f fmt.State, verb rune) { _, _ = fmt.Fprint(f, m.GoString()) }

// decodedValue coerces raw JSON leniently: empty/null → nil (explicit absence,
// never a fake zero); integers without ./e/E → int64 (preserves
// TransactionDate/PhoneNumber magnitudes); then float64, string, bool, and
// finally raw bytes for anything unrecognized.
func (m MetadataItem) decodedValue() any {
	raw := strings.TrimSpace(string(m.Value))
	if raw == "" || raw == "null" {
		return nil
	}
	// An integral wire token must be parsed as an INTEGER, never routed
	// through float64: 9007199254740993 rounds to 9007199254740992 there,
	// which silently corrupts an attacker-controllable Amount/phone value.
	if !strings.ContainsAny(raw, ".eE") {
		if v, ierr := strconv.ParseInt(raw, 10, 64); ierr == nil {
			return v
		}
	}
	var f float64
	if err := json.Unmarshal(m.Value, &f); err == nil {
		if !strings.ContainsAny(raw, ".eE") {
			// Range gate BEFORE int64(f): the previous `f <= math.MaxInt64`
			// admitted exactly 2^63, which converts to a negative int64 on
			// amd64 (silent sign flip). See floatToInt64.
			if v, cerr := floatToInt64(f); cerr == nil {
				return v
			}
		}
		return f
	}
	var s string
	if err := json.Unmarshal(m.Value, &s); err == nil {
		// Python coerce_str caps string metadata at 4096; do the same here.
		return capScalar(s)
	}
	var b bool
	if err := json.Unmarshal(m.Value, &b); err == nil {
		return b
	}
	return m.Value
}
