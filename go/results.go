// Results: async Result envelopes posted to ResultURL and their parsers.

package mpesa

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// AsyncResult is the shared envelope POSTed to ResultURL by async APIs.
//
// Size scoping for the 1 MiB-before-parse guarantee: the SDK caps every body
// IT reads before parsing — OAuth/business responses in client.go
// (maxResponseLen), STK callbacks in ParseSTKCallback (maxCallbackBodyBytes),
// and async Result envelopes in ParseAsyncResultBody
// (maxAsyncResultBodyBytes). Route raw ResultURL bodies through that entry
// point; callers who still unmarshal themselves must cap the body with, e.g.,
// http.MaxBytesReader before decoding, exactly as callbacks recommend.
//
// An async Result is UNSIGNED: never settle on a bare ResultCode "0". Bind
// OriginatorConversationID to a request YOU stored, require a decision-grade
// amount match via AsyncResultBody.AmountMatches, and confirm the authoritative
// transaction status with a query before any irreversible action.
type AsyncResult struct {
	Result AsyncResultBody `json:"Result"`
}

// AsyncResultBody carries header fields plus the Key/Value parameter list.
type AsyncResultBody struct {
	ResultType               FlexString        `json:"ResultType"`
	ResultCode               FlexString        `json:"ResultCode"`
	ResultDesc               string            `json:"ResultDesc"`
	OriginatorConversationID string            `json:"OriginatorConversationID"`
	ConversationID           string            `json:"ConversationID"`
	TransactionID            string            `json:"TransactionID"`
	ResultParameters         *ResultParameters `json:"ResultParameters,omitempty"`
	ReferenceData            *ReferenceData    `json:"ReferenceData,omitempty"`

	// paramsCache is built once by UnmarshalJSON (a plain map — value copies
	// share the same underlying map). It is nil for hand-built values, which
	// fall back to computing the view on demand in the accessors below.
	paramsCache map[string]string
	// paramDupes is the parse-time duplicate count from the same pass. It is
	// meaningful only when paramsCache is non-nil (i.e. decoded from wire).
	paramDupes int
}

// asyncResultScalars is the scalar-only decode shape for AsyncResultBody.
// ResultParameters/ReferenceData are deliberately NOT fields: encoding/json
// matches struct tags case-insensitively, so a "resultparameters" key would
// otherwise populate (or fail on) the section instead of being treated as
// absent, as Python/TS exact dict lookups do.
type asyncResultScalars struct {
	ResultType               FlexString `json:"ResultType"`
	ResultCode               FlexString `json:"ResultCode"`
	ResultDesc               string     `json:"ResultDesc"`
	OriginatorConversationID string     `json:"OriginatorConversationID"`
	ConversationID           string     `json:"ConversationID"`
	TransactionID            string     `json:"TransactionID"`
}

// UnmarshalJSON decodes the wire shape and eagerly builds the flattened
// parameter view. Sections are decoded from an exact-case key probe only
// (see asyncResultScalars) and the identity/result scalars are trimmed
// (Python/TS coerce_str parity).
func (r *AsyncResultBody) UnmarshalJSON(b []byte) error {
	var s asyncResultScalars
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	out := AsyncResultBody{
		ResultType: s.ResultType,
		ResultCode: s.ResultCode,
		ResultDesc: s.ResultDesc,

		OriginatorConversationID: s.OriginatorConversationID,
		ConversationID:           s.ConversationID,
		TransactionID:            s.TransactionID,
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) == nil {
		if paramsRaw, ok := raw["ResultParameters"]; ok && string(paramsRaw) != "null" {
			var params ResultParameters
			if err := json.Unmarshal(paramsRaw, &params); err != nil {
				return err
			}
			out.ResultParameters = &params
		}
		if refRaw, ok := raw["ReferenceData"]; ok && string(refRaw) != "null" {
			var ref ReferenceData
			if err := json.Unmarshal(refRaw, &ref); err != nil {
				return err
			}
			out.ReferenceData = &ref
		}
	}
	// Scalar trim parity: Python coerce_str / TS coerceWireString trim these
	// identity/result scalars at parse time (before the length cap, matching
	// coerce_str's strip-then-cap order). Metadata/parameter VALUES are not
	// trimmed here, so a padded TransactionAmount stays refused by the strict
	// amount gate.
	out.ResultCode = FlexString(strings.TrimSpace(out.ResultCode.String()))
	out.ResultDesc = strings.TrimSpace(out.ResultDesc)
	out.OriginatorConversationID = strings.TrimSpace(out.OriginatorConversationID)
	out.ConversationID = strings.TrimSpace(out.ConversationID)
	out.TransactionID = strings.TrimSpace(out.TransactionID)
	capWireStrings(&out)
	*r = out
	r.paramsCache = buildParamsCache(r.ResultParameters)
	r.paramDupes = countParamDuplicates(r.ResultParameters)
	return nil
}

// redactedResult is the whitelist render for an async Result envelope. The
// TransactionID (a receipt) and both parameter lists (which carry the
// customer MSISDN and receipt) are deliberately excluded: no fmt verb on a
// parsed Result can leak them. Only coarse, non-PII outcome fields appear.
func (r AsyncResultBody) redactedResult() string {
	return fmt.Sprintf("AsyncResultBody{ResultType:%q ResultCode:%q ResultDesc:%q OriginatorConversationID:%q ConversationID:%q DuplicateKeys:%d HasParameters:%t}",
		scrubPII(r.ResultType.String()), scrubPII(r.ResultCode.String()), scrubPII(r.ResultDesc),
		scrubPII(r.OriginatorConversationID), scrubPII(r.ConversationID),
		r.DuplicateKeys(), r.ResultParameters != nil)
}

// String/GoString/Format route EVERY fmt verb through the whitelist render.
func (r AsyncResultBody) String() string   { return r.redactedResult() }
func (r AsyncResultBody) GoString() string { return r.redactedResult() }
func (r AsyncResultBody) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.redactedResult())
}

// LogSafe returns a whitelist map safe for structured logging (no receipt,
// no parameters). SafeParameters is the log-safe form of the parameter view.
func (r AsyncResultBody) LogSafe() map[string]any {
	return map[string]any{
		"ResultType":               scrubPII(r.ResultType.String()),
		"ResultCode":               scrubPII(r.ResultCode.String()),
		"ResultDesc":               scrubPII(r.ResultDesc),
		"OriginatorConversationID": scrubPII(r.OriginatorConversationID),
		"ConversationID":           scrubPII(r.ConversationID),
		"DuplicateKeys":            r.DuplicateKeys(),
		"HasParameters":            r.ResultParameters != nil,
	}
}

// SafeParameters is Parameters() with every MSISDN and receipt-like token
// replaced by [REDACTED]. Use it for logs/errors; Parameters() stays raw for
// authorised settlement code.
func (r AsyncResultBody) SafeParameters() map[string]string {
	out := make(map[string]string)
	for k, v := range r.Parameters() {
		if s, ok := scrubPIIValue(v).(string); ok {
			// Keys scrubbed too: a parameter KEY is gateway text and
			// can carry an MSISDN just like a value can.
			out[scrubPII(k)] = s
		}
	}
	return out
}

// The outer envelope delegates to the body's whitelist render so %v/%+v/%#v
// on AsyncResult (value or pointer) is PII-safe at every level.
func (a AsyncResult) String() string   { return a.Result.redactedResult() }
func (a AsyncResult) GoString() string { return a.Result.redactedResult() }
func (a AsyncResult) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, a.Result.redactedResult())
}

// buildParamsCache flattens ResultParameter entries with first-wins semantics.
func buildParamsCache(params *ResultParameters) map[string]string {
	out := make(map[string]string)
	if params == nil {
		return out
	}
	for _, p := range params.ResultParameter {
		if _, exists := out[p.Key]; exists {
			continue
		}
		fs := FlexString("")
		if err := json.Unmarshal(p.Value, &fs); err != nil {
			out[p.Key] = string(p.Value)
			continue
		}
		out[p.Key] = capScalar(fs.String())
	}
	return out
}

// countParamDuplicates counts ResultParameter entries shadowed by an earlier
// same-Key entry. Any duplicate makes the envelope ambiguous — including a
// duplicate on a key OTHER than TransactionAmount — so the settlement gate
// refuses the whole result (Python verify_amount / TS amountMatches parity).
func countParamDuplicates(params *ResultParameters) int {
	if params == nil {
		return 0
	}
	seen := make(map[string]struct{}, len(params.ResultParameter))
	dupes := 0
	for _, p := range params.ResultParameter {
		if _, exists := seen[p.Key]; exists {
			dupes++
			continue
		}
		seen[p.Key] = struct{}{}
	}
	return dupes
}

// DuplicateKeys reports how many ResultParameter entries were shadowed by an
// earlier same-Key entry (gateway retries have been observed). The count is
// built once at parse time; hand-built values compute it on demand.
func (r AsyncResultBody) DuplicateKeys() int {
	if r.paramsCache != nil {
		return r.paramDupes
	}
	return countParamDuplicates(r.ResultParameters)
}

// Amount returns the async result's TransactionAmount as a positive whole-KES
// int64, and reports whether that value is safe to use for verification.
//
// The strict coercion is NOT reimplemented here: the raw ResultParameter value
// is fed through the callback engine's MetadataItem → STKCallbackResult.Amount
// path, so numbers, canonical digit strings with optional all-zero fractions,
// integral floats and bounded exponent forms behave exactly as they do for a
// callback. Bools, null, objects, non-positive/fractional/oversized values and
// ANY duplicated parameter key are refused. Parameters() itself stays the
// lenient, first-wins, display-grade string view it has always been.
func (r AsyncResultBody) Amount() (int64, bool) {
	if r.DuplicateKeys() > 0 || r.ResultParameters == nil {
		return 0, false
	}
	items := make([]MetadataItem, 0, 1)
	for _, p := range r.ResultParameters.ResultParameter {
		if p.Key != "TransactionAmount" {
			continue
		}
		// The callback accessor reads "Amount"; the async wire key is
		// "TransactionAmount". Nothing else is renamed, so an unrelated
		// "Amount" parameter can never collide with it here.
		items = append(items, MetadataItem{Name: "Amount", Value: p.Value})
	}
	if len(items) == 0 {
		return 0, false
	}
	proxy := STKCallbackResult{CallbackMetadata: &CallbackMetadata{Item: items}}
	proxy.metaCache = buildSTKMetadataCache(items)
	return proxy.Amount()
}

// AmountMatches reports whether the async result carries exactly the expected
// whole-KES TransactionAmount in an unambiguous, valid shape. It is the
// decision-grade settlement gate: every refusal path returns false, including
// an absent amount, a hostile type, duplicates and any mismatch.
//
// This is NOT origin authentication. An async Result is unsigned; bind
// OriginatorConversationID to YOUR stored request, require a successful
// authoritative status query, and only then settle. A bare ResultCode "0"
// never authorises payment.
func (r AsyncResultBody) AmountMatches(expected int64) bool {
	// Mirror the callback/Python/TypeScript expected-value gate: an unusable
	// expectation fails closed even when the wire amount looks valid.
	if expected <= 0 || expected > maxCallbackAmount {
		return false
	}
	v, ok := r.Amount()
	return ok && v == expected
}

// Parameters flattens ResultParameters tolerating absent sections; values are
// rendered leniently as strings since Safaricom mixes types.
//
// First-wins: on duplicate Key entries (gateway retries) the FIRST value
// wins, matching MetadataMap(), Python parameters()/metadata() and
// TypeScript MetadataMap. Earlier last-wins behavior silently diverged
// across SDKs on duplicate keys — fixed to first-wins.
//
// The flattened view is built once at parse time; each call returns a fresh
// map (a shallow copy of the cached view), so callers may freely mutate the
// result without affecting later calls.
func (r AsyncResultBody) Parameters() map[string]string {
	cache := r.paramsCache
	if cache == nil {
		cache = buildParamsCache(r.ResultParameters)
	}
	out := make(map[string]string, len(cache))
	for k, v := range cache {
		out[k] = v
	}
	return out
}

// ResultParameters wraps the repeated {Key,Value} objects.
type ResultParameters struct {
	ResultParameter []ResultParameter `json:"ResultParameter"`
}

// UnmarshalJSON decodes ResultParameters with the EXACT-CASE "ResultParameter"
// key only. A case-variant list key is ignored (empty params) matching
// Python/TS exact dict lookups; an exact-case non-list value (scalar/object)
// is a loud shape error.
func (p *ResultParameters) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	listRaw, ok := raw["ResultParameter"]
	if !ok || string(listRaw) == "null" {
		p.ResultParameter = nil
		return nil
	}
	var items []ResultParameter
	if err := json.Unmarshal(listRaw, &items); err != nil {
		return fmt.Errorf("mpesa: unexpected AsyncResult shape: ResultParameter must be a list: %w", err)
	}
	p.ResultParameter = items
	return nil
}

func (p ResultParameters) redactedParameters() string {
	parts := make([]string, 0, len(p.ResultParameter))
	for _, item := range p.ResultParameter {
		parts = append(parts, item.redactedParameter())
	}
	return fmt.Sprintf("ResultParameters{ResultParameter:[%s]}", strings.Join(parts, ", "))
}

func (p ResultParameters) String() string   { return p.redactedParameters() }
func (p ResultParameters) GoString() string { return p.redactedParameters() }
func (p ResultParameters) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, p.redactedParameters())
}

func (p ResultParameters) LogSafe() map[string]any {
	items := make([]any, 0, len(p.ResultParameter))
	for _, item := range p.ResultParameter {
		items = append(items, item.LogSafe())
	}
	return map[string]any{"ResultParameter": items}
}

// ResultParameter is one async-result key/value pair with a raw value.
type ResultParameter struct {
	Key   string          `json:"Key"`
	Value json.RawMessage `json:"Value,omitempty"`
}

// UnmarshalJSON decodes a parameter with the EXACT-CASE "Key"/"Value" keys
// only, matching Python/TS exact lookups (a case-variant key leaves Key ""
// and Value nil rather than populating the parameter).
func (p *ResultParameter) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	p.Key = ""
	p.Value = nil
	if keyRaw, ok := raw["Key"]; ok {
		if err := json.Unmarshal(keyRaw, &p.Key); err != nil {
			return err
		}
	}
	if valRaw, ok := raw["Value"]; ok {
		p.Value = append(json.RawMessage(nil), valRaw...)
	}
	return nil
}

// redactedParameter scrubs both halves: the raw Value is the fmt-path twin
// of Parameters() values (MSISDN/receipt carriers), so it must never print
// verbatim.
func (p ResultParameter) redactedParameter() string {
	return fmt.Sprintf("ResultParameter{Key:%q Value:%q}", scrubPII(p.Key), scrubPII(string(p.Value)))
}

func (p ResultParameter) String() string   { return p.redactedParameter() }
func (p ResultParameter) GoString() string { return p.redactedParameter() }
func (p ResultParameter) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, p.redactedParameter())
}

func (p ResultParameter) LogSafe() map[string]any {
	return map[string]any{"Key": scrubPII(p.Key), "Value": scrubPII(string(p.Value))}
}

// ReferenceData wraps the optional ReferenceItem echo some async results
// carry (e.g. B2C QueueTimeoutURL).
type ReferenceData struct {
	ReferenceItem []ReferenceItem `json:"ReferenceItem,omitempty"`
}

// UnmarshalJSON tolerates both observed Safaricom shapes: ReferenceItem as a
// single object (b2c.md sample) or as a list. The section key is matched
// EXACT-CASE: a case-variant "referenceitem" key is treated as absent (empty
// list), matching Python/TS exact dict lookups.
func (rd *ReferenceData) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	itemRaw, ok := raw["ReferenceItem"]
	if !ok || len(itemRaw) == 0 || string(itemRaw) == "null" {
		rd.ReferenceItem = nil
		return nil
	}
	var single ReferenceItem
	if err := json.Unmarshal(itemRaw, &single); err == nil {
		rd.ReferenceItem = []ReferenceItem{single}
		return nil
	}
	var many []ReferenceItem
	if err := json.Unmarshal(itemRaw, &many); err != nil {
		return fmt.Errorf("mpesa: unexpected AsyncResult shape: ReferenceItem must be a list or object: %w", err)
	}
	rd.ReferenceItem = many
	return nil
}

func (rd ReferenceData) redactedReferenceData() string {
	parts := make([]string, 0, len(rd.ReferenceItem))
	for _, item := range rd.ReferenceItem {
		parts = append(parts, item.redactedReferenceItem())
	}
	return fmt.Sprintf("ReferenceData{ReferenceItem:[%s]}", strings.Join(parts, ", "))
}

func (rd ReferenceData) String() string   { return rd.redactedReferenceData() }
func (rd ReferenceData) GoString() string { return rd.redactedReferenceData() }
func (rd ReferenceData) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, rd.redactedReferenceData())
}

func (rd ReferenceData) LogSafe() map[string]any {
	items := make([]any, 0, len(rd.ReferenceItem))
	for _, item := range rd.ReferenceItem {
		items = append(items, item.LogSafe())
	}
	return map[string]any{"ReferenceItem": items}
}

// ReferenceItem is one key/value echo entry of async-result ReferenceData.
type ReferenceItem struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}

func (ri ReferenceItem) redactedReferenceItem() string {
	return fmt.Sprintf("ReferenceItem{Key:%q Value:%q}", scrubPII(ri.Key), scrubPII(ri.Value))
}

func (ri ReferenceItem) String() string   { return ri.redactedReferenceItem() }
func (ri ReferenceItem) GoString() string { return ri.redactedReferenceItem() }
func (ri ReferenceItem) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, ri.redactedReferenceItem())
}

func (ri ReferenceItem) LogSafe() map[string]any {
	return map[string]any{"Key": scrubPII(ri.Key), "Value": scrubPII(ri.Value)}
}

// UnmarshalJSON coerces a numeric/boolean echoed Value to its wire text,
// matching Python's coerce_str and TypeScript's coerceWireString. Without it
// a single numeric Value fails the whole AsyncResultBody decode and drops
// ResultCode/TransactionID along with the optional reference data. Keys are
// matched EXACT-CASE ("Key"/"Value"), matching Python/TS exact lookups.
func (ri *ReferenceItem) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	ri.Key = ""
	if keyRaw, ok := raw["Key"]; ok {
		if err := json.Unmarshal(keyRaw, &ri.Key); err != nil {
			return err
		}
	}
	valRaw := raw["Value"]
	if len(valRaw) == 0 || string(valRaw) == "null" {
		ri.Value = ""
		return nil
	}
	var fs FlexString
	if err := json.Unmarshal(valRaw, &fs); err != nil {
		// Same fallback as buildParamsCache: keep the raw wire text.
		ri.Value = string(valRaw)
		return nil
	}
	ri.Value = fs.String()
	return nil
}

// maxAsyncResultBodyBytes caps a raw async Result POST body at 1 MiB before
// parsing, matching ParseSTKCallback's callback cap and Python/TypeScript's
// 1 MiB async-result gates.
const maxAsyncResultBodyBytes = 1 << 20

// asyncScalarKeys are the six wire scalars every real async Result carries
// (Python AsyncResult.from_json parity).
var asyncScalarKeys = []string{"ResultType", "ResultCode", "ResultDesc", "OriginatorConversationID", "ConversationID", "TransactionID"}

// ParseAsyncResultBody decodes a raw ResultURL POST body into the full async
// Result envelope. It enforces the 1 MiB cap BEFORE json.Unmarshal (an
// unbounded parse would materialise attacker-controlled memory first) and
// reports decode failures the same way ParseSTKCallback does: a wrapped error
// preserving the underlying *json.SyntaxError / *json.UnmarshalTypeError for
// callers that need to classify it with errors.As, and a non-nil error for
// every shape that cannot be decoded — never a zero-value result that looks
// like a successful transaction.
//
// Parsing semantics are otherwise identical to json.Unmarshal into
// AsyncResult: the Result wrapper is decoded into the typed envelope, absent
// sections stay nil, and ReferenceData accepts both the single-object and list
// shapes. Binding OriginatorConversationID and confirming the authoritative
// transaction status remain the caller's responsibility; a parsed Result is
// unsigned and never proof of payment.
//
// The top-level shape is `{"Result":{…}}` and ONLY that: a body without a
// Result object — `{}`, a flat forged `{ResultCode,…}` envelope, or a
// null/non-object `"Result"` — is rejected before the typed decode, so no
// attacker-forged POST can parse into a zero-value AsyncResult and travel on
// as if it were a real callback. This is the wrapper rule Python
// (AsyncResult.from_json, results.py:256-262) and TypeScript
// (parseAsyncResultBody, typescript/src/types.ts:1491, built on
// `ParsedAsyncResult.parse`; simplified `parseAsyncResult`,
// typescript/src/types.ts:1005) already enforce, making the
// "required in all three engines" claim exact. The inner Result object must
// also carry all six scalars (C2, Python parity), so a present-but-empty
// `{"Result":{}}` rejects: the wrapper alone is not a result.
func ParseAsyncResultBody(body []byte) (*AsyncResult, error) {
	if len(body) > maxAsyncResultBodyBytes {
		return nil, fmt.Errorf("mpesa: async result body too large (%d bytes, max %d)",
			len(body), maxAsyncResultBodyBytes)
	}
	// Structural probe BEFORE the typed decode: json.Unmarshal into
	// AsyncResult leaves a missing wrapper as a zero-value Result WITH no
	// error, which is exactly what a forged flat body needs. Requiring the
	// Result object first makes the boundary fail closed. The probe's decode
	// error is the same wrapped error the typed decode would have produced.
	// Exact-case top-level probe: a struct decode would match "result"
	// case-insensitively and let a variant wrapper (alone, or placed after
	// the exact key) smuggle the outcome past this boundary.
	var topObj map[string]json.RawMessage
	if err := json.Unmarshal(body, &topObj); err != nil {
		return nil, fmt.Errorf("mpesa: parse async result body: %w", err)
	}
	if len(caseVariantScalars(topObj, []string{"Result"})) > 0 {
		return nil, fmt.Errorf("mpesa: async result body: case-variant key for Result")
	}
	// An absent key and a literal null Result both mean "no Result object
	// present"; null into a map field decodes without error, so it is named
	// explicitly here.
	rawResult, hasResult := topObj["Result"]
	if !hasResult || string(rawResult) == "null" {
		return nil, fmt.Errorf("mpesa: async result body missing Result wrapper")
	}
	var resultObj map[string]json.RawMessage
	if err := json.Unmarshal(rawResult, &resultObj); err != nil {
		return nil, fmt.Errorf("mpesa: async result body: Result must be an object")
	}
	if variants := caseVariantScalars(resultObj, asyncScalarKeys); len(variants) > 0 {
		return nil, fmt.Errorf("mpesa: unexpected AsyncResult shape: "+
			"case-variant key for %s", strings.Join(variants, ", "))
	}
	// C2: require all six scalars under exact-case keys (Python parity).
	// Presence is key presence only — a null/empty value still counts, as
	// in Python's `key not in inner` rule.
	if missing := missingExactKeys(resultObj, asyncScalarKeys); len(missing) > 0 {
		return nil, fmt.Errorf("mpesa: unexpected AsyncResult shape: "+
			"missing %s", strings.Join(missing, ", "))
	}
	var res AsyncResult
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("mpesa: parse async result body: %w", err)
	}
	return &res, nil
}

// ParseAsyncResultBody is the Client-scoped form of the package parser: it
// emits callback_parse_rejected at the exact point the parser already refuses
// a body (oversize or undecodable). The body is NEVER forwarded to the event —
// it is attacker-controlled and can carry a callback capability token in the
// URL path or PII in its fields. Returns the parser's result and error
// unchanged.
func (c *Client) ParseAsyncResultBody(body []byte) (*AsyncResult, error) {
	res, err := ParseAsyncResultBody(body)
	if err != nil {
		c.events.emit("callback_parse_rejected", "Callback", "parse_failed", 0, "", 0, 0)
	}
	return res, err
}

// ParseSTKCallback is the Client-scoped form of the package callback parser
// (callbacks.go). The parse decision stays in that file; this wrapper only
// makes an existing rejection observable through the configured sink. It is
// the opt-in entry point for ingestion handlers that already hold a Client.
func (c *Client) ParseSTKCallback(body []byte) (*STKCallbackResult, error) {
	res, err := ParseSTKCallback(body)
	if err != nil {
		c.events.emit("callback_parse_rejected", "Callback", "parse_failed", 0, "", 0, 0)
	}
	return res, err
}

// BalanceSegment is one parsed account row of an Account Balance result.
// The floats are display-only conveniences — Raw preserves the authoritative
// source segment verbatim.
type BalanceSegment struct {
	AccountName string
	Currency    string
	Available   float64
	Uncleared   float64
	Reserved    float64
	Min         float64
	Raw         string
}

// redactedSegment renders the parsed fields scrubbed and Raw by LENGTH
// only: Raw is the verbatim source segment, which re-embeds every field
// (including free-text account names) in one string.
func (s BalanceSegment) redactedSegment() string {
	return fmt.Sprintf("BalanceSegment{AccountName:%q Currency:%q Available:%v Uncleared:%v Reserved:%v Min:%v RawLen:%d}",
		scrubPII(s.AccountName), scrubPII(s.Currency),
		s.Available, s.Uncleared, s.Reserved, s.Min, len(s.Raw))
}

func (s BalanceSegment) String() string   { return s.redactedSegment() }
func (s BalanceSegment) GoString() string { return s.redactedSegment() }
func (s BalanceSegment) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, s.redactedSegment())
}

func (s BalanceSegment) LogSafe() map[string]any {
	return map[string]any{
		"AccountName": scrubPII(s.AccountName),
		"Currency":    scrubPII(s.Currency),
		"Available":   s.Available,
		"Uncleared":   s.Uncleared,
		"Reserved":    s.Reserved,
		"Min":         s.Min,
		"RawLen":      len(s.Raw),
	}
}

// balanceNumRe is the ASCII gate for balance amounts (Python results.py
// _BALANCE_NUM_RE parity): optional sign, 1–18 integer digits, optional
// fraction with 1–6 digits. It rejects what strconv.ParseFloat would
// otherwise accept but must not survive: underscore separators ("1_000"),
// hex/octal ("0x10"), Unicode Nd digits ("١٢٣"), overlong digit runs, and
// empty/alpha strings. The 18-digit cap plus the post-parse 2^53 check keep
// display floats exactly representable.
var balanceNumRe = regexp.MustCompile(`^[+-]?[0-9]{1,18}(\.[0-9]{1,6})?$`)

// maxSafeBalance is 2^53: floats above this lose integer precision, so a
// hostile or corrupt balance blob must be skipped rather than rendered as a
// precision-corrupted display value (Python coerce_amount parity).
const maxSafeBalance = float64(1 << 53)

// maxSafeBalanceStr is the decimal rendering of 2^53 for exact string
// comparison (see exceedsSafeBalance).
const maxSafeBalanceStr = "9007199254740992"

// exceedsSafeBalance reports whether the ASCII-gated decimal text exceeds
// ±2^53 in magnitude WITHOUT rounding through float64 first.
//
// Why string comparison (precision trap): float64 cannot represent
// 9007199254740993 — ParseFloat rounds it to exactly 9007199254740992, so
// a post-parse `math.Abs(v) > 2^53` check passes a hostile value that is
// textually beyond the safe-integer boundary. Comparing the integer digits
// (and any non-zero fraction when equal to max) rejects the hostile text
// exactly. Call only with balanceNumRe-passing input.
func exceedsSafeBalance(text string) bool {
	s := text
	if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	intPart := s
	fracPart := ""
	if i := strings.IndexByte(s, '.'); i >= 0 {
		intPart = s[:i]
		fracPart = s[i+1:]
	}
	// Strip leading zeros so length comparison is by magnitude.
	intPart = strings.TrimLeft(intPart, "0")
	if intPart == "" {
		intPart = "0"
	}
	if len(intPart) > len(maxSafeBalanceStr) {
		return true
	}
	if len(intPart) < len(maxSafeBalanceStr) {
		return false
	}
	// Same digit count: lexicographic compare equals numeric compare.
	if intPart > maxSafeBalanceStr {
		return true
	}
	if intPart < maxSafeBalanceStr {
		return false
	}
	// Integer part is exactly 2^53: any non-zero fraction exceeds it.
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] != '0' {
			return true
		}
	}
	return false
}

// hasNonSpace reports whether any string in parts contains a rune that is not
// Unicode whitespace. It is the allocation-free equivalent of checking
// len(strings.TrimSpace(strings.Join(parts, ""))) == 0 on the hot
// segment-splitting path.
func hasNonSpace(parts []string) bool {
	for _, p := range parts {
		for _, r := range p {
			if !unicode.IsSpace(r) {
				return true
			}
		}
	}
	return false
}

// ParseBalanceSegments splits the Account Balance result blob — segments
// joined by "&", fields joined by "|" into typed rows. Per account-balance.md
// tolerance requirements, trailing separators, unknown extra fields and
// MALFORMED ROWS ARE SKIPPED AND COUNTED in skipped, never fatal. Parsed
// floats are display-only; BalanceSegment.Raw preserves each source segment.
//
// Amount hardening (N8a, Python results.py parity): each of the four numeric
// fields is first gated by balanceNumRe (ASCII shape), then parsed, then
// rejected if NaN/Inf or beyond ±2^53. This blocks "NaN"/"Inf"/"1e30"
// smuggling through ParseFloat's lenient grammar.
func ParseBalanceSegments(s string) (segments []BalanceSegment, skipped int) {
	for _, seg := range strings.Split(s, "&") {
		fields := strings.Split(seg, "|")
		// Blank-segment detection: scan for the first non-space rune instead
		// of strings.Join(fields, "") == "", which allocates the whole
		// concatenated string for every row just to test emptiness.
		if !hasNonSpace(fields) {
			continue
		}
		row := BalanceSegment{Raw: seg}
		if len(fields) < 6 {
			skipped++
			continue
		}
		row.AccountName = strings.TrimSpace(fields[0])
		row.Currency = strings.TrimSpace(fields[1])
		nums := [4]float64{}
		bad := false
		for i := range nums {
			// ASCII gate BEFORE ParseFloat: float() would otherwise accept
			// "1_000" and Unicode Nd digits that must not survive.
			text := strings.TrimSpace(fields[2+i])
			if !balanceNumRe.MatchString(text) {
				skipped++
				bad = true
				break
			}
			// Precision gate BEFORE float rounding: 9007199254740993
			// parses to exactly 2^53, so the check must be textual.
			if exceedsSafeBalance(text) {
				skipped++
				bad = true
				break
			}
			v, err := strconv.ParseFloat(text, 64)
			if err != nil {
				skipped++
				bad = true
				break
			}
			// Non-finite (NaN/±Inf) defense-in-depth: the ASCII gate
			// already blocks these spellings, but a future regex change
			// must never surface them as display values.
			if math.IsNaN(v) || math.IsInf(v, 0) || math.Abs(v) > maxSafeBalance {
				skipped++
				bad = true
				break
			}
			nums[i] = v
		}
		if bad {
			continue
		}
		row.Available, row.Uncleared, row.Reserved, row.Min = nums[0], nums[1], nums[2], nums[3]
		segments = append(segments, row)
	}
	return segments, skipped
}
