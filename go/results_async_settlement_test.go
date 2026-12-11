package mpesa

// Async Result settlement parity: the strict amount gate and the 1 MiB
// pre-parse cap that Python (AsyncResult.verify_amount / from_json) and
// TypeScript (ParsedAsyncResult.amountMatches / parseAsyncResultBody) already
// expose. These tests pin the Go surface without changing the wire shape or
// the lenient Parameters() view.

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// asyncResultWithAmount parses a real envelope whose TransactionAmount carries
// the supplied raw JSON token, so the tests exercise the actual decode cache
// and the callback engine's coercion rather than a hand-built approximation.
func asyncResultWithAmount(t *testing.T, valueJSON string) *AsyncResult {
	t.Helper()
	payload := []byte(`{"Result":{"ResultType":0,"ResultCode":"0","ResultDesc":"ok",` +
		`"OriginatorConversationID":"orig-1","ConversationID":"AG_1",` +
		`"TransactionID":"SG1","ResultParameters":{"ResultParameter":[` +
		`{"Key":"TransactionAmount","Value":` + valueJSON + `}]}}}`)
	res, err := ParseAsyncResultBody(payload)
	if err != nil {
		t.Fatalf("ParseAsyncResultBody(%s): %v", valueJSON, err)
	}
	return res
}

// The accepted grammar is the callback grammar: the async wire key differs,
// but the money it carries must not.
func TestAsyncResultAmountAcceptsCallbackGrammar(t *testing.T) {
	cases := []struct {
		name      string
		valueJSON string
		want      int64
	}{
		{"integer", `250000`, 250_000},
		{"string of digits", `"250000"`, 250_000},
		{"decimal string .00", `"250000.00"`, 250_000},
		{"decimal string .0", `"1.0"`, 1},
		{"leading zeros", `"000000000100"`, 100},
		{"integral float", `250000.0`, 250_000},
		{"bounded exponent form", `1e3`, 1_000},
		{"upper bound", `1000000000000`, 1_000_000_000_000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := asyncResultWithAmount(t, tc.valueJSON)
			got, ok := res.Result.Amount()
			if !ok || got != tc.want {
				t.Fatalf("Amount() from %s = (%d, %t), want (%d, true)",
					tc.valueJSON, got, ok, tc.want)
			}
			if !res.Result.AmountMatches(tc.want) {
				t.Fatalf("AmountMatches(%d) from %s = false, want true", tc.want, tc.valueJSON)
			}
			if res.Result.DuplicateKeys() != 0 {
				t.Fatalf("DuplicateKeys() = %d, want 0", res.Result.DuplicateKeys())
			}
		})
	}
}

// Every hostile or ambiguous spelling must fail closed — the same set the
// callback accessor refuses, plus the async-specific string spellings.
func TestAsyncResultAmountRejectsHostileShapes(t *testing.T) {
	cases := []struct {
		name      string
		valueJSON string
	}{
		{"fractional float", `100.5`},
		{"fractional string", `"100.5"`},
		{"non-zero cent string", `"100.50"`},
		{"sub-unit string", `"0.01"`},
		{"negative integer", `-5`},
		{"negative float", `-5.0`},
		{"negative string", `"-5"`},
		{"zero integer", `0`},
		{"zero float", `0.0`},
		{"zero string", `"0"`},
		{"signed string", `"+100"`},
		{"whitespace string", `" 100"`},
		{"exponent string", `"1e999"`},
		{"exponent overflow token", `1e999`},
		{"13 digit string", `"1000000000000"`},
		{"above bound", `1000000000001`},
		{"bool", `true`},
		{"bool text", `"true"`},
		{"null", `null`},
		{"object", `{"n":1}`},
		{"array", `[100]`},
		{"empty string", `""`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := asyncResultWithAmount(t, tc.valueJSON)
			if got, ok := res.Result.Amount(); ok {
				t.Fatalf("Amount() from %s = (%d, true), want rejection", tc.valueJSON, got)
			}
			if res.Result.AmountMatches(100) {
				t.Fatalf("AmountMatches(100) from %s = true, want false", tc.valueJSON)
			}
		})
	}
}

// A Result is UNSIGNED. A bare ResultCode "0" — with no TransactionAmount at
// all — must never produce a settlement decision.
func TestAsyncResultAmountRejectsAbsentAmount(t *testing.T) {
	payloads := []string{
		`{"Result":{"ResultType":0,"ResultCode":"0","ResultDesc":"ok","OriginatorConversationID":"o-1","ConversationID":"AG_1","TransactionID":"SG1"}}`,
		`{"Result":{"ResultType":0,"ResultCode":"0","ResultDesc":"ok","OriginatorConversationID":"o-1","ConversationID":"AG_1","TransactionID":"SG1","ResultParameters":{"ResultParameter":[` +
			`{"Key":"TransactionReceipt","Value":"SG1"}]}}}`,
	}
	for _, payload := range payloads {
		res, err := ParseAsyncResultBody([]byte(payload))
		if err != nil {
			t.Fatalf("ParseAsyncResultBody: %v", err)
		}
		if got, ok := res.Result.Amount(); ok {
			t.Fatalf("Amount() = (%d, true), want rejection", got)
		}
		if res.Result.AmountMatches(100) {
			t.Fatal("AmountMatches(100) = true on a bare unsigned Result, want false")
		}
	}
}

func TestAsyncResultAmountMatchesExactExpectedValue(t *testing.T) {
	res := asyncResultWithAmount(t, `100`)
	if !res.Result.AmountMatches(100) {
		t.Fatal("AmountMatches(100) = false, want true")
	}
	if res.Result.AmountMatches(99) || res.Result.AmountMatches(101) {
		t.Fatal("AmountMatches must require an exact match")
	}
	// unusable expected values fail closed, matching coerce_amount(expected)
	// in Python and the safe-integer gate in TypeScript.
	for _, bad := range []int64{0, -100, 1_000_000_000_001} {
		if res.Result.AmountMatches(bad) {
			t.Fatalf("AmountMatches(%d) = true, want false", bad)
		}
	}
	// The strict gate must not rewrite the lenient display view.
	if got := res.Result.Parameters()["TransactionAmount"]; got != "100" {
		t.Fatalf("Parameters()[TransactionAmount] = %q, want %q", got, "100")
	}
}

// First-wins Parameters() stays wire-compatible, but ANY duplicated key makes
// the envelope ambiguous, so the settlement gate refuses it — even when the
// surviving TransactionAmount looks valid, and even when the duplicate is on a
// different key (Python verify_amount / TS amountMatches parity).
func TestAsyncResultAmountRejectsDuplicateParameters(t *testing.T) {
	cases := []struct {
		name  string
		items string
	}{
		{"duplicate TransactionAmount", `{"Key":"TransactionAmount","Value":100},` +
			`{"Key":"TransactionAmount","Value":999}`},
		{"duplicate other key", `{"Key":"TransactionAmount","Value":100},` +
			`{"Key":"Receipt","Value":"A"},{"Key":"Receipt","Value":"B"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := []byte(`{"Result":{"ResultType":0,"ResultCode":"0","ResultDesc":"ok","OriginatorConversationID":"o-1","ConversationID":"AG_1","TransactionID":"SG1","ResultParameters":{"ResultParameter":[` +
				tc.items + `]}}}`)
			res, err := ParseAsyncResultBody(payload)
			if err != nil {
				t.Fatalf("ParseAsyncResultBody: %v", err)
			}
			if res.Result.DuplicateKeys() != 1 {
				t.Fatalf("DuplicateKeys() = %d, want 1", res.Result.DuplicateKeys())
			}
			if got := res.Result.Parameters()["TransactionAmount"]; got != "100" {
				t.Fatalf("first-wins Parameters()[TransactionAmount] = %q, want %q", got, "100")
			}
			if got, ok := res.Result.Amount(); ok {
				t.Fatalf("Amount() = (%d, true), want rejection with duplicates", got)
			}
			if res.Result.AmountMatches(100) {
				t.Fatal("AmountMatches(100) = true with duplicates, want false")
			}
		})
	}
}

// Hand-built bodies have no parse-time cache; the accessors must compute the
// view and duplicate count on demand rather than silently trusting zero values.
func TestAsyncResultAmountOnHandBuiltBody(t *testing.T) {
	body := AsyncResultBody{ResultParameters: &ResultParameters{ResultParameter: []ResultParameter{
		{Key: "TransactionAmount", Value: json.RawMessage(`"100.00"`)},
	}}}
	if body.paramsCache != nil {
		t.Fatal("test setup: hand-built body must have no cache")
	}
	if body.DuplicateKeys() != 0 || !body.AmountMatches(100) {
		t.Fatalf("hand-built body: DuplicateKeys=%d AmountMatches(100)=%t, want 0/true",
			body.DuplicateKeys(), body.AmountMatches(100))
	}
	body.ResultParameters.ResultParameter = append(body.ResultParameters.ResultParameter,
		ResultParameter{Key: "TransactionAmount", Value: json.RawMessage(`999`)})
	if body.DuplicateKeys() != 1 || body.AmountMatches(100) {
		t.Fatalf("hand-built duplicate body: DuplicateKeys=%d AmountMatches(100)=%t, want 1/false",
			body.DuplicateKeys(), body.AmountMatches(100))
	}
}

func TestParseAsyncResultBodyRejectsOversizedBody(t *testing.T) {
	res, err := ParseAsyncResultBody([]byte(strings.Repeat("x", maxAsyncResultBodyBytes+1)))
	if err == nil {
		t.Fatalf("want error for oversized body, got result %+v", res)
	}
	if res != nil {
		t.Fatalf("oversized body returned a non-nil result: %+v", res)
	}
	if !strings.Contains(err.Error(), "async result body too large") {
		t.Fatalf("error %q does not mention the size cap", err)
	}
	if !strings.Contains(err.Error(), "1048577 bytes") {
		t.Fatalf("error %q does not report the measured byte length", err)
	}
}

// A body of exactly 1 MiB is accepted: the cap is inclusive, so a legitimate
// large result is not rejected by an off-by-one.
func TestParseAsyncResultBodyAcceptsExactCap(t *testing.T) {
	prefix := `{"Result":{"ResultType":0,"ResultCode":"0","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t","ResultDesc":"`
	suffix := `"}}`
	body := []byte(prefix + strings.Repeat("x", maxAsyncResultBodyBytes-len(prefix)-len(suffix)) + suffix)
	if len(body) != maxAsyncResultBodyBytes {
		t.Fatalf("test setup: body is %d bytes, want %d", len(body), maxAsyncResultBodyBytes)
	}
	res, err := ParseAsyncResultBody(body)
	if err != nil {
		t.Fatalf("ParseAsyncResultBody at the exact cap: %v", err)
	}
	if res.Result.ResultCode.String() != "0" {
		t.Fatalf("ResultCode = %q, want %q", res.Result.ResultCode.String(), "0")
	}
}

// Decode failures are loud and wrapped like ParseSTKCallback's: callers can
// classify the underlying JSON error with errors.As and never receive a
// zero-value result that looks like a transaction.
func TestParseAsyncResultBodyRejectsMalformedBodies(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{"invalid json", `{not-json`, &json.SyntaxError{}},
		{"array top level", `[1,2]`, &json.UnmarshalTypeError{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ParseAsyncResultBody([]byte(tc.raw))
			if err == nil {
				t.Fatalf("want error, got result %+v", res)
			}
			if res != nil {
				t.Fatalf("malformed body returned a non-nil result: %+v", res)
			}
			if !strings.Contains(err.Error(), "mpesa: parse async result body") {
				t.Fatalf("error %q has no decode-stage prefix", err)
			}
			// Use the concrete type's pointer via a fresh target: errors.As
			// needs a pointer to the interface-compatible target type.
			switch tc.want.(type) {
			case *json.SyntaxError:
				var target *json.SyntaxError
				if !errors.As(err, &target) {
					t.Fatalf("error %v does not wrap *json.SyntaxError", err)
				}
			case *json.UnmarshalTypeError:
				var target *json.UnmarshalTypeError
				if !errors.As(err, &target) {
					t.Fatalf("error %v does not wrap *json.UnmarshalTypeError", err)
				}
			}
		})
	}
}

// The async envelope is `{"Result":{…}}`, full stop. Python
// (AsyncResult.from_json, results.py:256-262) and TypeScript
// (parseAsyncResultBody, types.ts:1010-1021) both refuse a body that is not
// that wrapper, and the 0.10.0 changelog entry claims the wrapper is required
// "in all three engines". Go now refuses the same shapes at the parse
// boundary — a flat forged envelope, or a null / array / scalar `Result` —
// BEFORE decoding into the typed result, so a body that merely looks like a
// callback can no longer parse into a zero-value AsyncResult and travel on
// into caller logic. A present-but-empty `{"Result":{}}` object is the
// wrapper shape but carries none of the six required scalars (C2), so it
// now rejects too.
func TestParseAsyncResultBodyRejectsMissingResultWrapper(t *testing.T) {
	cases := map[string]string{
		"empty object":      `{}`,
		"flat forged":       `{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","ConversationID":"c","TransactionID":"t"}`,
		"null result":       `{"Result":null}`,
		"result array":      `{"Result":[]}`,
		"result wrong type": `{"Result":"nope"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := ParseAsyncResultBody([]byte(body))
			if err == nil || res != nil {
				t.Fatalf("%s: got res=%v err=%v, want a typed rejection", name, res, err)
			}
		})
	}
	// Present-but-empty object wrapper: the shape is right but all six
	// scalars are missing (C2), so it rejects fail-closed.
	if _, err := ParseAsyncResultBody([]byte(`{"Result":{}}`)); err == nil {
		t.Fatal(`{"Result":{}} accepted, want six-scalar rejection`)
	}
}

// The cap and error handling are the only additions: a valid body must decode
// exactly as json.Unmarshal into AsyncResult always did.
func TestParseAsyncResultBodyPreservesExistingSemantics(t *testing.T) {
	payload := []byte(`{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok",` +
		`"OriginatorConversationID":"orig-1","ConversationID":"AG_1",` +
		`"TransactionID":"SG1","ResultParameters":{"ResultParameter":[` +
		`{"Key":"TransactionAmount","Value":100},` +
		`{"Key":"TransactionAmount","Value":999},` +
		`{"Key":"Receipt","Value":123}]},` +
		`"ReferenceData":{"ReferenceItem":{"Key":"QueueTimeoutURL","Value":"https://x"}}}}`)
	got, err := ParseAsyncResultBody(payload)
	if err != nil {
		t.Fatalf("ParseAsyncResultBody: %v", err)
	}
	var want AsyncResult
	if err := json.Unmarshal(payload, &want); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if got.Result.ResultCode.String() != want.Result.ResultCode.String() ||
		got.Result.OriginatorConversationID != want.Result.OriginatorConversationID ||
		got.Result.TransactionID != want.Result.TransactionID ||
		got.Result.ResultDesc != want.Result.ResultDesc {
		t.Fatalf("typed fields diverged from json.Unmarshal: got %+v, want %+v",
			got.Result, want.Result)
	}
	for _, key := range []string{"TransactionAmount", "Receipt"} {
		if got.Result.Parameters()[key] != want.Result.Parameters()[key] {
			t.Errorf("Parameters()[%q] = %q, want %q", key,
				got.Result.Parameters()[key], want.Result.Parameters()[key])
		}
	}
	if len(got.Result.ReferenceData.ReferenceItem) != 1 ||
		got.Result.ReferenceData.ReferenceItem[0].Key != "QueueTimeoutURL" {
		t.Fatalf("single ReferenceItem shape lost: %+v", got.Result.ReferenceData)
	}
	if got.Result.paramsCache == nil || got.Result.paramDupes != 1 {
		t.Fatalf("parse-time cache/dupes missing: cache=%v dupes=%d",
			got.Result.paramsCache, got.Result.paramDupes)
	}
	// First-wins stays display-grade; the ambiguity still blocks settlement.
	if got.Result.AmountMatches(100) {
		t.Fatal("AmountMatches(100) = true on duplicated parameters, want false")
	}
}
