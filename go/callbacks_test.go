package mpesa

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSTKCallbackParseWithMetadata(t *testing.T) {
	payload := []byte(`{
		"Body": {"stkCallback": {
			"MerchantRequestID": "29115-34620561-1",
			"CheckoutRequestID": "ws_CO_191220191020363925",
			"ResultCode": 0,
			"ResultDesc": "The service request is processed successfully.",
			"CallbackMetadata": {"Item": [
				{"Name": "Amount", "Value": 1.0},
				{"Name": "MpesaReceiptNumber", "Value": "NLJ7RT61SV"},
				{"Name": "TransactionDate", "Value": 20191219102115},
				{"Name": "PhoneNumber", "Value": 254708374149}
			]}
		}}
	}`)
	var cb STKCallback
	if err := json.Unmarshal(payload, &cb); err != nil {
		t.Fatal(err)
	}
	res := cb.Body.STKCallback
	if res.MerchantRequestID != "29115-34620561-1" || res.CheckoutRequestID != "ws_CO_191220191020363925" {
		t.Fatalf("ids = %+v", res)
	}
	if res.ResultCode.String() != "0" {
		t.Fatalf("ResultCode = %q", res.ResultCode.String())
	}
	if ClassifyResultCode(res.ResultCode.String()) != ResultClassSuccess {
		t.Fatal("code 0 must classify success")
	}
	md := res.MetadataMap()
	if md["MpesaReceiptNumber"] != "NLJ7RT61SV" {
		t.Fatalf("receipt = %v (%T)", md["MpesaReceiptNumber"], md["MpesaReceiptNumber"])
	}
	if amt, ok := md["Amount"].(float64); !ok || amt != 1.0 {
		t.Fatalf("Amount must stay float64, got %v (%T)", md["Amount"], md["Amount"])
	}
	if date, ok := md["TransactionDate"].(int64); !ok || date != 20191219102115 {
		t.Fatalf("integral TransactionDate must decode as int64, got %v (%T)", md["TransactionDate"], md["TransactionDate"])
	}
	if phone, ok := md["PhoneNumber"].(int64); !ok || phone != 254708374149 {
		t.Fatalf("integral PhoneNumber must decode as int64, got %v (%T)", md["PhoneNumber"], md["PhoneNumber"])
	}
}

func TestSTKCallbackAbsentMetadataTolerated(t *testing.T) {
	payload := []byte(`{"Body":{"stkCallback":{"MerchantRequestID":"x","CheckoutRequestID":"ws_CO_1","ResultCode":1037,"ResultDesc":"DS timeout"}}}`)
	var cb STKCallback
	if err := json.Unmarshal(payload, &cb); err != nil {
		t.Fatal(err)
	}
	md := cb.Body.STKCallback.MetadataMap()
	if len(md) != 0 {
		t.Fatalf("metadata = %v, want empty map", md)
	}
	if got := ClassifyResultCode(cb.Body.STKCallback.ResultCode.String()); got != ResultClassIndeterminate {
		t.Fatalf("1037 classified %q", got)
	}
}

func TestSTKCallbackMetadataDuplicatesFirstWins(t *testing.T) {
	payload := []byte(`{"Body":{"stkCallback":{"CheckoutRequestID":"ws_CO_1","ResultCode":0,"CallbackMetadata":{"Item":[` +
		`{"Name":"MpesaReceiptNumber","Value":"AAA111"},` +
		`{"Name":"Amount","Value":10},` +
		`{"Name":"MpesaReceiptNumber","Value":"BBB222"}]}}}}`)
	var cb STKCallback
	if err := json.Unmarshal(payload, &cb); err != nil {
		t.Fatal(err)
	}
	res := cb.Body.STKCallback
	if res.MetadataMap()["MpesaReceiptNumber"] != "AAA111" {
		t.Fatalf("duplicate key must be first-wins: %v", res.MetadataMap())
	}
	if res.DuplicateKeys() != 1 {
		t.Fatalf("DuplicateKeys = %d, want 1", res.DuplicateKeys())
	}
}

func TestSTKCallbackAbsentOrNullValues(t *testing.T) {
	payload := []byte(`{"Body":{"stkCallback":{"CheckoutRequestID":"ws_CO_1","ResultCode":1,"CallbackMetadata":{"Item":[` +
		`{"Name":"Ghost"},` +
		`{"Name":"Nothing","Value":null}]}}}}`)
	var cb STKCallback
	if err := json.Unmarshal(payload, &cb); err != nil {
		t.Fatal(err)
	}
	md := cb.Body.STKCallback.MetadataMap()
	v, ok := md["Ghost"]
	if !ok || v != nil {
		t.Fatalf("absent Value must surface as nil, got %v (%T)", v, v)
	}
	if v, ok := md["Nothing"]; !ok || v != nil {
		t.Fatalf("null Value must surface as nil, got %v (%T)", v, v)
	}
}

// ParseSTKCallback must accept BOTH wire shapes: Safaricom's full envelope
// and a bare stkCallback result object (fixtures, replayed captures).
func TestParseSTKCallbackEnvelopeAndBare(t *testing.T) {
	envelope := []byte(`{"Body":{"stkCallback":{` +
		`"MerchantRequestID":"29115-34620561-1",` +
		`"CheckoutRequestID":"ws_CO_191220191020363925",` +
		`"ResultCode":0,` +
		`"ResultDesc":"The service request is processed successfully.",` +
		`"CallbackMetadata":{"Item":[` +
		`{"Name":"Amount","Value":1.0},` +
		`{"Name":"MpesaReceiptNumber","Value":"NLJ7RT61SV"}]}}}}`)
	res, err := ParseSTKCallback(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if res.ResultCode.String() != "0" || res.CheckoutRequestID != "ws_CO_191220191020363925" {
		t.Fatalf("envelope result = %+v", res)
	}
	if md := res.MetadataMap(); md["MpesaReceiptNumber"] != "NLJ7RT61SV" {
		t.Fatalf("envelope metadata = %v", md)
	}
	if got := res.Classify(); got != ResultClassSuccess {
		t.Fatalf("envelope code 0 classified %q", got)
	}

	bare := []byte(`{"MerchantRequestID":"m","CheckoutRequestID":"ws_CO_1",` +
		`"ResultCode":"1032","ResultDesc":"Request cancelled by user"}`)
	bres, err := ParseSTKCallback(bare)
	if err != nil {
		t.Fatal(err)
	}
	if bres.ResultCode.String() != "1032" || bres.MetadataMap() == nil ||
		len(bres.MetadataMap()) != 0 {
		t.Fatalf("bare result = %+v metadata = %v", bres, bres.MetadataMap())
	}
	if got := bres.Classify(); got != ResultClassFailure {
		t.Fatalf("bare 1032 (terminal user-cancel) classified %q", got)
	}
}

// Go TOLERATES a callback whose ResultDesc is absent, while the Python and
// TypeScript parsers REJECT the very same body: Go's ResultDesc is a plain
// string field with no presence check (go/callbacks.go), while Python and
// TypeScript require all four wire scalars.
//
// A shared fixture cannot express "these engines legitimately differ" --
// one body, three outcomes -- so the divergence is pinned HERE, engine by
// engine, and tracked in contract/known-divergences.md.
func TestParseSTKCallbackToleratesMissingResultDesc(t *testing.T) {
	payload := []byte(`{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"ws_CO_1","ResultCode":"0"}}}`)
	res, err := ParseSTKCallback(payload)
	if err != nil {
		t.Fatalf("ParseSTKCallback must tolerate an absent ResultDesc: %v", err)
	}
	if res.ResultDesc != "" {
		t.Fatalf("ResultDesc = %q, want empty", res.ResultDesc)
	}
	// The tolerance is scoped to that ONE scalar: the rest of the body
	// still parses, so a caller sees a usable callback, not a zero value.
	if res.ResultCode.String() != "0" || res.CheckoutRequestID != "ws_CO_1" {
		t.Fatalf("result = %+v", res)
	}
	if got := res.Classify(); got != ResultClassSuccess {
		t.Fatalf("code 0 classified %q", got)
	}
}

func TestParseSTKCallbackRejectsOversizedBody(t *testing.T) {
	big := strings.Repeat("x", maxCallbackBodyBytes+1)
	res, err := ParseSTKCallback([]byte(big))
	if err == nil {
		t.Fatalf("want error for oversized body, got result %+v", res)
	}
	if !strings.Contains(err.Error(), "body too large") {
		t.Fatalf("error %q does not mention body too large", err)
	}
}

// Malformed and wrong-shape inputs must error loudly instead of yielding a
// zero-value result a caller could mistake for a settled transaction.
func TestParseSTKCallbackRejectsMalformed(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		wantErr string
	}{
		{"invalid json", `{not-json`, "parse stk callback body"},
		{"array top level", `[1,2]`, "parse stk callback body"},
		{"body as array", `{"Body":[]}`, "parse stk callback body"},
		{"body as string", `{"Body":"x"}`, "parse stk callback body"},
		{"empty object", `{}`, "missing Body.stkCallback"},
		{"null body", `null`, "missing Body.stkCallback"},
		{"body without stkCallback", `{"Body":{}}`, "missing Body.stkCallback"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ParseSTKCallback([]byte(tc.payload))
			if err == nil {
				t.Fatalf("want error, got result %+v", res)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

// The single-pass union decode must not regress a body with a valid envelope
// plus stray bare-side keys of an incompatible type: the old envelope-first
// decode ignored those extra keys and succeeded, so this must too.
func TestParseSTKCallbackEnvelopeWinsOverStrayBareField(t *testing.T) {
	payload := []byte(`{"Body":{"stkCallback":{"CheckoutRequestID":"ws_CO_1","ResultCode":0}},"ResultCode":[]}`)
	res, err := ParseSTKCallback(payload)
	if err != nil {
		t.Fatalf("valid envelope with a stray bare key was rejected: %v", err)
	}
	if res.CheckoutRequestID != "ws_CO_1" || res.ResultCode.String() != "0" {
		t.Fatalf("result = %+v", res)
	}
}

// A parsed callback has its flattened view cached, and each accessor call
// returns an independent map: callers may mutate the result freely without
// corrupting later calls or DuplicateKeys.
func TestSTKCallbackMetadataCacheIsIndependent(t *testing.T) {
	payload := []byte(`{"Body":{"stkCallback":{"CheckoutRequestID":"ws_CO_1","ResultCode":0,` +
		`"CallbackMetadata":{"Item":[{"Name":"Amount","Value":10},` +
		`{"Name":"Receipt","Value":"AAA"},{"Name":"Receipt","Value":"BBB"}]}}}}`)
	res, err := ParseSTKCallback(payload)
	if err != nil {
		t.Fatal(err)
	}
	if res.metaCache == nil {
		t.Fatal("expected the metadata view to be cached at parse time")
	}
	first := res.MetadataMap()
	first["Amount"] = "mutated"
	first["Injected"] = true
	again := res.MetadataMap()
	if again["Amount"] != int64(10) {
		t.Fatalf("caller mutation leaked into the cached view: %v", again)
	}
	if _, ok := again["Injected"]; ok {
		t.Fatalf("caller-added key leaked into the cached view: %v", again)
	}
	if res.DuplicateKeys() != 1 {
		t.Fatalf("DuplicateKeys = %d, want 1", res.DuplicateKeys())
	}
}

// BenchmarkSTKCallbackMetadataAccessors makes the parse-time cache's constant
// factor visible: each accessor call returns a fresh map copy (so callers can
// mutate it) but no longer re-decodes every item's raw JSON value.
func BenchmarkSTKCallbackMetadataAccessors(b *testing.B) {
	body := []byte(`{"Body":{"stkCallback":{"CheckoutRequestID":"ws_CO_1","ResultCode":0,` +
		`"CallbackMetadata":{"Item":[` +
		`{"Name":"Amount","Value":1.0},` +
		`{"Name":"MpesaReceiptNumber","Value":"NLJ7RT61SV"},` +
		`{"Name":"TransactionDate","Value":20191219102115},` +
		`{"Name":"PhoneNumber","Value":254708374149}]}}}}`)
	res, err := ParseSTKCallback(body)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = res.MetadataMap()
		_ = res.DuplicateKeys()
	}
}

// A gateway — or a logging intermediary in front of it — can pad the wire
// scalars with whitespace. Those spellings denote ONE transaction, but Go used
// to decode CheckoutRequestID, ResultCode and the raw metadata receipt
// verbatim, so a caller building an append-only dedup key on them (ADR-010)
// saw two keys for one payment and could settle twice. Python's `coerce_str`
// and TypeScript's `coerceWireString` already trim these scalars; these cases
// pin the Go parity through MpesaReceiptNumber() and normalizeCallbackIDs().
//
// Note what is deliberately NOT normalised: the metadata map stays RAW, and
// Amount (" 100") is still REFUSED rather than trimmed — a whitespace-padded
// money value is a malformed one, and silently fixing it up would widen the
// accepted-amount surface (go/money_hardening_test.go pins the rejection).
func TestSTKCallbackPaddedIDsCollapseToOneDedupKey(t *testing.T) {
	cases := []struct {
		name         string
		body         string
		paddedAmount bool
	}{
		{
			// The receipt alone carries padding; the amount is a genuine 100.
			name: "padded receipt",
			body: `{"Body":{"stkCallback":{"MerchantRequestID":"m-1","CheckoutRequestID":"ws_CO_1",` +
				`"ResultCode":0,"CallbackMetadata":{"Item":[{"Name":"Amount","Value":100},` +
				`{"Name":"MpesaReceiptNumber","Value":" RCPT1 "}]}}}}`,
		},
		{
			// Every identity field carries padding, including the amount.
			name: "padded everything",
			body: `{"Body":{"stkCallback":{"MerchantRequestID":" m-1 ","CheckoutRequestID":" ws_CO_1 ",` +
				`"ResultCode":" 0 ","CallbackMetadata":{"Item":[{"Name":"Amount","Value":" 100"},` +
				`{"Name":"MpesaReceiptNumber","Value":" RCPT1 "}]}}}}`,
			paddedAmount: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ParseSTKCallback([]byte(tc.body))
			if err != nil {
				t.Fatalf("ParseSTKCallback: %v", err)
			}
			if res.MerchantRequestID != "m-1" {
				t.Errorf("MerchantRequestID = %q, want trimmed", res.MerchantRequestID)
			}
			if res.CheckoutRequestID != "ws_CO_1" {
				t.Errorf("CheckoutRequestID = %q, want trimmed", res.CheckoutRequestID)
			}
			if res.ResultCode.String() != "0" {
				t.Errorf("ResultCode = %q, want trimmed", res.ResultCode.String())
			}
			if got := res.Classify(); got != ResultClassSuccess {
				t.Errorf("code %q classified %q, want success", res.ResultCode.String(), got)
			}
			// The trimmed accessor is what a dedup key is built from ...
			if got := res.MpesaReceiptNumber(); got != "RCPT1" {
				t.Errorf("MpesaReceiptNumber = %q, want %q", got, "RCPT1")
			}
			// ... while the raw metadata view keeps the wire value.
			if got := res.MetadataMap()["MpesaReceiptNumber"]; got != " RCPT1 " {
				t.Errorf("MetadataMap receipt = %q, want the raw padded value", got)
			}
			// A padded amount stays refused: it is malformed money, not 100.
			// go/money_hardening_test.go pins the same rejection for the
			// Amount accessor; here it is asserted on the padded replay so the
			// ID normalisation above cannot be read as a blanket trim.
			if tc.paddedAmount {
				if res.AmountMatches(100) {
					t.Error("AmountMatches(100) = true for a whitespace-padded Amount, want rejection")
				}
				if _, ok := res.Amount(); ok {
					t.Error("Amount() accepted a whitespace-padded wire value")
				}
			} else if !res.AmountMatches(100) {
				t.Error("AmountMatches(100) = false for a genuine Amount, want true")
			}
		})
	}
}

// The bare-shape decode bypasses STKCallbackResult.UnmarshalJSON, so its
// identity fields must be normalised by the same call or the same callback
// would produce two different dedup keys depending on which wire shape it
// arrived in.
func TestParseSTKCallbackBareShapeNormalizesPaddedIDs(t *testing.T) {
	paddedBare := []byte(`{"MerchantRequestID":" m-1 ","CheckoutRequestID":" ws_CO_1 ",` +
		`"ResultCode":" 0 ","CallbackMetadata":{"Item":[{"Name":"MpesaReceiptNumber","Value":" RCPT1 "}]}}`)
	res, err := ParseSTKCallback(paddedBare)
	if err != nil {
		t.Fatalf("ParseSTKCallback: %v", err)
	}
	if res.MerchantRequestID != "m-1" || res.CheckoutRequestID != "ws_CO_1" ||
		res.ResultCode.String() != "0" || res.MpesaReceiptNumber() != "RCPT1" {
		t.Fatalf("bare-shape identity fields were not normalised: %+v", res)
	}
	envelope, err := ParseSTKCallback([]byte(`{"Body":{"stkCallback":` + string(paddedBare) + `}}`))
	if err != nil {
		t.Fatalf("ParseSTKCallback envelope: %v", err)
	}
	key := func(r *STKCallbackResult) string {
		return r.CheckoutRequestID + "|" + r.ResultCode.String() + "|" + r.MpesaReceiptNumber()
	}
	if key(res) != key(envelope) {
		t.Fatalf("bare key %q != envelope key %q", key(res), key(envelope))
	}
}
