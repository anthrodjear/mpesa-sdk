package mpesa

// Cross-engine scalar-normalization and case-variant key parity regressions
// (1.0.0 review findings 6 and 7).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Finding 6a: Python/TS trim ResponseCode/ResultCode at the ACK decode
// boundary (coerce_str / coerceWireString), so a padded " 0 " is accepted
// there. Go must normalize trimmed ResponseCode/ResultCode at decode time so
// IsAccepted and Classify match. Tests cover BOTH json.Unmarshal (the decode
// boundary every consumer uses) and the HTTP client path.
func TestACKResponseCodeTrimmedAtDecodeBoundary(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"STKPush padded", `{"ResponseCode":" 0 ","CheckoutRequestID":"ws_CO_1"}`, "0"},
		{"STKPush numeric", `{"ResponseCode":0}`, "0"},
		{"STKQuery padded response", `{"ResponseCode":" 0 ","ResultCode":" 0 "}`, "0"},
		{"Conversation padded", `{"ResponseCode":" 0 ","ConversationID":"AG_1"}`, "0"},
		{"C2BAck padded", `{"OriginatorCoversationID":"x","ResponseCode":" 0 "}`, "0"},
		{"BillAck padded", `{"ResponseCode":" 0 ","BillRefNumber":"INV-1"}`, "0"},
		{"QR padded", `{"ResponseCode":" AG_123 "}`, "AG_123"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			switch tc.name {
			case "STKPush padded", "STKPush numeric":
				var r STKPushResponse
				if err := json.Unmarshal([]byte(tc.body), &r); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if string(r.ResponseCode) != tc.want {
					t.Errorf("ResponseCode = %q, want %q", string(r.ResponseCode), tc.want)
				}
				if !r.IsAccepted() {
					t.Errorf("IsAccepted() = false for ResponseCode %q, want true", string(r.ResponseCode))
				}
			case "STKQuery padded response":
				var r STKQueryResponse
				if err := json.Unmarshal([]byte(tc.body), &r); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if string(r.ResponseCode) != "0" || string(r.ResultCode) != "0" {
					t.Errorf("ResponseCode/ResultCode = %q/%q, want 0/0", r.ResponseCode, r.ResultCode)
				}
				if r.Classify() != ResultClassSuccess {
					t.Errorf("Classify() = %q, want success", r.Classify())
				}
			case "Conversation padded":
				var r ConversationResponse
				if err := json.Unmarshal([]byte(tc.body), &r); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if string(r.ResponseCode) != tc.want {
					t.Errorf("ResponseCode = %q, want %q", r.ResponseCode, tc.want)
				}
			case "C2BAck padded":
				var r C2BAckResponse
				if err := json.Unmarshal([]byte(tc.body), &r); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if string(r.ResponseCode) != tc.want {
					t.Errorf("ResponseCode = %q, want %q", r.ResponseCode, tc.want)
				}
			case "BillAck padded":
				var r BillAckResponse
				if err := json.Unmarshal([]byte(tc.body), &r); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if string(r.ResponseCode) != tc.want {
					t.Errorf("ResponseCode = %q, want %q", r.ResponseCode, tc.want)
				}
			case "QR padded":
				var r QRCodeResponse
				if err := json.Unmarshal([]byte(tc.body), &r); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if string(r.ResponseCode) != tc.want {
					t.Errorf("ResponseCode = %q, want %q", r.ResponseCode, tc.want)
				}
			}
		})
	}
}

// Finding 6a end-to-end: a padded ResponseCode from the gateway decodes as
// accepted and a padded query ResultCode classifies as success/trims.
func TestACKPaddedCodesNormalizedEndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
	mux.HandleFunc(stkPushPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"MerchantRequestID":"m","CheckoutRequestID":"ws_CO_1","ResponseCode":" 0 ","ResponseDescription":"ok","CustomerMessage":"ok"}`))
	})
	mux.HandleFunc(stkQueryPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ResponseCode":" 0 ","ResultCode":" 0 ","ResultDesc":"ok"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := hardeningClient(t, srv.URL, nil)
	push, err := c.STKPush(context.Background(), validSTKPushRequest())
	if err != nil {
		t.Fatalf("STKPush: %v", err)
	}
	if !push.IsAccepted() || string(push.ResponseCode) != "0" {
		t.Errorf("padded push ResponseCode = %q IsAccepted=%t, want 0/true", push.ResponseCode, push.IsAccepted())
	}
	q, err := c.STKQuery(context.Background(), STKQueryRequest{CheckoutRequestID: "ws_CO_1"})
	if err != nil {
		t.Fatalf("STKQuery: %v", err)
	}
	if string(q.ResultCode) != "0" || string(q.ResponseCode) != "0" || q.Classify() != ResultClassSuccess {
		t.Errorf("padded query ResponseCode=%q ResultCode=%q Classify=%q, want 0/0/success", q.ResponseCode, q.ResultCode, q.Classify())
	}
}

// Finding 6a: a padded ACK identity field is not trimmed if it is not an
// ACK status field? The trim targets ResponseCode/ResultCode only — gateway
// descriptions/messages remain verbatim. This pins the boundary.
func TestACKDescriptionsNotRewritten(t *testing.T) {
	var r STKPushResponse
	if err := json.Unmarshal([]byte(`{"ResponseCode":" 0 ","ResponseDescription":" padded desc ","CustomerMessage":" msg "}`), &r); err != nil {
		t.Fatal(err)
	}
	if string(r.ResponseCode) != "0" {
		t.Errorf("ResponseCode = %q, want 0", r.ResponseCode)
	}
	if r.ResponseDescription != " padded desc " || r.CustomerMessage != " msg " {
		t.Errorf("descriptions were rewritten: %q / %q", r.ResponseDescription, r.CustomerMessage)
	}
}

// Finding 6b: AsyncResultBody scalars are trimmed at parse time like Python
// coerce_str / TS coerceWireString, on both envelope and any testing shape.
// Padded Amount stays refused (no blanket trim).
func TestAsyncResultScalarsTrimmedAtParse(t *testing.T) {
	body := []byte(`{"Result":{` +
		`"ResultType":0,` +
		`"ResultCode":" 0 ",` +
		`"ResultDesc":" ok ",` +
		`"OriginatorConversationID":" o-1 ",` +
		`"ConversationID":" AG_1 ",` +
		`"TransactionID":" SG1 ",` +
		`"ResultParameters":{"ResultParameter":[{"Key":"TransactionAmount","Value":" 100 "},{"Key":"TransactionReceipt","Value":" RCPT1 "}]}}}`)
	res, err := ParseAsyncResultBody(body)
	if err != nil {
		t.Fatalf("ParseAsyncResultBody: %v", err)
	}
	got := res.Result
	if got.ResultCode.String() != "0" || got.ResultDesc != "ok" ||
		got.OriginatorConversationID != "o-1" || got.ConversationID != "AG_1" ||
		got.TransactionID != "SG1" {
		t.Errorf("untrimmed async scalars: code=%q desc=%q ocid=%q conv=%q txn=%q",
			got.ResultCode, got.ResultDesc, got.OriginatorConversationID, got.ConversationID, got.TransactionID)
	}
	if got.Classify() != ResultClassSuccess {
		t.Errorf("Classify() = %q, want success", got.Classify())
	}
	// Padded Amount must stay refused through the strict accessor.
	if got.AmountMatches(100) {
		t.Error("AmountMatches(100) = true for whitespace-padded TransactionAmount, want false")
	}
	if _, ok := got.Amount(); ok {
		t.Error("Amount() accepted a whitespace-padded TransactionAmount")
	}
	// ResultType stays a FlexString string (semantics unchanged).
	if got.ResultType.String() != "0" {
		t.Errorf("ResultType = %q, want 0", got.ResultType.String())
	}
}

// Finding 6b: json.Unmarshal directly into AsyncResult / AsyncResultBody also
// trims (UnmarshalJSON is the decode boundary).
func TestAsyncResultDirectUnmarshalTrimsScalars(t *testing.T) {
	var res AsyncResult
	if err := json.Unmarshal([]byte(`{"Result":{"ResultType":0,"ResultCode":" 1032 ","ResultDesc":" d ","OriginatorConversationID":" o ","ConversationID":" c ","TransactionID":" t "}}`), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if res.Result.ResultCode.String() != "1032" || res.Result.OriginatorConversationID != "o" ||
		res.Result.ConversationID != "c" || res.Result.TransactionID != "t" || res.Result.ResultDesc != "d" {
		t.Errorf("direct-unmarshal scalars not trimmed: %+v", res.Result)
	}
}

// Finding 7: case-variant section/item keys must not be silently accepted via
// encoding/json's case-insensitive matching. Python/TS use exact dict lookups
// (lowercase callbackmetadata/resultparameters yields EMPTY metadata/params).
// Go aligns with exact lookup: a case-variant CallbackMetadata / Item / Name /
// Value (and ResultParameters / ResultParameter / Key / Value) must yield the
// same empty result (or be rejected) — never be populated.
func TestCaseVariantMetadataKeysNotAccepted(t *testing.T) {
	// Callback: lowercase callbackmetadata -> empty metadata, NOT populated.
	res, err := ParseSTKCallback([]byte(`{"Body":{"stkCallback":{` +
		`"MerchantRequestID":"m","CheckoutRequestID":"ws_CO_1","ResultCode":0,"ResultDesc":"ok",` +
		`"callbackmetadata":{"Item":[{"Name":"Amount","Value":100},{"Name":"MpesaReceiptNumber","Value":"RCPT"}]}}}}`))
	if err == nil {
		if md := res.MetadataMap(); len(md) != 0 {
			t.Errorf("case-variant callbackmetadata populated metadata: %v (want exact-case empty)", md)
		}
		if res.AmountMatches(100) {
			t.Error("case-variant callbackmetadata matched Amount, want empty metadata")
		}
	} else if !strings.Contains(err.Error(), "case-variant") {
		t.Errorf("rejection error %q does not name case-variant", err.Error())
	}

	// Callback: lowercase item/name/value keys must not populate metadata.
	res, err = ParseSTKCallback([]byte(`{"Body":{"stkCallback":{` +
		`"MerchantRequestID":"m","CheckoutRequestID":"ws_CO_1","ResultCode":0,"ResultDesc":"ok",` +
		`"CallbackMetadata":{"item":[{"name":"Amount","value":100},{"name":"MpesaReceiptNumber","value":"RCPT"}]}}}}`))
	if err == nil {
		if md := res.MetadataMap(); len(md) != 0 {
			t.Errorf("case-variant item/name/value populated metadata: %v (want exact-case empty)", md)
		}
	} else if !strings.Contains(err.Error(), "case-variant") {
		t.Errorf("rejection error %q does not name case-variant", err.Error())
	}

	// Callback exact control: exact-case still populates.
	res, err = ParseSTKCallback([]byte(`{"Body":{"stkCallback":{` +
		`"MerchantRequestID":"m","CheckoutRequestID":"ws_CO_1","ResultCode":0,"ResultDesc":"ok",` +
		`"CallbackMetadata":{"Item":[{"Name":"Amount","Value":100},{"Name":"MpesaReceiptNumber","Value":"RCPT"}]}}}}`))
	if err != nil {
		t.Fatalf("exact callback rejected: %v", err)
	}
	if md := res.MetadataMap(); md["MpesaReceiptNumber"] != "RCPT" {
		t.Errorf("exact callback metadata = %v, want receipt RCPT", md)
	}

	// Async: lowercase resultparameters -> empty params, not populated.
	ares, err := ParseAsyncResultBody([]byte(`{"Result":{` +
		`"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t",` +
		`"resultparameters":{"ResultParameter":[{"Key":"TransactionAmount","Value":100},{"Key":"TransactionReceipt","Value":"RCPT"}]}}}`))
	if err == nil {
		if params := ares.Result.Parameters(); len(params) != 0 {
			t.Errorf("case-variant resultparameters populated params: %v (want exact-case empty)", params)
		}
		if ares.Result.AmountMatches(100) {
			t.Error("case-variant resultparameters matched Amount, want empty params")
		}
	} else if !strings.Contains(err.Error(), "case-variant") {
		t.Errorf("rejection error %q does not name case-variant", err.Error())
	}

	// Async: lowercase resultparameter/key/value must not populate params.
	ares, err = ParseAsyncResultBody([]byte(`{"Result":{` +
		`"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t",` +
		`"ResultParameters":{"resultparameter":[{"key":"TransactionAmount","value":100},{"key":"TransactionReceipt","value":"RCPT"}]}}}`))
	if err == nil {
		if params := ares.Result.Parameters(); len(params) != 0 {
			t.Errorf("case-variant resultparameter/key/value populated params: %v (want exact-case empty)", params)
		}
	} else if !strings.Contains(err.Error(), "case-variant") {
		t.Errorf("rejection error %q does not name case-variant", err.Error())
	}

	// Async exact control.
	ares, err = ParseAsyncResultBody([]byte(`{"Result":{` +
		`"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t",` +
		`"ResultParameters":{"ResultParameter":[{"Key":"TransactionAmount","Value":100},{"Key":"TransactionReceipt","Value":"RCPT"}]}}}`))
	if err != nil {
		t.Fatalf("exact async rejected: %v", err)
	}
	if ares.Result.Parameters()["TransactionReceipt"] != "RCPT" {
		t.Errorf("exact async params = %v, want receipt RCPT", ares.Result.Parameters())
	}
}

// Finding 7 shape parity: non-object CallbackMetadata / ResultParameters and
// non-list Item/ResultParameter are malformed shapes — align with Python's
// ValueError by rejecting loudly (Go previously either errored at JSON decode
// or silently zeroed).
func TestNonObjectMetadataAndParameterSectionsRejected(t *testing.T) {
	cbBodies := map[string]string{
		"CallbackMetadata scalar": `{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok","CallbackMetadata":"x"}}}`,
		"CallbackMetadata array":  `{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok","CallbackMetadata":[]}}}`,
		"Item scalar":             `{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok","CallbackMetadata":{"Item":"x"}}}}`,
		"Item object":             `{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok","CallbackMetadata":{"Item":{"Name":"Amount","Value":1}}}}}`,
	}
	for name, body := range cbBodies {
		if res, err := ParseSTKCallback([]byte(body)); err == nil {
			t.Errorf("%s: accepted, want shape rejection (res=%+v)", name, res)
		}
	}
	asBodies := map[string]string{
		"ResultParameters scalar": `{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t","ResultParameters":"x"}}`,
		"ResultParameters array":  `{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t","ResultParameters":[]}}`,
		"ResultParameter scalar":  `{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t","ResultParameters":{"ResultParameter":"x"}}}`,
		"ResultParameter object":  `{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t","ResultParameters":{"ResultParameter":{"Key":"TransactionAmount","Value":1}}}}`,
	}
	for name, body := range asBodies {
		if res, err := ParseAsyncResultBody([]byte(body)); err == nil {
			t.Errorf("%s: accepted, want shape rejection (res=%+v)", name, res)
		}
	}
}
