package mpesa

// U-GO verified-fixes pins (2026-12-11 plan): C1/C2 scalar probes, C3
// ResponseCode coercion, C4 tolerant expires_in at the OAuth boundary,
// ResultCode bare-number de-junking, value-free coercion errors,
// GeneratePassword year<=1 rejection, bearer control-char rejection.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- ResultCode bare-number de-junking (FlexString) -------------------------

// Bare integral number tokens canonicalise ("0.0" -> "0", "1e2" -> "100");
// quoted strings are NOT de-junked, and non-integral / huge bare tokens keep
// their wire spelling.
func TestFlexStringDejunksBareIntegralNumbers(t *testing.T) {
	cases := []struct{ in, want string }{
		{`0.0`, "0"},
		{`1e2`, "100"},
		{`1.0`, "1"},
		{`-0.0`, "0"},
		{`1032`, "1032"},
		{`1.5`, "1.5"},
		{`"0.0"`, "0.0"}, // quoted: stays verbatim (classification handles it)
		{`"1e2"`, "1e2"},
		{`1e30`, "1e30"}, // beyond exact-int range: keep wire spelling
	}
	for _, tc := range cases {
		var fs FlexString
		if err := json.Unmarshal([]byte(tc.in), &fs); err != nil {
			t.Errorf("FlexString(%s) error: %v", tc.in, err)
			continue
		}
		if fs.String() != tc.want {
			t.Errorf("FlexString(%s) = %q, want %q", tc.in, fs.String(), tc.want)
		}
	}
}

// --- C9: coercion errors are value-free (type/length only) ------------------

func TestCoercionErrorsAreValueFree(t *testing.T) {
	const secret = "SUPERSECRETTOKEN12345"
	var fs FlexString
	err := json.Unmarshal([]byte(`{"k":"`+secret+`"}`), &fs)
	if err == nil {
		t.Fatal("FlexString(object) accepted, want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("FlexString error echoes the value: %q", err)
	}
	var fi FlexInt64
	err = json.Unmarshal([]byte(`"`+secret+`"`), &fi)
	if err == nil {
		t.Fatal("FlexInt64(alpha string) accepted, want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("FlexInt64 error echoes the value: %q", err)
	}
	if !strings.Contains(err.Error(), "bytes") {
		t.Errorf("FlexInt64 error must report length only: %q", err)
	}
}

// --- C3: ResponseCode coerces bare numbers ----------------------------------

func TestResponseCodeCoercesBareNumbers(t *testing.T) {
	var push STKPushResponse
	if err := json.Unmarshal([]byte(`{"ResponseCode":0,"CheckoutRequestID":"ws_CO_1"}`), &push); err != nil {
		t.Fatalf("decode STKPushResponse numeric ResponseCode: %v", err)
	}
	if !push.IsAccepted() {
		t.Errorf("numeric ResponseCode 0 must be accepted, got %q", string(push.ResponseCode))
	}
	var conv ConversationResponse
	if err := json.Unmarshal([]byte(`{"ResponseCode":0.0,"ConversationID":"AG_1"}`), &conv); err != nil {
		t.Fatalf("decode ConversationResponse 0.0 ResponseCode: %v", err)
	}
	if string(conv.ResponseCode) != "0" {
		t.Errorf("ConversationResponse.ResponseCode = %q, want %q", string(conv.ResponseCode), "0")
	}
	var ack C2BAckResponse
	if err := json.Unmarshal([]byte(`{"ResponseCode":0}`), &ack); err != nil {
		t.Fatalf("decode C2BAckResponse numeric ResponseCode: %v", err)
	}
	var bill BillAckResponse
	if err := json.Unmarshal([]byte(`{"ResponseCode":0}`), &bill); err != nil {
		t.Fatalf("decode BillAckResponse numeric ResponseCode: %v", err)
	}
	var qr QRCodeResponse
	if err := json.Unmarshal([]byte(`{"ResponseCode":12345}`), &qr); err != nil {
		t.Fatalf("decode QRCodeResponse numeric ResponseCode: %v", err)
	}
	if string(qr.ResponseCode) != "12345" {
		t.Errorf("QRCodeResponse.ResponseCode = %q, want %q", string(qr.ResponseCode), "12345")
	}
	var q STKQueryResponse
	if err := json.Unmarshal([]byte(`{"ResponseCode":0,"ResultCode":1032}`), &q); err != nil {
		t.Fatalf("decode STKQueryResponse numeric ResponseCode: %v", err)
	}
	if string(q.ResponseCode) != "0" {
		t.Errorf("STKQueryResponse.ResponseCode = %q, want %q", string(q.ResponseCode), "0")
	}
}

// --- C4: tolerant expires_in at the OAuth boundary --------------------------

// Garbage expires_in spellings must never hard-fail the OAuth decode: they
// fall back to the 50-minute cadence. A strict-int string keeps its TTL.
func TestOAuthGarbageExpiresInFallsBackEndToEnd(t *testing.T) {
	cases := []struct {
		name string
		body string
		want time.Duration // cadence offset from fixedClock
	}{
		{"quoted decimal string", `{"access_token":"tok","expires_in":"120.0"}`, 50 * time.Minute},
		{"quoted exponent string", `{"access_token":"tok","expires_in":"1e3"}`, 50 * time.Minute},
		{"quoted overflow", `{"access_token":"tok","expires_in":"9223372036854775808"}`, 50 * time.Minute},
		{"quoted alpha", `{"access_token":"tok","expires_in":"soon"}`, 50 * time.Minute},
		{"bare huge exponent", `{"access_token":"tok","expires_in":1e30}`, 50 * time.Minute},
		{"bare non-integral", `{"access_token":"tok","expires_in":1.5}`, 50 * time.Minute},
		{"strict int string control", `{"access_token":"tok","expires_in":"120"}`, time.Minute},
		{"bare number 120", `{"access_token":"tok","expires_in":120}`, time.Minute},
		{"bare number control", `{"access_token":"tok","expires_in":3599}`, 50 * time.Minute}, // clamped
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			mux := http.NewServeMux()
			mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()
			c := testClient(t, srv.URL)
			tok, err := c.Token(context.Background())
			if err != nil {
				t.Fatalf("Token() with expires_in body %s: %v", body, err)
			}
			if tok != "tok" {
				t.Fatalf("token = %q, want tok", tok)
			}
			if want := fixedClock.Add(tc.want); !c.tokenExpiry.Equal(want) {
				t.Errorf("tokenExpiry = %v, want %v (cadence %v from fixedClock)", c.tokenExpiry, want, tc.want)
			}
		})
	}
}

// A bearer carrying control characters is refused at decode and never cached.
func TestOAuthRejectsControlCharBearer(t *testing.T) {
	hits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"access_token\":\"tok\\u0001INJECTED\",\"expires_in\":\"3599\"}"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(t, srv.URL)
	_, err := c.Token(context.Background())
	if err == nil {
		t.Fatal("control-char bearer was accepted and cached")
	}
	if strings.Contains(err.Error(), "INJECTED") {
		t.Errorf("error echoes bearer material: %q", err)
	}
	if len(c.tokenBytes) != 0 {
		t.Fatal("control-char bearer was cached")
	}
	// A second call must re-attempt OAuth (nothing cached), not serve the bad token.
	if _, err := c.Token(context.Background()); err == nil {
		t.Fatal("second Token() served the rejected bearer")
	}
	if hits != 2 {
		t.Errorf("oauth hits = %d, want 2 (rejected token never cached)", hits)
	}
}

// --- GeneratePassword year<=1 ------------------------------------------------

func TestGeneratePasswordRejectsYearOneInstants(t *testing.T) {
	for _, tm := range []time.Time{
		time.Date(1, 6, 15, 12, 0, 0, 0, time.UTC),
		time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC),
	} {
		if pw, ts, err := GeneratePassword(testShortcode, testPasskey, tm); err == nil {
			t.Errorf("GeneratePassword(%v) = (%q, %q), want year<=1 rejection", tm, pw, ts)
		}
	}
	if _, ts, err := GeneratePassword(testShortcode, testPasskey, time.Date(2, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil || ts != "00020101030000" {
		t.Errorf("year-2 instant must still derive: ts=%q err=%v", ts, err)
	}
}

// --- C1: STK callback requires all four scalars, exact-case -----------------

func TestParseSTKCallbackRequiresFourScalars(t *testing.T) {
	full := map[string]string{
		"MerchantRequestID": `"m-1"`,
		"CheckoutRequestID": `"ws_CO_1"`,
		"ResultCode":        `0`,
		"ResultDesc":        `"ok"`,
	}
	build := func(drop string, envelope bool) []byte {
		var parts []string
		for k, v := range full {
			if k == drop {
				continue
			}
			parts = append(parts, `"`+k+`":`+v)
		}
		inner := "{" + strings.Join(parts, ",") + "}"
		if envelope {
			return []byte(`{"Body":{"stkCallback":` + inner + `}}`)
		}
		return []byte(inner)
	}
	for _, drop := range []string{"MerchantRequestID", "CheckoutRequestID", "ResultCode", "ResultDesc"} {
		for _, env := range []bool{true, false} {
			res, err := ParseSTKCallback(build(drop, env))
			if err == nil {
				t.Errorf("missing %s (envelope=%t) accepted: %+v", drop, env, res)
			} else if !strings.Contains(err.Error(), drop) {
				t.Errorf("missing %s (envelope=%t) error %q does not name the scalar", drop, env, err)
			}
		}
	}
	// Control: the full body parses in both shapes.
	for _, env := range []bool{true, false} {
		if _, err := ParseSTKCallback(build("", env)); err != nil {
			t.Errorf("full scalar body (envelope=%t) rejected: %v", env, err)
		}
	}
}

func TestParseSTKCallbackRejectsEmptyInnerAndCaseVariants(t *testing.T) {
	cases := map[string]string{
		"empty inner envelope": `{"Body":{"stkCallback":{}}}`,
		"lowercase keys":       `{"Body":{"stkCallback":{"merchantrequestid":"m","checkoutrequestid":"c","resultcode":0,"resultdesc":"ok"}}}`,
		"uppercase resultcode": `{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","RESULTCODE":0,"ResultDesc":"ok"}}}`,
		"bare lowercase":       `{"merchantrequestid":"m","checkoutrequestid":"c","resultcode":0,"resultdesc":"ok"}`,
		"exact plus variant":   `{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"resultcode":0,"ResultDesc":"ok"}}}`,
	}
	for name, body := range cases {
		res, err := ParseSTKCallback([]byte(body))
		if err == nil {
			t.Errorf("%s: accepted, want rejection (res=%+v)", name, res)
		}
	}
}

// --- C2: async result requires all six scalars -------------------------------

func TestParseAsyncResultBodyRequiresSixScalars(t *testing.T) {
	full := map[string]string{
		"ResultType":               `0`,
		"ResultCode":               `0`,
		"ResultDesc":               `"ok"`,
		"OriginatorConversationID": `"o-1"`,
		"ConversationID":           `"AG_1"`,
		"TransactionID":            `"SG1"`,
	}
	build := func(drop string) []byte {
		var parts []string
		for k, v := range full {
			if k == drop {
				continue
			}
			parts = append(parts, `"`+k+`":`+v)
		}
		return []byte(`{"Result":{` + strings.Join(parts, ",") + `}}`)
	}
	for drop := range full {
		res, err := ParseAsyncResultBody(build(drop))
		if err == nil {
			t.Errorf("missing %s accepted: %+v", drop, res)
		} else if !strings.Contains(err.Error(), drop) {
			t.Errorf("missing %s error %q does not name the scalar", drop, err)
		}
	}
	if _, err := ParseAsyncResultBody(build("")); err != nil {
		t.Errorf("full six-scalar body rejected: %v", err)
	}
	if _, err := ParseAsyncResultBody([]byte(`{"Result":{}}`)); err == nil {
		t.Error("empty Result object accepted, want six-scalar rejection")
	}
}

// --- AsyncResultBody.Classify() pin ------------------------------------------

func TestAsyncResultBodyClassifyPins(t *testing.T) {
	mk := func(code string) AsyncResultBody {
		body := []byte(`{"Result":{"ResultType":0,"ResultCode":` + code +
			`,"ResultDesc":"ok","OriginatorConversationID":"o-1","ConversationID":"AG_1","TransactionID":"SG1"}}`)
		res, err := ParseAsyncResultBody(body)
		if err != nil {
			t.Fatalf("ParseAsyncResultBody(code=%s): %v", code, err)
		}
		return res.Result
	}
	cases := []struct {
		code string
		want ResultClass
	}{
		{`0`, ResultClassSuccess},
		{`"0"`, ResultClassSuccess},
		{`0.0`, ResultClassSuccess}, // bare-number de-junk lands on "0"
		{`1032`, ResultClassFailure},
		{`"2001"`, ResultClassFailure},
		{`1037`, ResultClassIndeterminate},
		{`"SFC_IC0003"`, ResultClassIndeterminate},
	}
	for _, tc := range cases {
		if got := mk(tc.code).Classify(); got != tc.want {
			t.Errorf("AsyncResultBody{ResultCode:%s}.Classify() = %q, want %q", tc.code, got, tc.want)
		}
	}
	// errors import guard for chunk-local helpers in later tests.
	_ = errors.Is
}

// --- C5: unconditional 10^12 amount magnitude guard --------------------------

func unlimitedTestLimits() TransactionLimits {
	u := ServiceLimits{MaxPerTransaction: Limit(0), MaxPerDay: Limit(0)}
	return TransactionLimits{STK: u, C2B: u, B2C: u, Reversal: u, QR: u, B2B: u, Tax: u, Bill: u, Default: u}
}

func TestAmountMagnitudeGuardIsUnconditional(t *testing.T) {
	limits := unlimitedTestLimits()
	const over = 1_000_000_000_001
	cases := []struct {
		name string
		call func() error
	}{
		{"STK", func() error { r := stkAmount(over); return r.ValidateWithLimits(limits) }},
		{"B2C", func() error { r := b2cAmount(over); return r.ValidateWithLimits(limits) }},
		{"Reversal", func() error { r := reversalAmount(over); return r.ValidateWithLimits(limits) }},
		{"C2BSimulate", func() error { r := c2bAmount(over); return r.ValidateWithLimits(limits) }},
		{"QR", func() error { r := qrAmount(over); return r.ValidateWithLimits(limits) }},
		{"B2B", func() error {
			r := validB2BRequest()
			r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
			r.Amount = over
			return r.ValidateWithLimits(limits)
		}},
		{"Tax", func() error {
			r := validTaxRequest()
			r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
			r.Amount = over
			return r.ValidateWithLimits(limits)
		}},
		{"BillRegister", func() error {
			r := validBillRegisterRequest()
			r.Amount = over
			return r.ValidateWithLimits(limits)
		}},
		{"BillUpdate supplied", func() error {
			r := BillUpdateRequest{ShortCode: testShortcode, BillRefNumber: "INV-1", Amount: over}
			return r.ValidateWithLimits(limits)
		}},
	}
	for _, tc := range cases {
		err := tc.call()
		if err == nil {
			t.Errorf("%s: amount %d accepted under unlimited limits, want 10^12 guard", tc.name, over)
		} else if !strings.Contains(err.Error(), "exceeds the maximum supported amount") {
			t.Errorf("%s: error %q does not name the magnitude guard", tc.name, err)
		}
	}
	// Boundary: exactly 10^12 passes, and BillUpdate amount 0 (unset) passes.
	stkAtCap := stkAmount(1_000_000_000_000)
	if err := stkAtCap.ValidateWithLimits(limits); err != nil {
		t.Errorf("STK at exactly 10^12 rejected: %v", err)
	}
	if err := (&BillUpdateRequest{ShortCode: testShortcode, BillRefNumber: "INV-1"}).ValidateWithLimits(limits); err != nil {
		t.Errorf("BillUpdate with unset amount rejected: %v", err)
	}
	if err := (&BillUpdateRequest{ShortCode: testShortcode, BillRefNumber: "INV-1", Amount: 1_000_000_000_000}).ValidateWithLimits(limits); err != nil {
		t.Errorf("BillUpdate at exactly 10^12 rejected: %v", err)
	}
}

// --- C7: trimmed Remarks value is assigned -----------------------------------

func TestRemarksTrimmedValueIsAssigned(t *testing.T) {
	b2c := b2cAmount(100)
	b2c.Remarks = "  payout  "
	if err := b2c.ValidateWithLimits(DefaultTransactionLimits()); err != nil {
		t.Fatalf("B2C validate: %v", err)
	}
	if b2c.Remarks != "payout" {
		t.Errorf("B2C Remarks = %q, want trimmed %q", b2c.Remarks, "payout")
	}
	tx := TransactionStatusRequest{
		Initiator: "i", SecurityCredential: "c", TransactionID: "R1", PartyA: "600992",
		Remarks: "  ok  ", ResultURL: "https://a.com/r", QueueTimeOutURL: "https://a.com/t",
	}
	if err := tx.Validate(); err != nil {
		t.Fatalf("TransactionStatus validate: %v", err)
	}
	if tx.Remarks != "ok" {
		t.Errorf("TransactionStatus Remarks = %q, want trimmed", tx.Remarks)
	}
	rev := reversalAmount(100)
	rev.Remarks = "  wrong deposit  "
	if err := rev.Validate(); err != nil {
		t.Fatalf("Reversal validate: %v", err)
	}
	if rev.Remarks != "wrong deposit" {
		t.Errorf("Reversal Remarks = %q, want trimmed", rev.Remarks)
	}
	bal := AccountBalanceRequest{
		Initiator: "i", SecurityCredential: "c", PartyA: "600992", Remarks: "  eod  ",
		ResultURL: "https://a.com/r", QueueTimeOutURL: "https://a.com/t",
	}
	if err := bal.Validate(); err != nil {
		t.Fatalf("AccountBalance validate: %v", err)
	}
	if bal.Remarks != "eod" {
		t.Errorf("AccountBalance Remarks = %q, want trimmed", bal.Remarks)
	}
}

// --- C9: validation echoes are length-only -----------------------------------

func TestValidationEchoesAreLengthOnly(t *testing.T) {
	err := requireIdentifierType("IdentifierType", "SECRETVALUE99", orgShortcodeIdentifierTypes, IdentifierOrgShortcode)
	if err == nil || strings.Contains(err.Error(), "SECRETVALUE99") {
		t.Errorf("identifier-type error echoes the value: %v", err)
	}
	r := validSTKPushRequest()
	r.TransactionType = "CustomerSECRETOnline"
	r.BusinessShortCode = testShortcode
	r.PartyB = testShortcode
	if err := r.Validate(); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("TransactionType error echoes the value: %v", err)
	}
	b2c := b2cAmount(100)
	b2c.CommandID = "SendSECRETMoney"
	if err := b2c.ValidateWithLimits(DefaultTransactionLimits()); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("CommandID error echoes the value: %v", err)
	}
	badCfg := Config{ConsumerKey: "k", ConsumerSecret: "s", Shortcode: "254712345678SECRET"}
	if err := badCfg.Validate(); err == nil || strings.Contains(err.Error(), "254712345678") {
		t.Errorf("shortcode error echoes the value: %v", err)
	}
}

// --- C11: separator grammar (sep* between any digits, wider class) ----------

func TestSeparatorGrammarWidens(t *testing.T) {
	cases := []struct{ name, in string }{
		{"digits split inside 254 prefix", "payer 2 5 4 7 0 5 9 1 2 6 4 5 end"},
		{"en dash in MSISDN", "payer 2547\u201305912645 end"},
		{"word joiner in prefix", "payer 25\u20604705912645 end"},
		{"BOM in receipt", "receipt NLJ7\ufeffRT61SV end"},
		{"em dash in receipt", "receipt NLJ7\u2014RT61SV end"},
		{"multiple separators", "payer 2547--05912645 end"},
		{"split 0-form", "payer 0 712345678 end"},
		{"split plus form", "payer +254 705912645 end"},
	}
	for _, tc := range cases {
		got := scrubPII(tc.in)
		if !strings.Contains(got, redactedMarker) {
			t.Errorf("%s: scrubPII(%q) = %q, want redaction", tc.name, tc.in, got)
		}
		if !strings.HasPrefix(got, "payer ") && !strings.HasPrefix(got, "receipt ") {
			t.Errorf("%s: surrounding text lost: %q", tc.name, got)
		}
	}
	// Widening must not over-redact diagnostics.
	for _, safe := range []string{"254 379", "401.003.01", "20241231123059", "600992", "250000 KES"} {
		if got := scrubPII(safe); got != safe {
			t.Errorf("scrubPII over-redacted %q -> %q", safe, got)
		}
	}
}

// --- Safe renders for sync ACKs / sub-objects --------------------------------

func TestSyncACKRendersScrubPII(t *testing.T) {
	subjects := []struct {
		name    string
		render  func() []string
		logSafe func() map[string]any
	}{
		{"STKPushResponse", func() []string {
			v := STKPushResponse{MerchantRequestID: hostileReceipt, CheckoutRequestID: hostileMSISDN,
				ResponseCode: "0", ResponseDescription: "payer " + hostileMSISDN, CustomerMessage: "receipt " + hostileReceipt}
			return []string{fmtSprintfV(v), fmtSprintfPlusV(v), fmtSprintfHashV(v), fmtSprintfV(&v), v.String(), v.GoString()}
		}, func() map[string]any {
			return STKPushResponse{MerchantRequestID: hostileReceipt, ResponseDescription: hostileMSISDN}.LogSafe()
		}},
		{"STKQueryResponse", func() []string {
			v := STKQueryResponse{ResponseCode: "0", ResponseDescription: hostileMSISDN, MerchantRequestID: hostileReceipt,
				CheckoutRequestID: hostileMSISDN, ResultCode: FlexString(hostileReceipt), ResultDesc: hostileMSISDN}
			return []string{fmtSprintfV(v), fmtSprintfPlusV(v), fmtSprintfHashV(v), fmtSprintfV(&v), v.String(), v.GoString()}
		}, func() map[string]any {
			return STKQueryResponse{ResultDesc: hostileMSISDN}.LogSafe()
		}},
		{"ConversationResponse", func() []string {
			v := ConversationResponse{OriginatorConversationID: hostileMSISDN, ConversationID: hostileReceipt,
				ResponseCode: "0", ResponseDescription: hostileMSISDN}
			return []string{fmtSprintfV(v), fmtSprintfPlusV(v), fmtSprintfHashV(v), fmtSprintfV(&v), v.String(), v.GoString()}
		}, func() map[string]any {
			return ConversationResponse{ResponseDescription: hostileReceipt}.LogSafe()
		}},
		{"C2BAckResponse", func() []string {
			v := C2BAckResponse{OriginatorConversationID: hostileMSISDN, ResponseCode: "0", ResponseDescription: hostileReceipt}
			return []string{fmtSprintfV(v), fmtSprintfPlusV(v), fmtSprintfHashV(v), fmtSprintfV(&v), v.String(), v.GoString()}
		}, func() map[string]any {
			return C2BAckResponse{ResponseDescription: hostileMSISDN}.LogSafe()
		}},
		{"BillAckResponse", func() []string {
			v := BillAckResponse{ResponseCode: "0", ResponseDescription: hostileMSISDN, ConversationID: hostileReceipt,
				OriginatorConversationID: hostileMSISDN, BillRefNumber: hostileReceipt}
			return []string{fmtSprintfV(v), fmtSprintfPlusV(v), fmtSprintfHashV(v), fmtSprintfV(&v), v.String(), v.GoString()}
		}, func() map[string]any {
			return BillAckResponse{BillRefNumber: hostileMSISDN}.LogSafe()
		}},
		{"QRCodeResponse", func() []string {
			v := QRCodeResponse{ResponseCode: hostileReceipt, RequestID: hostileMSISDN,
				ResponseDescription: hostileMSISDN, QRCode: strings.Repeat("A", 64) + hostileMSISDN + hostileReceipt}
			return []string{fmtSprintfV(v), fmtSprintfPlusV(v), fmtSprintfHashV(v), fmtSprintfV(&v), v.String(), v.GoString()}
		}, func() map[string]any {
			return QRCodeResponse{QRCode: hostileMSISDN}.LogSafe()
		}},
	}
	for _, s := range subjects {
		t.Run(s.name, func(t *testing.T) {
			for _, rendered := range s.render() {
				assertPIIFree(t, s.name, rendered)
			}
			assertSafeMap(t, s.name, s.logSafe())
		})
	}
	// The QR payload itself must never render — length only.
	qr := QRCodeResponse{QRCode: strings.Repeat("A", 64)}
	if strings.Contains(qr.String(), strings.Repeat("A", 64)) {
		t.Errorf("QRCodeResponse.String() leaks the QR payload: %q", qr.String())
	}
	if !strings.Contains(qr.String(), "QRCodeLen:64") {
		t.Errorf("QRCodeResponse.String() = %q, want QRCodeLen:64", qr.String())
	}
}

func TestBalanceSegmentRenderScrubs(t *testing.T) {
	seg := BalanceSegment{
		AccountName: hostileMSISDN + " Acct", Currency: "KES",
		Available: 1, Uncleared: 2, Reserved: 3, Min: 4,
		Raw: hostileMSISDN + "|KES|1|2|3|4 " + hostileReceipt,
	}
	for _, rendered := range []string{
		fmtSprintfV(seg), fmtSprintfPlusV(seg), fmtSprintfHashV(seg),
		fmtSprintfV(&seg), seg.String(), seg.GoString(),
	} {
		assertPIIFree(t, "BalanceSegment", rendered)
	}
	assertSafeMap(t, "BalanceSegment", seg.LogSafe())
}

func TestResultSubObjectRendersScrubPII(t *testing.T) {
	body := []byte(`{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok",` +
		`"OriginatorConversationID":"o-1","ConversationID":"AG_1","TransactionID":"SG1",` +
		`"ResultParameters":{"ResultParameter":[` +
		`{"Key":"PhoneNumber","Value":"` + hostileMSISDN + `"},` +
		`{"Key":"Receipt","Value":"` + hostileReceipt + `"}]},` +
		`"ReferenceData":{"ReferenceItem":[{"Key":"Memo","Value":"payer ` + hostileMSISDN + `"}]}}}`)
	res, err := ParseAsyncResultBody(body)
	if err != nil {
		t.Fatalf("ParseAsyncResultBody: %v", err)
	}
	param := res.Result.ResultParameters.ResultParameter[0]
	ref := res.Result.ReferenceData.ReferenceItem[0]
	for _, rendered := range []string{
		fmtSprintfV(param), fmtSprintfPlusV(param), fmtSprintfHashV(&param),
		fmtSprintfV(ref), fmtSprintfPlusV(&ref), fmtSprintfHashV(ref),
		fmtSprintfV(res.Result.ReferenceData), fmtSprintfPlusV(res.Result.ReferenceData),
		fmtSprintfV(res.Result.ResultParameters),
	} {
		assertPIIFree(t, "result sub-object", rendered)
	}
	assertSafeMap(t, "ResultParameter", param.LogSafe())
	assertSafeMap(t, "ReferenceItem", ref.LogSafe())
	assertSafeMap(t, "ReferenceData", res.Result.ReferenceData.LogSafe())
	assertSafeMap(t, "ResultParameters", res.Result.ResultParameters.LogSafe())
}

// --- Recursive SafeMetadataMap incl. keys + RawMessage decode-or-redact ------

func TestSafeMetadataMapRecursiveKeysAndRawMessage(t *testing.T) {
	res := STKCallbackResult{CallbackMetadata: &CallbackMetadata{Item: []MetadataItem{
		{Name: hostileMSISDN, Value: json.RawMessage(`"x"`)},
		{Name: "Obj", Value: json.RawMessage(`{"phone":"254712345678","list":["NLJ7RT61SV",254712345678],"254712345678":"v"}`)},
		{Name: "Arr", Value: json.RawMessage(`[254712345678,"NLJ7RT61SV"]`)},
		{Name: "Bad", Value: json.RawMessage(`not json`)},
		{Name: "Plain", Value: json.RawMessage(`"hello"`)},
	}}}
	safe := res.SafeMetadataMap()
	b, _ := json.Marshal(safe)
	assertPIIFree(t, "SafeMetadataMap", string(b))
	for k := range safe {
		if strings.Contains(k, hostileMSISDN) {
			t.Errorf("SafeMetadataMap key leaks MSISDN: %q", k)
		}
	}
	if safe["Bad"] != redactedMarker {
		t.Errorf("undecodable RawMessage = %#v, want %s (decode-or-redact)", safe["Bad"], redactedMarker)
	}
	obj, ok := safe["Obj"].(map[string]any)
	if !ok {
		t.Fatalf("Obj value type = %T, want decoded map[string]any for recursive scrub", safe["Obj"])
	}
	if obj["phone"] != redactedMarker {
		t.Errorf("nested phone = %#v, want marker", obj["phone"])
	}
	for k := range obj {
		if strings.Contains(k, hostileMSISDN) {
			t.Errorf("nested map key leaks MSISDN: %q", k)
		}
	}
	arr, ok := safe["Arr"].([]any)
	if !ok || len(arr) != 2 || arr[0] != redactedMarker || arr[1] != redactedMarker {
		t.Errorf("Arr = %#v, want both elements redacted", safe["Arr"])
	}
	if safe["Plain"] != "hello" {
		t.Errorf("Plain = %#v, want untouched", safe["Plain"])
	}
}

func TestSafeParametersScrubsKeys(t *testing.T) {
	body := []byte(`{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok",` +
		`"OriginatorConversationID":"o-1","ConversationID":"AG_1","TransactionID":"SG1",` +
		`"ResultParameters":{"ResultParameter":[{"Key":"` + hostileMSISDN + `","Value":"` + hostileReceipt + `"}]}}}`)
	res, err := ParseAsyncResultBody(body)
	if err != nil {
		t.Fatalf("ParseAsyncResultBody: %v", err)
	}
	safe := res.Result.SafeParameters()
	assertSafeMapString(t, "SafeParameters", safe)
	for k := range safe {
		if strings.Contains(k, hostileMSISDN) {
			t.Errorf("SafeParameters key leaks MSISDN: %q", k)
		}
	}
}

// --- C9: MpesaError.Error() scrub + ErrorCode scrub at parse -----------------

func TestMpesaErrorErrorScrubsDirectConstruction(t *testing.T) {
	e := &MpesaError{
		StatusCode:   400,
		RequestID:    hostileMSISDN,
		ErrorCode:    hostileReceipt,
		ErrorMessage: "payer " + hostileMSISDN + " receipt " + hostileReceipt + "\nforged line \\x1b[31m",
	}
	msg := e.Error()
	assertPIIFree(t, "MpesaError.Error()", msg)
	if strings.ContainsAny(msg, "\n\x1b") {
		t.Errorf("Error() renders control characters: %q", msg)
	}
	if !strings.Contains(msg, redactedMarker) {
		t.Errorf("Error() = %q, want redaction marker", msg)
	}
}

func TestParseErrorScrubsErrorCode(t *testing.T) {
	for _, code := range []string{hostileMSISDN, hostileReceipt} {
		body := []byte(`{"requestId":"req-1","errorCode":"` + code + `","errorMessage":"failed"}`)
		me := parseError(400, "application/json", body, nil).(*MpesaError)
		if strings.Contains(me.ErrorCode, code) {
			t.Errorf("ErrorCode %q survived parse scrubbing: %q", code, me.ErrorCode)
		}
		if me.ErrorCode != redactedMarker {
			t.Errorf("ErrorCode for %q = %q, want marker", code, me.ErrorCode)
		}
	}
	// Dotted diagnostic codes survive (the 401 probe uses a separate decode).
	body := []byte(`{"requestId":"req-1","errorCode":"401.003.01","errorMessage":"bad token"}`)
	me := parseError(401, "application/json", body, nil).(*MpesaError)
	if me.ErrorCode != "401.003.01" {
		t.Errorf("ErrorCode = %q, want 401.003.01 preserved", me.ErrorCode)
	}
}

// --- ErrorLogger panic recovery ----------------------------------------------

type panicLogger struct{}

func (panicLogger) LogError(status int, contentType string, body []byte) { panic("logger boom") }

func TestErrorLoggerPanicRecovered(t *testing.T) {
	err := parseError(502, "text/html", []byte("<html>blocked</html>"), panicLogger{})
	me, ok := err.(*MpesaError)
	if !ok || me.ErrorMessage != "unexpected error response from gateway" {
		t.Fatalf("parseError with panicking logger = %v, want generic MpesaError", err)
	}
}

// --- Quota: password derived before accrue; waiter joins ErrNotDispatched ---

func TestSTKPushPasswordDerivedBeforeDailyAccrue(t *testing.T) {
	c, err := NewClient(Config{
		ConsumerKey: "test-key", ConsumerSecret: "test-secret", Environment: Sandbox,
		Shortcode: testShortcode, Passkey: testPasskey,
		Now:        func() time.Time { return time.Time{} }, // zero clock: GeneratePassword must fail
		TrackDaily: true,
		Limits: &TransactionLimits{
			STK: ServiceLimits{MaxPerTransaction: Limit(250_000), MaxPerDay: Limit(500_000)},
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.baseURL = "http://127.0.0.1:1" // unreachable: must fail before any dispatch anyway
	r := validSTKPushRequest()
	r.BusinessShortCode = testShortcode
	r.PartyB = testShortcode
	r.Amount = 100
	if _, err := c.STKPush(context.Background(), r); err == nil {
		t.Fatal("STKPush with zero clock succeeded, want password-derivation failure")
	}
	if got := c.daily.used[ServiceSTK]; got != 0 {
		t.Errorf("daily used after password failure = %d, want 0 (derive BEFORE accrue)", got)
	}
}

func blockedOAuthServer(t *testing.T) (*httptest.Server, <-chan struct{}, chan<- struct{}) {
	t.Helper()
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered) })
		<-release
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_token":"tok-wait","expires_in":"3599"}`))
	})
	return httptest.NewServer(mux), entered, release
}

func TestTokenWaiterCancellationJoinsErrNotDispatched(t *testing.T) {
	srv, entered, release := blockedOAuthServer(t)
	defer srv.Close()
	c := testClient(t, srv.URL)

	leaderDone := make(chan error, 1)
	go func() { _, err := c.Token(context.Background()); leaderDone <- err }()
	<-entered // leader holds single-flight; handler blocked

	waiterCtx, cancel := context.WithCancel(context.Background())
	waiterDone := make(chan error, 1)
	go func() { _, err := c.Token(waiterCtx); waiterDone <- err }()
	cancel()
	err := <-waiterDone
	close(release)
	if lerr := <-leaderDone; lerr != nil {
		t.Fatalf("leader Token() = %v, want success after release", lerr)
	}
	if !errors.Is(err, ErrNotDispatched) {
		t.Errorf("waiter cancellation error = %v, want errors.Is ErrNotDispatched (quota refund gate)", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("waiter cancellation error = %v, want errors.Is context.Canceled preserved", err)
	}
}

// --- Retry opt-out pin --------------------------------------------------------

func TestRetryOptOutOnUnauthorized(t *testing.T) {
	oauthHits, businessHits := 0, 0
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
		oauthHits++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_token":"tok-401","expires_in":"3599"}`))
	})
	mux.HandleFunc(stkQueryPath, func(w http.ResponseWriter, r *http.Request) {
		businessHits++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"requestId":"req-1","errorCode":"401.003.01","errorMessage":"Invalid Access Token"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(t, srv.URL)
	c.cfg.DisableRetryOnUnauthorized = true
	_, err := c.STKQuery(context.Background(), STKQueryRequest{CheckoutRequestID: "ws_CO_1"})
	if err == nil {
		t.Fatal("401 with retry opt-out succeeded, want the 401 surfaced")
	}
	var me *MpesaError
	if !errors.As(err, &me) || me.StatusCode != 401 || me.ErrorCode != "401.003.01" {
		t.Fatalf("opt-out error = %T (%v), want MpesaError 401/401.003.01", err, err)
	}
	if businessHits != 1 || oauthHits != 1 {
		t.Errorf("businessHits=%d oauthHits=%d, want 1/1 (no refresh, no retry)", businessHits, oauthHits)
	}
}

// fmtSprintfV/PlusV/HashV are tiny local aliases keeping the render tables
// above one line per verb.
var (
	fmtSprintfV     = func(v any) string { return fmt.Sprintf("%v", v) }
	fmtSprintfPlusV = func(v any) string { return fmt.Sprintf("%+v", v) }
	fmtSprintfHashV = func(v any) string { return fmt.Sprintf("%#v", v) }
)

// --- C12: *.localhost and ::ffff:0: embedded block ---------------------------

func TestURLRejectsLocalhostSubdomains(t *testing.T) {
	for _, u := range []string{
		"http://foo.localhost/cb",
		"http://a.b.localhost:8080/cb",
		"http://foo.LOCALHOST/cb",
		"http://foo.localhost./cb",
	} {
		if err := requireURL("TestURL", u); err == nil {
			t.Errorf("requireURL(%q) accepted a *.localhost host", u)
		}
	}
	for _, u := range []string{
		"http://localhost.example.com/cb",
		"http://mylocalhost.com/cb",
		"https://example.com/cb",
	} {
		if err := requireURL("TestURL", u); err != nil {
			t.Errorf("requireURL(%q) rejected a public host: %v", u, err)
		}
	}
}

func TestURLBlocksTranslatedEmbeddedIPv4(t *testing.T) {
	for _, u := range []string{
		"http://[::ffff:0:127.0.0.1]/cb",
		"http://[::ffff:0:7f00:1]/cb",
		"http://[::ffff:0:8.8.8.8]/cb", // unconditional: TS-parity block of the /96 form
		"http://[::ffff:127.0.0.1]/cb", // mapped loopback (already blocked)
	} {
		if err := requireURL("TestURL", u); err == nil {
			t.Errorf("requireURL(%q) accepted a blocked embedded form", u)
		} else if !strings.Contains(err.Error(), "internal or private") && !strings.Contains(err.Error(), "localhost") {
			t.Errorf("requireURL(%q) error %q does not name the block", u, err)
		}
	}
	if err := requireURL("TestURL", "http://[::ffff:8.8.8.8]/cb"); err != nil {
		t.Errorf("public mapped IPv4 rejected: %v", err)
	}
}

// --- Fix round (R3): wrapper/inner case-variant smuggling ---------------------

// validInner/forgedInner differ only in ResultCode, so a smuggled variant
// key placed AFTER the exact key would win Go's case-insensitive decode and
// surface the forged 1032. Every shape must reject instead.
func TestParseSTKCallbackRejectsWrapperCaseVariants(t *testing.T) {
	inner := func(code string) string {
		return `{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":` + code + `,"ResultDesc":"ok"}`
	}
	cases := map[string]string{
		"body variant after exact Body":   `{"Body":{"stkCallback":` + inner("0") + `},"body":{"stkCallback":` + inner("1032") + `}}`,
		"stkCallback variant after exact": `{"Body":{"stkCallback":` + inner("0") + `,"STKCallback":` + inner("1032") + `}}`,
		"body variant only":               `{"body":{"stkCallback":` + inner("0") + `}}`,
		"stkCallback variant only":        `{"Body":{"STKCallback":` + inner("0") + `}}`,
	}
	for name, body := range cases {
		res, err := ParseSTKCallback([]byte(body))
		if err == nil {
			t.Errorf("%s: accepted (res=%+v), want case-variant rejection", name, res)
		} else if !strings.Contains(err.Error(), "case-variant") {
			t.Errorf("%s: error %q does not name the case-variant rejection", name, err)
		}
	}
}

func TestParseAsyncResultBodyRejectsWrapperCaseVariants(t *testing.T) {
	inner := func(code string) string {
		return `{"ResultType":0,"ResultCode":` + code + `,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t"}`
	}
	cases := map[string]string{
		"lowercase wrapper only":       `{"result":` + inner("0") + `}`,
		"exact plus lowercase wrapper": `{"Result":` + inner("0") + `,"result":` + inner("1032") + `}`,
		"exact plus variant scalar":    `{"Result":{"ResultType":0,"ResultCode":0,"resultcode":1032,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t"}}`,
	}
	for name, body := range cases {
		res, err := ParseAsyncResultBody([]byte(body))
		if err == nil {
			t.Errorf("%s: accepted (res=%+v), want case-variant rejection", name, res)
		} else if !strings.Contains(err.Error(), "case-variant") {
			t.Errorf("%s: error %q does not name the case-variant rejection", name, err)
		}
	}
}

// --- Fix round (R3 LOW): scrubPII strips control classes first ---------------

func TestScrubPIIStrpsControlsFirst(t *testing.T) {
	// BEL (Cc) split: stripping rejoins the token so the MSISDN rule masks it.
	if got := scrubPII("payer 2547\u000705912645 end"); !strings.Contains(got, redactedMarker) || strings.Contains(got, "2547") {
		t.Errorf("BEL-split MSISDN scrub = %q, want redaction without digits", got)
	}
	res := STKCallbackResult{
		ResultDesc:        "call 2547\u000705912645 \x1b[31m now",
		ResultCode:        "0",
		MerchantRequestID: "m",
		CheckoutRequestID: "c",
	}
	for _, rendered := range []string{res.String(), fmtSprintfPlusV(res)} {
		if strings.ContainsAny(rendered, "\u0007\x1b") {
			t.Errorf("render retains control characters: %q", rendered)
		}
		assertPIIFree(t, "STKCallbackResult controls", rendered)
	}
	ls := res.LogSafe()
	if s, _ := ls["ResultDesc"].(string); strings.ContainsAny(s, "\u0007\x1b") {
		t.Errorf("LogSafe ResultDesc retains control characters: %q", s)
	}
	// Safe values unchanged.
	for _, safe := range []string{"401.003.01", "20241231123059", "600992"} {
		if got := scrubPII(safe); got != safe {
			t.Errorf("scrubPII over-redacted %q -> %q", safe, got)
		}
	}
}

// --- Fix round (R2/R3): bearer gate rejects Cf/Zl/Zp too ----------------------

func TestOAuthRejectsFormatCharBearers(t *testing.T) {
	for _, tok := range []string{"tok\u200bINJECTED", "tok\u2028INJECTED", "tok\ufeffINJECTED"} {
		mux := http.NewServeMux()
		mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "expires_in": "3599"})
		})
		srv := httptest.NewServer(mux)
		c := testClient(t, srv.URL)
		_, err := c.Token(context.Background())
		srv.Close()
		if err == nil {
			t.Errorf("bearer %q accepted, want format/control rejection", tok)
			continue
		}
		if strings.Contains(err.Error(), "INJECTED") {
			t.Errorf("error echoes bearer material: %q", err)
		}
		if len(c.tokenBytes) != 0 {
			t.Errorf("bearer %q was cached", tok)
		}
	}
}

// --- Fix round (R2 F8): Py/TS separator pin shapes ----------------------------

func TestSeparatorPinsMirrorPyTS(t *testing.T) {
	cases := []struct{ name, in string }{
		{"separator after plus", "payer + 254712345678 end"},
		{"separator after plus, split digits", "payer + 2547 05912645 end"},
		{"em-dash-split MSISDN", "payer 2547\u201405912645 end"},
		{"sep* run in 0-form", "payer 0\u2014\u2014712345678 end"},
	}
	for _, tc := range cases {
		got := scrubPII(tc.in)
		if !strings.Contains(got, redactedMarker) {
			t.Errorf("%s: scrubPII(%q) = %q, want redaction", tc.name, tc.in, got)
		}
	}
	if got := scrubPII("bill INV-001 end"); got != "bill INV-001 end" {
		t.Errorf("INV-001 must stay unredacted (Go floor): %q", got)
	}
}

// --- Fix round (R1 F2): restored live error string is exact -------------------

func TestParseSTKCallbackShapeErrorStringPin(t *testing.T) {
	_, err := ParseSTKCallback([]byte(`{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok","CallbackMetadata":"x"}`))
	if err == nil {
		t.Fatal("want shape error")
	}
	want := "want {\"Body\":{\"stkCallback\":{\u2026}}} or a bare result object"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("shape error = %q, want substring %q", err.Error(), want)
	}
}
