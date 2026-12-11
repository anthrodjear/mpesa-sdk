package mpesa

// Phase 5.2 (PII hygiene) + Phase 6.4 (URL blocklist parity) regression
// tests, Go engine only. Each test documents the rule it pins so a future
// refactor cannot silently reopen the leak or the SSRF hole.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

const (
	hostileMSISDN  = "254712345678"
	hostileReceipt = "NLJ7RT61SV"
)

var renderedKenyanMSISDN = regexp.MustCompile(`2547\d{8}`)

// assertPIIFree is the single assertion used by every "documented safe
// object" render below: no normalized Kenyan MSISDN and no receipt token may
// survive into anything a caller might log.
func assertPIIFree(t *testing.T, name, rendered string) {
	t.Helper()
	if renderedKenyanMSISDN.MatchString(rendered) {
		t.Errorf("%s leaks a 2547\\d{8} MSISDN: %s", name, rendered)
	}
	if strings.Contains(rendered, hostileReceipt) {
		t.Errorf("%s leaks the receipt token: %s", name, rendered)
	}
}

func assertSafeMap(t *testing.T, name string, m map[string]any) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("%s: marshal LogSafe: %v", name, err)
	}
	assertPIIFree(t, name+".LogSafe", string(b))
}

func assertSafeMapString(t *testing.T, name string, m map[string]string) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("%s: marshal safe map: %v", name, err)
	}
	assertPIIFree(t, name, string(b))
}

// TestSafeObjectsScrubPII renders EVERY documented safe surface — all
// fmt verbs (value and pointer), GoString and LogSafe — with hostile values
// placed in every MSISDN-bearing field and in a free-text field. The two
// redaction mechanisms must agree: field-name sets for known-secret fields,
// value scrubbing for ambiguous ones (PartyA/PartyB).
func TestSafeObjectsScrubPII(t *testing.T) {
	cb := "https://example.com/hook?t=" + hostileReceipt
	stk := STKPushRequest{
		BusinessShortCode: "174379", TransactionType: TransactionTypePayBillOnline, Amount: 1,
		PartyA: hostileMSISDN, PartyB: "174379", PhoneNumber: hostileMSISDN,
		CallBackURL: cb, AccountReference: hostileReceipt, TransactionDesc: hostileReceipt,
	}
	b2c := B2CPayoutRequest{
		OriginatorConversationID: "abc", InitiatorName: "init", SecurityCredential: "cred",
		CommandID: CommandBusinessPayment, Amount: 100,
		PartyA: hostileMSISDN, PartyB: hostileMSISDN, Remarks: hostileReceipt,
		ResultURL: cb, QueueTimeOutURL: cb,
	}
	tx := TransactionStatusRequest{
		Initiator: "init", SecurityCredential: "cred", TransactionID: "ws_CO_1",
		PartyA: hostileMSISDN, Remarks: hostileReceipt, ResultURL: cb, QueueTimeOutURL: cb,
	}
	rev := ReversalRequest{
		Initiator: "init", SecurityCredential: "cred", TransactionID: "ws_CO_1", Amount: 100,
		ReceiverParty: hostileMSISDN, Remarks: hostileReceipt, ResultURL: cb, QueueTimeOutURL: cb,
	}
	bal := AccountBalanceRequest{
		Initiator: "init", SecurityCredential: "cred", PartyA: hostileMSISDN,
		Remarks: hostileReceipt, ResultURL: cb, QueueTimeOutURL: cb,
	}
	reg := C2BRegisterRequest{
		ResponseType: ResponseTypeCompleted, ConfirmationURL: cb, ValidationURL: cb,
	}
	sim := C2BSimulateRequest{
		CommandID: TransactionTypePayBillOnline, Amount: 5,
		Msisdn: hostileMSISDN, BillRefNumber: hostileReceipt,
	}
	b2b := B2BRequest{
		Initiator: "init", SecurityCredential: "cred", CommandID: CommandBusinessPayBill,
		Amount: 100, PartyA: hostileMSISDN, PartyB: hostileMSISDN,
		AccountReference: hostileReceipt, Remarks: hostileReceipt, ResultURL: cb, QueueTimeOutURL: cb,
	}
	tax := TaxRemittanceRequest{
		Initiator: "init", SecurityCredential: "cred", CommandID: CommandTaxRemittance,
		Amount: 100, PartyA: hostileMSISDN, PartyB: hostileMSISDN,
		AccountReference: hostileReceipt, Remarks: hostileReceipt, ResultURL: cb, QueueTimeOutURL: cb,
		TaxPeriod: "2024Q3", TaxObligation: "VAT", TaxPayerPIN: hostileReceipt,
	}
	billReg := BillRegisterRequest{
		ShortCode: "174379", BillRefNumber: "INV-1", BillName: hostileReceipt, Amount: 100,
		ExpiryDate: "2030-12-31", CallBackURL: cb,
		PayerNumber: hostileMSISDN, PayerName: hostileReceipt,
	}
	billUp := BillUpdateRequest{
		ShortCode: "174379", BillRefNumber: "INV-1", Amount: 100,
		CallBackURL: cb, PayerNumber: hostileMSISDN, PayerName: hostileReceipt,
	}

	// Each entry contributes every fmt verb on the value AND the pointer plus
	// the explicit GoString, so a %+v fallback to raw fields is caught.
	subjects := []struct {
		name   string
		render func() []string
		safe   func() map[string]any
	}{
		{"STKPushRequest", func() []string {
			return []string{fmt.Sprintf("%v", stk), fmt.Sprintf("%+v", stk), fmt.Sprintf("%#v", stk),
				fmt.Sprintf("%v", &stk), fmt.Sprintf("%+v", &stk), fmt.Sprintf("%#v", &stk), stk.GoString()}
		}, stk.LogSafe},
		{"B2CPayoutRequest", func() []string {
			return []string{fmt.Sprintf("%v", b2c), fmt.Sprintf("%+v", b2c), fmt.Sprintf("%#v", b2c),
				fmt.Sprintf("%v", &b2c), fmt.Sprintf("%+v", &b2c), fmt.Sprintf("%#v", &b2c), b2c.GoString()}
		}, b2c.LogSafe},
		{"TransactionStatusRequest", func() []string {
			return []string{fmt.Sprintf("%v", tx), fmt.Sprintf("%+v", tx), fmt.Sprintf("%#v", tx),
				fmt.Sprintf("%v", &tx), fmt.Sprintf("%+v", &tx), fmt.Sprintf("%#v", &tx), tx.GoString()}
		}, tx.LogSafe},
		{"ReversalRequest", func() []string {
			return []string{fmt.Sprintf("%v", rev), fmt.Sprintf("%+v", rev), fmt.Sprintf("%#v", rev),
				fmt.Sprintf("%v", &rev), fmt.Sprintf("%+v", &rev), fmt.Sprintf("%#v", &rev), rev.GoString()}
		}, rev.LogSafe},
		{"AccountBalanceRequest", func() []string {
			return []string{fmt.Sprintf("%v", bal), fmt.Sprintf("%+v", bal), fmt.Sprintf("%#v", bal),
				fmt.Sprintf("%v", &bal), fmt.Sprintf("%+v", &bal), fmt.Sprintf("%#v", &bal), bal.GoString()}
		}, bal.LogSafe},
		{"C2BRegisterRequest", func() []string {
			return []string{fmt.Sprintf("%v", reg), fmt.Sprintf("%+v", reg), fmt.Sprintf("%#v", reg),
				fmt.Sprintf("%v", &reg), fmt.Sprintf("%+v", &reg), fmt.Sprintf("%#v", &reg), reg.GoString()}
		}, reg.LogSafe},
		{"C2BSimulateRequest", func() []string {
			return []string{fmt.Sprintf("%v", sim), fmt.Sprintf("%+v", sim), fmt.Sprintf("%#v", sim),
				fmt.Sprintf("%v", &sim), fmt.Sprintf("%+v", &sim), fmt.Sprintf("%#v", &sim), sim.GoString()}
		}, sim.LogSafe},
		{"B2BRequest", func() []string {
			return []string{fmt.Sprintf("%v", b2b), fmt.Sprintf("%+v", b2b), fmt.Sprintf("%#v", b2b),
				fmt.Sprintf("%v", &b2b), fmt.Sprintf("%+v", &b2b), fmt.Sprintf("%#v", &b2b), b2b.GoString()}
		}, b2b.LogSafe},
		{"TaxRemittanceRequest", func() []string {
			return []string{fmt.Sprintf("%v", tax), fmt.Sprintf("%+v", tax), fmt.Sprintf("%#v", tax),
				fmt.Sprintf("%v", &tax), fmt.Sprintf("%+v", &tax), fmt.Sprintf("%#v", &tax), tax.GoString()}
		}, tax.LogSafe},
		{"BillRegisterRequest", func() []string {
			return []string{fmt.Sprintf("%v", billReg), fmt.Sprintf("%+v", billReg), fmt.Sprintf("%#v", billReg),
				fmt.Sprintf("%v", &billReg), fmt.Sprintf("%+v", &billReg), fmt.Sprintf("%#v", &billReg), billReg.GoString()}
		}, billReg.LogSafe},
		{"BillUpdateRequest", func() []string {
			return []string{fmt.Sprintf("%v", billUp), fmt.Sprintf("%+v", billUp), fmt.Sprintf("%#v", billUp),
				fmt.Sprintf("%v", &billUp), fmt.Sprintf("%+v", &billUp), fmt.Sprintf("%#v", &billUp), billUp.GoString()}
		}, billUp.LogSafe},
	}
	for _, s := range subjects {
		t.Run(s.name, func(t *testing.T) {
			for _, rendered := range s.render() {
				assertPIIFree(t, s.name, rendered)
			}
			assertSafeMap(t, s.name, s.safe())
		})
	}
}

// TestConfigAndTokenRenderScrubPII covers the two non-request safe objects:
// Config (GoString/MarshalJSON) and the cached OAuth token response.
func TestConfigAndTokenRenderScrubPII(t *testing.T) {
	cfg := Config{
		ConsumerKey: hostileMSISDN, ConsumerSecret: hostileReceipt,
		Shortcode: hostileMSISDN, Environment: Sandbox,
	}
	assertPIIFree(t, "Config.GoString", cfg.GoString())
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		assertPIIFree(t, "Config "+verb, fmt.Sprintf(verb, cfg))
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	assertPIIFree(t, "Config.MarshalJSON", string(b))

	tok := oauthTokenResponse{AccessToken: hostileReceipt + hostileMSISDN, ExpiresIn: 3599}
	for _, rendered := range []string{
		fmt.Sprintf("%v", tok), fmt.Sprintf("%+v", tok), fmt.Sprintf("%#v", tok),
		fmt.Sprintf("%s", tok), tok.String(), tok.GoString(),
	} {
		assertPIIFree(t, "oauthTokenResponse", rendered)
	}
}

// TestParsedCallbackRendersScrubPII pins the whitelist renders on parsed
// callbacks. PhoneNumber arrives as a JSON NUMBER (int64 after decode), so
// this also proves the value scrub is not string-only.
func TestParsedCallbackRendersScrubPII(t *testing.T) {
	body := []byte(`{"Body":{"stkCallback":{"MerchantRequestID":"` + hostileReceipt +
		`","CheckoutRequestID":"ws_CO_1","ResultCode":0,"ResultDesc":"` + hostileMSISDN + ` ` + hostileReceipt +
		`","CallbackMetadata":{"Item":[` +
		`{"Name":"PhoneNumber","Value":254712345678},` +
		`{"Name":"MpesaReceiptNumber","Value":"` + hostileReceipt + `"}]}}}}`)
	res, err := ParseSTKCallback(body)
	if err != nil {
		t.Fatalf("ParseSTKCallback: %v", err)
	}
	bodyWrapper := STKCallbackBody{STKCallback: *res}
	topWrapper := STKCallback{Body: bodyWrapper}
	for _, rendered := range []string{
		fmt.Sprintf("%v", res), fmt.Sprintf("%+v", res), fmt.Sprintf("%#v", res),
		fmt.Sprintf("%v", bodyWrapper), fmt.Sprintf("%+v", &bodyWrapper),
		fmt.Sprintf("%v", topWrapper), fmt.Sprintf("%+v", &topWrapper), res.GoString(),
		fmt.Sprintf("%v", res.CallbackMetadata.Item[0]),
	} {
		assertPIIFree(t, "STKCallbackResult", rendered)
	}
	assertSafeMap(t, "STKCallbackResult", res.LogSafe())
	assertSafeMapString(t, "STKCallbackResult.SafeMetadataMap", map[string]string{
		"phone":   fmt.Sprint(res.SafeMetadataMap()["PhoneNumber"]),
		"receipt": fmt.Sprint(res.SafeMetadataMap()["MpesaReceiptNumber"]),
	})
}

// TestParsedAsyncResultRendersScrubPII pins the Result-side whitelist renders
// (the SDK has no result parser helper beyond ParseAsyncResultBody).
func TestParsedAsyncResultRendersScrubPII(t *testing.T) {
	body := []byte(`{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"` + hostileMSISDN + ` ` + hostileReceipt +
		`","OriginatorConversationID":"` + hostileReceipt + `","ConversationID":"AG_1","TransactionID":"` + hostileReceipt +
		`","ResultParameters":{"ResultParameter":[` +
		`{"Key":"TransactionReceipt","Value":"` + hostileReceipt + `"},` +
		`{"Key":"PhoneNumber","Value":"` + hostileMSISDN + `"}]}}}`)
	res, err := ParseAsyncResultBody(body)
	if err != nil {
		t.Fatalf("ParseAsyncResultBody: %v", err)
	}
	for _, rendered := range []string{
		fmt.Sprintf("%v", res), fmt.Sprintf("%+v", res), fmt.Sprintf("%#v", res),
		fmt.Sprintf("%v", res.Result), fmt.Sprintf("%+v", res.Result),
		fmt.Sprintf("%#v", res.Result), res.Result.GoString(),
	} {
		assertPIIFree(t, "AsyncResultBody", rendered)
	}
	assertSafeMap(t, "AsyncResultBody", res.Result.LogSafe())
	assertSafeMapString(t, "AsyncResultBody.SafeParameters", res.Result.SafeParameters())
}

// TestErrorEnvelopeScrubsPII proves an echoed MSISDN/receipt cannot travel
// into an MpesaError or its Error() string, while errorCode and status stay
// byte-identical so the 401 retry probe and callers branching on status work.
func TestErrorEnvelopeScrubsPII(t *testing.T) {
	body := []byte(`{"requestId":"req-1","errorCode":"400.002.02","errorMessage":"` +
		hostileMSISDN + ` with receipt ` + hostileReceipt + ` rejected"}`)
	err := parseError(400, "application/json", body, nil)
	me, ok := err.(*MpesaError)
	if !ok {
		t.Fatalf("parseError returned %T, want *MpesaError", err)
	}
	if me.StatusCode != 400 || me.ErrorCode != "400.002.02" {
		t.Fatalf("status/code changed: status=%d code=%q", me.StatusCode, me.ErrorCode)
	}
	for _, rendered := range []string{me.ErrorMessage, err.Error(), fmt.Sprintf("%+v", me)} {
		assertPIIFree(t, "MpesaError", rendered)
	}
	if !strings.Contains(me.ErrorMessage, redactedMarker) {
		t.Errorf("expected a redaction marker in scrubbed message: %q", me.ErrorMessage)
	}
}

// TestEmbeddedMSISDNIsScrubbed pins the value-based rule: a Kenyan MSISDN
// embedded in a longer caller string is still PII. Word-boundary anchors
// would let "ref254712345678end" through every safe render and error surface.
func TestEmbeddedMSISDNIsScrubbed(t *testing.T) {
	embedded := "ref254712345678end"
	for _, render := range []string{
		scrubPII(embedded),
		fmt.Sprintf("%+v", STKPushRequest{TransactionDesc: embedded}.LogSafe()),
		fmt.Sprintf("%+v", STKPushRequest{TransactionDesc: embedded}),
		parseError(400, "application/json", []byte(`{"requestId":"req-1","errorCode":"400.002.02","errorMessage":"x`+embedded+`"}`), nil).Error(),
	} {
		assertPIIFree(t, "embedded MSISDN", render)
		if !strings.Contains(render, redactedMarker) {
			t.Errorf("embedded MSISDN was not redacted: %q", render)
		}
	}
}

// --- Phase 6.4: URL/IP blocklist parity -----------------------------------

// TestURLBlocklistNewRanges rejects every range added in 6.4, including an
// inet_aton alias of the CGNAT range (the alias must be normalized before the
// blocklist, exactly like the pre-existing loopback aliases).
func TestURLBlocklistNewRanges(t *testing.T) {
	cases := []struct {
		name, url, reason string
	}{
		{"nat64-well-known", "http://[64:ff9b::192.0.2.33]/cb", "nat64-well-known"},
		{"nat64-well-known-hex", "http://[64:ff9b::c000:221]/cb", "nat64-well-known"},
		{"nat64-local-use", "http://[64:ff9b:1::1]/cb", "nat64-local-use"},
		{"site-local", "http://[fec0::1]/cb", "site-local"},
		{"cgnat", "http://100.64.0.1/cb", "cgnat"},
		{"cgnat-edge", "http://100.127.255.254/cb", "cgnat"},
		{"cgnat-inetaton", "http://1681915905/cb", "cgnat"},
		{"reserved-240-4", "http://240.0.0.1/cb", "reserved"},
		{"reserved-255", "http://255.255.255.255/cb", "reserved"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := requireURL("TestURL", tc.url)
			if err == nil {
				t.Fatalf("requireURL(%q) accepted a blocked address", tc.url)
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("err = %q, want reason %q", err, tc.reason)
			}
		})
	}
	// Public IPv4 embedded in NAT64 outside the well-known prefix is still a
	// normal public address; the blocklist must not become a blanket IPv6 ban.
	if err := requireURL("TestURL", "https://[2001:4860:4860::8888]/cb"); err != nil {
		t.Errorf("public IPv6 rejected: %v", err)
	}
	if err := requireURL("TestURL", "https://8.8.8.8/cb"); err != nil {
		t.Errorf("public IPv4 rejected: %v", err)
	}
}

func TestURLWhitespaceGate(t *testing.T) {
	for _, raw := range []string{
		" https://example.com/cb", "https://example.com/cb ",
		"\thttps://example.com/cb\n", "https://example.com/a b",
	} {
		err := requireURL("TestURL", raw)
		if err == nil {
			t.Errorf("requireURL(%q) accepted whitespace", raw)
			continue
		}
		if !strings.Contains(err.Error(), "whitespace") {
			t.Errorf("err = %q, want whitespace gate", err)
		}
		if strings.Contains(err.Error(), "example.com") {
			t.Errorf("whitespace error echoes the URL: %q", err)
		}
	}
}

func TestURLHTTPSProductionPolicy(t *testing.T) {
	const httpURL = "http://example.com/cb"
	const httpsURL = "https://example.com/cb"
	// Sandbox contract unchanged: http is still allowed by the package gate.
	if err := requireURL("TestURL", httpURL); err != nil {
		t.Errorf("sandbox http rejected by package gate: %v", err)
	}
	if err := requireURLPolicy("TestURL", httpURL, true); err == nil ||
		!strings.Contains(err.Error(), "https") {
		t.Errorf("production http accepted: %v", err)
	}
	if err := requireURLPolicy("TestURL", httpsURL, true); err != nil {
		t.Errorf("production https rejected: %v", err)
	}

	// Client-scoped entry point honours the configured environment.
	sandbox, err := NewClient(Config{ConsumerKey: "k", ConsumerSecret: "s", Environment: Sandbox})
	if err != nil {
		t.Fatal(err)
	}
	prod, err := NewClient(Config{ConsumerKey: "k", ConsumerSecret: "s", Environment: Production})
	if err != nil {
		t.Fatal(err)
	}
	if err := sandbox.ValidateCallbackURL("CallBackURL", httpURL); err != nil {
		t.Errorf("sandbox ValidateCallbackURL rejected http: %v", err)
	}
	if err := prod.ValidateCallbackURL("CallBackURL", httpURL); err == nil {
		t.Error("production ValidateCallbackURL accepted http")
	}
}

// TestDispatchEnforcesProductionHTTPS proves the policy is applied on the
// real request path, not just in the opt-in public helper. No server is
// involved: the refusal happens before any network use.
func TestDispatchEnforcesProductionHTTPS(t *testing.T) {
	c, err := NewClient(Config{
		ConsumerKey: "k", ConsumerSecret: "s", Shortcode: "174379",
		Passkey: "pk", Environment: Production,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := STKPushRequest{
		BusinessShortCode: "174379", TransactionType: TransactionTypePayBillOnline, Amount: 1,
		PartyA: "254712345678", PhoneNumber: "254712345678", PartyB: "174379",
		CallBackURL: "http://example.com/cb", AccountReference: "r", TransactionDesc: "d",
	}
	if _, err := c.STKPush(context.Background(), req); err == nil ||
		!strings.Contains(err.Error(), "https") {
		t.Fatalf("production STKPush with http callback = %v, want https refusal", err)
	}
}

// TestInvalidIPErrorReportsLengthOnly pins the fail-closed numeric-host error
// to a byte count with no address echo, matching the URL cap wording.
func TestInvalidIPErrorReportsLengthOnly(t *testing.T) {
	const host = "1.2.3.4.5"
	err := requireURL("TestURL", "http://"+host+"/cb")
	if err == nil {
		t.Fatal("invalid numeric host accepted")
	}
	msg := err.Error()
	if strings.Contains(msg, host) {
		t.Errorf("invalid-IP error echoes the address: %q", msg)
	}
	if !strings.Contains(msg, "got 9 bytes") {
		t.Errorf("invalid-IP error must report len(host) in bytes: %q", msg)
	}
}

// TestScalarCaps pins the 4096-byte caps on decoded callback/result/ACK
// scalar strings (Python coerce_str parity).
func TestScalarCaps(t *testing.T) {
	long := strings.Repeat("x", maxScalarLen+64)
	cb := []byte(`{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c",` +
		`"ResultCode":0,"ResultDesc":"` + long + `"}}}`)
	res, err := ParseSTKCallback(cb)
	if err != nil {
		t.Fatalf("ParseSTKCallback: %v", err)
	}
	if got := len(res.ResultDesc); got != maxScalarLen {
		t.Errorf("callback ResultDesc len = %d, want %d", got, maxScalarLen)
	}

	async := []byte(`{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"` + long +
		`","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t"}}`)
	a, err := ParseAsyncResultBody(async)
	if err != nil {
		t.Fatalf("ParseAsyncResultBody: %v", err)
	}
	if got := len(a.Result.ResultDesc); got != maxScalarLen {
		t.Errorf("async ResultDesc len = %d, want %d", got, maxScalarLen)
	}

	ack := STKPushResponse{ResponseDescription: long}
	capWireStrings(&ack)
	if got := len(ack.ResponseDescription); got != maxScalarLen {
		t.Errorf("ACK ResponseDescription len = %d, want %d", got, maxScalarLen)
	}
}
