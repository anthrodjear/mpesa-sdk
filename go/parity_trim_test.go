package mpesa

// Parity hardening follow-up regressions:
//   - ValidateWithLimits partial-overlay resolution for every service
//   - STKQuery CheckoutRequestID printable + 64-byte cap
//   - C2BSimulate BillRefNumber printable + 32-byte cap
//   - padded shortcode trim parity (validate, persist and send the trimmed value)

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// ---------------------------------------------------------------------------
// A. ValidateWithLimits partial overlay
// ---------------------------------------------------------------------------

func TestValidateWithLimitsEmptyOverlayInheritsBaselineForAllServices(t *testing.T) {
	// The resolver must match Config.resolvedLimits semantics: nil fields
	// inherit the Safaricom baseline, explicit Limit(0) stays unlimited.
	if got := resolveTransactionLimits(TransactionLimits{}); !sameTransactionLimits(got, DefaultTransactionLimits()) {
		t.Fatalf("resolveTransactionLimits(empty) = %+v, want DefaultTransactionLimits", got)
	}
	if got := (Config{}).resolvedLimits(); !sameTransactionLimits(got, DefaultTransactionLimits()) {
		t.Fatalf("Config{}.resolvedLimits() = %+v, want DefaultTransactionLimits", got)
	}
	partial := TransactionLimits{B2C: ServiceLimits{MaxPerTransaction: Limit(700_000)}}
	if got, want := resolveTransactionLimits(partial), (Config{Limits: &partial}).resolvedLimits(); !sameTransactionLimits(got, want) {
		t.Fatalf("resolveTransactionLimits(partial) = %+v, want Config.resolvedLimits() %+v", got, want)
	}
	if got := resolveTransactionLimits(DefaultTransactionLimits()); !sameTransactionLimits(got, DefaultTransactionLimits()) {
		t.Fatalf("resolveTransactionLimits(defaults) is not idempotent: %+v", got)
	}

	services := []struct {
		name  string
		build func(amount int64) interface {
			ValidateWithLimits(TransactionLimits) error
		}
		disable func() TransactionLimits
	}{
		{
			name: "STK",
			build: func(a int64) interface {
				ValidateWithLimits(TransactionLimits) error
			} {
				r := stkAmount(a)
				return &r
			},
			disable: func() TransactionLimits {
				return TransactionLimits{STK: ServiceLimits{MaxPerTransaction: Limit(0)}}
			},
		},
		{
			name: "B2C",
			build: func(a int64) interface {
				ValidateWithLimits(TransactionLimits) error
			} {
				r := b2cAmount(a)
				return &r
			},
			disable: func() TransactionLimits {
				return TransactionLimits{B2C: ServiceLimits{MaxPerTransaction: Limit(0)}}
			},
		},
		{
			name: "Reversal",
			build: func(a int64) interface {
				ValidateWithLimits(TransactionLimits) error
			} {
				r := reversalAmount(a)
				return &r
			},
			disable: func() TransactionLimits {
				return TransactionLimits{Reversal: ServiceLimits{MaxPerTransaction: Limit(0)}}
			},
		},
		{
			name: "C2B",
			build: func(a int64) interface {
				ValidateWithLimits(TransactionLimits) error
			} {
				r := c2bAmount(a)
				return &r
			},
			disable: func() TransactionLimits {
				return TransactionLimits{C2B: ServiceLimits{MaxPerTransaction: Limit(0)}}
			},
		},
		{
			name: "QR",
			build: func(a int64) interface {
				ValidateWithLimits(TransactionLimits) error
			} {
				r := qrAmount(a)
				return &r
			},
			disable: func() TransactionLimits {
				return TransactionLimits{QR: ServiceLimits{MaxPerTransaction: Limit(0)}}
			},
		},
		{
			name: "B2B",
			build: func(a int64) interface {
				ValidateWithLimits(TransactionLimits) error
			} {
				r := validB2BRequest()
				r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
				r.Amount = a
				return &r
			},
			disable: func() TransactionLimits {
				return TransactionLimits{B2B: ServiceLimits{MaxPerTransaction: Limit(0)}}
			},
		},
		{
			name: "Tax",
			build: func(a int64) interface {
				ValidateWithLimits(TransactionLimits) error
			} {
				r := validTaxRequest()
				r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
				r.Amount = a
				return &r
			},
			disable: func() TransactionLimits {
				return TransactionLimits{Tax: ServiceLimits{MaxPerTransaction: Limit(0)}}
			},
		},
		{
			name: "BillRegister",
			build: func(a int64) interface {
				ValidateWithLimits(TransactionLimits) error
			} {
				r := validBillRegisterRequest()
				r.Amount = a
				return &r
			},
			disable: func() TransactionLimits {
				return TransactionLimits{Bill: ServiceLimits{MaxPerTransaction: Limit(0)}}
			},
		},
		{
			name: "BillUpdate",
			build: func(a int64) interface {
				ValidateWithLimits(TransactionLimits) error
			} {
				r := BillUpdateRequest{
					ShortCode: testShortcode, BillRefNumber: "INV-1", Amount: a,
				}
				return &r
			},
			disable: func() TransactionLimits {
				return TransactionLimits{Bill: ServiceLimits{MaxPerTransaction: Limit(0)}}
			},
		},
	}

	for _, svc := range services {
		t.Run(svc.name+"/empty inherits baseline", func(t *testing.T) {
			err := svc.build(300_000).ValidateWithLimits(TransactionLimits{})
			if err == nil {
				t.Fatal("empty TransactionLimits accepted 300000, want baseline ceiling rejection")
			}
			if !strings.Contains(err.Error(), "exceeds configured max 250000 KES") {
				t.Fatalf("empty TransactionLimits error = %v, want 250000 baseline rejection", err)
			}
		})
		t.Run(svc.name+"/explicit Limit(0) disables only that bucket", func(t *testing.T) {
			if err := svc.build(300_000).ValidateWithLimits(svc.disable()); err != nil {
				t.Errorf("explicit Limit(0) in relevant bucket rejected 300000: %v", err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// B. STKQuery CheckoutRequestID gates
// ---------------------------------------------------------------------------

func TestSTKQueryCheckoutRequestIDPrintableAndCapped(t *testing.T) {
	validate := func(id string) error {
		r := STKQueryRequest{CheckoutRequestID: id}
		return r.Validate()
	}

	id64 := strings.Repeat("C", 64)
	if err := validate(id64); err != nil {
		t.Errorf("64-char printable CheckoutRequestID rejected: %v", err)
	}
	// Python `_require`/`_printable` and TS `requirePrintableMaxLen` check the
	// raw value (only the blank check trims), so surrounding spaces are
	// accepted and sent verbatim — do not trim CheckoutRequestID.
	padded := STKQueryRequest{CheckoutRequestID: "  ws_CO_1  "}
	if err := padded.Validate(); err != nil {
		t.Errorf("padded printable CheckoutRequestID rejected: %v", err)
	}
	if padded.CheckoutRequestID != "  ws_CO_1  " {
		t.Errorf("CheckoutRequestID was trimmed to %q, want raw value preserved", padded.CheckoutRequestID)
	}
	if err := validate(id64 + "X"); err == nil {
		t.Error("65-char CheckoutRequestID accepted, want cap rejection")
	} else if !strings.Contains(err.Error(), "CheckoutRequestID") {
		t.Errorf("65-char error = %v, does not name CheckoutRequestID", err)
	}
	for _, dirty := range []string{"ws_CO_1\nINJECTED", "ws_CO_\x001", "ws_CO_1\x7f"} {
		if err := validate(dirty); err == nil {
			t.Errorf("control-character CheckoutRequestID %q accepted", dirty)
		} else if !strings.Contains(err.Error(), "CheckoutRequestID") {
			t.Errorf("control-character error = %v, does not name CheckoutRequestID", err)
		}
	}
}

// ---------------------------------------------------------------------------
// C. C2BSimulate BillRefNumber parity
// ---------------------------------------------------------------------------

func TestC2BSimulateBillRefNumberGates(t *testing.T) {
	build := func(cmd CommandID, billRef string) C2BSimulateRequest {
		return C2BSimulateRequest{
			CommandID:     cmd,
			Amount:        5,
			Msisdn:        "0712345678",
			BillRefNumber: billRef,
		}
	}

	for _, cmd := range []CommandID{TransactionTypePayBillOnline, TransactionTypeBuyGoodsOnline} {
		r := build(cmd, "acct\n1")
		if err := r.Validate(); err == nil {
			t.Errorf("%s: newline in BillRefNumber accepted, want non-printable rejection", cmd)
		} else if !strings.Contains(err.Error(), "BillRefNumber") {
			t.Errorf("%s: err = %v, does not name BillRefNumber", cmd, err)
		}

		r = build(cmd, "acct\x001")
		if err := r.Validate(); err == nil {
			t.Errorf("%s: NUL in BillRefNumber accepted, want non-printable rejection", cmd)
		} else if !strings.Contains(err.Error(), "BillRefNumber") {
			t.Errorf("%s: err = %v, does not name BillRefNumber", cmd, err)
		}

		r = build(cmd, strings.Repeat("r", 33))
		if err := r.Validate(); err == nil {
			t.Errorf("%s: 33-char BillRefNumber accepted, want 32-char cap rejection", cmd)
		} else if !strings.Contains(err.Error(), "BillRefNumber") {
			t.Errorf("%s: err = %v, does not name BillRefNumber", cmd, err)
		}

		r = build(cmd, strings.Repeat("r", 32))
		if err := r.Validate(); err != nil {
			t.Errorf("%s: 32-char BillRefNumber rejected: %v", cmd, err)
		}
	}

	for _, missing := range []string{"", "   "} {
		r := build(TransactionTypePayBillOnline, missing)
		if err := r.Validate(); err == nil {
			t.Errorf("PayBill with BillRefNumber %q accepted, want required rejection", missing)
		} else if !strings.Contains(err.Error(), "BillRefNumber") {
			t.Errorf("PayBill missing BillRefNumber error = %v, does not name BillRefNumber", err)
		}
	}

	buyGoods := build(TransactionTypeBuyGoodsOnline, "")
	if err := buyGoods.Validate(); err != nil {
		t.Fatalf("Buy Goods without BillRefNumber rejected: %v", err)
	}
	raw, err := json.Marshal(buyGoods)
	if err != nil {
		t.Fatalf("marshal Buy Goods simulate: %v", err)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode Buy Goods simulate: %v", err)
	}
	if _, ok := body["BillRefNumber"]; ok {
		t.Errorf("Buy Goods with absent BillRefNumber shipped the key: %s", raw)
	}
}

// Python `_free_text` trims BillRefNumber and persists the trimmed value, and
// the 32-char cap applies to the trimmed text (Go keeps byte units). The Go
// wire payload must carry the same trimmed value Python sends.
func TestBillRefNumberTrimmedAndPersisted(t *testing.T) {
	t.Run("C2BSimulate trims supplied BillRefNumber", func(t *testing.T) {
		r := C2BSimulateRequest{
			CommandID: TransactionTypePayBillOnline, Amount: 5,
			Msisdn: "0712345678", BillRefNumber: "  acct-1  ",
		}
		if err := r.Validate(); err != nil {
			t.Fatalf("C2BSimulate with padded BillRefNumber rejected: %v", err)
		}
		if r.BillRefNumber != "acct-1" {
			t.Errorf("C2BSimulate BillRefNumber = %q, want trimmed acct-1", r.BillRefNumber)
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal C2BSimulate: %v", err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("decode C2BSimulate: %v", err)
		}
		if body["BillRefNumber"] != "acct-1" {
			t.Errorf("C2BSimulate wire BillRefNumber = %v, want trimmed acct-1", body["BillRefNumber"])
		}

		// Cap is measured on the trimmed value (32 passes, 33 fails).
		atCap := C2BSimulateRequest{
			CommandID: TransactionTypePayBillOnline, Amount: 5,
			Msisdn:        "0712345678",
			BillRefNumber: "  " + strings.Repeat("r", 32) + "  ",
		}
		if err := atCap.Validate(); err != nil {
			t.Errorf("C2BSimulate with padded 32-byte BillRefNumber rejected: %v", err)
		} else if atCap.BillRefNumber != strings.Repeat("r", 32) {
			t.Errorf("C2BSimulate 32-byte BillRefNumber = %q, want 32 r's", atCap.BillRefNumber)
		}
		overCap := C2BSimulateRequest{
			CommandID: TransactionTypePayBillOnline, Amount: 5,
			Msisdn:        "0712345678",
			BillRefNumber: "  " + strings.Repeat("r", 33) + "  ",
		}
		if err := overCap.Validate(); err == nil {
			t.Error("C2BSimulate with padded 33-byte BillRefNumber accepted, want cap rejection")
		}
	})

	t.Run("C2BSimulate Buy Goods whitespace-only blanked and omitted", func(t *testing.T) {
		r := C2BSimulateRequest{
			CommandID: TransactionTypeBuyGoodsOnline, Amount: 5,
			Msisdn: "0712345678", BillRefNumber: "   ",
		}
		if err := r.Validate(); err != nil {
			t.Fatalf("Buy Goods with whitespace-only BillRefNumber rejected: %v", err)
		}
		if r.BillRefNumber != "" {
			t.Errorf("Buy Goods BillRefNumber = %q, want blanked empty", r.BillRefNumber)
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal Buy Goods simulate: %v", err)
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("decode Buy Goods simulate: %v", err)
		}
		if _, ok := body["BillRefNumber"]; ok {
			t.Errorf("Buy Goods with whitespace-only BillRefNumber shipped the key: %s", raw)
		}
	})

	t.Run("C2BSimulate trailing newline trimmed before printable gate", func(t *testing.T) {
		// Python `_free_text` strips before checking printable, so a trailing
		// newline is whitespace to trim; an embedded newline still fails.
		r := C2BSimulateRequest{
			CommandID: TransactionTypePayBillOnline, Amount: 5,
			Msisdn: "0712345678", BillRefNumber: "acct-1\n",
		}
		if err := r.Validate(); err != nil {
			t.Errorf("C2BSimulate with trailing newline BillRefNumber rejected: %v", err)
		} else if r.BillRefNumber != "acct-1" {
			t.Errorf("C2BSimulate BillRefNumber = %q, want trimmed acct-1", r.BillRefNumber)
		}
	})

	t.Run("Bill Manager endpoints trim and persist BillRefNumber", func(t *testing.T) {
		reg := validBillRegisterRequest()
		reg.BillRefNumber = "  INV-1  "
		if err := reg.Validate(); err != nil {
			t.Fatalf("padded BillRegister BillRefNumber rejected: %v", err)
		}
		if reg.BillRefNumber != "INV-1" {
			t.Errorf("BillRegister BillRefNumber = %q, want trimmed INV-1", reg.BillRefNumber)
		}

		q := BillQueryRequest{ShortCode: testShortcode, BillRefNumber: "  INV-1  "}
		if err := q.Validate(); err != nil {
			t.Fatalf("padded BillQuery BillRefNumber rejected: %v", err)
		}
		if q.BillRefNumber != "INV-1" {
			t.Errorf("BillQuery BillRefNumber = %q, want trimmed INV-1", q.BillRefNumber)
		}

		u := BillUpdateRequest{ShortCode: testShortcode, BillRefNumber: "  INV-1  "}
		if err := u.Validate(); err != nil {
			t.Fatalf("padded BillUpdate BillRefNumber rejected: %v", err)
		}
		if u.BillRefNumber != "INV-1" {
			t.Errorf("BillUpdate BillRefNumber = %q, want trimmed INV-1", u.BillRefNumber)
		}

		d := BillDeleteRequest{ShortCode: testShortcode, BillRefNumber: "  INV-1  "}
		if err := d.Validate(); err != nil {
			t.Fatalf("padded BillDelete BillRefNumber rejected: %v", err)
		}
		if d.BillRefNumber != "INV-1" {
			t.Errorf("BillDelete BillRefNumber = %q, want trimmed INV-1", d.BillRefNumber)
		}

		// Cap measured on the trimmed value; byte units unchanged.
		atCap := BillQueryRequest{ShortCode: testShortcode, BillRefNumber: "  " + strings.Repeat("r", 32) + "  "}
		if err := atCap.Validate(); err != nil {
			t.Errorf("BillQuery with padded 32-byte BillRefNumber rejected: %v", err)
		} else if atCap.BillRefNumber != strings.Repeat("r", 32) {
			t.Errorf("BillQuery 32-byte BillRefNumber = %q, want 32 r's", atCap.BillRefNumber)
		}
		overCap := BillQueryRequest{ShortCode: testShortcode, BillRefNumber: "  " + strings.Repeat("r", 33) + "  "}
		if err := overCap.Validate(); err == nil {
			t.Error("BillQuery with padded 33-byte BillRefNumber accepted, want cap rejection")
		}
	})

	t.Run("Bill Manager trims BillRefNumber on the wire", func(t *testing.T) {
		c, _, bodies := newFamiliesServer(t)
		ctx := context.Background()

		reg := validBillRegisterRequest()
		reg.BillRefNumber = "  INV-1  "
		if _, err := c.BillRegister(ctx, reg); err != nil {
			t.Fatalf("BillRegister: %v", err)
		}
		if got := decodeBody(t, billRegisterPath, bodies[billRegisterPath])["BillRefNumber"]; got != "INV-1" {
			t.Errorf("BillRegister wire BillRefNumber = %v, want trimmed INV-1", got)
		}
		if _, err := c.BillQuery(ctx, BillQueryRequest{ShortCode: testShortcode, BillRefNumber: "  INV-1  "}); err != nil {
			t.Fatalf("BillQuery: %v", err)
		}
		if got := decodeBody(t, billQueryPath, bodies[billQueryPath])["BillRefNumber"]; got != "INV-1" {
			t.Errorf("BillQuery wire BillRefNumber = %v, want trimmed INV-1", got)
		}
		if _, err := c.BillUpdate(ctx, BillUpdateRequest{ShortCode: testShortcode, BillRefNumber: "  INV-1  "}); err != nil {
			t.Fatalf("BillUpdate: %v", err)
		}
		if got := decodeBody(t, billUpdatePath, bodies[billUpdatePath])["BillRefNumber"]; got != "INV-1" {
			t.Errorf("BillUpdate wire BillRefNumber = %v, want trimmed INV-1", got)
		}
		if _, err := c.BillDelete(ctx, BillDeleteRequest{ShortCode: testShortcode, BillRefNumber: "  INV-1  "}); err != nil {
			t.Fatalf("BillDelete: %v", err)
		}
		if got := decodeBody(t, billDeletePath, bodies[billDeletePath])["BillRefNumber"]; got != "INV-1" {
			t.Errorf("BillDelete wire BillRefNumber = %v, want trimmed INV-1", got)
		}
	})
}

// C2BRegisterRequest.ShortCode is optional at the model layer: direct
// Validate() with an empty ShortCode must succeed so the Client can inject
// cfg.Shortcode before dispatch (guards the `if r.ShortCode != ""` branch).
func TestC2BRegisterEmptyShortCodeDirectValidateAndClientInjection(t *testing.T) {
	reg := C2BRegisterRequest{
		ResponseType:    ResponseTypeCompleted,
		ConfirmationURL: "https://example.com/confirm",
		ValidationURL:   "https://example.com/validate",
	}
	if err := reg.Validate(); err != nil {
		t.Fatalf("direct Validate with empty ShortCode rejected: %v", err)
	}
	if reg.ShortCode != "" {
		t.Errorf("direct Validate mutated empty ShortCode to %q", reg.ShortCode)
	}

	var gotShortCode any
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
	mux.HandleFunc(c2bRegisterPath, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Errorf("bad C2B register body %s: %v", raw, err)
		}
		gotShortCode = m["ShortCode"]
		writeJSON(t, w, http.StatusOK, C2BAckResponse{ResponseCode: "0"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := hardeningClient(t, srv.URL, nil)
	if _, err := c.C2BRegisterURL(context.Background(), reg); err != nil {
		t.Fatalf("C2BRegisterURL with empty ShortCode: %v", err)
	}
	if gotShortCode != testShortcode {
		t.Errorf("wire ShortCode = %v, want injected cfg shortcode %s", gotShortCode, testShortcode)
	}
}

// ---------------------------------------------------------------------------
// D. Padded shortcode trim parity
// ---------------------------------------------------------------------------

func TestPaddedShortcodesValidatedTrimmedAndPersisted(t *testing.T) {
	t.Run("STKPush BusinessShortCode and PartyB", func(t *testing.T) {
		r := validSTKPushRequest()
		r.BusinessShortCode = " 174379 "
		r.PartyB = " 174379 "
		if err := r.Validate(); err != nil {
			t.Fatalf("padded STK Push rejected: %v", err)
		}
		if r.BusinessShortCode != "174379" || r.PartyB != "174379" {
			t.Errorf("STK Push fields = %q/%q, want trimmed 174379/174379", r.BusinessShortCode, r.PartyB)
		}
	})

	t.Run("STKQuery BusinessShortCode", func(t *testing.T) {
		r := STKQueryRequest{BusinessShortCode: " 999888 ", CheckoutRequestID: "ws_CO_1"}
		if err := r.Validate(); err != nil {
			t.Fatalf("padded STK Query rejected: %v", err)
		}
		if r.BusinessShortCode != "999888" {
			t.Errorf("STK Query BusinessShortCode = %q, want trimmed 999888", r.BusinessShortCode)
		}
	})

	t.Run("B2CPayout PartyA", func(t *testing.T) {
		r := b2cAmount(100)
		r.PartyA = " 600992 "
		if err := r.Validate(); err != nil {
			t.Fatalf("padded B2C PartyA rejected: %v", err)
		}
		if r.PartyA != "600992" {
			t.Errorf("B2C PartyA = %q, want trimmed 600992", r.PartyA)
		}
	})

	t.Run("TransactionStatus PartyA", func(t *testing.T) {
		r := TransactionStatusRequest{
			Initiator: "init", SecurityCredential: "cred", TransactionID: "TX123",
			PartyA: " 600992 ", Remarks: "reconcile",
			ResultURL: "https://example.com/result", QueueTimeOutURL: "https://example.com/timeout",
		}
		if err := r.Validate(); err != nil {
			t.Fatalf("padded TransactionStatus PartyA rejected: %v", err)
		}
		if r.PartyA != "600992" {
			t.Errorf("TransactionStatus PartyA = %q, want trimmed 600992", r.PartyA)
		}
	})

	t.Run("AccountBalance PartyA", func(t *testing.T) {
		r := AccountBalanceRequest{
			CommandID: CommandAccountBalance, Initiator: "init",
			SecurityCredential: "cred", PartyA: " 600992 ", Remarks: "balance",
			QueueTimeOutURL: "https://example.com/timeout", ResultURL: "https://example.com/result",
		}
		if err := r.Validate(); err != nil {
			t.Fatalf("padded AccountBalance PartyA rejected: %v", err)
		}
		if r.PartyA != "600992" {
			t.Errorf("AccountBalance PartyA = %q, want trimmed 600992", r.PartyA)
		}
	})

	t.Run("B2B PartyA PartyB", func(t *testing.T) {
		r := validB2BRequest()
		r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
		r.PartyA = " 600992 "
		r.PartyB = " 174379 "
		if err := r.Validate(); err != nil {
			t.Fatalf("padded B2B parties rejected: %v", err)
		}
		if r.PartyA != "600992" || r.PartyB != "174379" {
			t.Errorf("B2B parties = %q/%q, want trimmed 600992/174379", r.PartyA, r.PartyB)
		}
	})

	t.Run("Tax PartyA PartyB", func(t *testing.T) {
		r := validTaxRequest()
		r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
		r.PartyA = " 600992 "
		r.PartyB = " 174379 "
		if err := r.Validate(); err != nil {
			t.Fatalf("padded Tax parties rejected: %v", err)
		}
		if r.PartyA != "600992" || r.PartyB != "174379" {
			t.Errorf("Tax parties = %q/%q, want trimmed 600992/174379", r.PartyA, r.PartyB)
		}
	})

	t.Run("Bill Register Query Update Delete ShortCode", func(t *testing.T) {
		reg := validBillRegisterRequest()
		reg.ShortCode = " 600992 "
		if err := reg.Validate(); err != nil {
			t.Fatalf("padded BillRegister rejected: %v", err)
		}
		if reg.ShortCode != "600992" {
			t.Errorf("BillRegister ShortCode = %q, want trimmed 600992", reg.ShortCode)
		}

		q := BillQueryRequest{ShortCode: " 600992 ", BillRefNumber: "INV-1"}
		if err := q.Validate(); err != nil {
			t.Fatalf("padded BillQuery rejected: %v", err)
		}
		if q.ShortCode != "600992" {
			t.Errorf("BillQuery ShortCode = %q, want trimmed 600992", q.ShortCode)
		}

		u := BillUpdateRequest{ShortCode: " 600992 ", BillRefNumber: "INV-1"}
		if err := u.Validate(); err != nil {
			t.Fatalf("padded BillUpdate rejected: %v", err)
		}
		if u.ShortCode != "600992" {
			t.Errorf("BillUpdate ShortCode = %q, want trimmed 600992", u.ShortCode)
		}

		d := BillDeleteRequest{ShortCode: " 600992 ", BillRefNumber: "INV-1"}
		if err := d.Validate(); err != nil {
			t.Fatalf("padded BillDelete rejected: %v", err)
		}
		if d.ShortCode != "600992" {
			t.Errorf("BillDelete ShortCode = %q, want trimmed 600992", d.ShortCode)
		}
	})

	t.Run("C2B Register Simulate ShortCode", func(t *testing.T) {
		reg := C2BRegisterRequest{
			ShortCode:       " 174379 ",
			ResponseType:    ResponseTypeCompleted,
			ConfirmationURL: "https://example.com/c",
			ValidationURL:   "https://example.com/v",
		}
		if err := reg.Validate(); err != nil {
			t.Fatalf("padded C2BRegister rejected: %v", err)
		}
		if reg.ShortCode != "174379" {
			t.Errorf("C2BRegister ShortCode = %q, want trimmed 174379", reg.ShortCode)
		}

		sim := C2BSimulateRequest{
			ShortCode: " 174379 ", CommandID: TransactionTypePayBillOnline,
			Amount: 5, Msisdn: "0712345678", BillRefNumber: "acct-1",
		}
		if err := sim.Validate(); err != nil {
			t.Fatalf("padded C2BSimulate rejected: %v", err)
		}
		if sim.ShortCode != "174379" {
			t.Errorf("C2BSimulate ShortCode = %q, want trimmed 174379", sim.ShortCode)
		}
	})
}

func TestPaddedShortcodesMalformedStillRejected(t *testing.T) {
	cases := []struct {
		name string
		call func() error
	}{
		{"STKPush BusinessShortCode", func() error {
			r := validSTKPushRequest()
			r.BusinessShortCode = " 12ab "
			r.PartyB = "174379"
			return r.Validate()
		}},
		{"STKPush PartyB", func() error {
			r := validSTKPushRequest()
			r.BusinessShortCode = "174379"
			r.PartyB = " 1234 "
			return r.Validate()
		}},
		{"STKQuery BusinessShortCode", func() error {
			r := STKQueryRequest{BusinessShortCode: " 12345678901 ", CheckoutRequestID: "ws_CO_1"}
			return r.Validate()
		}},
		{"B2CPayout PartyA", func() error {
			r := b2cAmount(100)
			r.PartyA = " 60099x "
			return r.Validate()
		}},
		{"TransactionStatus PartyA", func() error {
			r := TransactionStatusRequest{
				Initiator: "i", SecurityCredential: "c", TransactionID: "TX1",
				PartyA: " 1234 ", Remarks: "ok",
				ResultURL: "https://a.com/r", QueueTimeOutURL: "https://a.com/t",
			}
			return r.Validate()
		}},
		{"AccountBalance PartyA", func() error {
			r := AccountBalanceRequest{
				Initiator: "i", SecurityCredential: "c", PartyA: " 12ab ",
				Remarks: "ok", ResultURL: "https://a.com/r", QueueTimeOutURL: "https://a.com/t",
			}
			return r.Validate()
		}},
		{"B2B PartyA", func() error {
			r := validB2BRequest()
			r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
			r.PartyA = " 6009 "
			return r.Validate()
		}},
		{"Tax PartyB", func() error {
			r := validTaxRequest()
			r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
			r.PartyB = " abcde "
			return r.Validate()
		}},
		{"BillRegister ShortCode", func() error {
			r := validBillRegisterRequest()
			r.ShortCode = " 12 "
			return r.Validate()
		}},
		{"BillQuery ShortCode", func() error {
			r := BillQueryRequest{ShortCode: " abc ", BillRefNumber: "INV-1"}
			return r.Validate()
		}},
		{"C2BRegister ShortCode", func() error {
			r := C2BRegisterRequest{
				ShortCode: " 12ab ", ResponseType: ResponseTypeCompleted,
				ConfirmationURL: "https://a.com/c", ValidationURL: "https://a.com/v",
			}
			return r.Validate()
		}},
		{"C2BSimulate ShortCode", func() error {
			r := C2BSimulateRequest{
				ShortCode: " 12345678901 ", CommandID: TransactionTypePayBillOnline,
				Amount: 5, Msisdn: "0712345678", BillRefNumber: "acct-1",
			}
			return r.Validate()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); err == nil {
				t.Error("padded malformed shortcode accepted, want shape rejection")
			}
		})
	}
}

func TestShortcodeWhitespaceOnlyFailsRequired(t *testing.T) {
	cases := []struct {
		name string
		call func() error
	}{
		{"STKPush PartyB", func() error {
			r := validSTKPushRequest()
			r.BusinessShortCode = "174379"
			r.PartyB = "   "
			return r.Validate()
		}},
		{"STKQuery BusinessShortCode", func() error {
			r := STKQueryRequest{BusinessShortCode: "   ", CheckoutRequestID: "ws_CO_1"}
			return r.Validate()
		}},
		{"B2CPayout PartyA", func() error {
			r := b2cAmount(100)
			r.PartyA = "   "
			return r.Validate()
		}},
		{"TransactionStatus PartyA", func() error {
			r := TransactionStatusRequest{
				Initiator: "i", SecurityCredential: "c", TransactionID: "TX1",
				PartyA: "   ", Remarks: "ok",
				ResultURL: "https://a.com/r", QueueTimeOutURL: "https://a.com/t",
			}
			return r.Validate()
		}},
		{"AccountBalance PartyA", func() error {
			r := AccountBalanceRequest{
				Initiator: "i", SecurityCredential: "c", PartyA: "   ",
				Remarks: "ok", ResultURL: "https://a.com/r", QueueTimeOutURL: "https://a.com/t",
			}
			return r.Validate()
		}},
		{"B2B PartyB", func() error {
			r := validB2BRequest()
			r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
			r.PartyB = "   "
			return r.Validate()
		}},
		{"Tax PartyA", func() error {
			r := validTaxRequest()
			r.OriginatorConversationID = "a1b2c3d4e5f6a7b8"
			r.PartyA = "   "
			return r.Validate()
		}},
		{"BillRegister ShortCode empty", func() error {
			r := validBillRegisterRequest()
			r.ShortCode = ""
			return r.Validate()
		}},
		{"BillQuery ShortCode spaces", func() error {
			r := BillQueryRequest{ShortCode: "   ", BillRefNumber: "INV-1"}
			return r.Validate()
		}},
		{"C2BRegister ShortCode spaces", func() error {
			r := C2BRegisterRequest{
				ShortCode: "   ", ResponseType: ResponseTypeCompleted,
				ConfirmationURL: "https://a.com/c", ValidationURL: "https://a.com/v",
			}
			return r.Validate()
		}},
		{"C2BSimulate ShortCode spaces", func() error {
			r := C2BSimulateRequest{
				ShortCode: "   ", CommandID: TransactionTypePayBillOnline,
				Amount: 5, Msisdn: "0712345678", BillRefNumber: "acct-1",
			}
			return r.Validate()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil {
				t.Fatal("whitespace-only shortcode accepted, want required error")
			}
			if !strings.Contains(err.Error(), "required") {
				t.Errorf("err = %v, want required", err)
			}
		})
	}
}

func TestSTKPushPaddedShortcodeWireBindsTrimmedPassword(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
	mux.HandleFunc(stkPushPath, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Errorf("bad STK Push body %s: %v", raw, err)
		}
		mu.Lock()
		bodies = append(bodies, m)
		mu.Unlock()
		writeJSON(t, w, http.StatusOK, STKPushResponse{ResponseCode: "0", CheckoutRequestID: "ws_CO_1"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := hardeningClient(t, srv.URL, nil)

	// Explicitly padded BusinessShortCode/PartyB and an empty PartyB default
	// (inherits the padded BusinessShortCode before validation trims both).
	padded := validSTKPushRequest()
	padded.BusinessShortCode = " 174379 "
	padded.PartyB = " 174379 "
	if _, err := c.STKPush(context.Background(), padded); err != nil {
		t.Fatalf("STKPush with padded shortcode: %v", err)
	}
	defaultPartyB := validSTKPushRequest()
	defaultPartyB.BusinessShortCode = " 174379 "
	defaultPartyB.PartyB = ""
	if _, err := c.STKPush(context.Background(), defaultPartyB); err != nil {
		t.Fatalf("STKPush with padded BusinessShortCode and default PartyB: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("captured %d STK Push bodies, want 2", len(bodies))
	}
	for i, body := range bodies {
		if body["BusinessShortCode"] != "174379" {
			t.Errorf("body %d BusinessShortCode = %v, want trimmed 174379", i, body["BusinessShortCode"])
		}
		if body["PartyB"] != "174379" {
			t.Errorf("body %d PartyB = %v, want trimmed 174379", i, body["PartyB"])
		}
		verifyPasswordBinding(t, body, "174379")
	}
}

func TestSTKQueryPaddedShortcodeWireBindsTrimmedPassword(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
	mux.HandleFunc(stkQueryPath, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Errorf("bad STK Query body %s: %v", raw, err)
		}
		mu.Lock()
		bodies = append(bodies, m)
		mu.Unlock()
		writeJSON(t, w, http.StatusOK, STKQueryResponse{ResponseCode: "0", ResultCode: "0"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := hardeningClient(t, srv.URL, nil)
	if _, err := c.STKQuery(context.Background(), STKQueryRequest{
		CheckoutRequestID: "ws_CO_padded_override",
		BusinessShortCode: " 999888 ",
	}); err != nil {
		t.Fatalf("STKQuery with padded request shortcode: %v", err)
	}
	if _, err := c.STKQuery(context.Background(), STKQueryRequest{
		CheckoutRequestID: "ws_CO_padded_cfg",
	}); err != nil {
		t.Fatalf("STKQuery with default shortcode: %v", err)
	}

	// A padded effective cfg shortcode (mutated after construction; NewClient
	// itself rejects padded Config.Shortcode) must also be trimmed before
	// validation, password derivation and dispatch.
	c2 := hardeningClient(t, srv.URL, nil)
	c2.cfg.Shortcode = " 888777 "
	if _, err := c2.STKQuery(context.Background(), STKQueryRequest{
		CheckoutRequestID: "ws_CO_padded_cfg_mutation",
	}); err != nil {
		t.Fatalf("STKQuery with padded effective cfg shortcode: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 3 {
		t.Fatalf("captured %d STK Query bodies, want 3", len(bodies))
	}
	wants := []string{"999888", testShortcode, "888777"}
	for i, want := range wants {
		if bodies[i]["BusinessShortCode"] != want {
			t.Errorf("body %d BusinessShortCode = %v, want trimmed %s", i, bodies[i]["BusinessShortCode"], want)
		}
		verifyPasswordBinding(t, bodies[i], want)
	}
}

func TestPaddedShortcodeWireValuesTrimmedAcrossEndpoints(t *testing.T) {
	paths := []string{
		b2cPath, txStatusPath, accountBalancePath,
		b2bPaymentPath, taxRemittancePath,
		billRegisterPath, billQueryPath, billUpdatePath, billDeletePath,
		c2bRegisterPath, c2bSimulatePath,
	}
	var mu sync.Mutex
	bodies := map[string]map[string]any{}
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
	for _, p := range paths {
		path := p
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Errorf("bad body for %s: %s: %v", path, raw, err)
			}
			mu.Lock()
			bodies[path] = m
			mu.Unlock()
			writeJSON(t, w, http.StatusOK, map[string]any{"ResponseCode": "0"})
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := hardeningClient(t, srv.URL, nil)
	ctx := context.Background()

	b2c := b2cAmount(100)
	b2c.PartyA = " 600992 "
	if _, err := c.B2CPayout(ctx, b2c); err != nil {
		t.Fatalf("B2CPayout with padded PartyA: %v", err)
	}
	tx := TransactionStatusRequest{
		Initiator: "i", SecurityCredential: "c", TransactionID: "TX1",
		PartyA: " 600992 ", Remarks: "ok",
		ResultURL: "https://a.com/r", QueueTimeOutURL: "https://a.com/t",
	}
	if _, err := c.TransactionStatus(ctx, tx); err != nil {
		t.Fatalf("TransactionStatus with padded PartyA: %v", err)
	}
	bal := AccountBalanceRequest{
		Initiator: "i", SecurityCredential: "c", PartyA: " 600992 ",
		Remarks: "ok", ResultURL: "https://a.com/r", QueueTimeOutURL: "https://a.com/t",
	}
	if _, err := c.AccountBalance(ctx, bal); err != nil {
		t.Fatalf("AccountBalance with padded PartyA: %v", err)
	}
	b2b := validB2BRequest()
	b2b.PartyA = " 600992 "
	b2b.PartyB = " 174379 "
	if _, err := c.B2BPayment(ctx, b2b); err != nil {
		t.Fatalf("B2BPayment with padded parties: %v", err)
	}
	tax := validTaxRequest()
	tax.PartyA = " 600992 "
	tax.PartyB = " 174379 "
	if _, err := c.TaxRemittance(ctx, tax); err != nil {
		t.Fatalf("TaxRemittance with padded parties: %v", err)
	}
	reg := validBillRegisterRequest()
	reg.ShortCode = " 600992 "
	if _, err := c.BillRegister(ctx, reg); err != nil {
		t.Fatalf("BillRegister with padded ShortCode: %v", err)
	}
	if _, err := c.BillQuery(ctx, BillQueryRequest{ShortCode: " 600992 ", BillRefNumber: "INV-1"}); err != nil {
		t.Fatalf("BillQuery with padded ShortCode: %v", err)
	}
	if _, err := c.BillUpdate(ctx, BillUpdateRequest{ShortCode: " 600992 ", BillRefNumber: "INV-1"}); err != nil {
		t.Fatalf("BillUpdate with padded ShortCode: %v", err)
	}
	if _, err := c.BillDelete(ctx, BillDeleteRequest{ShortCode: " 600992 ", BillRefNumber: "INV-1"}); err != nil {
		t.Fatalf("BillDelete with padded ShortCode: %v", err)
	}
	if _, err := c.C2BRegisterURL(ctx, C2BRegisterRequest{
		ShortCode: " 174379 ", ResponseType: ResponseTypeCompleted,
		ConfirmationURL: "https://a.com/c", ValidationURL: "https://a.com/v",
	}); err != nil {
		t.Fatalf("C2BRegisterURL with padded ShortCode: %v", err)
	}
	sim := c2bAmount(5)
	sim.ShortCode = " 174379 "
	if _, err := c.C2BSimulate(ctx, sim); err != nil {
		t.Fatalf("C2BSimulate with padded ShortCode: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	check := func(path, field, want string) {
		t.Helper()
		body := bodies[path]
		if body == nil {
			t.Fatalf("no body captured for %s", path)
		}
		if body[field] != want {
			t.Errorf("%s %s = %v, want %s", path, field, body[field], want)
		}
	}
	check(b2cPath, "PartyA", "600992")
	check(txStatusPath, "PartyA", "600992")
	check(accountBalancePath, "PartyA", "600992")
	check(b2bPaymentPath, "PartyA", "600992")
	check(b2bPaymentPath, "PartyB", "174379")
	check(taxRemittancePath, "PartyA", "600992")
	check(taxRemittancePath, "PartyB", "174379")
	check(billRegisterPath, "ShortCode", "600992")
	check(billQueryPath, "ShortCode", "600992")
	check(billUpdatePath, "ShortCode", "600992")
	check(billDeletePath, "ShortCode", "600992")
	check(c2bRegisterPath, "ShortCode", "174379")
	check(c2bSimulatePath, "ShortCode", "174379")
}
