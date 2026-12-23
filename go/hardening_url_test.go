package mpesa

// URL/request hardening regressions (1.0.0 review findings 3, 9, 12, 15).

import (
	"encoding/json"
	"strings"
	"testing"
)

// Finding 3 (HIGH): WHATWG URL parsers resolve dot-separated parts that START
// with 0x/0X but have NO hex digits (e.g. "127.0.0x.0.1") — to loopback or
// link-local. The numeric-part regex required at least one hex digit, so the
// host fell through as a DNS name. Every such host must be rejected (fail
// closed) before any resolver runs.
func TestURLEmptyHexIPv4ShorthandsRejected(t *testing.T) {
	hosts := []string{
		"127.0.0x.0.1",
		"169.254.0x.1",
		"0x.0.0.1",
		"0x7f.0x.0x.0x1",
		"10.0X.0.1",
		"127.0.0X.0.1",
		"0x.",
		"0x.1",
		"127.0.0x",
	}
	for _, host := range hosts {
		u := "http://" + host + "/cb"
		if err := requireURL("TestURL", u); err == nil {
			t.Errorf("requireURL(%q) ACCEPTED empty-hex numeric shorthand host %q, want rejection", u, host)
		}
	}
	// Existing numeric forms must still be rejected.
	for _, u := range []string{
		"http://127.0.0.1/cb",
		"http://2130706433/cb",
		"http://0x7f000001/cb",
		"http://017700000001/cb",
		"http://127.1/cb",
		"http://0x7f.1/cb",
		"http://169.254.169.254/latest/meta-data/",
	} {
		if err := requireURL("TestURL", u); err == nil {
			t.Errorf("requireURL(%q) accepted a blocked numeric form", u)
		}
	}
	// Legitimate DNS names that happen to contain digits or "0x" inside a
	// label are unaffected (label must start with 0x only as a PART).
	for _, u := range []string{
		"https://example.com/cb",
		"https://0xdeadbeef.com/cb",
		"https://a0x1.example.com/cb",
		"https://1270.example.com/cb",
	} {
		if err := requireURL("TestURL", u); err != nil {
			t.Errorf("requireURL(%q) rejected a legitimate DNS name: %v", u, err)
		}
	}
}

// Finding 9 (LOW-MEDIUM): URL control characters beyond Cf/IsSpace — NUL,
// BEL, ESC, DEL, C1 (U+0085/U+009B) — must be rejected anywhere in the URL
// (path, query, authority, fragment), with a value-free field-only error.
func TestURLRejectsControlCharactersAnywhere(t *testing.T) {
	controlCases := []struct {
		name string
		raw  string
	}{
		{"NUL in path", "https://example.com/cb\x00x"},
		{"BEL in path", "https://example.com/cb\x07x"},
		{"US unit separator in path", "https://example.com/cb\x1fx"},
		{"DEL in path", "https://example.com/cb\x7fx"},
		{"CSI C1 in path", "https://example.com/cb\u009bx"},
		{"NUL in query", "https://example.com/cb?t=abc\x00def"},
		{"ESC in query", "https://example.com/cb?t=abc\x1bdef"},
		{"C1 in query", "https://example.com/cb?t=abc\u009bdef"},
		{"NUL in authority", "https://exa\x00mple.com/cb"},
		{"C1 in authority", "https://exa\u009bmple.com/cb"},
		{"DEL in authority", "https://exa\x7fmple.com/cb"},
		{"NUL in fragment", "https://example.com/cb#frag\x00x"},
		{"US in fragment", "https://example.com/cb#frag\x1fx"},
	}
	for _, tc := range controlCases {
		t.Run(tc.name, func(t *testing.T) {
			err := requireURL("TestURL", tc.raw)
			if err == nil {
				t.Fatalf("requireURL(%q) accepted a control-character URL", tc.raw)
			}
			msg := err.Error()
			if !strings.Contains(msg, "control") {
				t.Errorf("error %q does not mention control characters", msg)
			}
			if strings.Contains(msg, "example.com") || strings.Contains(msg, "exa") {
				t.Errorf("error echoes the URL: %q", msg)
			}
			// The error must be field-only / value-free.
			if strings.Contains(msg, "\x00") || strings.Contains(msg, "\u009b") {
				t.Errorf("error retains the control character: %q", msg)
			}
		})
	}
	// C1 whitespace controls (e.g. NEL U+0085) remain rejected — the
	// whitespace gate owns them and fires first; the verdict is rejection.
	if err := requireURL("TestURL", "https://example.com/cb\u0085x"); err == nil {
		t.Error("requireURL accepted a NEL-decorated URL")
	} else if !strings.Contains(err.Error(), "whitespace") && !strings.Contains(err.Error(), "control") {
		t.Errorf("NEL error = %q, want whitespace/control rejection", err)
	}
	// Valid URLs with printable non-ASCII path/query text still pass.
	for _, valid := range []string{
		"https://example.com/cb",
		"https://example.com/cb?token=abc123&x=y",
		"https://example.com/path/caf%C3%A9",
		"https://example.com/path/ok",
	} {
		if err := requireURL("TestURL", valid); err != nil {
			t.Errorf("requireURL(%q) rejected a valid URL: %v", valid, err)
		}
	}
}

// Finding 12 (LOW): Dynamic QR MerchantName/RefNo are free text echoed by
// Daraja. They need the same printable gate as other free-text fields and
// documented length caps: MerchantName <= 100, RefNo <= 64.
func TestQRMerchantNameAndRefNoPrintableAndCapped(t *testing.T) {
	base := func() QRCodeRequest {
		return QRCodeRequest{
			MerchantName: "TEST SUPERMARKET",
			RefNo:        "Invoice Test",
			Amount:       1,
			TrxCode:      QRTrxBuyGoods,
			CPI:          "174379",
			Size:         "300",
		}
	}
	if r := base(); r.Validate() != nil {
		t.Fatalf("baseline QR rejected: %v", r.Validate())
	}
	for _, dirty := range []string{"ok\nINJECTED", "pay\x00load", "bell\x07here", "del\x7fhere", "csi\u009bhere"} {
		r := base()
		r.MerchantName = "Merchant" + dirty
		if err := r.Validate(); err == nil {
			t.Errorf("MerchantName with control chars %q accepted", dirty)
		} else if !strings.Contains(err.Error(), "MerchantName") {
			t.Errorf("MerchantName error %q does not name field", err)
		}
		r = base()
		r.RefNo = "ref" + dirty
		if err := r.Validate(); err == nil {
			t.Errorf("RefNo with control chars %q accepted", dirty)
		} else if !strings.Contains(err.Error(), "RefNo") {
			t.Errorf("RefNo error %q does not name field", err)
		}
	}
	// Length boundaries: exactly the cap passes, one over fails.
	r := base()
	r.MerchantName = strings.Repeat("M", 100)
	if err := r.Validate(); err != nil {
		t.Errorf("MerchantName at 100 chars rejected: %v", err)
	}
	r.MerchantName = strings.Repeat("M", 101)
	if err := r.Validate(); err == nil {
		t.Error("MerchantName at 101 chars accepted, want cap rejection")
	} else if !strings.Contains(err.Error(), "MerchantName") {
		t.Errorf("error %q does not name MerchantName", err)
	}
	r = base()
	r.RefNo = strings.Repeat("R", 64)
	if err := r.Validate(); err != nil {
		t.Errorf("RefNo at 64 chars rejected: %v", err)
	}
	r.RefNo = strings.Repeat("R", 65)
	if err := r.Validate(); err == nil {
		t.Error("RefNo at 65 chars accepted, want cap rejection")
	} else if !strings.Contains(err.Error(), "RefNo") {
		t.Errorf("error %q does not name RefNo", err)
	}
}

// Finding 15: TransactionStatusRequest must emit the single-s "Occasion" wire
// key (Transaction Status docs), while B2C keeps double-s "Occassion". The
// other status wire keys must also stay intact.
func TestTransactionStatusOccasionWireTag(t *testing.T) {
	b, err := json.Marshal(TransactionStatusRequest{
		Initiator:              "testapi",
		SecurityCredential:     "cred",
		CommandID:              CommandTransactionStatusQuery,
		TransactionID:          "NLJ7RT61SV",
		PartyA:                 "600992",
		IdentifierType:         "",
		ResultURL:              "https://mydomain.com/result",
		QueueTimeOutURL:        "https://mydomain.com/timeout",
		Remarks:                "reconcile",
		Occasion:               "status check",
		OriginalConversationID: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["Occasion"]; !ok {
		t.Errorf("missing single-s Occasion key: %s", b)
	}
	if _, ok := m["Occassion"]; ok {
		t.Errorf("Transaction Status must NOT use double-s Occassion: %s", b)
	}
	// Empty Occasion is omitted (omitempty).
	b2, _ := json.Marshal(TransactionStatusRequest{
		Initiator: "i", SecurityCredential: "c", TransactionID: "t",
		PartyA: "600992", ResultURL: "https://a.com/r", QueueTimeOutURL: "https://a.com/t", Remarks: "ok",
	})
	var m2 map[string]json.RawMessage
	_ = json.Unmarshal(b2, &m2)
	if _, ok := m2["Occasion"]; ok {
		t.Errorf("empty Occasion must be omitted: %s", b2)
	}
}
