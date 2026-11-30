package mpesa

// scrubbers tolerate gateway-echo split tokens, not just clean ones.
//
// The corpus below mirrors python/tests/test_redaction.py case for case
// (plus the TypeScript pins in typescript/test/errors.test.ts and
// pii-hygiene.test.ts), so the three engines agree on what is masked, what
// survives byte-for-byte, and where the documented divergences sit.

import (
	"encoding/json"
	"strings"
	"testing"
)

// --- MSISDN separator tolerance -------------------------------------------

// A Kenyan MSISDN split by any separator a malformed, log-formatted or
// lossy-decoded gateway echo can insert is masked as one identifier â€” not
// reconstituted into cleartext by the sanitizer.
func TestScrubMSISDNSplitBySeparators(t *testing.T) {
	cases := []struct{ in, compact string }{
		{"2547\u200b05912645", "254705912645"}, // zero-width space (Cf)
		{"2547 05912645", "254705912645"},      // plain space
		{"2547-05912645", "254705912645"},      // ASCII hyphen
		{"2547\u201005912645", "254705912645"}, // Unicode hyphen U+2010
		{"2547\u201105912645", "254705912645"}, // Unicode hyphen U+2011
		{"+254712\u200a345678", "+254712345678"},
		{"071234\u00ad5678", "0712345678"},     // soft hyphen (Cf)
		{"2547\ufffd05912645", "254705912645"}, // replacement char (invalid byte)
	}
	for _, tc := range cases {
		got := scrubPII("payer " + tc.in + " end")
		if strings.Contains(got, tc.compact) {
			t.Errorf("scrubPII(%q) = %q: leaks the compacted MSISDN %q", tc.in, got, tc.compact)
		}
		if !strings.Contains(got, redactedMarker) {
			t.Errorf("scrubPII(%q) = %q: want the %s marker", tc.in, got, redactedMarker)
		}
		if !strings.HasPrefix(got, "payer ") || !strings.HasSuffix(got, " end") {
			t.Errorf("scrubPII(%q) = %q: surrounding text must survive", tc.in, got)
		}
	}
}

// Every canonical spelling is still masked â€” the tolerance must not narrow
// the clean-token rule.
func TestScrubMSISDNCanonicalShapesStillMasked(t *testing.T) {
	for _, value := range []string{
		"254712345678",       // normalized wire form
		"254112345678",       // paybill-side 2541 prefix
		"0712345678",         // local 07 shorthand
		"0112345678",         // local 01 shorthand
		"+254712345678",      // international shorthand
		"ref254712345678end", // embedded in free text: still PII
	} {
		got := scrubPII("payer " + value + " end")
		if strings.Contains(got, value) {
			t.Errorf("scrubPII leaked %q: %q", value, got)
		}
		if !strings.Contains(got, redactedMarker) {
			t.Errorf("scrubPII did not redact %q: %q", value, got)
		}
	}
}

// Exact rendered output, so a replacement-semantics regression (boundary
// character preserved vs. swallowed) fails here rather than in a leak audit.
func TestScrubMSISDNExactRenders(t *testing.T) {
	cases := []struct{ in, want string }{
		{"2547 05912645", redactedMarker}, // match at ^: boundary is empty
		{"payer 2547\u200b05912645 end", "payer " + redactedMarker + " end"},
		{"ref254712345678end", "ref" + redactedMarker + "end"}, // boundary char preserved
		{"x0712345678 y", "x" + redactedMarker + " y"},
		{"two 254712345678 and 0712345678 here", "two " + redactedMarker + " and " + redactedMarker + " here"},
	}
	for _, tc := range cases {
		if got := scrubMSISDN(tc.in); got != tc.want {
			t.Errorf("scrubMSISDN(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// --- Receipt separator tolerance ------------------------------------------

func TestScrubReceiptSplitBySeparators(t *testing.T) {
	cases := []struct{ in, want string }{
		{"NLJ7RT61SV", redactedMarker}, // unsplit control
		{"NLJ7-RT61SV", redactedMarker},
		{"NLJ7\u200bRT61SV", redactedMarker},
		{"receipt NLJ7-RT61SV", "receipt " + redactedMarker},
		{"SG632NMUAB", redactedMarker},
		{"QJG7X2K0QI", redactedMarker},
	}
	for _, tc := range cases {
		if got := scrubPII(tc.in); got != tc.want {
			t.Errorf("scrubPII(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The wide candidate net is not the rule: a run that does not compact to a
// letter-dominant 7-20-character token with a digit is returned verbatim.
func TestScrubReceiptShapeLimits(t *testing.T) {
	cases := []struct{ in, want string }{
		{"2024Q3", "2024Q3"},
		{"AAA111", "AAA111"},
		{"TAILMARKER", "TAILMARKER"},
		{"20241231123059", "20241231123059"},
		{"250000 KES", "250000 KES"},
		{"1000 KES", "1000 KES"},
		{"AG_20191219_000043f", "AG_20191219_000043f"},
		{"401.003.01", "401.003.01"},
		{"ACCOUNT-42", redactedMarker}, // letter-dominant token: masked (Python parity)
	}
	for _, tc := range cases {
		if got := scrubPII(tc.in); got != tc.want {
			t.Errorf("scrubPII(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// --- No-overmask corpus (python parity) -----------------------------------

// Timestamps, shortcodes, gateway codes, quarter values and opaque keys are
// diagnostics: they must survive the scrub byte-for-byte.
func TestScrubPIILeavesDiagnosticsUnchanged(t *testing.T) {
	for _, text := range []string{
		"254 379",        // split shortcode â€” never an MSISDN
		"20241231123059", // 14-digit timestamp
		"20240720123456",
		"600992",  // organization shortcode
		"174379",  // CPI shortcode
		"Order42", // mixed-case identifier
		"2024Q3",  // quarter value
		"The service request is processed successfully.",
		"gateway timeout",
		"Bad Request - Invalid BusinessShortCode",
		"[MerchantValidate] - Wrong credentials",
		"ts 20241231235959 code 401.003.01 order Order123 ref AG_20191219_000043f",
		"payer 250000 KES exceeds the configured per-transaction limit of 250000 KES (raise limits.stk.maxPerTransaction in Config; 0 = unlimited)",
		"daily limit reached: 300000 KES already spent today, + 1000 KES would exceed the configured maxPerDay of 500000 KES (raise limits.stk.maxPerDay in Config; 0 = unlimited)",
	} {
		if got := scrubPII(text); got != text {
			t.Errorf("scrubPII masked a diagnostic: %q -> %q", text, got)
		}
	}
}

// Non-ASCII digits are rejected by design: every digit class in the
// patterns is ASCII, so a full-width MSISDN is not redacted (the same
// rejection Python and TypeScript implement).
func TestFullWidthMSISDNIsNotRedacted(t *testing.T) {
	fullWidth := "\uff12\uff15\uff14\uff17\uff10\uff15\uff19\uff11\uff12\uff16\uff14\uff15"
	if got := scrubPII(fullWidth); got != fullWidth {
		t.Errorf("scrubPII(%q) = %q: a full-width MSISDN must stay unredacted (ASCII-digit rejection)", fullWidth, got)
	}
	// A full-width prefix followed by ASCII digits is likewise not an
	// MSISDN: the compacted token is not ten ASCII digits.
	mixed := "\uff12\uff15\uff14\uff17" + "05912645"
	if got := scrubPII(mixed); got != mixed {
		t.Errorf("scrubPII(%q) = %q: mixed-script digits must not mask", mixed, got)
	}
}

// The redaction marker is stable: a second scrub cannot re-render it.
func TestScrubPIIIsIdempotent(t *testing.T) {
	once := scrubPII("payer 2547 05912645 receipt NLJ7-RT61SV failed")
	if want := "payer " + redactedMarker + " receipt " + redactedMarker + " failed"; once != want {
		t.Fatalf("scrubPII = %q, want %q", once, want)
	}
	if twice := scrubPII(once); twice != once {
		t.Errorf("scrubPII is not idempotent: %q -> %q", once, twice)
	}
}

// --- Value-level scrubbing (decoded callback metadata) --------------------

func TestScrubPIIValueHandlesSplitTokens(t *testing.T) {
	if got := scrubPIIValue("2547 05912645"); got != redactedMarker {
		t.Errorf("scrubPIIValue(string) = %#v, want %s", got, redactedMarker)
	}
	if got := scrubPIIValue(int64(254712345678)); got != redactedMarker {
		t.Errorf("scrubPIIValue(int64) = %#v, want %s", got, redactedMarker)
	}
	if got := scrubPIIValue(json.Number("254712345678")); got != redactedMarker {
		t.Errorf("scrubPIIValue(json.Number) = %#v, want %s", got, redactedMarker)
	}
	// A shortcode is business data, not an MSISDN: it survives untouched.
	if got := scrubPIIValue(int64(600992)); got != int64(600992) {
		t.Errorf("scrubPIIValue(shortcode) = %#v, want the original value", got)
	}
	if got := scrubPIIValue("payer 250000 KES over the 250000 KES ceiling"); got != "payer 250000 KES over the 250000 KES ceiling" {
		t.Errorf("scrubPIIValue masked an amount: %#v", got)
	}
}

// --- Correlation keys: documented join keys keep receipt-shaped values -----

// TransactionID and friends are intentionally visible so support can
// correlate a line to an order; only the MSISDN scrub runs on them, while
// every other field gets the full treatment.
func TestScrubRenderMapKeepsCorrelationKeys(t *testing.T) {
	m := map[string]any{
		"TransactionID": "NLJ7-RT61SV", // join key: receipt stays visible
		"ResultDesc":    "payer 2547 05912645 receipt NLJ7-RT61SV failed",
	}
	scrubRenderMap(m)
	if m["TransactionID"] != "NLJ7-RT61SV" {
		t.Errorf("correlation key lost its join value: %#v", m["TransactionID"])
	}
	desc, ok := m["ResultDesc"].(string)
	if !ok {
		t.Fatalf("ResultDesc changed type: %#v", m["ResultDesc"])
	}
	for _, secret := range []string{"254705912645", "NLJ7RT61SV", "NLJ7-RT61SV"} {
		if strings.Contains(desc, secret) {
			t.Errorf("ResultDesc leaks %q: %q", secret, desc)
		}
	}
	if !strings.Contains(desc, redactedMarker) {
		t.Errorf("ResultDesc not redacted: %q", desc)
	}
}

// --- Error envelope and sink surfaces -------------------------------------

// The envelope errorMessage is the surface most likely to echo split PII:
// the gateway can reformat the text it echoes, and strip-then-scrub-then-cap
// runs on it before a caller logs the exception.
func TestScrubPIIInEnvelopeFieldsIsSplitTolerant(t *testing.T) {
	body := []byte(`{"requestId":"req-1","errorCode":"400.002.02",` +
		`"errorMessage":"payer 2547 05912645 receipt NLJ7-RT61SV rejected"}`)
	err := parseError(400, "application/json", body, nil)
	me, ok := err.(*MpesaError)
	if !ok {
		t.Fatalf("parseError returned %T, want *MpesaError", err)
	}
	if me.StatusCode != 400 || me.ErrorCode != "400.002.02" || me.RequestID != "req-1" {
		t.Fatalf("wire diagnostics changed: %+v", me)
	}
	for _, secret := range []string{"254705912645", "2547 05912645", "NLJ7RT61SV", "NLJ7-RT61SV"} {
		for _, rendered := range []string{me.ErrorMessage, me.Error()} {
			if strings.Contains(rendered, secret) {
				t.Errorf("%q leaked into %q", secret, rendered)
			}
		}
	}
	if !strings.Contains(me.ErrorMessage, redactedMarker) {
		t.Errorf("errorMessage not redacted: %q", me.ErrorMessage)
	}
}

// The opt-in ErrorLogger sink: strip (Cc/Cf/Zl/Zp) FIRST â€” so no invisible
// splitter survives into the log â€” then scrub â€” so a split token is masked
// whole â€” then cap at maxSnippetBytes on a rune boundary.
func TestErrorLogSnippetMasksSplitTokensAndCaps(t *testing.T) {
	body := []byte("<html>error for 2547\u200b05912645 receipt NLJ7-RT61SV " +
		"payer 2547\ufffd05912646 and " + strings.Repeat("x", 400) + " tail</html>")
	var logger captureLogger
	if err := parseError(502, "text/html", body, &logger); err == nil {
		t.Fatal("parseError returned nil")
	}
	if !logger.called {
		t.Fatal("ErrorLogger.LogError was not called")
	}
	got := string(logger.body)
	if len(logger.body) > maxSnippetBytes {
		t.Fatalf("logger body = %d bytes, want <= %d", len(logger.body), maxSnippetBytes)
	}
	for _, secret := range []string{"254705912645", "254705912646", "NLJ7RT61SV", "NLJ7-RT61SV"} {
		if strings.Contains(got, secret) {
			t.Errorf("logger body %q leaks %q", got, secret)
		}
	}
	// The strip ran first: no control/format/line-separator rune survives,
	// and the split tokens were masked whole (their separators are gone
	// with them).
	if strings.ContainsAny(got, "\u200b\ufffd\n\r\x1b\u2028") {
		t.Errorf("logger body %q still carries an invisible or control character", got)
	}
	if !strings.Contains(got, redactedMarker) {
		t.Errorf("logger body = %q, want the %s marker", got, redactedMarker)
	}
	if !strings.HasPrefix(got, "<html>error for ") {
		t.Errorf("logger body lost its harmless prefix: %q", got)
	}
}

// A newline-split MSISDN must be masked too: \n is both a stripped control
// and a separator, so the outcome is the same on either step.
func TestErrorLogSnippetMasksNewlineSplitToken(t *testing.T) {
	body := []byte("<html>failed for 2547\n05912645</html>")
	var logger captureLogger
	_ = parseError(502, "text/html", body, &logger)
	got := string(logger.body)
	if strings.Contains(got, "254705912645") || strings.Contains(got, "2547\n05912645") {
		t.Errorf("logger body %q leaks a newline-split MSISDN", got)
	}
	if strings.Contains(got, "\n") {
		t.Errorf("logger body %q still carries a newline", got)
	}
	if !strings.Contains(got, redactedMarker) {
		t.Errorf("logger body = %q, want the %s marker", got, redactedMarker)
	}
}
