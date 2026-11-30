package mpesa

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// captureLogger is a test ErrorLogger that records the last diagnostic.
type captureLogger struct {
	status      int
	contentType string
	body        []byte
	called      bool
}

func (l *captureLogger) LogError(status int, contentType string, body []byte) {
	l.status = status
	l.contentType = contentType
	l.body = body
	l.called = true
}

func TestErrorFormatting(t *testing.T) {
	e := &Error{StatusCode: 400, RequestID: "27504-1", ErrorCode: "400.002.02", ErrorMessage: "Bad Request - Invalid BusinessShortCode"}
	msg := e.Error()
	for _, want := range []string{"400", "400.002.02", "Invalid BusinessShortCode", "27504-1"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() = %q, want substring %q", msg, want)
		}
	}
}

// Tri-language parity with the Python/TypeScript sanitizers: beyond C0/DEL,
// C1 control runes and Unicode Cf format characters must be stripped, while
// printable emoji/astral text passes through untouched.
func TestSanitizeWireStringStripsC1AndCfRunes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"C1 next line U+0085", "a\u0085b", "ab"},
		{"C1 APC U+009F", "a\u009Fb", "ab"},
		{"zero-width space U+200B", "a\u200Bb", "ab"},
		{"left-to-right mark U+200E", "a\u200Eb", "ab"},
		{"byte order mark U+FEFF", "a\uFEFFb", "ab"},
		{"mixed hostile run", "\u0085x\u009Fy\u200Bz\u200Ew\uFEFFv", "xyzwv"},
		{"emoji/astral survives", "paid \U0001F4B8 \U0001F480 done", "paid \U0001F4B8 \U0001F480 done"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeWireString(tc.in, maxWireFieldBytes); got != tc.want {
				t.Fatalf("sanitizeWireString(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// When the response body is not the standard envelope, callers must see a
// generic message — no content-type, body snippet, or response size.
func TestParseErrorNonEnvelopeGenericMessage(t *testing.T) {
	body := []byte("<html><body>WAF Blocked</body></html>")
	var logger captureLogger
	err := parseError(502, "text/html", body, &logger)

	e, ok := err.(*Error)
	if !ok {
		t.Fatalf("parseError returned %T, want *Error", err)
	}
	if e.StatusCode != 502 {
		t.Errorf("StatusCode = %d, want 502", e.StatusCode)
	}
	if e.ErrorMessage != "unexpected error response from gateway" {
		t.Errorf("ErrorMessage = %q, want generic message", e.ErrorMessage)
	}
	// The generic message must not leak content-type or body content.
	msg := e.Error()
	for _, leak := range []string{"text/html", "WAF", "Blocked", "502 bytes"} {
		if strings.Contains(msg, leak) {
			t.Errorf("Error() = %q, must not contain %q", msg, leak)
		}
	}
}

// An envelope field carrying an array (or object) is a hard FlexString error,
// so the whole body falls back to the generic message with logger diagnostics
// — callers never see raw "[...]" text as an error code/message.
func TestParseErrorArrayFieldFallsBackToGeneric(t *testing.T) {
	body := []byte(`{"requestId":"27504-1","errorCode":["401.003.01"],"errorMessage":"Bad Request"}`)
	var logger captureLogger
	err := parseError(401, "application/json", body, &logger)

	e, ok := err.(*Error)
	if !ok {
		t.Fatalf("parseError returned %T, want *Error", err)
	}
	if e.ErrorMessage != "unexpected error response from gateway" {
		t.Errorf("ErrorMessage = %q, want generic message", e.ErrorMessage)
	}
	if !logger.called {
		t.Error("ErrorLogger.LogError was not called for the mistyped envelope")
	}
	// The raw array text must not leak into the caller-facing message.
	if msg := e.Error(); strings.Contains(msg, "[") || strings.Contains(msg, "401.003.01") {
		t.Errorf("Error() = %q, must not contain the raw array field", msg)
	}
}

// When an ErrorLogger is configured, it must receive the full diagnostic
// (status, content-type, body) even though the caller sees a generic message.
// A CLEAN, short body arrives byte-for-byte; hostile/PII/oversize bodies are
// bounded (see the tests below), so the raw handle never escapes this path.
func TestParseErrorLoggerReceivesDiagnostics(t *testing.T) {
	body := []byte("<html><body>WAF Blocked</body></html>")
	var logger captureLogger
	_ = parseError(502, "text/html", body, &logger)

	if !logger.called {
		t.Fatal("ErrorLogger.LogError was not called")
	}
	if logger.status != 502 {
		t.Errorf("logger status = %d, want 502", logger.status)
	}
	if logger.contentType != "text/html" {
		t.Errorf("logger contentType = %q, want %q", logger.contentType, "text/html")
	}
	if string(logger.body) != string(body) {
		t.Errorf("logger body = %q, want %q", logger.body, body)
	}
}

// When no logger is configured, detailed diagnostics are discarded —
// the caller still gets the generic message and no panic occurs.
func TestParseErrorNoLoggerNoPanic(t *testing.T) {
	body := []byte("<html><body>WAF Blocked</body></html>")
	err := parseError(502, "text/html", body, nil)

	e := err.(*Error)
	if e.ErrorMessage != "unexpected error response from gateway" {
		t.Errorf("ErrorMessage = %q, want generic message", e.ErrorMessage)
	}
}

// When the response IS the standard envelope, the logger must NOT be called
// and the caller sees the envelope fields as before.
func TestParseErrorEnvelopeNoLoggerCall(t *testing.T) {
	body := []byte(`{"requestId":"27504-1","errorCode":"400.002.02","errorMessage":"Bad Request"}`)
	var logger captureLogger
	err := parseError(400, "application/json", body, &logger)

	e := err.(*Error)
	if e.ErrorCode != "400.002.02" {
		t.Errorf("ErrorCode = %q, want %q", e.ErrorCode, "400.002.02")
	}
	if e.RequestID != "27504-1" {
		t.Errorf("RequestID = %q, want %q", e.RequestID, "27504-1")
	}
	if logger.called {
		t.Error("ErrorLogger.LogError must not be called for standard envelope responses")
	}
}

// The opt-in diagnostic body must be sanitized before it reaches an
// ErrorLogger: the same control-rune/Unicode strip applied to envelope fields.
// A WAF page carrying newlines, CR, ANSI escapes, BEL or NUL must not be able
// to inject new log lines (log forging) or terminal escapes into an operator's
// viewer, and the caller-facing error must stay untouched by all of it.
func TestParseErrorLoggerBodySanitized(t *testing.T) {
	body := []byte("<html>\nblocked\r\n\x1b[31mFATAL\x1b[0m\x07\x00by WAF\u2028line2\u200B</html>")
	var logger captureLogger
	err := parseError(502, "text/html", body, &logger)

	if !logger.called {
		t.Fatal("ErrorLogger.LogError was not called for the non-envelope body")
	}
	for _, rn := range []string{"\n", "\r", "\x1b", "\x07", "\x00", "\u2028", "\u200B"} {
		if strings.Contains(string(logger.body), rn) {
			t.Errorf("logger body %q retains %q: log injection surface", logger.body, rn)
		}
	}
	// The sanitized snippet is still a diagnostic, not an empty stub.
	if strings.TrimSpace(string(logger.body)) == "" {
		t.Error("sanitizer stripped the whole body: the diagnostic is now useless")
	}
	// Status and content-type still travel with it, untouched.
	if logger.status != 502 || logger.contentType != "text/html" {
		t.Errorf("logger diagnostics = (%d, %q), want (502, text/html)", logger.status, logger.contentType)
	}
	// The caller-visible error is the generic message, byte-for-byte.
	e, ok := err.(*Error)
	if !ok {
		t.Fatalf("parseError returned %T, want *Error", err)
	}
	if e.ErrorMessage != "unexpected error response from gateway" {
		t.Errorf("ErrorMessage = %q, want the generic message", e.ErrorMessage)
	}
	if msg := e.Error(); strings.ContainsAny(msg, "\n\r\x1b") {
		t.Errorf("Error() = %q renders control characters", msg)
	}
}

// The diagnostic body is hard-capped at maxSnippetBytes: a hostile or broken
// gateway must not be able to push an unbounded blob (or a whole 1 MiB
// response) into whatever sink the logger writes to.
func TestParseErrorLoggerBodyByteCapped(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"long ASCII", []byte(strings.Repeat("A", maxSnippetBytes*8) + "TAIL-MARKER")},
		{"long multi-byte", []byte(strings.Repeat("é", maxSnippetBytes*4))},
		{"long hostile", []byte(strings.Repeat("254705912645\n", 200))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logger captureLogger
			_ = parseError(502, "text/html", tc.body, &logger)
			if !logger.called {
				t.Fatal("ErrorLogger.LogError was not called")
			}
			if len(logger.body) > maxSnippetBytes {
				t.Fatalf("logger body = %d bytes, want <= %d", len(logger.body), maxSnippetBytes)
			}
			// Truncation must land on a rune boundary, never mid-rune.
			if !utf8.Valid(logger.body) {
				t.Errorf("logger body is not valid UTF-8 after capping: %q", logger.body)
			}
		})
	}
	// A body that fits is forwarded whole (no needless truncation).
	short := []byte("<html>short</html>")
	var logger captureLogger
	_ = parseError(502, "text/html", short, &logger)
	if string(logger.body) != string(short) {
		t.Errorf("logger body = %q, want %q byte-for-byte", logger.body, short)
	}
}

// The diagnostic body is scrubbed for PII with the SAME scrubbers the envelope
// fields use: a gateway echoing an MSISDN or a receipt token inside an HTML
// error page must not write customer PII into an operator's log.
func TestParseErrorLoggerBodyPIIScrubbed(t *testing.T) {
	body := []byte(`<html>failed for 254705912645 receipt NLJ7RT61SV from 0712345678</html>`)
	var logger captureLogger
	_ = parseError(502, "text/html", body, &logger)

	if !logger.called {
		t.Fatal("ErrorLogger.LogError was not called")
	}
	got := string(logger.body)
	for _, secret := range []string{"254705912645", "0712345678", "NLJ7RT61SV"} {
		if strings.Contains(got, secret) {
			t.Errorf("logger body %q leaks %q", got, secret)
		}
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Errorf("logger body = %q, want the [REDACTED] marker", got)
	}
}

// A MSISDN or receipt token split by invisible gateway characters must be
// masked, not reconstituted by the sanitizer. This pins the strip → scrub
// → final sanitize order.
func TestParseErrorLoggerBodyPIIScrubbedControlSplit(t *testing.T) {
	body := []byte("<html>error for 2547\u200b05912645 receipt NLJ7\u200bRT61SV " +
		"and 254705912\n645</html>")
	var logger captureLogger
	_ = parseError(502, "text/html", body, &logger)

	if !logger.called {
		t.Fatal("ErrorLogger.LogError was not called")
	}
	got := string(logger.body)
	for _, secret := range []string{"254705912645", "NLJ7RT61SV"} {
		if strings.Contains(got, secret) {
			t.Errorf("logger body %q leaks %q (control-split scrub bypass)", got, secret)
		}
	}
	if strings.ContainsAny(got, "\u200b\n\r\x1b") {
		t.Errorf("logger body %q still contains an invisible or control character", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Errorf("logger body = %q, want the [REDACTED] marker", got)
	}
}

// The gateway-controlled Content-Type header is a log channel too: strip
// control and format characters before handing it to the sink.
func TestParseErrorLoggerContentTypeSanitized(t *testing.T) {
	var logger captureLogger
	_ = parseError(502, "text/html; charset=\u200b utf-8\x1b[31m", []byte("<html>x"), &logger)

	if !logger.called {
		t.Fatal("ErrorLogger.LogError was not called")
	}
	if strings.ContainsAny(logger.contentType, "\u200b\x1b\n\r") {
		t.Errorf("logger contentType = %q, want a sanitized header value", logger.contentType)
	}
	if !strings.Contains(logger.contentType, "text/html") {
		t.Errorf("logger contentType = %q, want the harmless prefix preserved", logger.contentType)
	}
}

// A nil logger stays silent on a hostile body: no panic, no panic path, and
// the caller still gets the generic message.
func TestParseErrorNilLoggerSilentOnHostileBody(t *testing.T) {
	body := []byte("<html>\n\x1b[31m254705912645" + strings.Repeat("A", maxResponseLen) + "</html>")
	err := parseError(502, "text/html", body, nil)

	e, ok := err.(*Error)
	if !ok {
		t.Fatalf("parseError returned %T, want *Error", err)
	}
	if e.StatusCode != 502 || e.ErrorMessage != "unexpected error response from gateway" {
		t.Errorf("error = %+v, want the generic 502 message", e)
	}
}

// The snippet cap is for the LOGGER path only: a standard envelope never
// reaches the logger, and its ErrorCode/StatusCode survive byte-for-byte
// (the 401 retry probe keys on the exact wire code). The envelope fields keep
// their own, larger maxWireFieldBytes cap.
func TestParseErrorEnvelopeUnaffectedBySnippetCap(t *testing.T) {
	body := []byte(`{"requestId":"27504-1","errorCode":"500.001.11","errorMessage":"` +
		strings.Repeat("e", maxSnippetBytes*4) + `"}`)
	var logger captureLogger
	err := parseError(500, "application/json", body, &logger)

	e, ok := err.(*Error)
	if !ok {
		t.Fatalf("parseError returned %T, want *Error", err)
	}
	if logger.called {
		t.Error("ErrorLogger.LogError must not be called for a standard envelope response")
	}
	if e.StatusCode != 500 {
		t.Errorf("StatusCode = %d, want 500 untouched", e.StatusCode)
	}
	if e.ErrorCode != "500.001.11" {
		t.Errorf("ErrorCode = %q, want %q untouched (not snippet-capped)", e.ErrorCode, "500.001.11")
	}
	// The envelope's own cap is maxWireFieldBytes, NOT maxSnippetBytes.
	if len(e.ErrorMessage) != maxWireFieldBytes {
		t.Errorf("len(ErrorMessage) = %d, want %d", len(e.ErrorMessage), maxWireFieldBytes)
	}
}

// TestParseErrorBareNumericErrorCodePreserved verifies that a bare numeric
// errorCode (e.g. 401 instead of "401") is coerced by FlexString and still
// reaches the caller via MpesaError.ErrorCode — it must NOT fall back to
// the generic message. Python/TS parity.
func TestParseErrorBareNumericErrorCodePreserved(t *testing.T) {
	body := []byte(`{"requestId":"req-1","errorCode":401,"errorMessage":"Unauthorized"}`)
	err := parseError(401, "application/json", body, nil)

	e, ok := err.(*Error)
	if !ok {
		t.Fatalf("parseError returned %T, want *Error", err)
	}
	if e.ErrorCode != "401" {
		t.Fatalf("ErrorCode = %q, want %q (bare numeric must be coerced)", e.ErrorCode, "401")
	}
	if e.ErrorMessage != "Unauthorized" {
		t.Errorf("ErrorMessage = %q, want %q", e.ErrorMessage, "Unauthorized")
	}
}
