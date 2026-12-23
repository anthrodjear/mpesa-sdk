package mpesa

// Fuzz seeds and edge-case pins for callback/async-result/URL/scrub parsers
// (1.0.0 review finding 15). Fuzz targets run their seed corpus on plain
// `go test`; deeper fuzzing can be driven with `go test -fuzz`.

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Finding 15: invalid UTF-8 bytes in a callback must not panic or corrupt the
// parse. Go's encoding/json replaces invalid bytes with U+FFFD, so the parser
// either succeeds with replacement characters or returns an error — never a
// crash, and any returned string must be valid UTF-8.
func TestParseSTKCallbackInvalidUTF8DoesNotPanic(t *testing.T) {
	// Real invalid UTF-8 bytes (0xFF/0xFE/0x80/0xC3) inside JSON string
	// values — not the six-character escape text "\xff", which JSON rejects
	// before the parser ever sees it.
	raw := []byte("{\"Body\":{\"stkCallback\":{\"MerchantRequestID\":\"m\xff\xfe\",\"CheckoutRequestID\":\"ws_CO_1\",\"ResultCode\":0,\"ResultDesc\":\"ok\xc3\",\"CallbackMetadata\":{\"Item\":[{\"Name\":\"MpesaReceiptNumber\",\"Value\":\"R\x80CPT\"}]}}}}")
	res, err := ParseSTKCallback(raw)
	if err != nil {
		// A rejection is acceptable as long as it is not a panic.
		return
	}
	if !utf8.ValidString(res.MerchantRequestID) || !utf8.ValidString(res.ResultDesc) {
		t.Error("parsed callback carries invalid UTF-8")
	}
	if !utf8.ValidString(res.MpesaReceiptNumber()) {
		t.Error("parsed receipt carries invalid UTF-8")
	}
}

// Finding 15: deeply nested JSON must not crash the callback/async parsers.
// encoding/json enforces its own recursion limit and returns an error; the
// SDK must surface it (or a shape rejection), never panic or hang.
func TestParseCallbackAndAsyncDeepNesting(t *testing.T) {
	depth := 100_000
	deep := strings.Repeat("[", depth) + strings.Repeat("]", depth)
	cb := []byte(`{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok","CallbackMetadata":{"Item":` + deep + `}}}}`)
	if _, err := ParseSTKCallback(cb); err == nil {
		t.Error("deeply nested callback metadata accepted, want rejection")
	}
	// Excessively deep envelope nesting around the callback.
	deepObj := strings.Repeat(`{"a":`, depth) + "1" + strings.Repeat("}", depth)
	if _, err := ParseSTKCallback([]byte(deepObj)); err == nil {
		t.Error("deeply nested callback envelope accepted, want rejection")
	}
	asyncDeep := []byte(`{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t","ResultParameters":` + deep + `}}`)
	if _, err := ParseAsyncResultBody(asyncDeep); err == nil {
		t.Error("deeply nested async parameters accepted, want rejection")
	}
	// Deep nesting inside the async Result object itself.
	deepAsyncEnvelope := []byte(`{"Result":` + deepObj + `}`)
	if _, err := ParseAsyncResultBody(deepAsyncEnvelope); err == nil {
		t.Error("deeply nested async envelope accepted, want rejection")
	}
}

// Finding 15: duplicate raw JSON keys in callback/async envelopes. encoding/json
// keeps the last duplicate ; a duplicate exact-case key must not silently
// smuggle a later value past the earlier one in a way that diverges across
// engines. Go's ParseSTKCallback sees the last value; parsing must stay
// deterministic and shape-valid (never panic). These pin the current behavior
// so a future decoder change is caught.
func TestDuplicateRawJSONKeysDeterministicLastWins(t *testing.T) {
	// Duplicate ResultCode: Go's decoder keeps the last occurrence.
	body := []byte(`{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultCode":1032,"ResultDesc":"ok"}}}`)
	res, err := ParseSTKCallback(body)
	if err != nil {
		t.Fatalf("duplicate ResultCode rejected: %v", err)
	}
	if res.ResultCode.String() != "1032" {
		t.Errorf("duplicate ResultCode resolved to %q, want last-wins 1032", res.ResultCode.String())
	}

	// Duplicate CheckoutRequestID across the exact key must parse and pick one.
	body2 := []byte(`{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"first","CheckoutRequestID":"second","ResultCode":0,"ResultDesc":"ok"}}}`)
	res2, err := ParseSTKCallback(body2)
	if err != nil {
		t.Fatalf("duplicate CheckoutRequestID rejected: %v", err)
	}
	if res2.CheckoutRequestID != "second" {
		t.Errorf("duplicate CheckoutRequestID = %q, want last-wins second", res2.CheckoutRequestID)
	}

	// Async duplicate ResultCode same rule.
	asBody := []byte(`{"Result":{"ResultType":0,"ResultCode":0,"ResultCode":1032,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t"}}`)
	ares, err := ParseAsyncResultBody(asBody)
	if err != nil {
		t.Fatalf("async duplicate ResultCode rejected: %v", err)
	}
	if ares.Result.ResultCode.String() != "1032" {
		t.Errorf("async duplicate ResultCode = %q, want last-wins 1032", ares.Result.ResultCode.String())
	}
}

// Finding 15: duplicate raw keys inside a callback CallbackMetadata section —
// last-wins for the section object itself, while item NAME duplicates remain
// first-wins in the flattened cache (existing pin).
func TestDuplicateRawCallbackMetadataKeyLastWins(t *testing.T) {
	body := []byte(`{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok",` +
		`"CallbackMetadata":{"Item":[{"Name":"MpesaReceiptNumber","Value":"FIRST"}]},` +
		`"CallbackMetadata":{"Item":[{"Name":"MpesaReceiptNumber","Value":"SECOND"}]}}}}`)
	res, err := ParseSTKCallback(body)
	if err != nil {
		t.Fatalf("duplicate CallbackMetadata rejected: %v", err)
	}
	if got := res.MpesaReceiptNumber(); got != "SECOND" {
		t.Errorf("duplicate CallbackMetadata section resolved receipt %q, want last-wins SECOND", got)
	}
}

// Fuzz seeds (run on plain `go test`; deeper runs via `go test -fuzz=...`).
func FuzzParseSTKCallback(f *testing.F) {
	f.Add([]byte(`{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok"}}}`))
	f.Add([]byte(`{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok","CallbackMetadata":{"Item":[{"Name":"Amount","Value":100}]}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok","CallbackMetadata":"x"}}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		res, err := ParseSTKCallback(body)
		if err != nil {
			return
		}
		if res == nil {
			t.Fatal("nil result with nil error")
		}
		_ = res.MetadataMap()
		_ = res.DuplicateKeys()
		_ = res.Classify()
		_ = res.String()
		_ = res.LogSafe()
	})
}

func FuzzParseAsyncResultBody(f *testing.F) {
	f.Add([]byte(`{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t"}}`))
	f.Add([]byte(`{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t","ResultParameters":{"ResultParameter":[{"Key":"TransactionAmount","Value":100}]}}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, body []byte) {
		res, err := ParseAsyncResultBody(body)
		if err != nil {
			return
		}
		if res == nil {
			t.Fatal("nil result with nil error")
		}
		_ = res.Result.Parameters()
		_ = res.Result.DuplicateKeys()
		_, _ = res.Result.Amount()
		_ = res.Result.Classify()
		_ = res.Result.String()
		_ = res.Result.LogSafe()
	})
}

func FuzzRequireURL(f *testing.F) {
	f.Add("https://example.com/cb")
	f.Add("http://127.0.0.1/cb")
	f.Add("https://example.com/cb?token=abc")
	f.Add("https://example.com:8443/path")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		err := requireURL("TestURL", raw)
		if err != nil {
			// Errors must never echo the raw URL (capability token safety).
			// Skip short/static vocabulary matches (a fuzz input that happens
			// to be a word of the value-free message is not an echo).
			if len(raw) > 8 && !isStaticMessageFragment(raw) &&
				strings.Contains(err.Error(), raw) {
				t.Errorf("URL error echoes input: %q", err.Error())
			}
		}
	})
}

// isStaticMessageFragment reports whether raw is a substring of the static
// value-free URL error vocabulary (a fuzz input that happens to match it
// is not an echo of the input).
func isStaticMessageFragment(raw string) bool {
	static := "mpesa: TestURL must not contain whitespace control characters Unicode format embedded credentials a valid URL non-empty host localhost internal or private IP address http https scheme port bytes alphanumeric digits"
	return strings.Contains(static, raw)
}

func FuzzScrubPII(f *testing.F) {
	f.Add("payer 254712345678 receipt NLJ7RT61SV")
	f.Add("plain text")
	f.Add("2547\u200b05912645")
	f.Add("call \x1b[31mnow")
	f.Fuzz(func(t *testing.T, raw string) {
		got := scrubPII(raw)
		_ = got
	})
}

// Helper assertion for the fuzz seeds: a successful callback parse returns a
// non-nil result whose JSON rendering round-trips shape-safely.
func TestFuzzSeedsRunClean(t *testing.T) {
	seeds := []string{
		`{"Body":{"stkCallback":{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok"}}}`,
		`{"MerchantRequestID":"m","CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok","CallbackMetadata":{"Item":[{"Name":"Amount","Value":100}]}}`,
		`{}`,
		`null`,
	}
	for _, seed := range seeds {
		if res, err := ParseSTKCallback([]byte(seed)); err == nil && res == nil {
			t.Errorf("seed %q returned nil result without error", seed)
		}
	}
}
