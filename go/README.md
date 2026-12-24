# mpesa — M-Pesa Daraja SDK (Go engine)

[![Go](https://img.shields.io/badge/Go-1.26.12+-00ADD8?logo=go)](https://pkg.go.dev/github.com/anthrodjear/mpesa-sdk/go)
[![version](https://img.shields.io/badge/version-1.1.0-blue)](https://pkg.go.dev/github.com/anthrodjear/mpesa-sdk/go)

A dependency-free Go client for the Safaricom **M-Pesa Daraja API** — standard
library only, no third-party imports. Covers all twelve business endpoint
families (fifteen calls) plus the OAuth token lifecycle, with the safety
rules a payments SDK needs:
single-flight token refresh, 401-retry once, SSRF-hardened callback URLs,
redacted credential rendering, and fail-safe result classification.

This is the Go engine of a three-engine SDK; the wire contract is shared with
the [Python](https://pypi.org/project/mpesa-daraja-core/) and
[TypeScript](https://www.npmjs.com/package/@mpesa-sdk/core) engines.

## Install

```sh
go get github.com/anthrodjear/mpesa-sdk/go
```

Requires Go 1.26.12+ (the `go` directive in `go.mod` enforces it).

## Quick start

```go
package main

import (
	"context"
	"log"

	mpesa "github.com/anthrodjear/mpesa-sdk/go"
)

func main() {
	client, err := mpesa.NewClientFromEnv()
	if err != nil {
		log.Fatal(err) // names the missing MPESA_* variable
	}
	defer client.Close()

	resp, err := client.STKPush(context.Background(), mpesa.STKPushRequest{
		TransactionType:  mpesa.TransactionTypePayBillOnline,
		Amount:           100,
		PartyA:           "254712345678",
		PhoneNumber:      "254712345678",
		CallBackURL:      "https://example.com/stk/callback",
		AccountReference: "Order42",
		TransactionDesc:  "test",
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Println(resp.ResponseCode, resp.CheckoutRequestID, resp.CustomerMessage)
}
```

Accepted ≠ paid: `ResponseCode "0"` means Daraja queued the prompt. The
verdict arrives on your `CallBackURL` — or poll `STKQuery`. See
[stk-push.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/docs/apis/stk-push.md).

## Receiving callbacks

`tokenOnFile`, `repo`, `events`, `enqueue`, `limiter`, `db`, `log`, `markPendingReconcile` and `client` are application code; credentials come from `mpesa.NewClientFromEnv()` — no key/secret/passkey literal anywhere.

A valid token proves only that the caller knows the URL; it authenticates nothing about the body or the payment. Keep the established four-layer hierarchy intact — settle only via `STKQuery` bound to your stored `CheckoutRequestID`; gate the endpoint with `NewCallbackToken()` and the client-scoped `client.VerifyCallbackToken()` (the package-level `CallbackTokenEqual()` compares without emitting a security event); bind on the ID for **dedup only**, never as authentication; IP allowlists are defense-in-depth. Add a **fifth control**: rate-limit the route per-IP **before** the token gate (`429` + `Retry-After`) — key the limiter on the host from `net.SplitHostPort(r.RemoteAddr)`, never the raw `RemoteAddr` (which includes an ephemeral port and would let one client bypass the per-IP budget by reconnecting) — and log **structured identifiers only** (`checkout_request_id`, result code, event key) — never full bodies, tokens or secrets.

**The handler never settles.** Delivery is at-least-once, so a duplicate POST must not double-credit. The handler method-gates, rate-limits per-IP **before** the token gate (cheap rejection first, so token probing is throttled too), token-gates via the client-scoped `client.VerifyCallbackToken` (so a mismatch emits a `callback_token_mismatch` security event), reads at most 1 MiB, parses via the client-scoped `client.ParseSTKCallback` (so a rejection emits `callback_parse_rejected`), persists the raw event under a unique key `(checkout_request_id, result_code, receipt)`, ACKs `200` immediately and enqueues. The SDK's query + amount helpers and the settlement run in an app-side worker; `settle()` does a conditional (CAS) transition from pending states plus an outbox write. **Dedup/CAS are application-side, not SDK behaviour (ADR-010)** — `client.ParseSTKCallback` only parses and validates. **Storage:** never persist outbound `Password`/`SecurityCredential` values, and minimise + encrypt-at-rest any persisted raw callback body (it carries MSISDNs and receipts) — see ADR-010, "Credential & callback storage".

```go
// tokenOnFile was generated with mpesa.NewCallbackToken() and stored with the order.
func stkCallback(w http.ResponseWriter, r *http.Request) {
	// Cheapest gate first: reject non-POST before parsing any path or body.
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Key the limiter on the HOST only: r.RemoteAddr includes an ephemeral
	// port, so using it verbatim would let one client bypass the per-IP budget
	// by opening a new connection per request. Fall back to the full value if
	// SplitHostPort fails (an unusual transport).
	clientIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientIP = host
	}
	if !limiter.Allow(clientIP) { // 5th control FIRST: per-IP rate limit before the token gate
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests) // 429: over budget, retry later
		return
	}
	got := strings.TrimPrefix(r.URL.Path, "/mpesa/callback/")
	if !client.VerifyCallbackToken(tokenOnFile, got) { // client-scoped: emits callback_token_mismatch
		http.NotFound(w, r) // identical answer for wrong and unknown paths
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20)) // 1 MiB cap
	if err != nil {
		w.WriteHeader(http.StatusOK) // always ACK Safaricom
		return
	}
	res, err := client.ParseSTKCallback(body) // client-scoped: emits callback_parse_rejected
	if err != nil || res == nil {
		w.WriteHeader(http.StatusOK) // malformed: ACK, never 5xx
		return
	}
	resultCode := fmt.Sprint(res.Classify())
	receipt := res.MpesaReceiptNumber()      // trimmed: same token as Python/TS
	key := [3]string{res.CheckoutRequestID, resultCode, receipt}    // unique dedup key (ADR-010)
	if !events.InsertUnique(key, body) { // persist BEFORE any settlement
		w.WriteHeader(http.StatusOK) // at-least-once redelivery: ACK, ignore
		return
	}
	slog.Info("stk.callback", "checkout_request_id", res.CheckoutRequestID,
		"result_code", resultCode, "event_id", key) // structured IDs ONLY; no body/token/secrets
	enqueue(key)                 // app-side worker picks it up
	w.WriteHeader(http.StatusOK) // ACK immediately — no query, no settle
}

// --- app-side worker (runs after the 200 has been sent) ---
func handleSTKEvent(ctx context.Context, key [3]string, raw []byte) {
	res, err := client.ParseSTKCallback(raw)
	if err != nil || res == nil {
		return
	}
	order, ok := repo.ByCheckoutID(res.CheckoutRequestID)
	if !ok {
		return // unknown: nothing to settle
	}
	paid := false
	if res.Classify() == mpesa.ResultClassSuccess {
		q, err := client.STKQuery(ctx,
			mpesa.STKQueryRequest{CheckoutRequestID: res.CheckoutRequestID})
		if err == nil && q.ResultCode == "0" && res.AmountMatches(order.Amount) {
			rcpt := res.MpesaReceiptNumber()                            // trimmed: same token as Python/TS
			amount, ok := res.Amount()                                  // strict accessor: (int64, bool)
			if ok {
				paid = settle(order, rcpt, amount)                       // CAS + outbox, below
			}
		}
	}
	if !paid {
		markPendingReconcile(order) // failure/indeterminate: never auto-fail
	}
}

// --- settle() stub: conditional (CAS) transition + outbox — application-side (ADR-010) ---
func settle(order Order, receipt string, amount int64) bool {
	tx, err := db.Begin()
	if err != nil {
		return false
	}
	defer tx.Rollback()
	r, err := tx.Exec(
		"UPDATE orders SET status='paid', receipt=?, amount=? "+
			"WHERE id=? AND status IN ('pending','awaiting_callback')",
		receipt, amount, order.ID)
	if err != nil {
		return false
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return false // already settled / not pending
	}
	if _, err := tx.Exec(
		"INSERT INTO outbox(topic,payload) VALUES('payment.paid',?)",
		fmt.Sprintf(`{"order_id":%d,"receipt":%q}`, order.ID, receipt)); err != nil {
		return false
	}
	return tx.Commit() == nil
}
```

> **One hardened core, three languages.** Go, Python and TypeScript share one executable wire contract, with a fixture corpus across all three engines pinning the covered wire shapes; deliberate per-engine behaviours are documented in [contract/known-divergences.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/contract/known-divergences.md). Go and TypeScript have no runtime dependencies.

> **Money is whole KES.** Amounts are integers, never floats; inbound callback amounts are validated against a canonical grammar with no rounding or fractional KES. A callback amount is advisory until checked against your stored order.

## Endpoints

| Call | Wire endpoint |
|---|---|
| `STKPush` | `/mpesa/stkpush/v1/processrequest` |
| `STKQuery` | `/mpesa/stkpushquery/v1/query` |
| `B2CPayout` | `/mpesa/b2c/v3/paymentrequest` |
| `C2BRegisterURL` | `/mpesa/c2b/v2/registerurl` |
| `C2BSimulate` | `/mpesa/c2b/v2/simulate` |
| `TransactionStatus` | `/mpesa/transactionstatus/v1/query` |
| `Reversal` | `/mpesa/reversal/v1/request` |
| `AccountBalance` | `/mpesa/accountbalance/v1/query` |
| `GenerateQRCode` | `/mpesa/qrcode/v1/generate` |
| `B2BPayment` | `/mpesa/b2b/v3/paymentrequest` |
| `TaxRemittance` | `/mpesa/b2b/v1/remittax` |
| `BillRegister` | `/mpesa/billmanager/v1/register` |
| `BillQuery` | `/mpesa/billmanager/v1/query` |
| `BillUpdate` | `/mpesa/billmanager/v1/update` |
| `BillDelete` | `/mpesa/billmanager/v1/delete` |

OAuth (`/oauth/v1/generate`) is handled internally: the client caches the
bearer, refreshes eagerly on an `expires_in`-derived cadence (TTL − 60 s,
clamped to `[60s, 50min]`; for TTLs ≤ 60 s it uses half the TTL so an
expired bearer is never served) under a single-flight leader, and retries a call
exactly once after a forced refresh on `401.003.01`. Opt out with
`Config.DisableRetryOnUnauthorized`. Across replicas, treat **one** process as
the logical token owner per credential per deployment: Daraja invalidates every
previously issued token when any process mints a new one, so sibling refreshes
invalidate each other's cached tokens by design. The SDK has no pluggable shared
token store; the same one-owner rule is stated in the package doc (`doc.go`).

## What the SDK handles for you

- **Callbacks are unsigned** — settle only via `STKQuery` bound to your stored
  `CheckoutRequestID`, and require `res.AmountMatches(storedOrderAmount)` too
  (STK Query does not echo an amount). `STKCallbackResult.Amount()` is the
  strict, settlement-grade accessor; `MetadataMap()` keeps the raw mixed-type
  wire values for display. Gate endpoints with `NewCallbackToken()` /
  `CallbackTokenEqual()`; bind on the ID for dedup, never as authentication.
- **SSRF-hardened URLs** — `CallBackURL`/`ResultURL`/`QueueTimeOutURL` reject
  loopback, private, link-local, multicast and unusual IPv6 literals,
  `user:pass@` credentials, and every `inet_aton` alias (`0x7f000001`,
  `017700000001`, `2130706433`, `127.1`) before dispatch.
- **Fail-safe classification** — only result code `0` is success; unknown or
  timeout-class codes (1001, 1037, …) are indeterminate, never auto-failed.
- **Transport hardening** — TLS verification enforced (an injected transport
  with `InsecureSkipVerify` is refused at construction), redirects never
  followed, response bodies capped at 1 MiB, opt-in SPKI certificate pinning.
- **Configurable transaction limits** — per-transaction and opt-in per-day
  ceilings, resolved once at construction; a nil field inherits the Safaricom
  baseline, `mpesa.Limit(0)` is the explicit "unlimited".
- **Credential hygiene** — `Config`, `Client`, `oauthTokenResponse` and every
  credential-bearing type (including the STK Query dispatch payload) render
  redacted under `%v`/`%+v`/`%#v` via `GoString`/`Format`; `Close()` zeroes the
  cached bearer. For **structured** logging use `LogSafe()` on credential-bearing
  requests: never `json.Marshal` a request for logging — the struct *is* the
  wire payload and a raw marshal emits the secret (a callback URL is a callback
  credential).

`Config.HTTPClient` should expose an inspectable `*http.Transport` — configure
`Proxy`, `DialContext`, etc. on it directly: `NewClient` deep-clones it and
refuses any transport that disables TLS verification, and by default refuses an
opaque custom `RoundTripper`. `Config.AllowOpaqueHTTPTransport` is an
off-by-default power-user opt-in for genuinely opaque wrappers or test doubles:
it relaxes only that inspection check, so the caller then owns TLS verification
and it does **not** relax insecure TLS, the base-URL allowlist or
`TLSPinningEnabled`. See
[SECURITY.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/SECURITY.md).

## Observability

Three ways to observe a live client without giving up the SDK's TLS
inspection guarantee:

- **Keep the transport inspectable.** An `Unwrap() http.RoundTripper` method — or a
  field whose declared type is `http.RoundTripper` (or a concrete RoundTripper
  such as `*http.Transport`) — keeps `NewClient` from refusing it, no opt-in
  needed. A closure or func field, a slice, or any other shape that hides the
  inner transport is refused by default: that is the fail-closed default, not a
  bug. Set `Proxy`, `DialContext` and `RootCAs` on that transport, not on the
  wrapper.
- **Pin with your own verifier.** `Config.TLSPinningEnabled` covers the concrete
  `*http.Transport` the client uses — the SDK's own, or one you inject — but a
  custom wrapper RoundTripper is refused while pinning is on, so do not combine
  the flag with a wrapper. For a wrapper-based setup, install
  `mpesa.SPKIVerifier(hostname, pins)` as `VerifyPeerCertificate` on your own
  `*http.Transport` instead; the `*Client` method `SPKIVerifierWithEvents`
  exposes the same refusal path observably.
- **Stay inside the SDK.** `Config.SecurityEventSink` receives the
  fixed-schema, non-secret event stream and `Config.ErrorLogger` receives a
  bounded diagnostic snippet for non-envelope gateway errors — neither
  touches HTTP at all.

`Config.AllowOpaqueHTTPTransport` is the last resort: it relaxes only the
inspection check, so you then own TLS verification, and it does not relax
insecure TLS, the base-URL allowlist, `TLSPinningEnabled` or an insecure
process-wide `http.DefaultTransport` (still refused — see the
`Config.AllowOpaqueHTTPTransport` doc comment in `config.go`).

**Custom `DialTLS` / `DialTLSContext`.** An injected `*http.Transport` that
sets `DialTLS` or `DialTLSContext` performs its own handshake, so
`TLSClientConfig` (and `InsecureSkipVerify`) no longer describes what the
dialer verifies. `NewClient` therefore treats such a transport as opaque:
it is refused by default and accepted only with
`Config.AllowOpaqueHTTPTransport`, and `TLSPinningEnabled` still refuses it
(install `mpesa.SPKIVerifier` inside your own `DialTLS` instead). The same
applies to a wrapper `RoundTripper` that holds such a transport: the
inspection walk sees the custom dialer and marks the chain opaque.

**Timeout precedence.** An injected `Config.HTTPClient` with a positive
`Timeout` wins over `Config.Timeout` (the injected client is cloned and its
timeout preserved). Only a zero or negative injected timeout falls back to
`Config.Timeout` (which itself defaults to 30 s).

```go
// ErrorLogger is an interface — one small adapter is all it takes:
type slogErrorLogger struct{}

func (slogErrorLogger) LogError(status int, contentType string, snippet []byte) {
	slog.Warn("mpesa.non_envelope_error", "status", status,
		"content_type", contentType, "snippet", string(snippet))
	// snippet is control-rune-stripped, PII-scrubbed and capped at 200 bytes
}

func main() {
	mpesa.NewClient(mpesa.Config{
		// …,
		ErrorLogger: slogErrorLogger{},
	})
}
```

## Error surface

The shapes below are the typed carriers. Transport failures wrap
`ErrNotDispatched`; OAuth decode paths and business-leg encode/read/decode
failures return a `fmt.Errorf` (with or without `%w`), as do
configuration/validation failures not listed below; see
[contract/known-divergences.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/contract/known-divergences.md)
for the per-engine carrier differences. Match with `errors.As` / `errors.Is` —
never by string comparison on the message.

| Error | Returned when | Detect it with |
|---|---|---|
| `*MpesaError` | a non-2xx response, parsed from Daraja's `{requestId, errorCode, errorMessage}` envelope. A body that is **not** that envelope (`{}`, `null`, a WAF page, an HTML error page) yields the generic `ErrorMessage` `unexpected error response from gateway`; a bounded diagnostic snippet — control runes stripped, PII-scrubbed, capped at 200 bytes — goes to `Config.ErrorLogger` (when one is configured) instead of into the error. | `errors.As(err, &mpesaErr)`, then read `StatusCode`, `RequestID`, `ErrorCode`, `ErrorMessage` |
| `*LimitError` | an amount above the configured per-transaction ceiling (before any network I/O) or above the daily ceiling while `Config.TrackDaily` is on | `errors.As`; fields `Service`, `Kind` (`MaxPerTransaction` / `MaxPerDay`), `Amount`, `Max`, `ConfigPath` |
| `*OversizeError` | a response body larger than 1 MiB — HTTP 413 semantics; `Path` names the oversized endpoint | `errors.As` |
| `ErrNotDispatched` | the request provably never received a gateway **answer**: the transport refused the connection, the context was cancelled, or the OAuth leg failed before any business request left the process. **Answer-based, not payment-based:** a timeout or cancellation after dispatch may still have paid — never retry B2C/B2B/Tax on it without reusing the same `OriginatorConversationID`; `errors.Is(err, context.DeadlineExceeded)` distinguishes the ambiguous case | `errors.Is` (or context.DeadlineExceeded) |
| `ErrClientClosed` | an operation on a client whose `Close()` has already run | `errors.Is` |
| `ErrRefreshRateLimited` | a **non-forced** OAuth refresh attempted while 3 consecutive refresh failures sit inside the 5 s window | `errors.Is(err, mpesa.ErrRefreshRateLimited)`. The historical message prefix `mpesa: refresh rate limited after N consecutive failures (last attempt … ago, need …)` is kept byte-for-byte; a `: mpesa: refresh rate limited` suffix is appended (caller-visible text changed by that appended suffix), so use `errors.Is`, not full-string matching; the sentinel is joined with `%w`. Never by string comparison |

`mpesa.Error` is a deprecated alias for `MpesaError`, kept for compatibility;
new code should use `*MpesaError`.

### Refund semantics of `ErrNotDispatched`

The daily ledger (`Config.TrackDaily`) refunds a reservation **only** for
`ErrNotDispatched`-shaped failures. An `*OversizeError` and an undecodable 2xx
both prove the gateway **answered**, so their quota is kept: refunding it would
let real day-spend exceed `MaxPerDay` without bound, which is the opposite of
what the ledger exists to enforce. Python's parity rule is the same positive
classifier (a `requests` `RequestException` means "never answered"), and any
error type added later therefore fails closed in the keep direction.

The wrapper preserves the caller-visible message byte-for-byte while joining
the cause into the `Unwrap` chain, so one cancelled call can satisfy both
`errors.Is(err, ErrNotDispatched)` and `errors.Is(err, context.DeadlineExceeded)`.

The caveat that matters for payouts: `ErrNotDispatched` is an **answer-based**
classifier, so a `Config.Timeout` or a late cancellation after the request
left this process lands in it while Safaricom may still have paid. Never
retry B2C/B2B/Tax on it without reusing the same `OriginatorConversationID`
(see `NewOriginatorID`); `errors.Is(err, context.DeadlineExceeded)` is
available on the same wrapper to tell an ambiguous timeout from a provable
pre-send failure.

## Testing

Transport and clock are injectable (`Config.HTTPClient`, `Config.Now`), and
the base URL is a two-entry allowlist by design — so point your tests at a
mock through the injected `*http.Client` rather than a custom base URL. See
[testing.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/docs/testing.md).
The allowlist does not block egress control: the SDK-cloned default transport
still uses `http.ProxyFromEnvironment` and the system dialer, and an injected
`*http.Transport` keeps its `Proxy`/`DialContext`, so OS-level and
proxy-level rerouting works unchanged.

Run the suite:

```sh
cd go && go vet ./... && go test -race -v -count=1 ./...
```

## Documentation

Start with what ships inside the module:

- [docs/CONTRACT.md](docs/CONTRACT.md) — the condensed contract reference:
  supported endpoints, the auth/clock model, the callback hierarchy and its
  five controls, the critical wire-field casing (including Safaricom's
  misspellings), and result-code classification.
- [CHANGES.md](CHANGES.md) — the Go engine's release history through `1.1.0`,
  with cross-engine notes summarized rather than duplicated.

The full per-endpoint wire contracts — field-by-field schemas and the complete
result-code catalogs — live in the repository:
[docs/apis/](https://github.com/anthrodjear/mpesa-sdk/tree/main/docs/apis) ·
[SECURITY.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/SECURITY.md) ·
full package docs on
[pkg.go.dev](https://pkg.go.dev/github.com/anthrodjear/mpesa-sdk/go).

## License

MIT — see [LICENSE](https://github.com/anthrodjear/mpesa-sdk/blob/main/LICENSE).
