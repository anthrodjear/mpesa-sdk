# mpesa — M-Pesa Daraja SDK (Go engine)

[![Go](https://img.shields.io/badge/Go-1.26.11+-00ADD8?logo=go)](https://pkg.go.dev/github.com/anthrodjear/mpesa-sdk/go)
[![version](https://img.shields.io/badge/version-0.9.0-blue)](https://pkg.go.dev/github.com/anthrodjear/mpesa-sdk/go)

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

Requires Go 1.26.11+ (the `go` directive in `go.mod` enforces it).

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

`tokenOnFile`, `repo`, `markPaid`, `markPendingReconcile` and `client` are application code.

A valid token proves only that the caller knows the URL; it authenticates nothing about the body or the payment.

```go
// tokenOnFile was generated with mpesa.NewCallbackToken() and stored with the order.
func stkCallback(w http.ResponseWriter, r *http.Request) {
	got := strings.TrimPrefix(r.URL.Path, "/mpesa/callback/")
	if !mpesa.CallbackTokenEqual(tokenOnFile, got) {
		http.NotFound(w, r) // identical answer for wrong and unknown paths
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusOK) // always ACK Safaricom
		return
	}
	res, err := mpesa.ParseSTKCallback(body)
	if err != nil || res == nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	order, ok := repo.ByCheckoutID(res.CheckoutRequestID)
	if !ok {
		w.WriteHeader(http.StatusOK) // unknown: ACK and ignore
		return
	}
	if res.Classify() == mpesa.ResultClassSuccess {
		q, err := client.STKQuery(r.Context(),
			mpesa.STKQueryRequest{CheckoutRequestID: res.CheckoutRequestID})
		if err == nil && q.ResultCode == "0" && res.AmountMatches(order.Amount) {
			markPaid(order) // settled by query, never by the bare hit
			w.WriteHeader(http.StatusOK)
			return
		}
	}
	markPendingReconcile(order) // failure/indeterminate: never auto-fail
	w.WriteHeader(http.StatusOK)
}
```

> **One hardened core, three languages.** Go, Python and TypeScript share one executable wire contract, pinned by a fixture corpus across all three engines. Go and TypeScript have no runtime dependencies.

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
`Config.DisableRetryOnUnauthorized`.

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
  cached bearer.

`Config.HTTPClient` should expose an inspectable `*http.Transport` — configure
`Proxy`, `DialContext`, etc. on it directly: `NewClient` deep-clones it and
refuses any transport that disables TLS verification, and by default refuses an
opaque custom `RoundTripper`. `Config.AllowOpaqueHTTPTransport` is an
off-by-default power-user opt-in for genuinely opaque wrappers or test doubles:
it relaxes only that inspection check, so the caller then owns TLS verification
and it does **not** relax insecure TLS, the base-URL allowlist or
`TLSPinningEnabled`. See [SECURITY.md](../SECURITY.md).

## Testing

Transport and clock are injectable (`Config.HTTPClient`, `Config.Now`), and
the base URL is a two-entry allowlist by design — so point your tests at a
mock through the injected `*http.Client` rather than a custom base URL. See
[testing.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/docs/testing.md).

Run the suite:

```sh
cd go && go vet ./... && go test -race -v -count=1 ./...
```

## Documentation

Per-endpoint wire contracts are the source of truth:
[docs/apis/](https://github.com/anthrodjear/mpesa-sdk/tree/main/docs/apis) ·
full package docs on
[pkg.go.dev](https://pkg.go.dev/github.com/anthrodjear/mpesa-sdk/go).

## License

MIT — see [LICENSE](https://github.com/anthrodjear/mpesa-sdk/blob/main/LICENSE).
