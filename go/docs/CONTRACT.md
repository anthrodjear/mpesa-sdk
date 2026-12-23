# Go engine — condensed contract reference

A one-page orientation for a Go consumer of
`github.com/anthrodjear/mpesa-sdk/go`. It summarizes the wire contract the
module implements; it does **not** replace it.

The authoritative, per-endpoint contract — field-by-field schemas, the full
result-code catalogs, the cert URLs and the go-live checklist — lives in the
repository's [docs/apis/](https://github.com/anthrodjear/mpesa-sdk/tree/main/docs/apis)
directory (supplementary, repository-only; the paths are repo-root, not module
paths). The shared fixture corpus that pins all three engines to one wire
contract is [contract/](https://github.com/anthrodjear/mpesa-sdk/tree/main/contract).
In-module companions: [../README.md](../README.md) and
[../CHANGES.md](../CHANGES.md).

## 1. Supported endpoints

Twelve business families, fifteen calls, plus the OAuth token leg handled
internally by the client.

| Go call | Wire endpoint |
|---|---|
| `STKPush` | `POST /mpesa/stkpush/v1/processrequest` |
| `STKQuery` | `POST /mpesa/stkpushquery/v1/query` |
| `B2CPayout` | `POST /mpesa/b2c/v3/paymentrequest` |
| `C2BRegisterURL` | `POST /mpesa/c2b/v2/registerurl` |
| `C2BSimulate` | `POST /mpesa/c2b/v2/simulate` |
| `TransactionStatus` | `POST /mpesa/transactionstatus/v1/query` |
| `Reversal` | `POST /mpesa/reversal/v1/request` |
| `AccountBalance` | `POST /mpesa/accountbalance/v1/query` |
| `GenerateQRCode` | `POST /mpesa/qrcode/v1/generate` |
| `B2BPayment` | `POST /mpesa/b2b/v3/paymentrequest` |
| `TaxRemittance` | `POST /mpesa/b2b/v1/remittax` |
| `BillRegister` | `POST /mpesa/billmanager/v1/register` |
| `BillQuery` | `POST /mpesa/billmanager/v1/query` |
| `BillUpdate` | `POST /mpesa/billmanager/v1/update` |
| `BillDelete` | `POST /mpesa/billmanager/v1/delete` |
| OAuth (internal) | `GET /oauth/v1/generate` |

Notable per-family rules the Go engine enforces client-side, before any
network I/O:

- **STK Push / STK Query** — `TransactionType` whitelist; `BusinessShortCode`
  / `PartyA` shortcode shape; `Password` + `Timestamp` derived by the client
  from one shared EAT instant; passkey validated lazily by the STK path.
- **B2C** — `CommandID` whitelist (`SalaryPayment`, `BusinessPayment`,
  `PromotionPayment`); `PartyA` is the organization shortcode.
- **C2B** — register takes no credential; simulate whitelists its `CommandID`;
  `BillRefNumber` is required for `CustomerPayBillOnline` only.
- **Reversal** — `CommandID` must be `TransactionReversal`; C2B reversal only.
- **Account Balance / Transaction Status** — `IdentifierType` defaults to `"4"`.
- **B2B** — `CommandID` is `BusinessPayBill` or `BusinessBuyGoods`; the
  initiator wire key is `Initiator`.
- **Tax Remittance** — `CommandID` must be `TaxRemittance`; adds `TaxPeriod`,
  `TaxObligation`, `TaxPayerPIN` (a secret; masked in every render).
- **Bill Manager** — no initiator, no credential; `ShortCode` defaults to the
  configured shortcode; `BillUpdate` is a partial update where Go spells
  "unset" as `Amount: 0`.
- **Dynamic QR** — `TrxCode` whitelist (`BG`/`WA`/`PB`/`SM`/`SB`), `CPI` 5–12
  ASCII digits, `Size` 1–12 ASCII digits, `RefNo` (not `RefNumber`).

## 2. Auth and clock model

- **Two environments, one allowlist.** `Sandbox` →
  `https://sandbox.safaricom.co.ke`, `Production` →
  `https://api.safaricom.co.ke`. Only those two hosts are accepted; an
  out-of-range `Environment` fails closed rather than aliasing sandbox.
- **Two auth legs.** Every business endpoint is `POST` with a `Bearer` token.
  The OAuth token endpoint is `GET` with HTTP Basic (`ConsumerKey` /
  `ConsumerSecret`).
- **Token cache and refresh.** The client caches the bearer and refreshes
  proactively on an `expires_in`-derived cadence (`expires_in` minus a 60 s
  safety margin, clamped to `[60s, 50min]`; a TTL at or below the margin
  refreshes at half the TTL so an expired bearer is never served; an
  unknown/zero TTL falls back to 50 minutes) under a single-flight leader that
  performs the OAuth round-trip WITHOUT holding the client lock. A refreshed
  but rejected token is retried exactly once after a forced refresh on
  `401.003.01`; opt out with `Config.DisableRetryOnUnauthorized`.
- **Refresh rate limit.** After 3 consecutive refresh failures the client
  refuses further *unforced* OAuth attempts for a 5 s window. A 401-triggered
  forced refresh bypasses the gate and advances the failure clock. The gate
  reads MONOTONIC time (a raw `time.Now()` reading, NOT the injected
  `Config.Now`; `time.Since` of it), so a backward clock step cannot
  spuriously throttle.
  A refused refresh is `ErrRefreshRateLimited` (match with `errors.Is`); the
  caller-visible message keeps its historical prefix.
- **Credentials.** `SecurityCredential(certPEMorDER, initiatorPassword)` is
  RSA/ECB/PKCS#1 v1.5 — Daraja-mandated, so OAEP is deliberately not used.
  RSA keys below 2048 bits are refused, as are passwords over 245 UTF-8 bytes.
  `Config` and every credential-bearing type render redacted.
  `SecurityCredential(cert, password)` parses the certificate and performs the
  RSA encryption on every call and does **not** cache; build the credential
  **once per process** (read the cert once, call `SecurityCredential` once) and
  reuse the returned string for every credentialed request, as the examples do.
- **One clock, rendered in EAT (UTC+3).** STK `Password` and `Timestamp` MUST
  derive from one shared instant — the two-clock bug causes intermittent
  `500.001.1001`. `Config.Now` is the injectable seam used by token freshness,
  the daily ledger and password generation — NOT the OAuth refresh rate-limit
  window (see above; that gate reads raw monotonic `time.Now()`, never
  `Config.Now`).
- **Day boundary is Africa/Nairobi midnight** (UTC+3, no DST) — the day
  Daraja's merchant reporting uses.
- **Environment loading.** `ConfigFromEnv()` / `NewClientFromEnv()` require
  only `MPESA_CONSUMER_KEY` and `MPESA_CONSUMER_SECRET` (both named in the
  error when missing). `MPESA_SHORTCODE` and `MPESA_PASSKEY` are optional
  here and enforced lazily where they are used; `MPESA_ENVIRONMENT` accepts
  `sandbox` (default), `production` or `prod`. `NewClient(Config)` never reads
  the environment.

## 3. Client lifecycle and configuration

Construct one `*Client` per environment and share it (`NewClient(Config)` or
`NewClientFromEnv()`); the token cache is guarded internally, so concurrent
endpoints are safe. `Close()` zeros the cached bearer, clears its expiry and
marks the client closed: every later operation returns `ErrClientClosed`, and
a refresh that starts after `Close()` issues no OAuth request at all — the
Basic-auth credential is never put on the wire again. A refresh already in
flight when `Close()` runs cannot commit, so a closed client holds no bearer.
A closed client must not be reused; call `Close()` once, typically via
`defer client.Close()`.

Three optional `Config` fields tune observability and the transport. Their
zero values are the safe defaults, so an unconfigured client pays nothing for
them:

- **`Config.ErrorLogger`** — receives a bounded diagnostic (HTTP status,
  content-type, a control-rune-stripped and PII-scrubbed body snippet capped at
  200 bytes) for a non-2xx response whose body is **not** Daraja's
  `{requestId, errorCode, errorMessage}` envelope. Nil — the default — discards
  that detail; the caller still gets the generic `*MpesaError`. It is an
  interface: implement `LogError(status int, contentType string, body []byte)`.
  The SDK recovers its panics, so a broken logger cannot fail a request.
- **`Config.SecurityEventSink`** — opt-in observer for non-secret security
  events (refusals and recoveries). Nil — the default — builds no event and
  starts no goroutine. A sink is `func(SecurityEvent)`; the `SecurityEvent`
  field set is closed and carries no body, URL, token, key, MSISDN, receipt or
  exact amount (amounts are a coarse power-of-ten bucket). The SDK dispatches
  events through a bounded worker pool and bounded queue and recovers sink
  panics, so a blocking or panicking sink cannot delay or crash the request
  path; when the queue is full, new events are dropped (never queued without
  bound). Implementations must be safe for concurrent use.
- **`Config.AllowOpaqueHTTPTransport`** — default `false`. `NewClient` refuses
  a custom `http.RoundTripper` whose TLS configuration it cannot inspect (for
  example one hiding its inner transport behind a func/closure), and treats
  an injected `*http.Transport` with a custom `DialTLS`/`DialTLSContext` as
  opaque (a custom TLS dialer performs its own handshake, so
  `TLSClientConfig` no longer describes verification). Setting this to
  `true` accepts such a transport, delegating TLS verification to the
  caller. It relaxes only that inspection check: it does **not** permit
  `InsecureSkipVerify` on an inspectable transport, nor relax the base-URL
  allowlist, `TLSPinningEnabled` (which still refuses a custom-dialer
  transport — install `SPKIVerifier` yourself), or an insecure process-wide
  `http.DefaultTransport` — each of those is still refused independently.
- **Timeout precedence** — an injected `Config.HTTPClient` with a positive
  `Timeout` overrides `Config.Timeout`; a zero/negative injected timeout
  falls back to `Config.Timeout` (default 30 s).

See the "Observability" section of [../README.md](../README.md) for an
`ErrorLogger` adapter example and the transport-inspection rules.

## 4. Callback hierarchy

Safaricom callbacks are **unsigned**: no HMAC, and a forged body parses
perfectly. Delivery is at-least-once, so a duplicate POST must not
double-credit. The controls, in rank order:

1. **URL token gate.** Issue a token with `NewCallbackToken()` and compare it
   with `CallbackTokenEqual()`; answer an unknown and a wrong path
   identically. A valid token proves only that the caller knows the URL.
2. **Settle only via `STKQuery`** bound to YOUR stored `CheckoutRequestID`,
   with `ResultCode == "0"`, plus `res.AmountMatches(storedOrderAmount)` —
   STK Query does not echo an amount. `Amount()` is the strict accessor;
   `MetadataMap()` keeps the raw mixed-type wire values for display.
3. **Bind on the `CheckoutRequestID` for DEDUP only**, never as origin
   authentication.
4. **IP allowlist** — defense in depth, not a primary control.
5. **Rate-limit the route** (`429` + `Retry-After`) and log **structured
   identifiers only** (`checkout_request_id`, result code, event key) — never
   full bodies, tokens or secrets.

The handler never settles: it token-gates, reads at most 1 MiB, parses,
persists the raw event under a unique key
`(checkout_request_id, result_code, receipt)`, ACKs `200` immediately
(including for malformed bodies) and enqueues. Dedup, the conditional (CAS)
transition and the outbox write are application-side (ADR-010) — the SDK only
parses and validates. See the complete handler in
[../README.md](../README.md).

Two ingestion caps belong to the caller: `ParseSTKCallback` refuses bodies
over 1 MiB (`{"Body":{"stkCallback":{…}}}` or a bare `stkCallback` object),
and `ParseAsyncResultBody` refuses an async `{"Result":{…}}` body over 1 MiB
before parsing it.

## 5. Critical wire field casing

Safaricom's gateway is case-sensitive and misspells several fields. The Go
engine reproduces the wire spelling through JSON tags while exposing correctly
spelled Go identifiers.

| Wire key | Where | Go identifier |
|---|---|---|
| `Occassion` (double-s) | B2C only | `Occassion` |
| `Occasion` | Transaction Status | `Occasion` |
| `InitiatorName` | B2C | `InitiatorName` |
| `Initiator` | Transaction Status, Reversal, Account Balance, B2B, Tax | `Initiator` |
| `RecieverIdentifierType` (misspelled) | Reversal only | `ReceiverIdentifierType` |
| `SenderIdentifierType` / `ReceiverIdentifierType` (correctly spelled) | B2B, Tax | as spelled |
| `OriginatorCoversationID` (misspelled) | C2B register / simulate ACKs — there is **no** `ConversationID` | `OriginatorConversationID` |
| `QueueTimeOutURL` (capital O-U-T) | every async API | `QueueTimeOutURL` |
| `ResponseCode` | synchronous ACKs | `ResponseCode` |
| `ResultCode` | callbacks and async Results | `ResultCode` |
| `RefNo` (not `RefNumber`) | Dynamic QR | `RefNo` |
| `expires_in` | OAuth token response — the **string** `"3599"` in official captures; a bare number is tolerated (`FlexString`) | `ExpiresIn` |

Three further parsing rules belong to this table:

- A padded or quoted result code (`' "0" '`) classifies correctly: trim order
  is spaces → quotes → spaces.
- Synchronous ACK `ResponseCode`/`ResultCode` are trimmed at decode (so
  `" 0 "` is accepted by `IsAccepted()` and classifies as success, Python/TS
  `coerce_str` parity), as are the callback/async identity scalars
  (`ResultCode`, `ResultDesc`, `OriginatorConversationID`, `ConversationID`,
  `TransactionID`, `MerchantRequestID`, `CheckoutRequestID`). Metadata /
  parameter **values** are NOT trimmed — a padded `Amount` stays refused by
  the strict amount gate.
- Metadata / parameter sections are matched by **EXACT-CASE** keys only
  (`CallbackMetadata` / `Item` / `Name` / `Value`,
  `ResultParameters` / `ResultParameter` / `Key` / `Value`,
  `ReferenceData` / `ReferenceItem` / `Key` / `Value`). A case-variant
  section key is treated as absent (empty list/params), matching Python/TS
  exact dict lookups; a malformed exact-case section (non-object
  `CallbackMetadata`/`ResultParameters`, non-list `Item`/`ResultParameter`)
  is a loud shape error.
- Duplicate metadata / parameter names resolve **first-wins**
  (`MetadataMap()`, `AsyncResultBody.Parameters()`), and a callback with
  duplicate keys is refused by `Amount()` — first-wins metadata is ambiguous,
  so the amount is not trusted even when the surviving item looks valid.
- `TransactionType` wire values are `CustomerPayBillOnline` /
  `CustomerBuyGoodsOnline`; the Go constants spell them that way.

## 6. Result-code classification

`ClassifyResultCode(code)` buckets a result code; `Classify()` is the method
form on `STKCallbackResult`, `AsyncResultBody` and `STKQueryResponse`.

| Class | Codes | Rule |
|---|---|---|
| `ResultClassSuccess` | `0` | the only success |
| `ResultClassFailure` | documented terminal codes only | the union of the STK Push, B2C and Account Balance catalogs: `1, 17, 1019, 1025, 1032, 2001, 9999` (STK Push) · `2, 3, 4, 8, 11, 21, 2001, 2006, 2028, 2040, 8006` (B2C) · `15, 22` (Account Balance) |
| `ResultClassIndeterminate` | everything else | unknown codes, non-terminal codes, non-numeric codes, padded/quoted codes, out-of-range values |

An indeterminate outcome is **never** auto-failed and never auto-refunded:
debits have been observed landing minutes later. Mark such a callback pending
reconciliation instead.

The money-path rules that sit next to classification:

- **Whole KES only.** Amounts are integers, never floats. `Amount()` accepts
  `int64 > 0`, an exactly-representable integral `float64`, and a digit string
  of 1–12 digits with an optional 1–2 digit all-zero fraction (`"100.00"`,
  `"1.0"`). It rejects booleans, nil, non-positive, fractional and oversized
  values, and any callback with duplicate keys.
- **Inbound money is bounded at 10^12** (`maxCallbackAmount`).
- **`AmountMatches(expected)`** is the settlement gate — exact expected whole
  KES in an unambiguous shape.
- **Limits.** Every amount-carrying request is gated on a per-transaction
  ceiling before any network I/O, and on a per-day ceiling only when
  `Config.TrackDaily` is enabled (off by default, because one process cannot
  observe the replicas that share its shortcode). A rejection is a typed
  `*LimitError` naming the service, the ceiling and the exact
  `Config.Limits.<Service>.<Field>` path to change. `mpesa.Limit(0)` is an
  explicit "unlimited"; `mpesa.LimitFromConfig(v)` maps a plain `int64` config
  value whose zero means "unset" onto `nil` (inherit the baseline).

The error surface — `*MpesaError`, `*LimitError`, `*OversizeError`,
`ErrNotDispatched`, `ErrClientClosed` and `ErrRefreshRateLimited`
(match with `errors.Is`), with the daily-ledger refund semantics — is
documented in the "Error surface" section of [../README.md](../README.md).
