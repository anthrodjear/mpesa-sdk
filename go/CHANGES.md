# Changes — Go engine

Module-local release history for `github.com/anthrodjear/mpesa-sdk/go`, so a
consumer who pulls the module has the history next to the code they pulled.

This file records **Go-engine** changes only. The tri-language record — the
TypeScript and Python engines, CI, and npm/PyPI publishing — lives in the
repository [CHANGES.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/CHANGES.md)
(supplementary, repository-only) and is summarized here rather than duplicated.

Companion docs in this module:

- [README.md](README.md) — install, quick start, callback handler, error surface
- [docs/CONTRACT.md](docs/CONTRACT.md) — condensed wire contract summary
- full package docs on
  [pkg.go.dev](https://pkg.go.dev/github.com/anthrodjear/mpesa-sdk/go)

The current source version is the `Version` constant in `version.go`
(`1.1.0`). This file adds no version literal of its own; the coordinated bump
is enforced across the scoped list in `.bumpversion.toml` (currently eleven
authoritative version literals plus the two mirrored changelog heading moves),
with CI checking all eleven literals (see `.github/workflows/ci.yml`).

# 1.1.0 (2026-12-24)

- **Lifecycle, validation and transport hardening from the 1.0.0 review round
  (additive; no wire-contract change, no new dependency).**
  `ValidateWithLimits` applies partial overlays; the token leg refunds only
  pre-dispatch failures and the daily reservation is kept on 401 retry
  failures; security-event dispatch is bounded; custom `DialTLS` opacity
  checks stay readable; STKQuery validates the effective shortcode; and
  callback/async/URL/ACK parity plus QR and `BillRefNumber` validation close
  the findings. Each item is pinned by a regression test and the full Go
  suite (test/vet/build) ran green locally before merge.

# 1.0.0 (2026-12-14)

- **Callback and async parsing are fail-closed on the gateway's required
  scalars.** STK callback parsing now requires all four wire scalars
  (`ResultCode`, `ResultDesc`, `MerchantRequestID`, `CheckoutRequestID`),
  rejects case-variant keys and empty envelopes, and async-result parsing
  requires all six scalars — a present-but-empty `{"Result":{}}` no longer
  parses into empty identifiers. No previously valid Daraja shape is
  rejected: the gateway always sends these scalars.
- **Outbound amounts gain the unconditional 10^12 magnitude guard, and
  padded callback identities normalize to one dedup key.**
  Whitespace-padded `MerchantRequestID`/`CheckoutRequestID`/`ResultCode`
  values collapse to the trimmed identity in both decode paths, and the new
  `STKCallbackResult.MpesaReceiptNumber()` returns the trimmed receipt for
  dedup keys — the raw metadata map stays raw and a padded amount is still
  refused.
- **Errors no longer echo caller or gateway values.** `MpesaError.ErrorCode`
  is PII-scrubbed at parse, validation errors report lengths/types instead
  of echoing the offending value (identifier-type rejections are
  length-only), and URL parse failures return the value-free
  `mpesa: <field> is not a valid URL` instead of unwrapping `*url.Error`
  with the full callback URL. The dispatched `stkPushPayload` render now
  redacts `CallBackURL`/`PartyA`/`PhoneNumber` alongside `Password`.
- **STK password derivation precedes the daily reservation, and
  `expires_in` has one grammar.** The password is derived before quota
  accrues, so a zero injected clock no longer burns a day's reservation.
  OAuth `expires_in` accepts strict-int strings or bare numbers only;
  anything else falls back to the 50-minute cadence instead of bricking
  token refresh.
- **`GeneratePassword` binds the trimmed passkey.** A whitespace-padded
  passkey that passes the blank gate no longer embeds that padding in the
  base64 credential plaintext; the trimmed key is bound identically.

# Unreleased

# 0.12.1 (2026-12-03)

- **The `{"Result":{…}}` async wrapper is now ENFORCED (fail-closed).**
  `ParseAsyncResultBody` keeps its 1 MiB pre-parse cap, then structurally
  probes the top-level shape BEFORE the typed decode: a body carrying no
  `Result` object — `{}`, a flat forged envelope
  (`{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","ConversationID":…`,
  exactly what a forged `ResultURL` POST would send), or a non-object
  `"Result"` (`null`, `[]`, a string, a number) — is rejected with a hard
  error instead of parsing with NO error into a zero-value
  `AsyncResult.Result`. Python (`AsyncResult.from_json`,
  `python/mpesa/results.py:256-262`) and TypeScript
  (`parseAsyncResultBody`, `typescript/src/types.ts:1491`,
  `ParsedAsyncResult.parse`, `parseAsyncResult`, `typescript/src/types.ts:1005`) already
  refuse these shapes, so the "required in all three engines" claim of the
  0.10.0 entry above was not exact for Go until now. A forged flat async
  envelope can no longer reach the zero-value path, and a decoding failure
  still wraps the underlying `*json.SyntaxError` / `*json.UnmarshalTypeError`
  for `errors.As` classification. A present-but-empty `{"Result":{}}`
  object stays accepted: it is the wrapper shape itself.
  **No valid caller breaks** — every genuine Result envelope has always
  carried the `"Result"` object, the signature is unchanged, and the 1 MiB
  cap still runs first. Callers who relied on `{}` or a flat body parsing
  successfully now get an error; that is the point of the tightening,
  because an unsigned, structurally-invalid body is never a callback.
- **The refresh rate limit now has a sentinel type.** `ErrRefreshRateLimited`
  is exported and joined into the gate failure with `%w`, so
  `errors.Is(err, mpesa.ErrRefreshRateLimited)` classifies it — the shape
  the README error table previously called out as the one failure with no
  sentinel, forcing callers to match the message string. The historical
  message prefix
  `mpesa: refresh rate limited after N consecutive failures (last attempt … ago,
  need …)` is kept byte-for-byte; a `: mpesa: refresh rate limited` suffix
  is appended by `fmt.Errorf`, and the sentinel is joined with `%w`, so
  caller-visible text changed by that appended suffix — use `errors.Is`, not
  full-string equality. Parity: Python still raises
  the typed `RefreshRateLimitedError` (`python/mpesa/exceptions.py`) and
  TypeScript still `MpesaError(429)`.
- **A SUPPLIED identifier-type value outside the documented set is now refused
  before any network I/O (fail-closed tightening).** The identifier-type fields
  are allowlists, mirroring the existing `c2bResponseTypes` / `qrTrxCodes`
  pairs: `TransactionStatusRequest.IdentifierType` and
  `AccountBalanceRequest.IdentifierType` accept `{"4"}`,
  `ReversalRequest.ReceiverIdentifierType` accepts `{"11"}`, and
  `B2BRequest` / `TaxRemittanceRequest` `SenderIdentifierType` /
  `ReceiverIdentifierType` accept `{"4"}`. A value outside its field's set —
  `"99"`, `"abc"`, a whitespace-padded `"4 "`, or a documented value on the
  WRONG field (`"11"` where `"4"` is required) — is rejected locally with
  `mpesa: <Field> "<value>" not in {<set>}` instead of being forwarded to
  Daraja, which could only answer `500.001.1001` / `500.002.1001`. The docs
  already treat the legacy codes (`1` MSISDN, `2` Till) as unverified and
  therefore unsupported (`docs/apis/transaction-status.md`); this implements
  that stance. **Empty still means the client-side default** — each client
  method injects `"4"`/`"11"` *before* it calls the validator, and
  `requireIdentifierType` returns `nil` for an empty string, so a caller who
  omits the field is unaffected. The comparison is exact rather than trimming,
  so a value that would have to be guessed into shape is refused rather than
  silently corrected. No valid caller breaks; callers who supplied an
  undocumented value and relied on the gateway rejecting it now get a local
  error instead.

# 0.12.0 (2026-11-30)

- **Bounded, sanitized `ErrorLogger` diagnostics.** `Config.ErrorLogger` — the
  opt-in sink that receives the raw diagnostic for a non-standard error
  response (a WAF page, an HTML error page, a truncated body) — is fed
  length-capped, control-rune-stripped content, so oversized or hostile
  gateway output cannot flood a log store or inject escape sequences. The
  returned error keeps the generic caller-facing message
  (`unexpected error response from gateway`); nothing upstream-authored rides
  along in it.
- **PII redaction is now separator-tolerant.** `scrubPII` masks MSISDNs and
  receipts split by whitespace, hyphens/en-dashes, soft hyphens, zero-width
  characters or replacement characters (`2547 05912645`, `NLJ7-RT61SV`): the
  candidate is stripped of separators before the existing shape rules apply.
  Compacted MSISDNs must still be exactly ten ASCII digits, so short numbers
  and 14-digit timestamps are untouched; receipt candidates remain
  letter-dominant, so `2024Q3` and `AG_20191219_000043f` are not masked.
  Full-width (non-ASCII) digits remain unredacted by design, as before. The
  redaction marker stays idempotent (a second scrub is a no-op).
- **New `LimitFromConfig` helper** (`limits.go`). It maps a *plain* `int64`
  config value onto the three-state `ServiceLimits` pointer grammar:
  `LimitFromConfig(0)` and every negative value return `nil` (INHERIT the
  Safaricom baseline), a positive value returns `Limit(v)`. It exists for
  configs whose zero value can only mean "unset" — environment variables,
  command-line flags, JSON config files, per-deployment overrides — where
  resolving `0` to "unlimited" would silently disarm a ceiling the caller never
  filled in. An *explicit* unlimited is still `Limit(0)`.
- **Go error taxonomy documented** (README.md, "Error surface"): `*MpesaError`,
  `*LimitError`, `*OversizeError`, `ErrNotDispatched`, `ErrClientClosed` and
  the plain-string refresh-rate-limited path, with the daily-ledger refund
  semantics of `ErrNotDispatched`.
- **Module-local changelog and contract reference.** This file and
  `docs/CONTRACT.md` are new; `README.md` and `doc.go` point at them instead of
  repo-root `docs/apis/*.md` paths that dead-end inside the module.
- **New Go regression tests pin this release.** `go/limits_test.go` covers the
  `LimitFromConfig` translation (including no aliasing of caller memory),
  `go/pii_test.go` covers separator-tolerant MSISDN/receipt scrubbing and
  scrubber idempotence, and `go/errors_test.go` covers the sanitized sink
  payload (control-rune stripping, PII masking, the 200-byte cap and the
  sanitized content type).
- **Fresh Capslock capability run** for this Go engine as it ships in 0.12.0
  (recorded in the repository's `docs/security-audit-0.12.0.md`): the library
  package reports NETWORK, READ_SYSTEM_STATE (the documented `MPESA_*`
  environment loaders — the only capability class new since the 0.8.0
  baseline), UNANALYZED and REFLECT; no `FILES`, `ARBITRARY_EXECUTION` or
  `UNSAFE_POINTER` is reachable by an importer, and this release's code adds
  no new capability class. The module stays dependency-free.
- **Coordinated bump** moved the `Version` constant in `version.go` to
  `0.12.0` alongside the other engines' literals; no new dependency and no
  wire-contract change rode along. The release is published: npm serves
  `@mpesa-sdk/core@0.12.0`, PyPI serves `mpesa-daraja-core==0.12.0`, and the
  Go module proxy serves `go@v0.12.0` from the same commit as the `v0.12.0`
  tag.
- **`json.Marshal` on request types still leaks — by design, pinned as such.** A
  request struct IS the wire payload, so a redacting `MarshalJSON` would corrupt
  the actual API call; the redaction hooks cover the fmt verbs (`%v`/`%+v`/`%#v`),
  not JSON, and `LogSafe()` is the sanctioned structured-logging path. The leak is pinned as
  an intentional precondition by `go/security_hardening_test.go` (the test
  asserts the credential appears in a raw marshal — "that is why LogSafe
  exists"), and `go/README.md` now names `LogSafe()` in its Credential-hygiene
  section. Closing it would require a dedicated redacting wire codec — a
  breaking change, deferred.
- **Documentation corrections.** `NewOriginatorID`'s stale "never returned"
  claim is fixed (the effective key is echoed in the ACK), the persist-and-reuse
  retry guidance now covers B2B and Tax alongside B2C, and `doc.go` states the
  caller-side payout-idempotency contract. `ErrNotDispatched` is explicitly
  answer-based, not proof of non-payment, with the `context.DeadlineExceeded`
  pointer. The README gains `LogSafe()`, an `ErrorLogger` example, an
  "Observability" section and the testing-proxy corollary; the callback example
  method-gates POST first; the auth section states the multi-replica one-owner
  rule; the `Config.Now` comment states the rate-limit gate reads a raw
  monotonic clock. See `json.Marshal` limitation bullet above.

# 0.11.1 (2026-11-30)

- **No Go API, wire or dependency change.** The coordinated bump moved the
  `Version` constant in `version.go` to `0.11.1`.
- Release-automation corrections are recorded in the repository changelog
  (the `go/vX.Y.Z` tag job, npm publish idempotency) — cross-engine, not
  repeated here.

# 0.11.0 (2026-11-30)

- **Go client value renders can no longer expose credentials.**
- **`PartyA` now enforces shortcode shape** on B2C, Transaction Status and
  Account Balance before any network I/O.
- **Four `Remarks` fields reject control characters** (`requirePrintable`).
- **Dynamic QR `Size` requires ≤12 ASCII digits.**
- **Out-of-range `Environment` values fail closed**: `Environment.BaseURL()`
  returns `""` for anything but `Sandbox`/`Production`, which
  `Config.Validate`'s trusted base-URL allowlist then refuses — a mistyped
  enum can never alias sandbox.
- **`MPESA_ENVIRONMENT` is trimmed and lowercased** (`ConfigFromEnv` accepts
  `sandbox` (default), `production`, `prod`; anything else is a named error).
- TypeScript, Python, documentation and CI corrections from the same review
  line are recorded in the repository changelog.

# 0.10.1 (2026-11-29)

- **Release-CI corrections only** (`publish-pypi.yml` artifact check, the npm
  pack path, tag-only workflows). No Go runtime behaviour or wire change; the
  coordinated bump moved `version.go` to `0.10.1`.

# 0.10.0 (2026-11-29)

- **Injected transports gain a narrow opt-in.** `Config.AllowOpaqueHTTPTransport`
  (default `false`) lets callers of a genuinely opaque `http.RoundTripper`
  accept the uninspectable-TLS risk explicitly. It does **not** relax the
  refusal of insecure TLS on an inspectable transport, an insecure
  process-wide `http.DefaultTransport`, the base-URL allowlist, or
  `TLSPinningEnabled`'s refusal of custom/wrapped `RoundTripper`s. Injected
  `*http.Transport`s (including `TLSClientConfig`) are cloned, so
  post-construction mutation cannot weaken TLS.
- **`ParseAsyncResultBody`** decodes a raw `ResultURL` POST body into the
  `{"Result":{…}}` async Result envelope with a 1 MiB cap enforced **before**
  `json.Unmarshal`, and returns a wrapped error (never a zero-value result that
  looks like a successful transaction). Async callbacks require the
  `{"Result":{…}}` wrapper in all three engines.
- **`STKCallbackResult.AmountMatches`** — the strict, settlement-grade amount
  gate, exact expected amount only.
- **The effective `OriginatorConversationID` is echoed** into B2C/B2B/Tax ACKs.
- **The refresh rate-limit gate reads MONOTONIC time** (`time.Since` of a
  `time.Now()` reading), so a backward clock step cannot make an old failure
  look recent and spuriously throttle callers. Token expiry stays on the wall
  clock (`Config.Now`).
- **Opt-in `Config.SecurityEventSink`** — a fixed-schema, non-secret
  `SecurityEvent` sink (no body, URL, token, key, MSISDN, receipt or exact
  amount); nil means no event is built and no goroutine started.
- Env loaders hard-require only key+secret — shortcode and passkey stay
  lazily enforced with field-specific errors (Go's `ConfigFromEnv` already
  behaved this way; now documented for all three engines).
- Settlement/async hardening, lifecycle and supply-chain notes for the other
  two engines are recorded in the repository changelog.

# 0.9.0 (2026-11-29)

- **`ConfigFromEnv()` / `NewClientFromEnv()`** — first-run DX. Missing required
  variables are NAMED (`mpesa: missing required env var(s): …`), the accepted
  `MPESA_ENVIRONMENT` spellings are documented, and `NewClient(Config)` still
  never reads the environment.
- **`go/README.md`** gained a one-call quick start and a complete callback
  handler.
- **`ResultClass.INDETERMINATE` is canonical** in docs (`INCONCLUSIVE` is a
  deprecated TypeScript alias).

# 0.8.1 (2026-11-29)

- **No Go behaviour change.** The 10^12 inbound-amount cap parity and the
  TypeScript example diagnostics are the substance of the release; the
  coordinated bump moved `version.go` to `0.8.1`.

# 0.8.0 (2026-11-29)

- **Canonical whole-KES inbound amount grammar**: the callback `Amount()`
  accessor now accepts `"100.00"` / `"1.0"` (all-zero fractions). No outbound
  wire change, no public signature change. (Python and TypeScript now REJECT
  fractional amounts — cross-engine.)
- **Go 1.26.11** — the `go` directive in `go.mod` and both `setup-go` pins in
  CI moved from `1.26.10`. Consumers on an older patch must upgrade, or let
  `GOTOOLCHAIN=auto` fetch it, before `go get` resolves.
- **Stale `golang.org/x/crypto` indirect requirement dropped**
  (`go.mod`, `go.sum`) — nothing in the module imports it, so the stdlib-only
  claim is now exact.
- **`readCapped` refuses to spin** (`io.ErrNoProgress`) on a reader that makes
  no progress (guard: 8 consecutive zero reads).
- **Callback/result URLs are capped at 8192 BYTES** (`requireURL`).
- **`requirePrintable` on `BillRefNumber`** is documented on Bill Query and
  Bill Delete (`BillQueryRequest.Validate`, `BillDeleteRequest.Validate`).
- **A forced `401.003.01` refresh no longer issues a redundant third OAuth
  request under concurrency**: both the generation read and the leadership
  claim now happen under one lock (`leadForcedRefreshAfterGen`); regression
  test `token_race_test.go`.

# 0.7.1 (2026-11-04)

- **Documentation-only patch.** The `go/v0.7.0` tag shipped a README whose
  badge still read 0.6.0 and whose endpoint table listed only the original
  nine endpoints; the badge moves to 0.7.1, the table gains the six new calls,
  and the intro counts the twelve families / fifteen calls.
- **All six version literals move together** (the CI parity step enforces it).

# 0.7.0 (2026-11-03)

- **Three new endpoint families.** `B2BPayment` (`/mpesa/b2b/v3/paymentrequest`),
  `TaxRemittance` (`/mpesa/b2b/v1/remittax`) and Bill Manager
  (`BillRegister`/`BillQuery`/`BillUpdate`/`BillDelete`,
  `/mpesa/billmanager/v1/{register,query,update,delete}`). B2B's initiator wire
  key is **`Initiator`** (not B2C's `InitiatorName`) and its identifier fields
  are correctly spelled; Tax `CommandID` must be `TaxRemittance`; Bill Manager
  carries no initiator and no credential, and `ShortCode` defaults to the
  configured shortcode.
- **Partial-update spelling differs per engine**: Go spells BillUpdate "unset"
  as `Amount: 0`.
- **PII and secret redaction for the new fields**: `TaxPayerPIN` is a secret,
  `PayerName`/`PayerNumber` are PII (masked in `GoString`/`Format`/`LogSafe`),
  `BillRefNumber` stays visible as an identifier.
- **Dedicated `B2B`/`Tax`/`Bill` spend buckets** (250,000 per transaction /
  500,000 per day) for BOTH the per-transaction ceiling and the daily ledger;
  `Default` overrides do not reach them, and the reservation is refunded only
  when the request provably never reached the gateway.

# 0.6.0 (2026-11-02)

- **Go callback/result URLs with an out-of-range port** (`:99999`, `:0`,
  `:-1`) are rejected at validation instead of failing at dial time.
- **Security: `stkQueryPayload` renders redacted.** It was the one
  credential-carrying type without `GoString`/`Format` hooks, so a `%v`/`%+v`/
  `%#v` render of the dispatched payload exposed the `Password` —
  base64(shortcode + passkey + timestamp) — from which the long-lived
  `Config.Passkey` is directly recoverable.
- **Refund rule change.** The daily-ledger rollback no longer refunds requests
  the gateway ANSWERED. It fires only on the new `ErrNotDispatched` sentinel;
  an oversize 2xx body and an undecodable 2xx both keep their quota. This is
  the rule the README error-surface section documents.
- Other engines' breaking/behaviour changes, docs and CI work are recorded in
  the repository changelog.

# 0.5.1 (2026-10-22)

- **Go 1.26.10** — updated toolchain (fixes CVE GO-2026-6809 in
  `crypto/x509`); CI pins follow.
- **Staticcheck fix** in a Go test (`fmt.Sprint` → `fmt.Sprintf`, QF1010).

# 0.5.0 (2026-10-22)

- **Oversize responses are typed errors**: `*OversizeError` with HTTP 413
  semantics and a `Path` naming the endpoint, detectable with `errors.As`
  (Python/TypeScript `MpesaError(413)` parity).
- **`STKQuery` validates `BusinessShortCode` client-side** (Python parity).
- **Refresh cadence floor raised to 60 seconds**: the `expires_in`-derived
  cadence is clamped to `[60s, 50min]` (TTL ≤ 60 s refreshes at half the TTL;
  an unknown/zero TTL falls back to 50 minutes), so a hostile or buggy gateway
  `expires_in` can no longer drive a sub-second OAuth storm.
- **Forward-only day rollover**: a backward clock step across Nairobi midnight
  can no longer silently reset the daily accumulator (fail-open →
  fail-closed).
- **The daily budget is refunded on transport error only**; gateway errors
  (4xx/5xx) still consume it.
- **Reversal and Dynamic QR get their own limit buckets** (`Reversal`, `QR`)
  instead of sharing `default`, for both the per-transaction ceiling and the
  daily bucket. Only affects callers who had overridden `default`.
- **An 8-rune consumer key renders as `****`**: the first-4/last-4 mask used to
  render an 8-rune key as `abcd…efgh`, which is the WHOLE key. Do not scrape
  the consumer key out of logs.
- **A numeric `errorCode` survives**: the envelope fields are `FlexString`, so
  `{"errorCode": 401}` yields `"401"` instead of flattening the whole envelope
  into the generic message.
- A non-envelope error body no longer rides along in the exception — Go and
  Python already returned the generic wording; the TypeScript
  `errorLogger` option is the cross-engine part of that entry.

# 0.4.0 (2026-10-13)

- **BREAKING — minimum toolchain raised to 1.26.9** (the `go` directive and
  both `setup-go` pins). Nine reachable standard-library CVEs fixed within the
  1.26 line are what fail `govulncheck` on an older patch. No SDK API changed.
- **BREAKING — amount ceilings are enforced client-side.** Every
  amount-carrying request is gated on a per-transaction ceiling *before any
  network I/O* (default 250,000 KES per transaction for every bucket). A
  rejection is one typed error, `*LimitError`, naming the service, the
  rejected amount, the ceiling and the exact `Config` path to override (e.g.
  `Config.Limits.STK.MaxPerTransaction`). Set a field to `0`/negative via
  `mpesa.Limit()` for unlimited.
- **B2C defaults to the published Safaricom caps** (250,000 per transaction /
  500,000 per day), replacing the old in-flight 500k default.
- **A 401-triggered forced refresh now advances the OAuth rate-limit clock**,
  so a crash-loop of forced failures can no longer leave the window stale.
- **The consumer key is masked in every rendered form**
  (`GoString`/`Format`/`MarshalJSON`) — first-4/last-4, with
  `ConsumerSecret`/`Passkey` still omitted.
- **An empty STK passkey is rejected client-side.**
- TypeScript/Python changes from the same release are recorded in the
  repository changelog.

# 0.3.0 (2026-10-01)

- **BREAKING — minimum toolchain raised to 1.26.8** (the `go` directive moves
  from `1.22`).
- **BREAKING — `Error` renamed to `MpesaError`.** Update
  `var merr *mpesa.Error` to `*mpesa.MpesaError`; a deprecated `Error` type
  alias is kept for compatibility.
- **Token memory zeroing + explicit `Close()`**: `Client.Close()` zeroes the
  cached bearer and clears its expiry (the only engine that erases tokens).
- **TLS SPKI certificate pinning, opt-in**: `PinSPKI(host, sha256SPKI)` plus
  `Config.TLSPinningEnabled`. Pinning is skipped while the chain fails
  ordinary verification, and it refuses custom/wrapped `RoundTripper`s.
- **Trusted base-URL allowlist**: only the two Safaricom hosts are accepted,
  refused at construction before any credential leaves the process.
- **OAuth refresh rate limiting**: after 3 consecutive refresh failures the
  client refuses further OAuth attempts for a 5s window; a 401-triggered
  forced refresh bypasses it.
- **SSRF-hardened callback URL validation**: rejects `user:pass@`
  credentials, a bare `localhost`, and loopback/private/link-local/
  multicast/unique-local/unspecified literals — including IPv6 forms and
  `::ffff:`-embedded IPv4 tails. It guards the host LITERAL only, so it is not
  a DNS-rebinding filter.
- **Generic error messages for non-2xx** (`errors.go`): status plus the parsed
  envelope; content-type, body snippets and response size stay in
  diagnostics, and wire-derived fields are sanitized and byte-capped.
- **`rsa.EncryptPKCS1v15` deprecation acknowledged, not "fixed"**: Daraja
  specifies RSA/ECB/PKCS1Padding, so OAEP would emit ciphertext Safaricom
  cannot decrypt (`helpers.go` carries a scoped `//nolint:staticcheck`).
- CI: Go tests run under the race detector; a dedicated security job runs
  `govulncheck ./...` as a hard gate.

# 0.2.0 (2026-09-17)

- **`LogSafe()` on the four credentialed request types** — the wire shape with
  `SecurityCredential:"[REDACTED]"` (coverage has since grown to the other
  request types). `json.Marshal(req)` still emits the live credential, so
  never log a raw request. `oauthTokenResponse` redacts the bearer
  (length-only) and `Config.MarshalJSON` uses an explicit safe struct.
- **Transport walk**: the `InsecureSkipVerify` refusal descends `Unwrap()`
  wrapper chains (tracing/retry transports).
- **A `:` in `ConsumerKey` is rejected** (`Config.Validate`) — the key is the
  OAuth Basic-auth username.
- **`AsyncResultBody.Parameters()` is first-wins** (was last-wins), matching
  `MetadataMap()`.
- **Classification quote order**: `' "0" '` (spaces → quotes → spaces) now
  classifies as success.
- **`FlexInt64` accepts integral floats** (`3599.0`).
- **The balance parser is hardened**: ASCII digit gate, NaN/Inf rejection and
  a 2⁵³ bound — a balance that cannot survive a float64 round-trip is skipped
  and counted, never returned rounded.
- **`OriginatorConversationID` length enforced**: non-blank, max 19 chars
  (contract `<20`); the client's auto-fill is unaffected.
- **README fixes**: the Go snippet handles the `NewClient` error return, the
  enum table is corrected, and the body cap is worded as UTF-8 bytes.
