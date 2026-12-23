# Known divergences

Engine behaviour the shared corpus in [`fixtures/`](fixtures/) CANNOT
express. A shared fixture carries ONE expectation for one body, so a body
the three engines treat DIFFERENTLY has no engine-independent expectation to
assert — and a fixture that weakened its expectation until it asserted
nothing would be worse than no fixture at all.

Each item below is therefore tracked here instead, and pinned by
engine-specific tests OUTSIDE the shared corpus.

## Validation strictness: shortcode/identifier shape enforcement is not uniform

**The divergence.** The same wire field is shape-checked in a different
subset of engines:

| Field | Shape enforced by | Rule |
|---|---|---|
| STK Push `BusinessShortCode` | Go, Python, TypeScript (0.5.1 patch: TS `stkPush` gained the check) | 5–10 ASCII digits |
| STK Push `PartyB` | Go, TypeScript — **not Python** (`STKPushRequest.validate()` never calls `_shortcode` for `party_b`) | 5–10 ASCII digits |
| STK Query `BusinessShortCode` | Go, Python, TypeScript | 5–10 ASCII digits. Go's `STKQueryRequest.Validate()` still treats an EMPTY request value as optional ("client will inject the config default"), but `Client.STKQuery` resolves the effective shortcode (request override else `cfg.Shortcode`) and calls `requireShortcode` on it before deriving the password — matching Python's and TypeScript's client validation, which inject the config shortcode first and reject an empty or malformed effective value locally. The only remaining difference is a direct Go `STKQueryRequest.Validate()` call with an empty field; the client path is aligned. Pinned by `go/hardening_1_0_0_test.go` (`TestSTKQueryValidatesEffectiveShortcode`) |
| B2C `PartyA` | Go, Python, TypeScript | 5–10 ASCII digits (TS routed through `requireShortcode` in the C6 fix; Go enforced in the Unreleased review-fix line) |
| TxStatus / AccountBalance `PartyA` | Go, Python, TypeScript | 5–10 ASCII digits (TS routed through `requireShortcode` in the C6 fix; previously TS checked non-empty only) |
| B2C / TxStatus / Reversal / AccountBalance `Remarks` printable gate | Go, Python, TypeScript | Printable (no control/format runes) plus the trimmed length cap — B2C/Reversal 2–100, TxStatus/AccountBalance 1–100 (C6 adds the printable gate to TS's four `requireLengthRange` Remarks sites, joining Go `requirePrintable` / Python `_free_text`, which already gated all four) |
| C2B Register/Simulate `ShortCode` | Python only | 5–10 ASCII digits (Go/TS: injected, unchecked) |
| TxStatus/Reversal identifier length caps | Python only | ≤ 64 printable chars, identifier types ≤ 12 (Go caps B2B/Tax `SenderIdentifierType`/`ReceiverIdentifierType` at ≤ 12 printable chars only; TxStatus/AccountBalance/Reversal have no length gate) |
| Identifier-type VALUE allowlist | **Go only** | Go refuses a supplied non-empty identifier-type value outside the documented set — `{"4"}` for TxStatus `IdentifierType`, AccountBalance `IdentifierType`, B2B `SenderIdentifierType`/`ReceiverIdentifierType` and Tax `SenderIdentifierType`/`ReceiverIdentifierType`, `{"11"}` for Reversal `ReceiverIdentifierType` (wire key `RecieverIdentifierType`, Safaricom's misspelling; the language field is `ReceiverIdentifierType`) — locally, before any network I/O, with a length-only error that never echoes the value: `mpesa: <Field> not in {<set>} (got <n> bytes)` (e.g. `mpesa: IdentifierType not in {4} (got 2 bytes)`). Python and TypeScript still forward the value to the gateway, which answers `500.001.1001` / `500.002.1001`. An EMPTY value must stay accepted in every engine: it means "use the client-side default", which each client injects before validating |
| QR `Size` digit-length cap | Python, Go, TypeScript | ≤ 12 ASCII digits in all three (C6 caps TS `Size` to 1–12 digits; previously TS was digits-only with no length cap) |
| QR `MerchantName` / `RefNo` printable gate + length cap | Go, Python, TypeScript | Printable (no control/format runes) and ≤ 100 / ≤ 64 (Go `requirePrintable` + `requireMaxLen` in `QRCodeRequest.ValidateWithLimits`, Python `_printable`, TypeScript `requirePrintableMaxLen` in `generateQRCode`); aligned in the 1.0.0 review-hardening pass, previously Python only. Failures stay value-free and the wire value is not trimmed. Pinned by `go/hardening_url_test.go` (`TestQRMerchantNameAndRefNoPrintableAndCapped`), `python/tests/test_review_hardening_round3.py` (`test_qr_request_printable_and_length_caps`), and `typescript/test/client.test.ts` (`F23: QR MerchantName/RefNo are printable-gated and length-capped`) |
| B2C `Occassion` / TxStatus `Occasion` length cap | Python only | ≤ 100 chars (Go/TS: no length gate) |
| URL port bounds | Go, Python, TypeScript | `0 < port ≤ 65535` (TS rejects `0` since the B2 review fix; `> 65535` via `new URL`) |

Consequence: an over-long or malformed value that is a *local* error in the
strict engine is a **gateway `500.001.1001` / `500.002.1001` rejection** in
the lenient ones. Nothing here is a correctness bug in any single engine —
each engine is self-consistent — but identical integration code fails at a
different layer depending on the language chosen.

**Why it is not a fixture.** A corpus fixture asserts one outcome per body;
this is a per-engine *policy* difference, not a wire value.

**What would close it.** Pick one rule per field and enforce it everywhere
(the Python shape is the strictest and the natural candidate), then express
it as an ordinary request-rejection fixture. Until then the divergences are
pinned by each engine's own validation tests.

**Note on the identifier-type allowlist (Go only, added in the 0.12.1 line).**
Go's identifier-type allowlist is a *value* rule, not a length rule, and it is
deliberately the strictest engine for now. It is fail-closed: the value set is
exactly what `docs/apis/` documents (`4` organization shortcode; `11` for
Reversal), the legacy `1`/`2` codes are flagged as unverified and therefore
unsupported, and an empty value keeps meaning "use the client-side default"
because the client injects the default *before* it validates. Pinned by
`go/review_findings_test.go`
(`TestIdentifierTypeAllowlistFailsClosed`) and
`go/b2b_tax_bill_test.go`
(`TestNewFamiliesIdentifierTypeAllowlistFailsClosed`), which assert that empty
and the documented value are accepted while `"99"`, `"abc"`, a whitespace-padded
`"4 "` and a documented value on the WRONG field are rejected with an error
naming the field and the valid set — length only, never the value. Python and TypeScript do not yet carry the
same allowlist, so identical integration code still fails at a different layer
depending on the language chosen — that is this entry's point, and closing it
means adding the same allowlist to the other two engines, not removing it from
Go.

## Request timeout configuration: clamp vs fail-fast

**The divergence.** `Config.Timeout <= 0` is clamped back to 30 s in Go
(`go/client.go`) and a non-finite or `<= 0` `timeoutMs` is treated as the default
in TypeScript (`typescript/src/client.ts`). Python instead rejects a
non-numeric, non-finite or non-positive `Config.timeout_seconds` with a
`ValueError` **at client construction** (`python/mpesa/client.py`), before any
request or token mint. TypeScript additionally rejects a finite `timeoutMs`
above 2,147,483,647 ms (Node's 32-bit `setTimeout` ceiling) at `MpesaClient`
and `TokenManager` construction (pinned by `typescript/test/client.test.ts`,
"rejects timeoutMs above the Node setTimeout 32-bit ceiling", and
`typescript/test/auth.test.ts`, "rejects a finite timeout above the Node
setTimeout 32-bit ceiling"); Go and Python have no corresponding upper-bound
check. The wire timeout sent to Daraja is unaffected; this is a
configuration-validation difference, not a parity claim that all three clamp.
Application code that wants identical startup behaviour should validate its
timeout explicitly before building the client.

## Typed error surface: transport/timeout/throttle paths are not typed

**The divergence.** The documented contract — *one typed error carrying
`status_code`/`error_code`/`error_message`/`request_id`* — holds for every
non-2xx gateway response in all three engines. It does NOT hold for:

- **Transport failures / timeouts** — Go wraps via `notDispatched` /
  `notDispatchedError`, called in `attempt`, joining `ErrNotDispatched` and
  the cause in `Unwrap() []error{ErrNotDispatched, e.err}` (`go/errors.go`);
  Python re-raises the same `requests.exceptions.RequestException`, tagged
  `_mpesa_not_dispatched` (not "untouched"); TypeScript throws a typed
  `NotDispatchedError` carrying the underlying failure in `{ cause }`
  (`typescript/src/errors.ts`, re-exported from `typescript/src/auth.ts`);
  closed-client guards throw `ClientClosedError extends NotDispatchedError`,
  so `instanceof NotDispatchedError` still holds for them. None is an
  `MpesaError`/`*MpesaError`/`MpesaError` subclass, so `errors.As` /
  `except MpesaError` / `instanceof MpesaError` cannot classify a
  `context.DeadlineExceeded` or a `Timeout` as an SDK error.
- **OAuth decode failure** — Go: bare `fmt.Errorf`; Python: `ValueError`;
  TypeScript: typed `MpesaDecodeError` extending `MpesaError`
  (`typescript/src/errors.ts`; TS is the only typed one).
- **Refresh-rate-limited** — Go: `ErrRefreshRateLimited`, joined into the
  error with `%w` so `errors.Is` classifies it, with the historical
  `mpesa: refresh rate limited after N consecutive failures …` historical
  message prefix kept byte-for-byte (only a `: mpesa: refresh rate limited`
  suffix is appended; not the full rendering byte-for-byte; match with
  `errors.Is`, not string comparison); Python: typed `RefreshRateLimitedError`
  but without the four
  envelope fields; TypeScript: `MpesaError(429)` with the envelope fields
  null.
- **Oversize response** — Go: `*OversizeError` (typed but not `MpesaError`,
  and carries only `Path`); Python/TS: `MpesaError(413)` with the full shape.

**Why it is not a fixture.** These are *exception types on client-internal
paths*, not gateway wire values; the corpus asserts the error a caller
receives for a response body.

**Related injected-transport policy (Python-only hardening, 1.0.0 line).**
`MpesaClient` in Python clones a caller-injected `requests.Session` and
strips credential-bearing default headers (Authorization, Proxy-Authorization,
Cookie, Set-Cookie, X-Api-Key/Api-Key/X-Auth-Token, and names containing
token/secret/password/api-key), drops the caller's cookie jar in favour of a
fresh empty `RequestsCookieJar`, resets `auth` to `None`, and clears
`hooks`/`params`; non-sensitive custom headers still snapshot-copy
(`_is_sensitive_header`, `_clone_adapters` in `python/mpesa/client.py`).
Go's `NewClient` clones an injected `*http.Client` structurally
(`cloned := *cfg.HTTPClient`) but keeps its `Jar` (so caller-owned jar
cookies can still be attached by `net/http`) and any inspectable custom
`RoundTripper`'s behaviour; TypeScript's injected `fetch` is an opaque
function the SDK cannot sanitize (the SDK supplies only its own
Content-Type/Authorization headers). Pinned on the Python side by
`python/tests/test_review_hardening_round3.py`
(`test_injected_session_headers_strip_credentials_and_keep_custom`,
`test_injected_cookie_jar_is_not_forwarded`,
`test_default_session_keeps_requests_default_headers`); Go/TS have no
equivalent stripping test because they have no session-clone surface. This
is a credential-hygiene asymmetry on an injected transport, not a wire
contract fixture.

**What would close it.** Give every failure mode one carrier per engine —
either a typed SDK error with the four fields (null where meaningless) or a
documented exception-type contract in `docs/apis/` stating exactly which
type each path raises so callers can write one catch clause per engine.

## STK callback without `ResultDesc` — RESOLVED (C1)

**Resolved.** All three engines now require **all four** STK callback
scalars — `ResultCode`, `ResultDesc`, `MerchantRequestID` and
`CheckoutRequestID` — before a callback parses. An empty inner envelope
rejects, and Go additionally rejects case-variant keys (exact-case keys
are probed before decode, as the async wrapper probe does).

- **Go** — `ParseSTKCallback` (`go/callbacks.go`, package-level and the
  `Client`-scoped wrapper in `go/results.go`) requires all four scalars.
  Previously `ResultDesc` was a plain string field, so an absent key left
  it empty and the callback was returned.
- **Python** — `python/mpesa/callbacks.py`: `StkCallbackResult.from_json`
  lists `ResultDesc` among the required wire scalars and raises
  `ValueError("mpesa: unexpected STK callback shape: missing ResultDesc")`.
- **TypeScript** — `typescript/src/callbacks.ts`: `REQUIRED_SCALAR_KEYS`
  includes `ResultDesc`, so `StkCallback.parse` throws
  `MpesaDecodeError` naming the missing key.

The behaviour is now one shared rule and is expressible as an ordinary
fixture; the per-engine pins (`go/callbacks_test.go`,
`python/tests/test_callbacks.py`, `typescript/test/callbacks.test.ts`) must
be kept in step with it. This entry is retained as the resolution record
so the old divergence is not rediscovered as a bug in a future audit.

## Error envelope with a non-scalar member

**The divergence.** An error body whose `errorCode` (or `requestId`, or
`errorMessage`) is a JSON ARRAY or OBJECT:

- **Go** — `go/errors.go`: `parseError` decodes the body into the
  `errorEnvelope` struct, and `FlexString.UnmarshalJSON` rejects an array
  or an object as a HARD error. `json.Unmarshal` stops at that offending
  field and returns an error, but `parseError` still builds the error from
  the fields decoded BEFORE the failure (order-dependent), then forces the
  generic "unexpected error response from gateway" message because the
  decode failed. For the pinned body
  `{"requestId":"27504-1","errorCode":["401.003.01"],"errorMessage":"Bad Request"}`
  the already-decoded `requestId` survives as `"27504-1"`, `errorCode`
  stays `""`, the later `errorMessage` is never decoded, and the caller
  sees the generic message. A failing field that appears first therefore
  leaves nothing after it decoded.
- **Python** — `python/mpesa/exceptions.py`: `from_response` coerces each
  member to its wire string form (strings pass through, numbers and
  booleans are rendered as their JSON text), so a non-scalar member counts
  as absent and the OTHER members survive.
- **TypeScript** — `typescript/src/errors.ts`: `coerceEnvelopeField`
  accepts strings, numbers and booleans (booleans become `"true"`/`"false"`)
  and turns null, arrays and objects into `""`, so a non-scalar member
  counts as absent and the OTHER members survive.

On the ARRAY/OBJECT member this entry is about, Python and TypeScript
agree. A BOOLEAN member is no longer a divergence between them — no
current divergence; the historical CLOSED entry has been removed. (All
three coerce a boolean member to its JSON text: Go `FlexString` falls
through to the raw token, Python `_envelope_value` maps `True`/`False` to
`"true"`/`"false"`, TypeScript `coerceEnvelopeField` does the same.)

The Go **401 retry probe is separate from `parseError`**: `Client.post`
now reads `errorCode` alone through a `map[string]json.RawMessage` plus
`FlexString`, so a non-scalar SIBLING (`requestId`/`errorMessage` array or
object) no longer suppresses the retry-once — while `parseError` still
falls back to the generic message as described above, and a non-scalar
`errorCode` itself still does not retry. Pinned by
`go/hardening_client_test.go`
(`TestUnauthorizedRetryProbeIgnoresNonScalarSiblings`,
`TestUnauthorizedRetryProbeNonScalarErrorCodeDoesNotRetry`). Python's
`MpesaError.from_response` probe and TypeScript's `tryDecodeJsonObject`
probe already checked `errorCode` independently of bad siblings.

**Why it is not a fixture.** The body has different, order-dependent
outcomes — Go forces the generic message while members decoded before the
offending field survive (the pinned body retains `requestId`), whereas
Python and TypeScript count just the non-scalar member absent and keep all
other members — and the corpus asserts ONE expected error code and error
message for a body. Which members survive is an engine-specific claim, not
a wire contract.

**What would close it.** Align the three engines on one envelope rule —
either Go decodes each envelope member independently so one mistyped member
cannot blank the others (and drops the forced-generic fallback for a
present envelope), or Python and TypeScript adopt Go's generic-message
fallback on a non-scalar member — and express the agreed behaviour as an
ordinary fixture.

The Go side is pinned by `go/errors_test.go`
(`TestParseErrorArrayFieldFallsBackToGeneric`), which asserts the generic
message, the logger call and that the raw array text never leaks; the
preceding `requestId` surviving follows `parseError`'s partial-decode
order. The Python side is
pinned by `python/tests/test_exceptions.py`
(`test_non_scalar_envelope_member_counts_as_absent_while_others_survive`),
which asserts that an array or object member counts as absent while the
other members survive. The TypeScript side of the same body IS pinned too —
`typescript/test/errors.test.ts`
(`still counts an ARRAY or OBJECT member as absent while the others survive`)
asserts exactly that. (An earlier revision of this entry claimed that file
did not cover the body; it does.)

## Error envelope with a non-finite number member

**The divergence.** An error body whose `errorCode` (or `requestId`, or
`errorMessage`) is the non-standard JSON literal `NaN`, `Infinity` or
`-Infinity`:

- **Go** — `go/errors.go`: `encoding/json` rejects `NaN`/`Infinity`
  outright (they are not JSON), so the `json.Unmarshal` of the WHOLE body
  fails and every member is lost — the `requestId` and the
  `errorMessage` are dropped along with the offending `errorCode` — and
  the caller sees the generic "unexpected error response from gateway".
- **Python** — `python/mpesa/exceptions.py`: Python's `json` decoder
  ACCEPTS the bare `NaN`/`Infinity` literals, so the body parses;
  `_envelope_value` then treats a non-finite member as ABSENT (the same
  defence in depth `mpesa.results` applies to balance floats) and the
  OTHER members survive.
- **TypeScript** — `typescript/src/errors.ts`: `JSON.parse` rejects
  `NaN`/`Infinity` outright, so the whole body fails to parse and every
  member is lost.

**Why it is not a fixture.** The body has two different outcomes — Go and
TypeScript lose the whole envelope, Python keeps the survivors — and the
corpus asserts ONE expected error code and error message for a body.
Asserting "Go loses the requestId too" is an engine-specific claim, not
a wire contract. The corpus loader cannot even carry such a body: the
fixture is not valid JSON, so Python's lenient decoder accepts it while
Go's and TypeScript's reject the FILE itself.

**What would close it.** Align the three decoders on one rule — either
Python rejects the non-standard literals (a strict `parse_constant` hook)
so all three engines lose the whole envelope, or Go and TypeScript accept
them member-wise so all three keep the survivors — and express the
agreed behaviour as an ordinary fixture.

The Python side is pinned by `python/tests/test_exceptions.py`
(`test_non_finite_float_member_counts_as_absent`), which asserts that a
`NaN`/`Infinity` member counts as absent while the other members survive.
Go and TypeScript lose the whole envelope by construction (their decoders
reject the literal before any member is read), so they need no
engine-specific pin for it.

## Error envelope with a large/exponent numeric member

**The divergence.** A FINITE error-envelope number whose spelling is not a
plain small integer is rendered differently:

- **Go** — `FlexString.UnmarshalJSON` (`go/coercion.go`) hands the bare
  token to `dejunkBareNumber`: an integral token whose magnitude exceeds
  2**53 keeps its ORIGINAL wire spelling. `errorCode: 1e30` therefore
  becomes the string `"1e30"`. Pinned by
  `go/verified_fixes_test.go` (`TestFlexStringDejunksBareIntegralNumbers`,
  case `1e30` → `"1e30"`).
- **Python** — `_envelope_value` (`python/mpesa/exceptions.py`) renders an
  integral float beyond `_MONEY_MAGNITUDE` (2**53) through `repr()`, so
  `1e30` becomes `"1e+30"` (not the ~31-digit expansion). Pinned by
  `python/tests/test_exceptions.py`
  (`test_out_of_magnitude_integral_float_is_not_expanded`).
- **TypeScript** — `coerceEnvelopeField` (`typescript/src/errors.ts`) uses
  `String(value)`, which for `1e30` is JS's `"1e+30"` — matching Python,
  not Go. Integer literals beyond 2**53 are already rounded by `JSON.parse`
  before `String()` runs, so TypeScript's `errorCode` can differ in digits
  from Go's exact wire token and Python's arbitrary-precision integer too.
  No dedicated TypeScript envelope test pins this yet; the behaviour follows
  `coerceEnvelopeField` and JS `JSON.parse`/`String`.

**Why it is not a fixture.** The envelope's numeric member is diagnostic
text, and the engines intentionally keep different degrees of lexical
fidelity for out-of-safe-range numbers; a single fixture cannot assert one
`errorCode` string for all three. (The in-range numeric coercion case IS a
fixture: `error-envelope-numeric-code`.) No fix planned: a payment never
settles from this member, and each engine's rendering avoids inventing
digits.

## JSON body with a leading UTF-8 BOM: TypeScript accepts, Go/Python reject

**The divergence.** A JSON document prefixed with a single UTF-8 BOM
(U+FEFF) is treated differently by the 1.0.0-hardening pass:

- **TypeScript** — `stripLeadingBom` (`typescript/src/errors.ts`) removes
  ONE leading U+FEFF from string and byte inputs in the shared JSON
  decoders (`decodeJsonObject`, `tryDecodeJsonObject`,
  `MpesaError.fromResponse`, `sanitizeLoggerBody`,
  `parseSTKCallback`, `decodeAsyncResultBody`), so a BOM-prefixed envelope,
  STK callback or async result parses; a second BOM still fails. Pinned by
  `typescript/test/errors.test.ts` ("strips a single leading BOM
  consistently for string and bytes bodies"), `typescript/test/callbacks.test.ts`
  ("accepts a single leading UTF-8 BOM for both string and bytes") and
  `typescript/test/types.test.ts` ("accepts a single leading BOM for string
  and bytes bodies").
- **Go** — `encoding/json` rejects a leading BOM; `parseError` falls back
  to the generic "unexpected error response from gateway" and
  `ParseSTKCallback`/`ParseAsyncResultBody` return a parse error. No
  BOM-specific Go test exists yet (the behavior is the stdlib decoder's).
- **Python** — `StkCallbackResult.from_json`, `AsyncResult.from_json` and
  `MpesaError.from_response` decode bytes to `str` and call `json.loads` on
  the `str`; stdlib raises `JSONDecodeError` for a leading U+FEFF, so
  callbacks/results raise `ValueError("...unparseable...")` and the error
  envelope yields the generic message. Pinned for the ACK model by
  `python/tests/test_originator_ack.py`
  (`test_utf8_bom_ack_body_is_rejected_like_direct_model_decode`); the
  `test_from_response_never_raises_on_garbage` case only asserts no raise,
  not the parsed/absent fields.

**Why it is not a fixture.** No engine-independent expectation exists for a
BOM-prefixed body: TypeScript parses it, Go/Python reject it. Note this is
the body-content decoder rule; the harness content-type rule (above in
`README.md`) still treats BOM as NOT leading ASCII whitespace. No fix
planned in this pass — align either by stripping one BOM in Go/Python or
reverting TypeScript's strip.

## Daily-quota refund policy after a 401 retry / cold-start token failures

**The divergence.** All three engines keep the daily reservation for a
gateway answer (non-2xx `MpesaError`, oversize, decode failure; body-read
failure after a response) and refund an ambiguous business-leg transport
failure on the first attempt (`ErrNotDispatched` in Go, marked
`RequestException` in Python, `_shouldRefundOnTransport` in TypeScript),
but they still differ on some pre-dispatch and timeout cases (1.0.0
hardening review, F-04):

**401 retry rule — aligned in all three engines.**
Once the first business attempt reached the gateway and answered
`401.003.01`, the reservation STICKS for failures on the retry leg
(forced refresh or retry transport):

- **Go** (landed) — `Client.post` wraps retry-leg failures in
  `postDispatch` (`go/errors.go`, `postDispatchError`), which preserves the
  visible message and causes (`ErrClientClosed`, `ErrRefreshRateLimited`,
  `*MpesaError`, `context.DeadlineExceeded`, `*url.Error`, ...) while
  hiding `ErrNotDispatched` from the `errors.Is` chain, so endpoints keep
  the reservation after a first-attempt 401. The first business attempt's
  transport failure still returns `notDispatched(path, err)` and refunds.
  Pinned by `go/post_dispatch_refund_test.go`
  (`TestUnauthorizedRetryLegFailuresKeepDailyReservation` — forced-refresh
  transport failure, retry transport failure, and first-attempt transport
  failure still refunding, for STKPush/B2CPayout — and
  `TestPostDispatchPreservesCausesAndHidesErrNotDispatched`).
- **TypeScript** — `MpesaClient._post` tracks
  `businessAttemptDispatched`. After the first business attempt resolves
  (including a 401 that triggers the retry), NO failure refunds: the
  forced-refresh catch rethrows without `onTransportError`, and the retry
  attempt's transport catch requires `!businessAttemptDispatched`. Pinned
  by `typescript/test/limits.test.ts` ("KEEPS the accrual when the
  401-refresh leg transport-fails (first business attempt dispatched)",
  "KEEPS the accrual when the 401 retry business attempt transport-fails")
  and `typescript/test/phase3-lifecycle.test.ts` ("401-refresh OAuth
  INJECTED-FETCH failure → NOT refunded", "401 retry: caller abort DURING
  forced refresh → NO refund (first attempt dispatched)", "401 retry:
  close() DURING forced refresh → NO refund (first attempt dispatched)").
- **Python** (landed) — `MpesaClient._send` gates its not-dispatched
  marking on `pre_dispatch`: the closed re-check, the verify assertion and
  a request-level `RequestException` are tagged only on the FIRST attempt
  (`pre_dispatch=True`); on the retry leg (`pre_dispatch=False`) they stay
  unmarked, so the reservation sticks. `MpesaClient._post_model` wraps the
  forced `refresh_after_invalid_token(gen)` call and re-raises failures via
  `mpesa.auth._as_dispatched_error`, a fresh copy with the marker cleared
  (the shared TokenManager round error itself is not mutated), so a
  forced-refresh transport failure keeps the reservation exactly like Go's
  `postDispatch` and TypeScript's `businessAttemptDispatched` rule. Pinned
  by `python/tests/test_review_round2.py`
  (`test_retry_forced_refresh_connection_error_keeps_reservation`,
  `test_retry_attempt_request_transport_error_keeps_reservation` and
  `test_retry_verify_failure_keeps_reservation`). The earlier close-race
  pins also hold (`python/tests/test_review_hardening_round3.py`
  `test_close_race_on_401_retry_leg_does_not_refund_first_reservation`,
  `test_retry_leg_send_closed_recheck_keeps_reservation_without_dispatch`).

**Cold-start typed OAuth failures (open divergence).** A cold-start OAuth
non-2xx response, OAuth 200 decode failure, decode/missing-access_token
error, or refresh rate-limit refusal:

- **Go** — `Client.post` wraps every `tokenWithGen` failure into a
  `notDispatchedError` unless it already joins `ErrNotDispatched`, so
  closed-client, rate-limit, OAuth-gateway and OAuth-decode cold-start
  failures refund. Pinned by `go/hardening_1_0_0_test.go`
  (`TestPreBusinessDispatchFailuresRefundDailyQuota` — closed,
  rate-limited, OAuth 500, OAuth decode all refund for STKPush and
  B2CPayout; `TestBusinessGatewayErrorsKeepDailyReservation`;
  `TestReversalC2BSimulateQRRollbackWiring`).
- **Python** — `MpesaClient._post_model` marks every cold-start token-leg
  failure `_mark_not_dispatched` (closed client, token-manager closed race,
  rate-limit refusal, OAuth non-2xx, OAuth 200 decode, verify assertion,
  OAuth transport/body-read failures), and endpoint branches refund when
  `_not_dispatched(exc)`. Pinned by
  `python/tests/test_review_hardening_round3.py`
  (`test_daily_quota_refunds_when_client_closes_after_accrual`,
  `test_daily_quota_refunds_on_refresh_rate_limit`,
  `test_daily_quota_refunds_on_oauth_500`,
  `test_daily_quota_refunds_on_oauth_200_decode_failure`) and
  `python/tests/test_limits.py`
  (`test_daily_refund_only_for_pre_response_failures`,
  `test_transport_error_rolls_back_daily_budget`,
  `test_gateway_error_keeps_daily_reservation`,
  `test_d9_transport_error_across_nairobi_midnight_keeps_the_reservation`).
- **TypeScript** — a typed cold-start OAuth gateway error (non-2xx,
  decode, rate-limit `MpesaError`) KEEPS the reservation; only a genuine
  cold-start OAuth TRANSPORT failure refunds, and only when the failure is
  a typed `NotDispatchedError` and not an abort/injected-fetch error
  (`_shouldRefundOnTransport`/`isOAuthTransportFailure` gate). Pinned by
  `typescript/test/limits.test.ts` ("refunds the accrual when the COLD-START
  OAuth leg fails with a transport error", "KEEPS the accrual when the
  cold-start OAuth leg fails with a typed gateway error").

**Ambiguous transport/timeout/abort policy (open divergence).**

- **Go / Python** use an answer-based rule: a transport failure before a
  gateway answer refunds, INCLUDING an ambiguous timeout/cancellation
  (Go timeout tests `TestMutatingPostIsSentExactlyOnceAfterClientTimeout`
  and `TestSTKPushIsSentExactlyOnceAfterClientTimeout` assert the daily
  reservation is refunded on `ErrNotDispatched` after a timeout). In
  Python, `requests.exceptions.Timeout` is a `RequestException` subclass,
  so a timeout before a response is marked not-dispatched and refunded by
  the same `_send`/endpoint path (pre-response transport refund pinned by
  `test_daily_refund_only_for_pre_response_failures`; no Python timeout-
  specific refund test exists yet). An injected transport's ordinary
  failure also refunds (Go `notDispatched` on `attempt`; Python marked
  `RequestException`).
- **TypeScript** refunds only a genuine transport failure of the first
  attempt/cold-start OAuth leg. An internal timeout or any abort, and ANY
  rejection from an injected `fetch` (`_fetchIsInjected`, even on the
  cold-start OAuth leg), never refunds. Pinned by
  `typescript/test/phase3-lifecycle.test.ts` ("TRANSPORT failure of a
  dispatched request → refunded", "ABORT (caller signal mid-flight) → NOT
  refunded", "INTERNAL TIMEOUT abort → NOT refunded", "INJECTED-FETCH error
  (this._fetch rejects before dispatch / not-dispatched) → NOT refunded",
  "cold-start OAuth INJECTED-FETCH failure → NOT refunded (both OAuth
  refund sites skip it)").

**Closed-client daily quota (aligned, not a divergence).** All three consume
nothing for a client that is already closed: Python checks `_check_open()`
before accruing (and refunds a close race after accrual via the tagged
token-leg error), Go's `post` wraps `ErrClientClosed` as not-dispatched so
the endpoint rolls the just-accrued reservation back, and TypeScript's
`_post` calls `_refundNotDispatched` and throws `ClientClosedError`
(`extends NotDispatchedError`). Pinned by the closed-client cases in the
tests above.

**Why it is not a fixture.** Daily quota is client-internal accounting
state; a fixture asserts the response a caller receives for a body, not
whether a local reservation was returned after a transport failure.

**Status: open policy divergence.** All three engines now agree that the
reservation STICKS after the first business attempt (the 401 retry path:
Go `postDispatch`, Python `pre_dispatch` gating plus
`_as_dispatched_error`, TypeScript `businessAttemptDispatched`). The
remaining divergence is narrower: Go/Python still refund typed cold-start
OAuth gateway/decode failures and ambiguous timeouts, whereas TypeScript
keeps typed cold-start failures and never refunds aborts, internal
timeouts or injected-fetch rejections. Both approaches prevent a transport
blip from permanently draining the local quota; aligning them would change
caller-visible accounting for timeouts and injected transports and needs a
deliberate release decision, not a drive-by fix.

## Daily-quota rollback day-key guard (F-11): wall-day vs ledger-day

**The divergence.** Each engine records the Nairobi day key at accrual and
uses it to refuse a cross-day refund; the guards are not identical
(1.0.0 hardening review, F-11):

- **Go** — `dailyLedger.consume` rolls forward only (`today > d.day`),
  returns the ledger's authoritative `d.day` (so a backward clock jump
  keeps the newer bucket and a same-ledger-day refund lands), and
  `dailyLedger.rollback` refuses only when `d.day != accrualDay`. It does
  NOT consult the current wall day, so a reservation accrued on day D whose
  transport failure lands after midnight but before any new-day accrual
  still refunds D's bucket. Pinned by `go/limits_fix_test.go`
  (`TestDailyConsumeReturnsAuthoritativeDayOnBackwardClock`,
  `TestDailyRollbackRefusesAcrossADayChangeButRefundsOnTheSameDay`,
  `TestDailyRollbackDoesNotRefundAcrossANairobiDayChange` — the last accrues
  a day-2 payment first).
- **Python** — `MpesaClient._accrue_daily` returns the ledger's
  `self._daily_day`; `MpesaClient._rollback_daily` refuses when
  `self._daily_day != accrual_day` AND when `_daily_boundary(self._now()) >
  accrual_day` (the extra D9 wall-day forward guard), while a backward wall
  clock does NOT refuse if the ledger day matches. Pinned by
  `python/tests/test_limits.py`
  (`test_d9_rollback_does_not_refund_the_new_nairobi_day` — no day-2 accrual,
  wall day crossed midnight, refund skipped;
  `test_rollback_refuses_when_ledger_day_moved_even_after_clock_rewind`) and
  `python/tests/test_verified_fixes_upy.py`
  (`test_backward_clock_accrual_returns_ledger_day_and_refund_lands`).
- **TypeScript** — `MpesaClient._enforceLimits` captures the wall day
  `const day = nairobiDayKey(this._now())`, resets the bucket only forward
  (`day > this._dailyDay`), and returns a rollback thunk that refuses when
  `this._dailyDay !== day`. On a backward clock step the accrual charges the
  existing (`_dailyDay`) bucket but the thunk compares against the REWOUND
  wall day, so a legitimate same-ledger-day rollback is refused; like Go, it
  has no wall-day forward guard, so a refund after midnight without a new-day
  accrual proceeds. Only the forward-only accrual is pinned:
  `typescript/test/limits.test.ts` ("a backward clock step never wipes
  accumulated budget (forward-only day)"); no TypeScript rollback-day-key
  test exists yet.

**Why it is not a fixture.** The day boundary is computed from an injected
clock and the refund depends on whether a transport failure lands before or
after midnight / under a clock step; a wire fixture cannot express clock
movement or local ledger state.

**Status: open policy divergence.** Python is strictest (refuses a
forward-crossing wall-day refund even when the ledger bucket has not rolled);
Go and TypeScript refund on ledger-day equality and differ from each other
only under a backward wall-clock step (Go/Python refund the ledger day,
TypeScript refuses because the thunk captured the rewound wall day). No fix
planned here; if aligned later, make all three return/compare the ledger's
authoritative day and add the missing TypeScript rollback pin.

## Async Result `ResultType` type and scalar-shape strictness

**The divergence.** The same async-result wire scalars become different
per-language representations, and malformed section shapes are rejected by
Go/Python but ignored by TypeScript:

- **Go** — `AsyncResultBody.ResultType` is `FlexString` (a string type;
  `go/results.go`), and a wire `ResultType: 0` is observed as string `"0"`.
  At parse time `AsyncResultBody.UnmarshalJSON` trims only `ResultCode`,
  `ResultDesc`, `OriginatorConversationID`, `ConversationID` and
  `TransactionID` — NOT `ResultType` (pinned by
  `go/hardening_parity_test.go::TestAsyncResultScalarsTrimmedAtParse`,
  which asserts `ResultType` stays a `FlexString` `"0"`, and
  `TestAsyncResultDirectUnmarshalTrimsScalars`). `ParseAsyncResultBody`
  requires all six scalars under exact-case keys
  (`go/verified_fixes_test.go::TestParseAsyncResultBodyRequiresSixScalars`)
  and rejects case-variant wrapper/scalar keys (`Result`, and the six
  scalar names). Section/item lookups are exact-case and IGNORE a
  case-variant section key rather than rejecting it: a lowercase
  `resultparameters` yields nil error with empty parameters, and
  `resultparameter`/`key`/`value` variants do not populate items
  (`TestCaseVariantMetadataKeysNotAccepted` accepts the nil-error empty
  result). An exact-case non-object `ResultParameters`/`ReferenceData` or
  non-list `ResultParameter` is rejected
  (`TestNonObjectMetadataAndParameterSectionsRejected`).
- **Python** — `AsyncResult.result_type` is `int | None` via `coerce_int`
  (`python/mpesa/results.py`), so `"0"` / `0` become integer `0` (and
  non-integral / absent becomes `None`); non-object
  `ResultParameters`/`ReferenceData` or non-list `ResultParameter` raise
  `ValueError` (pinned by `python/tests/test_review_hardening_round3.py`,
  `test_async_result_malformed_shapes_raise_value_error`).
- **TypeScript** — `ParsedAsyncResult.ResultType` / `AsyncResultEnvelope.ResultType`
  are `number` via `coerceWireInt(...) ?? 0` (`typescript/src/types.ts`), so
  `"0"` / `0` become number `0` (absent/non-numeric also becomes `0`).
  Its `ParsedAsyncResult.parse` skips/ignores non-object
  `ResultParameters`/`ReferenceData` and non-list `ResultParameter` instead
  of raising. Pinned for the type normalization by
  `typescript/test/types.test.ts` ("normalizes ResultType/ResultCode across
  wire encodings", "parseAsyncResult requires all six scalars"); no
  dedicated TS test pins the ignoring of a malformed `ResultParameters`
  section.

**Why it is not a fixture.** The corpus has no `async_result` kind (see
`README.md`) and `ResultType` is a typed accessor, not part of a shared
`stk_callback` expectation; a shared body cannot assert one type for Go's
`string`, Python's `int | None`, and TypeScript's `number`.

**Status: documented accessor/type difference, no fix planned in this
pass.** Callers comparing `ResultType` across engines should normalize
(`str`/`int`/`number`) or compare it as text; malformed async-result section
shapes are stricter in Go/Python than in TypeScript.

## Error-log sink: the OAuth leg reaches it in Go only

**The divergence.** The opt-in diagnostic sink that receives a sanitized,
PII-scrubbed, byte-capped snippet of a non-2xx response whose body is NOT a
Daraja error envelope (a WAF page, an HTML error page, a truncated body) is
wired differently by the three engines, and the difference is observable on
the OAuth leg:

- **Go** — `Client.post` and `Client.refresh`: `Config.ErrorLogger` is passed
  on BOTH legs; both hand it to `parseError`, so a non-envelope OAuth failure
  reaches the sink. (Symbol names instead of line numbers — line numbers have
  drifted with consecutive fixes.)
- **Python** — there is NO client-level sink at all. The only parameter is
  `MpesaError.from_response(..., error_logger=...)`
  (`python/mpesa/exceptions.py`), and `python/mpesa/client.py` never
  wires one — so no Python client reaches a sink, on either leg.
- **TypeScript** — `MpesaClientOptions.errorLogger`
  (`typescript/src/client.ts`) is wired into the business leg only
  (`MpesaClient._post`). The OAuth leg is minted by `TokenManager`
  (`typescript/src/auth.ts`), which has no sink, so a non-envelope OAuth
  failure never reaches it.

**Why it is not a fixture.** The sink is a caller-supplied callback, not a
wire value: the shared corpus asserts the error a caller receives, and
cannot assert "this callback was invoked with these bytes, on that leg".
The divergence is invisible to the corpus because the sink never changes the
error the caller gets — it is a diagnostic side channel only.

**What would close it.** Wire the sink onto the OAuth leg in TypeScript (and
onto a client-level option in Python), or drop it from the OAuth leg in Go,
and pin the agreed behaviour with an engine-specific test in each engine.

The Go side is pinned by `go/errors_test.go`
(`TestParseErrorLoggerReceivesDiagnostics` — now scoped to a short clean body
— with the bounded-payload cases beside it) and the TypeScript side by
`typescript/test/errors.test.ts` (`hands a SANITIZED, capped, PII-scrubbed
body to the opt-in sink`); the bounded rendering itself is the current
contract (`go/errors.go` `errorLogSnippet`, `typescript` `sanitizeLoggerBody`
and Python `_diagnostic_body`: strip control runes → `scrubPII` → cap at
`maxSnippetBytes` / 200-byte cap; a sanitized `contentType`; no current
divergence on *what bytes* the sink receives, and the historical CLOSED entry
has been removed). Python has no client-level sink to pin, so it has no
engine-specific test for this.

## Rate-limit attempt clock and free-text length units

- **Attempt clock (aligned):** all three measure the 3-failures/5 s gate
  on a **monotonic clock**; the rendered message says `last attempt … ago`,
  NOT `last refresh failure`. The window is measured from each engine's
  last-attempt stamp (Go `lastRefreshFailureMono` is failure-only; Python
  `_last_attempt_mono` and TypeScript `_lastAttemptMs` stamp at
  attempt-start, including forced, re-stamped at the failure instant for
  slow failing attempts; see per-engine details), never wall time, and
  wall/injected time is used only for token
  freshness/expiry; raw monotonic time is never replaced by `cfg.Now` /
  `Config.Now` / `now`. Gate `failures >= 3` (3) inside a 5 s window
  (`refreshRateLimit = 5 s`; Python `_REFRESH_FAILURE_THRESHOLD=3`,
  `_REFRESH_RATE_LIMIT_SECONDS=5.0`; TypeScript
  `REFRESH_FAILURE_THRESHOLD=3`, `REFRESH_RATE_LIMIT_MS=5000`). A refused
  (gated) attempt advances neither failure count nor window stamp; a forced
  (401-triggered) refresh bypasses the gate but still advances the window
  stamp, and a forced FAILURE still counts (forced failures count); a
  successful refresh resets the failure count to 0.
  - **Go** — `lastRefreshFailureMono` (`go/client.go`, raw `time.Now()`;
    NOT `cfg.Now`; NOT attempt-start): advanced ONLY by
    `recordRefreshFailure` on a failed refresh, not by a refused attempt;
    `refreshFailures` reset to 0 on success.
  - **Python** — `_last_attempt_mono` (`python/mpesa/auth.py`,
    `_monotonic`, `time.monotonic`; `_last_attempt` wall-clock mirror kept
    ONLY for expiry/introspection): stamped on EVERY non-refused attempt
    before the OAuth GET (including forced), re-stamped at the failure
    instant; a refused call does not advance it; not reset on success, but
    the gate requires `_failures >= 3`, `_failures` reset to 0 on success.
  - **TypeScript** — `_lastAttemptMs` (`typescript/src/auth.ts`,
    `_monotonicNow`, `performance.now()` fallback `Date.now()`; `_now`
    wall clock only for token freshness/expiry): `_lastAttemptMs`
    initialized `0` = no stamp (gate `_lastAttemptMs !== 0`); stamped on
    EVERY attempt (including forced), re-stamped at the failure instant;
    refused no advance; `_failures` reset to 0 on success but gate requires
    `_failures >= 3`.
- **Free-text cap units:** Go measures with `len(v)` (bytes), Python with
  `len(text)` (characters), TypeScript with `[...value].length` (code points).
  A 64-character multibyte `PayerName` is accepted by Python/TS and rejected
  by Go (stricter, not exploitable). Error-envelope caps likewise differ:
  512 bytes (Go) vs 512 characters (Python/TS). The **URL cap (8192)** is
  deliberately UTF-8 **bytes in all three** (`len(v)` /
  `len(value.encode("utf-8"))` / `Buffer.byteLength(value,"utf8")`) so the
  parser-work bound is identical; phone-error messages report length only
  with the engine's own unit wording (`bytes` Go, `characters` Py/TS).
  Precisely, for `normalizePhone`/`NormalizePhone`/`normalize_phone`: Go
  gates and reports `len(s)` in **bytes**; Python gates on UTF-8 **bytes**
  but its error reports `len(raw)` in **characters** (code points);
  TypeScript gates and reports the JS `.length` in **UTF-16 code units**
  (`typescript/src/helpers.ts` `normalizePhone` — it does **not** convert
  to bytes, despite its "characters" wording). A multibyte input can
  therefore pass one engine's fail-fast gate and trip another's; the
  reported numbers are diagnostic lengths only, never the value.
- **Masked consumer-key rendering shape:** Go renders empty → `""`, ≤8 runes →
  `"****"`, 9+ → `first4…last4` (U+2026); Python renders empty → `""`, 1–7
  characters → a same-length `"*"` run (documented as a deliberate
  Python-only shape), 8 → `"****"`, 9+ → `first4…last4` (U+2026; `len`
  counts characters); TypeScript `maskCredential` renders empty → `"****"`,
  ≤8 → `"****"`, 9+ → ASCII `first4...last4` (`value.length`, UTF-16 code
  units; `typescript/src/config.ts`). Log-only cosmetic difference — the raw
  key is never emitted by any engine's redaction helpers.

Neither divergence changes a wire value or a gateway-visible outcome.

## Token cache scope: TypeScript shares one process-wide TokenManager (XLAN-01)

**The divergence.** The bearer-token cache is scoped differently by design:

- **TypeScript** — `typescript/src/client.ts`: a module-level
  `sharedTokenManagers` map holds **one `TokenManager` per credential tuple**
  (SHA-256 of base URL + consumer key + consumer secret). Clients built with
  pure defaults (no injected `fetch`/`now`/`timeoutMs`) share it; a client
  with ANY injected dependency keeps a private manager so injections cannot
  leak across instances or outlive a test. The map is bounded (oldest entry
  evicted past 8).
- **Go** — the cache lives on the `Client` instance (`tokenBytes`,
  `tokenExpiry`, generation counter in `go/client.go`): **per client**.
- **Python** — `python/mpesa/client.py` constructs a `TokenManager` in
  `MpesaClient.__init__`: **per client**.

**Consequence.** Daraja **invalidates ALL outstanding tokens whenever any
app mints a new one**, so separate per-instance caches cycle-invalidate each
other into 401.003.01 storms. Sharing one cache per credential set collapses
that to one process-wide single-flight mint — TypeScript deliberately
accepts process-wide cache lifetime (and the need to scope a test's injected
dependencies) to avoid that storm. Go/Python instead accept that several
clients in one process each mint their own token; callers sharing a credential
tuple across many clients there should share the client instance.

**Status: DOCUMENTED DESIGN DIFFERENCE — not a fixture, not a defect.** A
shared corpus body cannot express object lifetime. Each engine's choice is
pinned by its own tests outside the corpus: TypeScript's
`typescript/test/client.test.ts` ("Shared token cache across default
clients": two `fromEnv()` clients with the same credentials make ONE OAuth
fetch; plus the `sharedTokenCacheKey` digest tests), Go's
`go/client_test.go` token/single-flight tests and Python's
`python/tests/test_auth.py` token-generation tests. Keep those pins in step
with this entry — do not "fix" either scope.

## Security event sink coverage

The opt-in `SecurityEvent` schema has the same 11 non-secret fields in all
three engines, but the set of *emitted* event names differs because each
engine can only observe its own decision points. This is deliberate: no engine
fakes an event to look like parity.

| Event | Go | Python | TypeScript |
|---|---|---|---|
| `callback_parse_rejected` | yes | yes | yes |
| `callback_token_mismatch` | yes | yes | no — the token comparator lives in `callback-token.ts`, which has no sink wiring |
| `refresh_forced` | yes | yes | yes |
| `refresh_rate_limited` | yes | yes | yes |
| `unauthorized_retry` | yes | yes | yes |
| `daily_limit_rejected` | yes | yes | yes |
| `transaction_limit_rejected` | yes | yes | yes |
| `oversize_rejected` | yes | yes | yes |
| `url_rejected` | yes | yes | yes |
| `tls_pin_failed` | yes | no — no TLS pinning in Python | no — pinning is Go-only |

Sequence scope also differs: Go's counter is per client, Python's and
TypeScript's are process-wide. Consumers must not use `sequence` as a global
ordering key across clients in the latter two engines. Sink registration is
process-wide in Python/TypeScript, so the last explicit registration wins;
constructing a client without a sink never clears another client's sink.

### `amountBucket` format: three renderings of one coarse band

The sink field carries only a power-of-ten magnitude band, never an exact
amount — but its rendering differs per engine, so a sink consumer must parse
it per engine:

| Engine | Rendering of the 10⁵ band (e.g. 250000) | Zero / absent / non-positive |
|---|---|---|
| Go | `"1e5"` (`1e<exponent>` string, `go/config.go` `amountBucket`) | `"0"` (the string, never null/empty) |
| Python | `"10^5"` (`10^<exponent>` string, `amount_bucket` in `python/mpesa/config.py`) | `None` |
| TypeScript | `5` (bare number exponent, `securityAmountBucket` in `typescript/src/types.ts`) | `null` |

**Do not unify.** The bucket is a coarse, presentational magnitude signal
for a per-engine log pipeline, not a wire value: every engine guarantees
only that the exact amount cannot be reconstructed from it. Unifying the
rendering would break existing sink schemas and dashboards in the other
engines for no security or correctness gain, so the three formats are
recorded here as a deliberate, documented divergence instead.

### Certificate PEM handling: Go first-block-only vs Python/TypeScript scan-past

`SecurityCredential` / `security_credential` / `securityCredential` accept
PEM or DER in all three engines, but they find the certificate block
differently when the input carries more than one PEM block:

- **Go** — `pem.Decode` returns the **first** block only
  (`go/helpers.go`): if that first block is not a CERTIFICATE block (for
  example a PRIVATE KEY block placed first), the bytes are handed to
  `x509.ParseCertificate` and parsing fails.
- **Python** — `load_pem_x509_certificate` **scans past** non-CERTIFICATE
  blocks, so a private-key-block-first input is accepted (documented in
  `python/mpesa/helpers.py` as an intentional divergence). Verified
  against `cryptography`'s loader behaviour.
- **TypeScript** — Node's `X509Certificate` (OpenSSL PEM reader) likewise
  **scans past** non-CERTIFICATE blocks, so key-first input is accepted.

Consequence: only the certificate reaches key handling in any engine, and
the divergence accepts-or-rejects a *prefixed* PEM bundle — it never
changes which key encrypts the credential. Feed each engine a bare
certificate (PEM or DER) to avoid the difference entirely.

## PII redaction and URL policy differences (Phase 5.2 / 6.4)

All three engines now block the same five address ranges **before** DNS/network
use (`64:ff9b::/96`, `64:ff9b:1::/48`, `fec0::/10`, `100.64.0.0/10`,
`240.0.0.0/4`), require HTTPS for callback URLs in `PRODUCTION`, enforce a
whitespace gate on URLs, cap callback scalars at 4096, and scrub MSISDN /
receipt-shaped values from safe renders and error messages. Differences that
remain are presentational, not policy gaps:

- **Cap units / wording.** Go reports lengths in **bytes**; Python reports
  **characters** (its URL cap still measures UTF-8 bytes, so ASCII inputs
  agree). TypeScript's URL error reports **bytes**, while its simplified
  `parseAsyncResult` envelope caps scalars in UTF-16 code units.
- **MSISDN shapes — parity.** All three engines are separator-tolerant and
  mask the same Kenyan shapes (`2547…`, `2541…`, `07…`, `01…`, plus the
  `+254…` spelling). Under the C11 grammar, **zero or more** separators
  (`sep*`) may sit between any two digits — **including inside the prefix
  digits themselves** (`254`, `+254`, `07`/`01`) — in all three engines
  (Go `piiSeparatorClass` in `go/pii.go`, Python `_SEPARATORS` in
  `python/mpesa/_redaction.py`, TypeScript `PII_SEPARATOR_CLASS` in
  `typescript/src/errors.ts`). The separator class is Unicode whitespace,
  hyphen variants (ASCII `-`, U+2010/U+2011, plus U+2013 en-dash and
  U+2014 em-dash added by C11), soft hyphen (U+00AD), zero-width
  characters (including U+2060 word joiner and U+FEFF, also added by C11)
  and the replacement character (U+FFFD). A separator is never part of
  the match: the compacted token must still be exactly TEN ASCII digits,
  so a split MSISDN (`2547 05912645`, or with separators inside the `254`
  prefix) is masked everywhere while short numbers, 14-digit timestamps,
  shortcodes and values such as `401.003.01` stay untouched in all three
  engines. Full-width (non-ASCII) digits remain unredacted by design, as
  before — masking them would change caller-visible render output for a
  shape Safaricom itself does not send.
- **Receipt floor — a NEW divergence, introduced by 0.12.0.** Go and
  TypeScript mask a separator-joined candidate only when it compacts to a
  real M-Pesa receipt token: **7–20** characters carrying at least two ASCII
  letters AND one digit, and **letter-dominant** (more letters than digits).
  Python masks at **6–20** characters with at least two letters and one digit
  and **no dominance test**. A six-character candidate such as `NLJ7RT` is
  therefore masked in Python and left verbatim in Go and TypeScript. Python's
  wider net is a missing guard rather than a deliberate policy: the dominance
  test is what keeps an amount with a currency word glued on by a separator
  (`250000 KES`) out of the redactor, and that text can reach only a
  Go/TypeScript `MpesaError`, whose hand-raised limit diagnostics pass through
  the PII scrub. The divergence changes no wire value — it decides whether one
  identifier is redacted in a safe render.
- **Hyphenated short identifiers.** Python keeps one carve-out the other two
  never had: a candidate containing a hyphen whose compacted form is shorter
  than 8 characters (`INV-001`) is returned verbatim. Go and TypeScript have
  no carve-out; `INV-001` survives there anyway because its six compacted
  characters sit below their seven-character floor.
- **Safe-render field visibility.** TypeScript redacts `PartyA`/`PartyB` by
  field name unconditionally; Go and Python keep shortcode-bearing join keys
  visible in some request renders while scrubbing the values. Correlation keys
  (`TransactionID`, `CheckoutRequestID`, `MerchantRequestID`,
  `OriginatorConversationID`, `ConversationID`, `RequestID`) are intentionally
  preserved in request renders across engines — they are operational join keys,
  not PII; whitelist callback renders omit them.
- **Reason labels.** Go emits distinct labels (`nat64-well-known`,
  `nat64-local-use`, `cgnat`, `site-local`, `reserved`); Python/TS use a coarser
  label or boolean. The blocked sets are identical.
- **Partial divergence remains on DNS-name strictness.** Go and Python reject
  Cf-decorated URLs and malformed DNS names and fail closed; TypeScript no
  longer lacks those guards — it rejects Cf-decorated URLs explicitly and
  fails closed on a malformed DNS name too, so names such as -bad.example,
  bad..example.com and exa_mple.example.com no longer pass there. The
  remaining divergence is raw non-ASCII IDN: Go's strict-ASCII LDH check
  rejects it as fail-closed, while Python (IDNA) and TypeScript (WHATWG
  punycoding) accept it. A signed numeric host remains rejected in all three.
  DNS rebinding at connect time remains an application/egress-proxy control
  in all three engines.
- **SSRF residual spellings (waived, ledger-only).** The blocked set above
  is the shared CIDR/name policy, but three exotic spellings are **not**
  blocked in any engine and are accepted as documented residuals rather
  than fixed: (a) **6to4** `2002::/16` literals embedding a private IPv4
  (`2002:0a00:0001::` for `10.0.0.1`) — the `/16` is in no engine's blocked
  list; (b) **IPv4-compatible** `::/96` literals (`::127.0.0.1`,
  `::7f00:1`) — only the exact `::` (unspecified) and `::1` (loopback)
  forms are blocked; (c) **Python only:** a `%`-suffixed public host is a
  legacy spelling kept accepted as a name (`8.8.8.8%09`) after the part
  before `%` is judged on its own, so a blocked literal hiding behind the
  same suffix is still rejected (`python/mpesa/requests_sync.py` `_url`).
  These forms need a gateway/egress stack that routes them to the embedded
  address to matter, and Daraja callback registration is itself the
  control; they are recorded here so "identical blocked set" is never read
  as covering them.
- **`*.localhost` hosts (C12, aligned).** All three engines now reject
  `*.localhost` names (any subdomain of `localhost`, after trailing-dot
  stripping) alongside bare `localhost`, rather than only the exact name.
  The same C12 pass closes TS `%2e`-suffixed hosts and makes Go/Python
  block the `::ffff:0:a.b.c.d` embedded-v4 form like TypeScript. This is
  an alignment, not a residual divergence.

## ResultCode " 0 " (padded-quoted) classification — no fixture

**The divergence.** A STK callback (or async result) whose `ResultCode`
carries the padded, double-quoted shape `'" 0 "'` (whitespace INSIDE the
quotes; the outer-space spelling `' " 0 " '` divides identically):

- **Go** — `parseResultCode` in `go/classification.go` trims in the order
  **spaces → quotes → spaces** (`strings.TrimSpace(strings.Trim(
  strings.TrimSpace(code), "\""))`), so `'" 0 "'` normalizes to `0` and
  classifies **SUCCESS**. The order is deliberate and documented in the
  comment above `parseResultCode`, which records the old trim-quotes-first
  order misclassifying this exact shape as indeterminate.
- **Python** — `coerce_int` in `python/mpesa/coercion.py` strips
  whitespace, then strips ONE quote pair and inner-strips what remains
  (`text[1:-1].strip()`), so `'" 0 "'` also reaches `0` and classifies
  **SUCCESS** — a single quote-pair strip plus an inner strip.
  (`_coerce_code` in `python/mpesa/classification.py` calls `coerce_int`
  first; the padded shape is resolved there.)
- **TypeScript** — `classifyResultCode` in
  `typescript/src/classification.ts` trims the outer whitespace and strips
  the surrounding quote run in a single pass, then deliberately does NOT
  re-trim: the `hadQuotes && raw !== raw.trim()` check returns
  **INDETERMINATE** for a quote-wrapped code whose inner padding survived
  the strip (the residual whitespace would fail the ASCII gate anyway). The
  behaviour is deliberate and documented in the function's jsdoc.

So one engine fails in the SAFE direction — an unknown code is never
auto-failed (ADR-010) — and settlement in every engine still requires the
authoritative query round-trip for that leg: `stkQuery` bound to your stored
`CheckoutRequestID` for the STK callback (`go/doc.go`: "Callbacks carry no
HMAC signature: settle only via STKQuery bound to YOUR CheckoutRequestID
record"), a `transactionStatus` query Result for an async result
(`go/results.go`: "never settle on a bare ResultCode \"0\" … confirm the
authoritative transaction status with a query before any irreversible
action") — each additionally gated by the stored-amount check — so the
difference changes no settlement outcome: only the advisory classification of
ONE malformed shape differs, Go and Python settling `'" 0 "'` as success while
TypeScript keeps it indeterminate.

**Why it is not a fixture.** This is not a wire-contract divergence to
normalize: the shape is malformed input (a result code is a wire integer or
a clean quoted integer, not a space-padded quoted integer) that a hostile or
buggy gateway could emit, and the engines answer it with a DELIBERATE
strictness difference — TypeScript refusing to guess at hidden padding,
Go/Python trimming it away. A corpus fixture asserts one expected class per
body; a body whose whole meaning is "the engines intentionally disagree
about how much to clean up" has no engine-independent expectation to assert,
and a fixture that weakened its expectation until it asserted nothing would
be worse than no fixture at all. All three engines now pin their documented
answer: Go by `go/security_hardening_test.go`
(`TestClassifyTrimOrderSpacesQuotesSpaces`), Python by
`python/tests/test_review_hardening_round3.py`
(`test_padded_quoted_zero_classification_pins`, asserting
`classify_result_code('" 0 "') is ResultClass.SUCCESS`), and TypeScript by
`typescript/test/classification.test.ts` (the "padded quote-wrapped codes
stay INDETERMINATE" tests).

**Status: no fix planned.** A forged callback cannot exploit the difference:
no engine settles a payout from a callback classification — settlement goes
through the authoritative query round-trip in all three (STK callback:
`stkQuery` bound to your stored `CheckoutRequestID`; async result: a
`transactionStatus` query Result) — and the divergent answer is the
conservative one. Recorded here so the difference is not rediscovered as a
bug in a future audit. The earlier follow-up (add a Python
classification-level pin) is now closed: the pin is in the tree.
