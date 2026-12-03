# Known divergences

Engine behaviour the shared corpus in [`fixtures/`](fixtures/) CANNOT
express. A shared fixture carries ONE expectation for one body, so a body
the three engines treat DIFFERENTLY has no engine-independent expectation to
assert — and a fixture that weakened its expectation until it asserted
nothing would be worse than no fixture at all.

Each item below is therefore tracked here instead, and pinned by
engine-specific tests OUTSIDE the shared corpus.

## Inbound amount shape — CLOSED

**The divergence, for the record.** Go's `STKCallbackResult.Amount()` used to
accept only digit-only strings (`"100"`), while Python's `coerce_amount()` and
TypeScript's `coerceAmount()` accepted 1–2 decimal digits (`"10.50"`, `0.01`)
and applied a 2**53 numeric cap instead of the shared 10**12 cap. A callback
carrying `"100.00"` therefore failed settlement in Go but passed in the other
two engines. Python and TypeScript also trimmed surrounding whitespace from
money strings while Go refused it.

**Status: CLOSED.** All three engines now accept strictly positive whole KES as
numeric inputs up to and including 10**12 — integers, integral floats and bare
exponent tokens (`1e3`) — while digit strings remain capped at 12 integer
digits, so a 13-digit numeric string is rejected everywhere. All three accept
the `.0`/`.00` spellings and reject every non-zero fraction and surrounding
whitespace. Exponent strings remain refused. Pinned by `go/money_hardening_test.go`,
`python/tests/test_coercion.py`, `typescript/test/money-hardening.test.ts` and
the shared fixture `stk-callback-amount-decimal-string.json`, which now asserts
the typed accessor (`Amount()` / `amount()` / `amount()`), not just the wire
shape.

**Why it is still here.** The body now has one outcome in all three engines,
so it could be an ordinary corpus case; the fixture pins the wire shape and
the typed accessor while this entry keeps the history and the engine-specific
fraction/cap pins.

## Validation strictness: shortcode/identifier shape enforcement is not uniform

**The divergence.** The same wire field is shape-checked in a different
subset of engines:

| Field | Shape enforced by | Rule |
|---|---|---|
| STK Push `BusinessShortCode` | Go, Python, TypeScript (0.5.1 patch: TS `stkPush` gained the check) | 5–10 ASCII digits |
| STK Push `PartyB` | Go, TypeScript — **not Python** (`STKPushRequest.validate()` never calls `_shortcode` for `party_b`) | 5–10 ASCII digits |
| STK Query `BusinessShortCode` | Go, Python, TypeScript | 5–10 digits; Go's model layer treats an EMPTY value as optional, Python's and TS's `validate()` require it (both clients inject the config shortcode first, so the difference is invisible on the client path and visible only to a direct `validate()` call) |
| B2C `PartyA` | Python and Go | 5–10 ASCII digits (TS: non-empty only; Go enforced in the Unreleased review-fix line) |
| C2B Register/Simulate `ShortCode` | Python only | 5–10 ASCII digits (Go/TS: injected, unchecked) |
| TxStatus/Reversal identifier length caps | Python only | ≤ 64 printable chars, identifier types ≤ 12 (Go caps B2B/Tax `Sender`/`ReceiverIdentifierType` at ≤ 12 printable chars only; TxStatus/AccountBalance/Reversal have no length gate) |
| Identifier-type VALUE allowlist | **Go only** | Go refuses a supplied non-empty identifier-type value outside the documented set — `{"4"}` for TxStatus `IdentifierType`, AccountBalance `IdentifierType`, B2B `Sender`/`ReceiverIdentifierType` and Tax `Sender`/`ReceiverIdentifierType`, `{"11"}` for Reversal `ReceiverIdentifierType` — locally, before any network I/O, with `mpesa: <Field> "<value>" not in {<set>}`. Python and TypeScript still forward the value to the gateway, which answers `500.001.1001` / `500.002.1001`. An EMPTY value must stay accepted in every engine: it means "use the client-side default", which each client injects before validating |
| QR `Size` digit-length cap | Python, Go, TypeScript | Python/Go ≤ 12 ASCII digits; TS digits-only gate, no length cap |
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
naming the field and the valid set. Python and TypeScript do not yet carry the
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
request or token mint. The wire timeout sent to Daraja is unaffected; this is a
configuration-validation difference, not a parity claim that all three clamp.
Application code that wants identical startup behaviour should validate its
timeout explicitly before building the client.

## Typed error surface: transport/timeout/throttle paths are not typed

**The divergence.** The documented contract — *one typed error carrying
`status_code`/`error_code`/`error_message`/`request_id`* — holds for every
non-2xx gateway response in all three engines. It does NOT hold for:

- **Transport failures / timeouts** — Go wraps (`fmt.Errorf(... %w)`,
  `go/client.go` `post`), Python lets `requests.exceptions.RequestException`
  propagate untouched, TypeScript throws a typed `NotDispatchedError` carrying
  the underlying failure in `{ cause }` (`typescript/src/auth.ts`). None is an
  `MpesaError`/`*MpesaError`/`MpesaError` subclass, so `errors.As` /
  `except MpesaError` / `instanceof MpesaError` cannot classify a
  `context.DeadlineExceeded` or a `Timeout` as an SDK error.
- **OAuth decode failure** — Go: bare `fmt.Errorf`; Python: `ValueError`;
  TypeScript: typed `MpesaDecodeError` (TS is the only typed one).
- **Refresh-rate-limited** — Go: `ErrRefreshRateLimited`, joined into the
  error with `%w` so `errors.Is` classifies it, with the historical
  `mpesa: refresh rate limited after N consecutive failures …` message
  kept byte-for-byte (only a `: mpesa: refresh rate limited` suffix is
  added); Python: typed `RefreshRateLimitedError` but without the four
  envelope fields; TypeScript: `MpesaError(429)` with the envelope fields
  null.
- **Oversize response** — Go: `*OversizeError` (typed but not `MpesaError`,
  and carries only `Path`); Python/TS: `MpesaError(413)` with the full shape.

**Why it is not a fixture.** These are *exception types on client-internal
paths*, not gateway wire values; the corpus asserts the error a caller
receives for a response body.

**What would close it.** Give every failure mode one carrier per engine —
either a typed SDK error with the four fields (null where meaningless) or a
documented exception-type contract in `docs/apis/` stating exactly which
type each path raises so callers can write one catch clause per engine.

## STK callback without `ResultDesc`

**The divergence.** A callback body that omits `ResultDesc`:

- **Go** — `go/callbacks.go`: `STKCallbackResult.ResultDesc` is a plain
  string field, so an absent key leaves it empty and `ParseSTKCallback`
  returns the callback.
- **Python** — `python/mpesa/callbacks.py`: `StkCallbackResult.from_json`
  lists `ResultDesc` among the required wire scalars and raises
  `ValueError("mpesa: unexpected STK callback shape: missing ResultDesc")`.
- **TypeScript** — `typescript/src/callbacks.ts`: `REQUIRED_SCALAR_KEYS`
  includes `ResultDesc`, so `StkCallback.parse` throws
  `MpesaDecodeError` naming the missing key.

**Why it is not a fixture.** The body has three outcomes — parses, raises,
raises — and the corpus asserts a single expected class, result code and
metadata map. Asserting "two engines raise" is an engine-specific claim,
not a wire contract.

**What would close it.** Align the three engines on one shape rule — either
Go requires `ResultDesc` too, or Python and TypeScript tolerate its
absence — and express the agreed behaviour as an ordinary fixture. Until
then the only executable pin is an engine-specific test outside the shared
corpus (`go/callbacks_test.go`, `python/tests/test_callbacks.py`,
`typescript/test/callbacks.test.ts`), and that pin must be kept in step
with this list.

## Error envelope with a non-scalar member

**The divergence.** An error body whose `errorCode` (or `requestId`, or
`errorMessage`) is a JSON ARRAY or OBJECT:

- **Go** — `go/errors.go`: `parseError` decodes the body into the
  `errorEnvelope` struct, and `FlexString.UnmarshalJSON` rejects an array
  or an object as a HARD error. The `json.Unmarshal` therefore fails for
  the WHOLE body, so every member is lost — the `requestId` and the
  `errorMessage` are dropped along with the offending `errorCode` — and
  the caller sees the generic "unexpected error response from gateway".
- **Python** — `python/mpesa/exceptions.py`: `from_response` coerces each
  member to its wire string form (strings pass through, numbers and
  booleans are rendered as their JSON text), so a non-scalar member counts
  as absent and the OTHER members survive.
- **TypeScript** — `typescript/src/errors.ts`: `coerceEnvelopeField` turns
  anything that is not a string or a number into `""`, so a non-scalar
  member counts as absent and the OTHER members survive.

On the ARRAY/OBJECT member this entry is about, Python and TypeScript
agree. A BOOLEAN member is no longer a divergence between them — see
"Error envelope with a boolean member — CLOSED" below.

**Why it is not a fixture.** The body has two different outcomes — Go loses
the whole envelope, Python and TypeScript keep the survivors — and the
corpus asserts ONE expected error code and error message for a body.
Asserting "Go loses the requestId too" is an engine-specific claim, not a
wire contract.

**What would close it.** Align the three engines on one envelope rule —
either Go decodes the members independently (decoding each envelope
member on its own, so one mistyped member cannot erase the others) or
Python and TypeScript abort the whole envelope as Go does — and express
the agreed behaviour as an ordinary fixture.

The Go side is pinned by `go/errors_test.go`
(`TestParseErrorArrayFieldFallsBackToGeneric`), which asserts that an
array `errorCode` costs the caller the whole envelope. The Python side is
pinned by `python/tests/test_exceptions.py`
(`test_non_scalar_envelope_member_counts_as_absent_while_others_survive`),
which asserts that an array or object member counts as absent while the
other members survive. The TypeScript side of the same body IS pinned too —
`typescript/test/errors.test.ts`
(`still counts an ARRAY or OBJECT member as absent while the others survive`)
asserts exactly that. (An earlier revision of this entry claimed that file
did not cover the body; it does.)

## Error envelope with a boolean member — CLOSED

**Status: CLOSED.** All three engines now render a boolean envelope member
as its JSON text, so this body has ONE outcome across the SDKs. The entry
stays here because the executable pin is still an engine-specific test
rather than a corpus fixture (see the last paragraph).

An error body whose `errorCode` (or `requestId`, or `errorMessage`) is a
JSON BOOLEAN:

- **Go** — `go/coercion.go`: `FlexString.UnmarshalJSON` falls through the
  string and number branches to the raw text, so `true` is rendered as the
  wire text `"true"` and the envelope survives.
- **Python** — `python/mpesa/exceptions.py`: `_envelope_value` renders a
  boolean as its JSON text (`"true"` / `"false"`), which is the same
  rendering Go produces.
- **TypeScript** — `typescript/src/errors.ts`: `coerceEnvelopeField` renders
  a boolean as its JSON text (`"true"` / `"false"`), the same rendering Go
  and Python produce.

**History.** The divergence was INTRODUCED by the D1 fix. Before it,
Python dropped a boolean member too, so Python and TypeScript agreed;
Python then moved to Go's rendering and the two engines disagreed. The
TypeScript D7 fix closed it by giving `coerceEnvelopeField` the boolean
branch — a boolean is a value the gateway SENT, not an absent member, and
dropping it could lose the `requestId` the 401 retry probe keys on.

**The pins.** Go's side is pinned by `go/coercion_test.go`
(`TestFlexStringBranches` covers `true`; `false` is covered by the `kept`
list in `TestFlexStringRejectsArraysAndObjects`), Python's by
`python/tests/test_exceptions.py`
(`test_boolean_envelope_member_becomes_its_json_text`), and TypeScript's by
`typescript/test/errors.test.ts`
(`renders a BOOLEAN envelope member as its JSON text (go/py parity)`).

**Why it is still not a fixture.** Now that the three engines agree, the
body COULD be expressed as an ordinary corpus fixture — that fixture is
not added in this phase (the shared corpus is frozen here), so the
executable pin remains the engine-specific test above.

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
  (`python/mpesa/exceptions.py:171`), and `python/mpesa/client.py` never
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
contract recorded in "Error-log sink: Go forwards the FULL raw non-envelope
body — CLOSED" below. Python has no client-level sink to pin, so it has no
engine-specific test for this.

## Daily reservation on the 401-refresh transport failure

**Status: CLOSED — all three engines now refund.** The divergence it recorded
is gone: Go (`notDispatchedError` wrapping on the OAuth leg) and Python
(`RequestException` from `refresh_after_invalid_token`) refunded on a
401-refresh-leg transport failure, and TypeScript now matches — the `_post`
catch on the 401 retry fires `onTransportError` when the forced refresh fails
at transport (`typescript/src/client.ts`; pinned by
`typescript/test/limits.test.ts:860`, "REFUNDS the accrual when the
401-refresh leg transport-fails"). Both rule choices fail toward a
*conservative* local quota (one keeps more spend room, the other less); no
money-path corruption either way.

**The divergence, for the record.** All three engines refund the daily
reservation when the **cold-start** OAuth leg fails with a transport error
(no business request was sent). On the 401-retry path, the first business
attempt already received a gateway answer (the 401), so the engines differed
when the **forced refresh** then failed at the transport layer: TypeScript
kept the reservation — the documented rule was "refund only when no gateway
answer was received in this call" — while Go and Python refunded, classifying
the failure by its type, not by whether the call already saw a gateway answer.

**Why it is not a fixture.** A shared wire fixture cannot express a transport
failure inside the OAuth leg of a retry.

**What would close it.** Align the rule (Go/Python error-type classification) —
done via the M1 review finding (`typescript/src/client.ts` `_post`).

## Rate-limit attempt clock and free-text length units

- **Attempt clock (aligned):** all three now measure the 3-failures/5 s gate
  from the **last refresh failure instant on a monotonic clock** — Go
  `lastRefreshFailureMono` (`go/client.go`), Python `_last_attempt_mono`
  (`python/mpesa/auth.py`), TypeScript `_lastAttemptMs`
  (`typescript/src/auth.ts`). A backward wall-clock step can no longer spuriously
  trip or re-arm the gate; wall time remains only for token expiry. A refused
  (gated) attempt advances neither failure count nor the window stamp; a forced
  (401-triggered) refresh bypasses the gate but still advances both.
- **Free-text cap units:** Go measures with `len(v)` (bytes), Python with
  `len(text)` (characters), TypeScript with `[...value].length` (code points).
  A 64-character multibyte `PayerName` is accepted by Python/TS and rejected
  by Go (stricter, not exploitable). Error-envelope caps likewise differ:
  512 bytes (Go) vs 512 characters (Python/TS). The **URL cap (8192)** is
  deliberately UTF-8 **bytes in all three** (`len(v)` /
  `len(value.encode("utf-8"))` / `Buffer.byteLength(value,"utf8")`) so the
  parser-work bound is identical; phone-error messages report length only
  with the engine's own unit wording (`bytes` Go, `characters` Py/TS).
- **Masked consumer-key rendering shape:** Go renders empty → `""`, ≤8 runes →
  `"****"`, 9+ → `first4…last4` (U+2026); Python keeps a same-length `"*"` run
  for 1–7 characters (documented as a deliberate Python-only shape); TypeScript
  uses ASCII `first4...last4`. Log-only cosmetic difference — the raw key is
  never emitted by any engine's redaction helpers.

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

## OAuth `expires_in` malformed-string handling — CLOSED (XLAN-03)

**Status: CLOSED.** All three engines now parse the wire TTL with a **strict
full-string integer rule**; a malformed TTL can no longer be partially parsed
into a working token with a false expiry (previously TypeScript used
`parseInt`, where `"3599garbage"` silently became `3599`):

- **Go** — `go/coercion.go` `FlexInt64.UnmarshalJSON`: `strconv.ParseInt` on
  the whole trimmed string (integral floats like `3599.0` also accepted);
  `null`/`""` → `0`; other malformed strings are a hard error, so the OAuth
  decode fails closed rather than trusting a bogus TTL.
- **Python** — `python/mpesa/coercion.py` `coerce_int`:
  `_INT_RE.fullmatch` (`[+-]?[0-9]{1,19}`); malformed → `None` →
  `auth.py` `_cadence(None)` falls back to 3000 s.
- **TypeScript** — `typescript/src/auth.ts` `normalizeExpiresIn`: full-string
  `/^[+-]?[0-9]+$/` gate plus a safe-integer check; malformed → `0` →
  `refreshCadence(0)` falls back to the legacy 50-minute cadence.

An unusable TTL therefore resolves to the documented fallback cadence (Go/TS
50 min, Python 3000 s), with Go additionally failing closed on strings its
integer parser rejects outright. The `0`/`None` sentinel covers a MISSING
field too. This is a client-internal parse rule, so it has no corpus fixture;
the pins are each engine's own coercion/auth tests.

## Error-log sink: Go forwards the FULL raw non-envelope body — CLOSED

**Status: CLOSED — the 0.12.0 release reversed it.** The divergence recorded
below was intentional when written; it is no longer what the code does, and the
"do NOT fix it" directive that accompanied it is withdrawn.

**The divergence, for the record.** For a non-2xx response whose body is NOT
a Daraja error envelope (a WAF page, HTML, a truncated body, a bare scalar),
Go's `go/errors.go` `parseError` used to call
`logger.LogError(status, contentType, body)` with the **entire raw body**,
untruncated. The caller still received the generic message plus sanitized,
byte-capped envelope fields (`maxWireFieldBytes = 512` via
`sanitizeWireString`); the raw bytes went ONLY to the opt-in `ErrorLogger`.

**Current contract.** 0.12.0 replaced the raw handoff with a bounded
diagnostic rendering. `parseError` now passes `errorLogSnippet(body)` — and a
sanitized `contentType` — to the logger, and `errorLogSnippet` runs
**strip control runes (Cc/Cf/Zl/Zp) → `scrubPII` → cap at
`maxSnippetBytes` (200)** in that order, so a WAF page can neither forge log
lines nor write an echoed MSISDN or receipt token into the sink, and neither a
hostile nor a merely huge body can flood it. `maxSnippetBytes` is live — it IS
the cap — and the caller-visible error is unchanged: still the generic message
plus the sanitized, byte-capped envelope fields.

The byte-for-byte pin no longer holds in general. `go/errors_test.go`
`TestParseErrorLoggerReceivesDiagnostics` now covers only the one case where
the sink payload and the source body still coincide: a **short, clean** body
(no control runes, no PII, under the cap), and the comment above that test
says so. The bounded behaviour is pinned by the siblings beside it —
`TestParseErrorLoggerBodySanitized`, `TestParseErrorLoggerBodyByteCapped`,
`TestParseErrorLoggerBodyPIIScrubbed`,
`TestParseErrorLoggerBodyPIIScrubbedControlSplit`,
`TestParseErrorLoggerContentTypeSanitized` and
`TestParseErrorNilLoggerSilentOnHostileBody` — so reviving the raw handoff,
dropping the scrub, or removing the cap breaks tests, not just this entry.

This entry complements "Error-log sink: the OAuth leg reaches it in
Go only" above — there the divergence is *which leg* reaches the sink; here it
was *what bytes* the sink receives on the Go leg, and every engine that
forwards a body now forwards the same bounded rendering: Go's
`errorLogSnippet` and TypeScript's `sanitizeLoggerBody` run the identical
strip → scrub → 200-byte cap sequence, and Python's parameter-level
`_diagnostic_body` does the same before its own cap.

## Short-TTL OAuth cadence — CLOSED (half-TTL, 1s floor)

**Status: CLOSED.** All three engines now lower the refresh window when the
advertised TTL is too short to support the 60-second safety margin:

- **Go** — `go/client.go` `refreshCadence`; **Python** —
  `python/mpesa/auth.py` `_cadence`; **TypeScript** —
  `typescript/src/auth.ts` `refreshCadence`.
- **Normal TTL (> 60 s):** TTL − 60 s safety, clamped to `[60 s, 50 min]`
  (Python's equivalent ceiling is 3000 s).
- **Short TTL (≤ 60 s):** the 60 s floor is **dropped in favour of half the
  real TTL with a 1 s floor**. Clamping a short TTL to 60 s would **serve the
  bearer past its real expiry** — the old 60 s floor did exactly that.
- **Unknown / zero TTL:** legacy fallback cadence (Go/TS 50 min, Python 3000 s).

This supersedes the "60 s refresh-cadence floor" baseline recorded in the
historical review reports and in `CHANGES.md:246`. Each engine's own auth
tests pin its formula; there is no shared fixture because the value depends
on the negotiated OAuth TTL, not on a gateway response body.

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
  `+254…` spelling). A separator may sit between any two digits (whitespace,
  hyphen/en-dash, soft hyphen, zero-width characters, the replacement
  character), but it is never part of the match: the compacted token must
  still be exactly TEN ASCII digits, so a split MSISDN (`2547 05912645`) is
  masked everywhere while short numbers and 14-digit timestamps are untouched
  in all three engines. Full-width (non-ASCII) digits remain unredacted by
  design, as before — masking them would change caller-visible render output
  for a shape Safaricom itself does not send.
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
- **Pre-existing, unchanged.** Python still accepts a signed numeric host
  (e.g. `-1`) as a DNS name where Go/TS fail closed. DNS rebinding at connect
  time is an application/egress-proxy control in all three engines.

## ResultCode " 0 " (padded-quoted) classification — no fixture

**The divergence.** A STK callback (or async result) whose `ResultCode`
carries the padded, double-quoted shape `'" 0 "'` (whitespace INSIDE the
quotes; the outer-space spelling `' " 0 " '` divides identically):

- **Go** — `go/classification.go:42` trims in the order **spaces → quotes →
  spaces** (`strings.TrimSpace(strings.Trim(strings.TrimSpace(code),
  "\""))`), so `'" 0 "'` normalizes to `0` and classifies **SUCCESS**. The
  order is deliberate and documented in the comment above it
  (`go/classification.go:36-41`), which records the old trim-quotes-first
  order misclassifying this exact shape as indeterminate.
- **Python** — `python/mpesa/coercion.py:203-206` (`coerce_int`) strips
  whitespace (`:203`), then strips ONE quote pair and inner-strips what
  remains (`text[1:-1].strip()`, `:205`), so `'" 0 "'` also reaches `0` and
  classifies **SUCCESS** — a single quote-pair strip plus an inner strip.
- **TypeScript** — `typescript/src/classification.ts:110-118` trims the outer
  whitespace (`:108`) and strips the surrounding quote run in a single pass,
  then deliberately
  does NOT re-trim: the `hadQuotes && raw !== raw.trim()` check at `:125-127`
  returns **INDETERMINATE** for a quote-wrapped code whose inner padding
  survived the strip (the residual whitespace would fail the ASCII gate at
  `:130` anyway). The behaviour is deliberate and documented in the jsdoc at
  `typescript/src/classification.ts:81-84`.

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
be worse than no fixture at all. Go's and TypeScript's answers are pinned by
their own engine-specific tests (`go/security_hardening_test.go` and
`typescript/test/classification.test.ts`); Python's rests on the trim order
in `coercion.py` and has no classification-level pin yet.

**Status: no fix planned.** A forged callback cannot exploit the difference:
no engine settles a payout from a callback classification — settlement goes
through the authoritative query round-trip in all three (STK callback:
`stkQuery` bound to your stored `CheckoutRequestID`; async result: a
`transactionStatus` query Result) — and the divergent answer is the
conservative one. Recorded here so the difference is not rediscovered as a
bug in a future audit. Follow-up: add a Python classification-level pin
(`classify_result_code('" 0 "') is ResultClass.SUCCESS`) so all three engines
assert the documented answer.
