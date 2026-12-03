# Security Review & External-Review Adjudication — 0.12.0 Release Line (Go, Python, TypeScript)

> **Part I** verifies the four hardening surfaces (HTTP client/timeouts/context, OAuth caching, RSA/credentials, callbacks) **in all three engines**, with executed behavioral checks.
> **Part II** adjudicates the external pkg.go.dev review claim by claim against the Go engine — confirming, correcting, or defending each.
> **Part III** is the merged, de-duplicated remediation list.
>
> Branch: `chore/post-release-followups` (0.12.0 release prep) · Date: 2026-12-02 · Method: source and test inspection with `file:line` evidence, plus executed shape matrices (Amount/ResultCode coercion, oversize bodies, forged async envelopes, single-flight counts, deadline aborts) run against Python 3.11, Node 24 (built `dist`) and Go 1.26. Documentation claims were treated as claims, never as proof.

**Overall verdict: PASS.** No Critical or High findings; nothing blocks the 0.12.0 release. One Medium (a closed client can still mint a bearer in Python and TypeScript — Go refuses), ten Low, and a set of Informational divergences. The external review's 15 claims: 10 confirmed (mostly as deliberate, documented trade-offs), 3 partially true (with stale premises corrected), 1 partially rebutted, 1 stale.

---

# Part I — Cross-engine verification of the four hardening surfaces

## I.1 HTTP client, timeouts & context propagation

| Claim | Go | Python | TypeScript |
|---|---|---|---|
| No `http.DefaultClient`-equivalent / no zero-timeout path | VERIFIED — zero references; own client always, 30 s default (`go/client.go:48, 911, 926-928, 976`) | VERIFIED — one `requests.Session()` in the package; `Config.timeout_seconds=30.0` validated finite-positive and passed on every request; no session-level timeout exists to inherit (`python/mpesa/client.py:361-363, 408-420, 687-691`; `config.py:258`) | VERIFIED — 30 s default, narrowed, timer armed and cleared on every exit; no `fetch` call site without a signal (`client.ts:192, 1029-1032, 1563, 1643-1646`; `auth.ts:87, 324-327`) |
| Custom client injectable | `Config.HTTPClient *http.Client`, deep-cloned, fail-closed checks (`config.go:32`; `client.go:922-969`) | `Config.http_client: requests.Session \| None`, hardened clone (`config.py:260`; `client.py:361-404`) | injectable `fetch`/`now`/`timeoutMs` per call, never shared into the process cache (`client.ts:1004, 1050-1069`) |
| Fail-closed transport policy | VERIFIED — `InsecureSkipVerify` refused at three sites, opaque RoundTripper refused unless opt-in, insecure `DefaultTransport` refused (`client.go:783-785, 922-969`) | VERIFIED — injected session hardened: `trust_env=False`, `verify=True`, `auth=None`, hooks/params dropped, pool-isolated adapters (`client.py:361-404`) | VERIFIED — TLS-downgrade re-check before each credential-bearing dispatch, including hand-built `TokenManager`s (`tls-guard.ts`) |
| Connection pooling | SDK transport: `MaxIdleConns=100`, `MaxIdleConnsPerHost=32`, 90 s idle; `MaxConnsPerHost` deliberately unset; injected transports left to the caller (`client.go:71-73, 765-778`; `README.md:217-219`) | not applicable (urllib3 default pool; caller may inject adapters) | not applicable (undici pool; caller may inject `fetch`) |
| Deadline/context propagation to every call | VERIFIED — all 15 methods ctx-first → `http.NewRequestWithContext` (`client.go:1609`) | VERIFIED — monotonic deadline captured before dispatch + daemon watchdog, mid-stream oversize abort, `close()` in `finally`; bounded by one socket read timeout; pinned against a real socket (`client.py:685`, `auth.py:540`; `_limits.py:164-213`) | VERIFIED — `CallOptions.signal` on all 15 signatures; `AbortSignal.any` composition with runtime check + fallback; abort-aware bounded body read releases the reader in `finally` (`client.ts:909-911, 275-290, 1552-1646`; `_bounded-read.ts:107-153`) |
| No blind retries on mutating calls | VERIFIED — only the gated `401.003.01` re-send, requiring a *received* response, so unreachable after timeout; no 5xx/network retry; `Config.DisableRetryOnUnauthorized` (`client.go:1653-1666`; `config.go:86-90`) | VERIFIED — one straight-line retry in `_post_model`, the single dispatch site for all 14 endpoints; network errors and 5xx never retried; `retry_on_unauthorized=False` (`client.py:746-762`; `config.py:271-282`) | VERIFIED — one gated re-send, no loop; `retryOnUnauthorized` switch (`client.ts:1659-1690, 918`) |

**Parity notes.** Python cannot inherit a zero timeout even by injection (`requests` has no session-level timeout), so the 30 s guarantee is structural. Go threads `ctx` into the OAuth refresh; Python's deadline is a watchdog that *marks* expiry (closing from another thread does not interrupt a blocked socket read — the socket timeout bounds the wait, matching Go's model); TypeScript composes the caller signal with the timeout signal. A timeout is **not** rolled back from the daily reservation in Go and Python alike (post-answer failures prove the gateway answered) — documented, identical.

## I.2 OAuth token caching & concurrency

| Claim | Go | Python | TypeScript |
|---|---|---|---|
| Single-flight (no thundering herd) | VERIFIED — claim + in-flight check in one write-lock critical section; leader's HTTP leg unlocked; `close(done)` after flags clear (`client.go:1219-1260, 1342-1351`); 16-goroutine test (`client_test.go:414-450`) | VERIFIED — `threading.Condition` built ON the mutex; waiters park (releasing the lock); bounded wait as a safety net; 8-thread → exactly one fetch (`auth.py:208-215, 332-425`; `test_auth.py:101-116`) | VERIFIED — in-flight promise re-used; token+generation captured atomically with no re-read after await; 8 concurrent callers → exactly one fetch (`auth.ts:523-537, 730-739`; `auth.test.ts:391-419`) |
| Expiry buffer | VERIFIED — `expires_in − 60 s`, clamp `[60 s, 50 min]`, short-TTL half rule (`client.go:1363-1398`) | VERIFIED — identical rule and constants (`auth.py:427-443, 593-597`) | VERIFIED — identical rule and constants (`auth.ts:168-183, 197-210`) |
| Rate-limit gate (~300 req/min class) | VERIFIED — 3 failures / 5 s window on a **monotonic** stamp; forced refreshes bypass; refused is not an attempt (`client.go:50, 1439-1443, 1569`) | VERIFIED — same constants, **monotonic** clock, same bypass and re-stamp semantics (`auth.py:51-52, 499-522`; `test_lifecycle_monotonic.py:167-189`) | VERIFIED constants/bypass; **GAP (Low)** — window measured on the injectable wall clock (`_now()` → `Date.now()`), so an NTP backward step can spuriously re-arm the gate (`auth.ts:90-93, 554-575, 607`) |
| Pluggable / Redis-backed cache | NOT PRESENT (per-client `tokenBytes`) | NOT PRESENT (`TokenManager` constructed unconditionally) | NOT PRESENT externally; **has a process-wide shared cache** Go/Python lack — one `TokenManager` per credential tuple per process, bounded to 8, injection never shares (`client.ts:799-853, 1050-1069`) |
| Multi-replica invalidation risk documented | `client.go:239-242`, `doc.go:50-58`, `docs/apis/oauth.md:89-92` | `auth.py:1-19`, `client.py:1-7`, `contract/known-divergences.md:362-395` | `client.ts:781-798, 1116-1122`, `auth.ts:3-8`, XLAN-01 in the contract file, `SECURITY.md` ⚠ |
| Token erasure at shutdown | VERIFIED — zero-fill on replace and `Close()`; closed client refuses every refresh with `ErrClientClosed` before any OAuth GET (`client.go:1155-1167, 1180-1186, 1542-1546`) | VERIFIED core (`clear()` + `ClientClosedError` at every endpoint) with **GAP (Medium)** — see M-1 | VERIFIED core (private-only clear, fail-closed dispatch) with **GAP (Low–Medium)** — see M-1 |

**The multi-replica invariant all three share**: Daraja invalidates every previously issued token on any new mint, so no in-process cache can prevent cross-pod invalidation. All three document the guidance (treat one process as the logical token owner per credential; serialize refreshes) — a consumer deployment concern, correctly not an SDK control.

## I.3 RSA encryption & credential handling

| Claim | Go | Python | TypeScript |
|---|---|---|---|
| PKCS#1 v1.5 (never OAEP) | `helpers.go:142` | `helpers.py:167` | `helpers.ts:303` |
| PEM **and** raw DER | `helpers.go:111-114` | `helpers.py:148-152` (permissive scan documented at `:118-122`) | `helpers.ts:241-250` (`X509Certificate` parses both) |
| 2048-bit floor, pre-encryption, error names only the size | `helpers.go:91, 126-128` | `helpers.py:36, 161-165` | `helpers.ts:184, 278-290` (fails closed if the size is unreadable) |
| No per-request disk I/O — cert is **bytes** | `helpers.go:107`; `MPESA_CERT_PATH` only in examples | `helpers.py:115, 144-145` (a path string is a hard `TypeError`) | `helpers.ts:237-243`; no `node:fs` in `src/` |
| EAT timestamps | fixed `+3h` `FixedZone`, no `LoadLocation` failure mode; zero-`time.Time` rejected; Password+Timestamp from ONE instant (`helpers.go:20, 31, 41`) | fixed offset, no tzdata dependency; naive datetime rejected; one instant (`helpers.py:26, 65-66, 71-73`) | fixed offset ms, manual UTC getters; NaN rejected; one instant (`helpers.ts:36, 85-87, 100-105`) |
| Environment separation | base-URL allowlist fail-closed (`enums.go:22-30`, `config.go:326-329`) | allowlist fail-closed at `TokenManager` construction (`auth.py:59-62, 185-194`) | allowlist fail-closed in `Config.validate` **and** `auth.ts:303` (`config.ts:123-126, 440-446`) |
| Cert ↔ environment binding | not enforced, documented, gateway fails closed (error 2001) — **identical design in all three** | same | same |
| Secret redaction | `GoString`/`Format`/`MarshalJSON` on every credential type incl. STK `Password`; no secret prints in library code | `_redacted()` renderer + `log_safe()` + whitelist request renders + exception scrubbing; closed security-event schema | WeakMap-held secrets (inspect-proof, `showHidden` cannot surface them), `logSafeRequest`, message scrubbing; closed event schema |

Residual deltas in this area are memory-hygiene only: Go zero-fills the plaintext password after encryption (`helpers.go:130-136`) while Python and TypeScript do not (inherent to `str`; TS's `Buffer` *could* be zeroed — see L-5). No engine silently accepts an env-cert mismatch, and no engine prints a secret in any error, repr, log, or security-event path — the "local exception quotes the rejected base URL, the security event never copies it" split is identical in all three.

## I.4 Callback parsing & webhook security

| Claim | Go | Python | TypeScript |
|---|---|---|---|
| Polymorphic JSON without panics | VERIFIED — `FlexString` / `decodedValue`; executed shape matrix agrees across engines | VERIFIED — `coerce_str`/`coerce_int`/`coerce_amount`, ASCII gates, 10¹² cap (`coercion.py:82-293`, `callbacks.py:126-304`) | VERIFIED — `coerceWireString`/`coerceAmount`/`phoneNumberFrom` (`coercion.ts:29-196`, `callbacks.ts:89-101`) |
| Missing metadata on failure fails closed | VERIFIED — nil-guarded pointer; all accessors `(0,false)` | VERIFIED — empty items tuple; all accessors `None` (`callbacks.py:159-163`) | VERIFIED — all accessors `null` (`callbacks.ts:194-208`) |
| 1 MiB cap **before** parse | VERIFIED both parsers (`callbacks.go:275-279`, `results.go:341-345`) | VERIFIED both parsers, UTF-8 byte measured (`callbacks.py:126-127`, `results.py:231-237`) | VERIFIED all three entry points (`callbacks.ts:391-409`, `types.ts:1100-1115, 1491-1506`) |
| Mandatory `{"Result":{…}}` async wrapper | **GAP (Low)** — value-typed `Result` field means `{}`/flat bodies parse with no error; fails closed downstream (`results.go:30, 341-347`) | **ENFORCED** — `results.py:256-262`, test `test_results.py:151-158` | **ENFORCED** — dedicated envelope gate with "forged callback" rationale (`types.ts:1010-1021, 1249-1253`), tests `types.test.ts:687-703` |
| Duplicate metadata keys | count + strict accessor refuses; settlement gate refuses ANY duplicate | count + first-wins map; `verify_amount` refuses (`callbacks.py:195-207, 261-262`; `results.py:383-385`) | count + first-wins map; `amountMatches` refuses (`types.ts:647-661`; `callbacks.ts:283-288`) |
| Built-in HTTP handler | none (primitives only) | none | none |
| Handler sub-controls in the README example | token-first ✓, 1 MiB ✓, ACK-200 ✓, persist-before-settle ✓, CAS ✓, query+amount gate ✓ — **POST-only MISSING** (`go/README.md:74-106`) | all 7/7 incl. POST-only (`python/README.md:60`) | all 7/7 incl. POST-only (`typescript/README.md:58`) |
| Trust model documented | unsigned; settle only via STKQuery bound to stored ID; ID binding is dedup not auth; IP allowlist defense-in-depth; CAS + correlation + amount match are app-side | all of the above (`callbacks.py:4-30`, `README.md:44-48`) | all of the above (`callbacks.ts:6-36`, `README.md:47-51`) |

The executed ResultCode matrix exposed one three-way classification divergence: a padded-quoted `" 0 "` classifies **SUCCESS in Go and Python** (re-trim after quote strip) and **INDETERMINATE in TypeScript** by deliberate design (`classification.ts:120-127`). TypeScript fails in the safe direction, and settlement still requires the STK-Query round-trip in every engine — Informational as a parity note, Low as a spoofing-surface note.

## What the SDK does not own (and correctly says so)

- **IP allowlisting** to Safaricom's ranges — documented as defense-in-depth, not authentication, in all three engines.
- **Correlation + amount matching** against a PENDING order — SDK provides the gate helpers (`AmountMatches`/`verify_amount`/`amountMatches`), the caller supplies the order record.
- **Atomic idempotent state transition (CAS + outbox)** — explicitly application-side in all three (ADR-010); the SDK parsers only parse and validate.
- **Multi-replica token sharing** — no in-process cache can solve cross-pod invalidation; the guidance (one logical token owner per credential) is documented everywhere.

---

# Part II — Adjudication of the external pkg.go.dev review (Go engine)

**Provenance note:** the pkg.go.dev page the reviewer read is **v0.11.1**. Two claims were already remediated in the 0.12.0 line — the module now ships `go/CHANGES.md` + `go/docs/CONTRACT.md` (Claim 12), and the OriginatorConversationID ACK echo has existed since 0.10.0 (Claim 1).

## II.1 Verdict summary

| # | Claim (abbreviated) | Verdict |
|---|---|---|
| 1 | Retries can double-pay; idempotency key "never returned" | **Partially true** — "never returned" wrong (ACK echo since 0.10.0); residual no-ACK-timeout risk real and documented; three doc gaps |
| 2 | `ErrNotDispatched` too optimistic; unsafe to read as "safe to retry" | **Confirmed** — definition accurate, the *name/message* overstate; refund direction defensible; one doc gap |
| 3 | SDK does not do settlement; nine placeholder components | **Confirmed — by design** (ADR-010), stated in README and package doc |
| 4 | Two-entry allowlist blocks mock servers/egress proxies | **Partially true** — allowlist exact; "tests must use injected client" wrong; egress-proxy inference over-stated |
| 5 | Opaque RoundTripper refusal blocks OTel/tracing middleware | **Confirmed — by design**, verified against upstream `otelhttp` source; docs gap (no observability recipe) |
| 6 | Per-process token cache; no pluggable shared store | **Confirmed** — documented, with the one-owner guidance |
| 7 | Default ceilings (250k/500k) reject higher-tier merchants | **Confirmed** — every number exact; the multi-replica caveat is the SDK's own documented rationale |
| 8 | You build `SecurityCredential` yourself, per call | **Partially true** — design confirmed; "per call" refuted by both shipped examples (read once, build once, reuse) |
| 9 | Fewer built-in resilience features (only the 401 retry) | **Confirmed — by design**; money-safety rationale |
| 10 | Weak typing: identifier-type fields are string constants | **Confirmed** — with one real gap (no allowlist on supplied identifier types) |
| 11 | Error handling gaps: untyped rate-limit error; generic non-envelope message | **Confirmed** — documented trade-offs, 0.12.0-hardened; remedies identified |
| 12 | Large surface; per-endpoint contracts not in the module | **Stale** — contracts now ship in the module (`go/docs/CONTRACT.md`) |
| 13 | Go idiom loses out to parity (`Error`/`MpesaError` alias) | **Partially true** — thesis and alias confirmed; idiom-loss inference rebutted by the divergence ledger |
| 14 | Logging redacted; `json.Marshal` leaks; must remember `LogSafe()` | **Confirmed** — leak structural and pinned as intentional; `go/README.md` never names `LogSafe()` |
| 15 | Daraja-only; needs Go 1.26.11+; Pull/Ratiba not covered | **Confirmed** — scope facts stated without spin |

## II.2 Money-safety claims

**Claim 1 — retries can double-pay. PARTIALLY TRUE.** Generation is exactly as described: a 16-char CSPRNG key injected on the caller's *value copy* when empty (`client.go:1851-1858`, `:2037-2043`, `:2078-2084`; generator `helpers.go:154-163`). But the key **is returned**: `echoOriginatorID` restores the effective key into the ACK on B2C/B2B/Tax (`client.go:1830-1842`, `:1879`, `:2068`, `:2108`), shipped since 0.10.0 (`go/CHANGES.md:123`) and pinned by `originator_ack_test.go:129-246`. The claim's own cited doc marks the old behavior "historically… and **not returned**" (`docs/apis/b2c.md:20`). The genuine hazard is the one the SDK itself names (`client.go:1832-1836`): a first attempt that **times out with no ACK at all** — the key then exists only on the dead call's stack and a retry mints a new one. Mitigations: caller-supplied keys via exported `NewOriginatorID()` (`helpers.go:165-171`) and gateway dedup on a reused key (`500.002.1001`). *Defense:* with the ACK echo the default is safe whenever the first ACK is received; the unsafe case requires a lost reply, and the persist-and-reuse guidance exists — on the B2C surface only.

**Claim 2 — `ErrNotDispatched` too optimistic. CONFIRMED,** with precision: the definition is careful ("provably never received a gateway **ANSWER**… transport refused the connection, the context was cancelled, or the OAuth leg failed before any business request left the process", `errors.go:13-16`), while the sentinel's name/message ("request was never dispatched", `errors.go:28`) assert more than the definition establishes for a timeout or late cancellation. Both hold simultaneously: `errors.Is(err, ErrNotDispatched)` **and** `errors.Is(err, context.DeadlineExceeded)` work through the `Unwrap` chain (`errors.go:30-42`). The daily reservation is refunded only on this sentinel (`client.go:1873-1878` and per-endpoint) and kept on every gateway-answered path; for the *timeout* subclass that is the optimistic direction, defensible because `TrackDaily` is opt-in and documented as a process-local circuit breaker, not a control (`config.go:73-80`; `docs/apis/limits.md:62-75`), and because the real spend control is key reuse (a reused key is gateway-rejected, so real spend stays at one amount). No doc states "`ErrNotDispatched` is not proof a payout did not happen" — the gap.

**Claim 3 — settlement is yours. CONFIRMED — by design.** `go/README.md:70`: "Dedup/CAS are application-side, not SDK behaviour (ADR-010)"; the nine placeholders are listed verbatim at `:66`. Settlement requires an event store, queue, conditional state machine and outbox — infrastructure the SDK structurally cannot own; it provides the decision surface instead (constant-time token gate, strict amount gate, three-way classification, and a README blueprint implementing token-gate → cap → persist → ACK → worker → STKQuery → CAS+outbox in full).

## II.3 Operational claims

**Claim 4 — two-entry allowlist. PARTIALLY TRUE.** The allowlist and fail-closed behavior are exact (`config.go:278-281`; `enums.go:22-31`; refusal `config.go:326-329`, `client.go:904-909`). Two sub-clauses are wrong: the repo's 21 white-box tests repoint the unexported field (`c.baseURL = srv.URL`, e.g. `client_test.go:391`, `limits_fix_test.go:74`), with the documented external seam being `Config.HTTPClient` (`docs/testing.md:11-30`); and the egress-proxy inference is over-stated — the SDK's transport is a *clone of `http.DefaultTransport`*, so `ProxyFromEnvironment`, the system dialer, `Proxy`/`DialContext`/`RootCAs` all survive (`client.go:761-787, 889-895`). *Defense:* the allowlist is attack-surface minimization — the OAuth leg is the only place the SDK transmits `key:secret` Basic credentials, it goes to an `int`-enum-derived URL with no string-injection API, and the empty-string default makes an out-of-range enum fail closed rather than alias sandbox.

**Claim 5 — OTel wrappers refused. CONFIRMED — by design,** with the "exactly" verified against upstream source: `otelhttp`'s transport struct stores its inner transport plus a `[]trace.SpanStartOption` and func fields, which make it opaque to the inspectability walk (`client.go:631-720`). *Defense:* fail-closed inspectability — `transportDisablesVerification` can only prove "no `InsecureSkipVerify`" for transports it can see, and a func/slice-hidden insecure inner transport would silently disable verification for exactly the requests carrying the Basic credential, bearer token, RSA `SecurityCredential` and MSISDNs (`config.go:34-39`, `client.go:955-969`). The opt-in transfers ownership explicitly (`config.go:46-48`) and relaxes nothing else — inspectable-insecure, insecure `DefaultTransport`, the URL allowlist and SPKI pinning are still refused with it on (`transport_security_test.go:308-365`); pinning and the opt-in are mutually exclusive on custom transports, with `SPKIVerifier` as the documented path (`client.go:144-162`). *Gap:* no doc tells a caller how to keep observability inspectable (`Unwrap()`/field shape accepted at `transport_security_test.go:236-266`; `DialContext`/`Proxy` hooks; `SecurityEventSink`).

**Claim 6 — per-process token cache. CONFIRMED.** No cache interface, hook or external store in any engine. Documented where the code lives (`client.go:239-242`; `doc.go:50-58`; `docs/apis/oauth.md:89-92`); collisions absorbed by generation-guarded single-flight plus exactly one 401 retry (`doc.go:58`). *Defense:* Daraja invalidates all previously issued tokens on any new mint, so a shared external store is actively harmful unless the fleet is serialized through it — a distributed-systems problem the SDK deliberately does not half-solve.

**Claim 7 — default ceilings. CONFIRMED,** every number exact (`limits.go:135`; all nine services default identically, `:131-143`). "Can reject payments Safaricom would accept" is the SDK's own framing (`limits.go:1-10`; `doc.go:62-67`); the gateway remains the final authority, raising is explicit (`config.go:62-65`), removal is `Limit(0)` with the answer spelled inside the `LimitError` message (`limits.go:239-247`), and the multi-replica caveat is the SDK's stated reason `TrackDaily` is opt-in (`config.go:73-80`; `docs/apis/limits.md:62-75`). *Defense:* the three-state pointer grammar (`limits.go:37-52`) exists so a plain-int config can fail neither *open* (0 = unlimited on a typo) nor silently *closed*; 0.12.0 adds `LimitFromConfig` (`limits.go:68-89`).

**Claim 8 — you build `SecurityCredential` yourself. PARTIALLY TRUE.** Architecture exact (field on five request types, `requests.go:75,117,160,200,1094`; helper takes bytes+password, `helpers.go:107`; `Config` holds no initiator password anywhere). "Per call" is refuted by both shipped examples — read once, build once, reuse (`examples/b2c_payout/main.go:41-48`; `examples/queries_and_admin/main.go:45-52, 62-87`). *Defense:* bytes-not-path means zero disk I/O, zero env lookup and zero filesystem trust decision inside the SDK (works from a secret store, URL fetch or test fixture); the plaintext password is zeroed after encryption (`helpers.go:129-136`); the 2048-bit floor is checked before encryption (`:123-128`); chain/expiry are deliberately not verified because these are encryption-only public keys that ship long-expired by design (`:102-104`); and keeping the initiator password out of `Config` is stronger than relying on `Config`'s redaction. The helper does not cache (parse + encrypt per invocation), so caching is a caller responsibility the examples demonstrate.

## II.4 API and ergonomics claims

**Claim 9 — fewer resilience features. CONFIRMED — by design.** `doc.go:58` names the only retry; a re-send requires a *received* 401.003.01 response, so timeout/5xx backoff does not exist. *Defense:* implicit retry of a mutating POST after an ambiguous failure is precisely the double-payout path Claims 1–2 describe; an SDK that retried payouts by default would be less safe. Backoff and client-side throttling belong at the application layer, where the retry budget can be tied to idempotency keys — the README's `limiter` placeholder exists for exactly this.

**Claim 10 — weak typing. CONFIRMED,** with the gap isolated: `enums.go` exports exactly four types (`Environment`, `CommandID`, `TrxCode`, `ResponseType`); `IdentifierOrgShortcode = "4"` (`:88`) and `ReceiverIdentifierOrg = "11"` (`:91`) are untyped constants, and the identifier-type fields are plain strings (`requests.go:24,78,121,122,165,202,203,1096-1097,1099,1230-1231`). `PartyA` is strongly validated (shortcode regex or MSISDN normalization, pre-network, `requests.go:686-706`). The real gap: a *supplied* invalid `IdentifierType` is not allowlisted — empty is defaulted to `"4"` (`client.go:1890-1891,1945-1946`), but `"99"` reaches the gateway; B2B/Tax identifier types get length/printability checks only (`requests.go:1202-1213,1363-1373`). *Defense for the shape:* the docs treat non-`4`/`11` values as *unverified by Safaricom* (`docs/apis/transaction-status.md:26`), so freezing them into an exported type would encode a guess.

**Claim 11 — error handling gaps. CONFIRMED,** both halves documented trade-offs: the refresh-rate-limited failure is a bare `fmt.Errorf` (`client.go:1454-1458`) while every sibling is typed — the 0.12.0 taxonomy row explicitly names it "the one failure shape with no sentinel type yet" with the `strings.Contains` recipe (`go/README.md:239`), and the ledger tracks it (`known-divergences.md:81-98`). Non-envelope bodies produce the generic message (`errors.go:151-152`) with diagnostics via the opt-in `ErrorLogger` (`errors.go:154-158`), which 0.12.0 made bounded and sanitized — strip control runes → `scrubPII` → 200-byte cap (`errors.go:176-180`); tests assert WAF/HTML/`Blocked` never reach the caller-visible error (`errors_test.go:62-320`). *Defense:* the generic caller-facing message is a fail-closed information-disclosure choice; the cost (debuggability by default) is the reason the sink exists.

**Claim 12 — dense surface; contracts not in the module. STALE / SUBJECTIVE.** The module now ships its own history and a condensed contract reference — `go/CHANGES.md` and `go/docs/CONTRACT.md` are in `go/`, pointed at from `go/doc.go` and `go/README.md:279` (the R1/R4 remediation from the previous adoption review, shipped in this line). Per-endpoint detail deliberately stays in the repo. The surface-density observation is a design preference: the per-type redundancy is the price of pre-network fail-closed validation plus credential-safe rendering on every type.

**Claim 13 — Go idiom loses to parity. PARTIALLY TRUE,** inference rebutted. `type Error = MpesaError` is a documented, deprecated back-compat alias (`errors.go:73-78`; README `:241-242`) — a zero-cost compile-time alias. The three-engine thesis (`CHANGES.md:54`; `CONTRIBUTING.md:47-57`) is enforced *only* on the wire via the shared fixture corpus; the 17-entry `known-divergences.md` ledger shows Go idiom actively *preserved* — typed sentinels Go-only (`:81-98`), per-client token cache as a "DOCUMENTED DESIGN DIFFERENCE… not a fixture, not a defect" (`:362-395`), byte-based caps (`:346-347`). No code change warranted.

**Claim 14 — logging locked down. CONFIRMED,** mechanism real, intentional and pinned. Redaction is complete for fmt verbs on every credential-bearing type (`config.go:217-270`; per-type hooks; `security_hardening_test.go:330-386`). The `json.Marshal` leak is **pinned as intentional**: `security_hardening_test.go:92-96` asserts the credential *is* present in a raw marshal, as the documented precondition that justifies `LogSafe()` — and it cannot simply be fixed, because the struct *is* the wire payload and a redacting `MarshalJSON` would corrupt the actual API call (`Config`, which is never dispatched, *does* have a safe `MarshalJSON`, proving the asymmetry is deliberate). *Gap:* `go/README.md` never names `LogSafe()` — the sanctioned path is documented only in per-type doc comments and the root README.

## II.5 Scope claims

**Claim 15 — Daraja only; Go 1.26.11+; Pull/Ratiba. CONFIRMED as stated.** `go/go.mod:3` requires `go 1.26.11` (the toolchain CI pins, so `govulncheck` sees the same stdlib). The endpoint table covers twelve families / fifteen calls (`README.md:11`); `docs/apis/` has no `pull-transactions` or `ratiba` page — **Pull Transactions and Ratiba standing orders are genuinely not implemented**. No multi-provider abstraction exists, by recorded decision (ADR-010). If either product is needed that is a roadmap request, not a defect; the wire contract, validation and credential machinery they would need are all present.

---

# Part III — Consolidated remediation list (merged, de-duplicated, prioritized)

## Code (candidate for the next minor)

| # | Finding | Engine(s) | Location | Change |
|---|---|---|---|---|
| C-1 | **Medium** — a closed client can still mint a bearer (publicly exported `TokenManager` with no closed-flag/commit gate; TS `token()` has no `_closed` guard) — Go refuses every refresh after `Close()` with `ErrClientClosed` before any OAuth GET | Python + TS | `auth.py:238-254, 499-600`; `__init__.py:30,122`; `client.ts:1206-1208, 1468-1471` | opt-in closed flag set by `close()`, checked pre-flight and at commit; `_closed` guard in TS `token()`; tests mirroring Go's |
| C-2 | Allowlist validation for a *supplied* `IdentifierType` / `Sender`/`ReceiverIdentifierType` | Go | `requests.go` | mirror the existing `c2bResponseTypes`/`qrTrxCodes` pattern; keep empty = "leave to client default" |
| C-3 | `ErrRefreshRateLimited` sentinel joined via `%w` | Go | `client.go:1454-1458`, `errors.go` | template: `notDispatchedError` at `errors.go:30-48`; then update `README.md:239` + ledger |
| C-4 | Enforce the `{"Result":{…}}` async wrapper (Python/TS already do) | Go | `results.go:30, 341-347` | presence check before unmarshal; makes the 0.10.0 "all three engines" claim true |
| C-5 | Zero the password `Buffer` after encryption | TS | `helpers.ts:292` | `finally` zero-fill (Go's pattern: `helpers.go:130-136`) |

## Tests

| # | Finding | Engine | Location | Change |
|---|---|---|---|---|
| T-1 | No test drives a `Config.Timeout`/ctx deadline against a mutating endpoint and counts server-side hits | Go | `client_test.go` | send-exactly-once-after-timeout test |
| T-2 | No in-flight ctx/signal cancellation test for a business POST | Go + TS | `client_test.go`; TS equivalent | pin the abort path end-to-end |
| T-3 | Monotonic clock for the rate gate is unpinned | TS | `auth.test.ts` | test the gate against a backward clock step (Go has one: `client_test.go:1359-1425`; Python: `test_lifecycle_monotonic.py:167-189`) |
| T-4 | No PKCS#1-v1.5-vs-OAEP decrypt round-trip (padding verified by shape + source only) | all | `helpers_test.go` twins | encrypt → `DecryptPKCS1v15` → compare |
| T-5 | Pool tuning constants only loosely asserted (`> 2`) | Go | transport tests | pin `MaxIdleConns`/`MaxIdleConnsPerHost` |

## Documentation

| # | Finding | Location | Change |
|---|---|---|---|
| D-1 | `NewOriginatorID` doc still says the key "**is never returned**" — stale since 0.10.0, on an exported pkg.go.dev-visible function | `helpers.go:168-170` | replace: the key is echoed in the ACK; what is lost is the key of an attempt that produced no ACK |
| D-2 | Persist-and-reuse guidance exists for B2C only | `client.go:2024-2032, 2072-2076`; `docs/apis/b2b.md:18`, `tax-remittance.md:16-20` | add the B2C sentence |
| D-3 | Package doc (the pkg.go.dev landing page) never mentions payout idempotency | `go/doc.go` | add to Safety notes: mint once with `NewOriginatorID` or persist the echoed ACK key |
| D-4 | `ErrNotDispatched` name/message overstate; no "not proof of non-payment" caveat anywhere | `errors.go:13-28`; `go/README.md:237` | add the caveat + the `errors.Is(err, context.DeadlineExceeded)` pointer |
| D-5 | `go/README.md` never names `LogSafe()`; no `ErrorLogger` example; no Observability subsection; Testing section omits the system-proxy corollary | `go/README.md` (near `:212-225, 234, 260-263`) | name `LogSafe()` with one example line; 3-line ErrorLogger wiring; "Observability" subsection (`Unwrap()`/field shape that stays inspectable, `SPKIVerifier` for pinning users, `SecurityEventSink`); state that the cloned default transport honors `HTTPS_PROXY`/system dialer |
| D-6 | Credential caching is a caller responsibility the examples demonstrate, but it is never stated in the docs | `docs/apis/getting-started.md:20-29`; `go/docs/CONTRACT.md:85-88` | one sentence: build once per process and reuse; the helper does not cache |
| D-7 | POST-only missing from the Go README handler example (Python/TS have it) | `go/README.md:74-106` | add the method gate |
| D-8 | Multi-replica one-owner rule missing from `go/README.md`'s auth section (it is in `doc.go:50-58`) | `go/README.md:185-190` | add the sentence |
| D-9 | `Config.Now` doc comment lists the rate-limit path it does not control | `config.go:27-30` | correct the comment |
| D-10 | `json.Marshal` leaks-by-design property not recorded in this review doc | this document, Part II Claim 14 | recorded here; keep in the successor review |
| D-11 | Home-side zero-*time* rejection missing (Go refuses `t.IsZero()`); Python/TS render `00010101030000` for a calendar-minimum instant | `helpers.py:65-66`; `helpers.ts:48, 85-87` | add the check beside the naive/NaN rejection |
| D-12 | Padded-quoted `" 0 "` ResultCode three-way divergence (Go/Python SUCCESS vs TS INDETERMINATE, safe direction) not in the contract ledger | `contract/known-divergences.md` | record as a known divergence |
| D-13 | Two-step `close()` (flag then clear, different lock domains) not atomic | `client.py:359-360, 453-457` | document the window or take one lock |
| D-14 | Stale "D8: Python close() no token zero — documented gap" entries | `docs/IMPLEMENTATION_PLAN_MISSING_APIS*.md` | retire (the gap is closed) |

## Deliberate — defended in Part II, not changed

The two-entry base-URL allowlist; the opaque-transport refusal; no automatic payout retries; app-side settlement; per-client token caches; default amount ceilings; `json.Marshal` semantics; the `Error`/`MpesaError` alias; Go 1.26.11; Daraja-only scope; Pull/Ratiba absence (roadmap, not defect).

---

*Prepared by: Security Reviewer & Architect, anthrodjear. Every verdict cites source lines on branch `chore/post-release-followups`; executed behavioral checks ran against Python 3.11, Node 24 (built `dist`) and Go 1.26; the OTel-wrapper shape was verified against upstream `otelhttp` source rather than assumed. This document merges the previously standalone cross-engine write-up and the external-review adjudication (the latter, `docs/pkg-go-dev-review-response.md`, has been folded into this file and removed).*

---

# Part IV — 0.12.1 Review-Remediation Status (fix/post-review-hardening, @ 89bf109)

**Scope.** Documentation/comment remediation of the Part I–III findings, on branch `fix/post-review-hardening` at `89bf109`. Everything below is prose: no code, wire, API, dependency, test or version change. Parts I–III are unchanged history; this part records what the 0.12.1 preparation actually did.

**Method.** Seven read-only subagent reviews — correctness, test quality, modern-language usage, developer-friendliness (duplicates + dead code), security/money-safety, the `contract/known-divergences.md` ledger audit, and the documentation-claims audit — followed by a two-stage review of the remediation itself (spec compliance, then quality). **No blockers.**

## IV.1 Review findings summary

### IV.1.a Confirmed documentation over-claims — corrected in this pass

| # | Engine | Over-claim as written | Correction applied |
|---|---|---|---|
| 1 | Go | The async `{"Result":{…}}` wrapper was presented as uniform across engines while the ledger carried no entry for it (Go's value-typed `Result` field means `{}`/flat bodies parse with no error and fail closed downstream) | no known-divergences entry is required — Go now enforces the same wrapper; the C-4 enforcement is code, not this doc pass |
| 2 | Go | The identifier-type allowlist read as a cross-engine property | `docs/apis` pages now state it is **Go-only** (Python/TS forward the value and the gateway answers `500.001.1001` / `500.002.1001`), and that Reversal's wire key is Safaricom's misspelling `RecieverIdentifierType` while the language field is `ReceiverIdentifierType` |
| 3 | Go | `ErrRefreshRateLimited` "message unchanged", and its godoc referenced a nonexistent `refreshRateLimitThreshold` | the message keeps the historical prefix and the appended suffix, but the **format string gains `): %w`** (the C-3 wrap); the bogus doc reference is gone |
| 4 | Python | `MpesaClient.token()` named as the Python mint path | no such method: the symbols are `TokenManager.get_token` / `get_token_with_gen`, and `mpesa.auth.TokenManagerClosedError` |
| 5 | TypeScript | `TokenManagerClosedError` attributed to TS | TS has no such error; a closed `token()` raises `NotDispatchedError` |
| 6 | TypeScript | `generateSecurityCredential` named as the TS symbol | the symbol is `securityCredential` |
| 7 | Go | `Config.Now` documented as the OAuth rate-limit window | it is not; the comment now says so |
| 8 | all | Zero-time rejection described loosely | `at.year<=1` is **stricter** than the old shape and conversion can move the year either way; JS `new Date(0)` is accepted while an invalid `Date` is rejected separately — text corrected and the test pins re-pointed |

### IV.1.b Confirmed true — deliberately **not** fixed in this pass

- **Python concurrent `close()` credential-on-wire residual** (the Part III Medium, C-1): a concurrent `close()` can leave a bearer on the wire. TypeScript re-checks on the mint path; Python does not. The two-step non-atomicity is documented, and closing it safely needs a reviewed session-locking change, so it stays open.
- **Go structural duplication / dead code**: `requireIdentifierType` keeps a single-member map plus a separate valid set; `requirePrintableIfSet` / `requireMaxLenIfSet` are unreachable after the allowlist; one stale Bill comment.
- **Test flake hardening / coverage gaps**: Go timeout bounds and hits synchronization, Python monotonic-clock injection, TS `vi.waitFor` timeout, Go-only allowlist empty-default matrix, TS clear residual, Go transport exact pool pins exist but two loose `MaxIdleConnsPerHost <= 2` sibling assertions remain.
- **Go `rsa.DecryptPKCS1v15` deprecation** (SA1019, pre-existing — see IV.5).
- **No TS shared-close cross-client test.**
- **Python classification-level `'" 0 "'` pin absent** (the safe-direction divergence, ledger-only).
- **OAuth Basic credentials buffer not scrubbed** after use.

### IV.1.c False positives and corrected overstatements

| Claim raised during review | Adjudication |
|---|---|
| `len(probe.Result)==0` shadowed by the allowlist | **False** — not shadowed |
| `requirePrintableIfSet` unreachable after the allowlist | **True** — recorded in IV.1.b, not fixed |
| The loose `>2` transport assertion was replaced with exact pins | **Not done** in this pass |
| `_coerce_amount_text` duplicated | **False** — not duplicated across engines; Python uses one shared `_coerce_amount_text`, each engine has its own pins |
| PKCS#1-v1.5-vs-OAEP decrypt tests duplicated | **False** — per-engine pins |
| Go `t.IsZero()` identical to `year<=1` | **No** — `year<=1` is stricter; no realistic previously-valid input breaks |
| Python still accepts a signed numeric host `-1` | **False** — it fails closed |
| "Format string unchanged" | **False** — it gains `): %w` |
| "Message unchanged + full-string matching" | **False** |
| `MpesaClient.token()` is the Python symbol | **False** — wrong name |
| `TokenManagerClosedError` exists in TS | **False** |
| `generateSecurityCredential` is a TS symbol | **False** — `securityCredential` |

## IV.2 `contract/known-divergences.md` ledger audit result

- **18 → 12 live entries.**
- **Removed — six CLOSED entries with no current divergence:** Inbound amount shape; Error envelope with a boolean member; Daily reservation on 401-refresh transport failure; OAuth `expires_in` malformed-string handling (XLAN-03); Error-log sink (Go forwards the FULL raw non-envelope body); Short-TTL OAuth cadence.
- **Kept, with accuracy fixes:** validation strictness (`SenderIdentifierType` / `RecieverIdentifierType` wire vs `ReceiverIdentifierType`); the typed error surface (`notDispatched` / `notDispatchedError` / `attempt` / `Unwrap() []error{ErrNotDispatched, e.err}`, `_mpesa_not_dispatched`, `MpesaDecodeError extends MpesaError`, rate-limit suffix); error-log sink line fix `exceptions.py:171` → `:263-265`; the rate-limit clock (Go failure-only vs Python/TS attempt-start plus re-stamp on failure); `maskCredential` TS (empty → `****`, ≤ 8 → `****`, 9+ → ASCII `first4...last4`, UTF-16 length); the stale PII signed-numeric-host claim removed; the `" 0 "` result-code entry kept with no fix.

## IV.3 Remediation scope actually applied

**19 modified files, doc/comment only.** Zero executable/behavior diff; no tests modified; no version-literal source changes; no API, wire or dependency changes; no commit, stage or push; root `CHANGES.md` and `python/CHANGES.md` byte-identical (74495 bytes each).

| Group | Files |
|---|---|
| Contract ledger | `contract/known-divergences.md` |
| Per-endpoint docs (five) | `docs/apis/account-balance.md`, `b2b.md`, `reversal.md`, `tax-remittance.md`, `transaction-status.md` |
| Changelogs | `CHANGES.md`, `python/CHANGES.md`, `go/CHANGES.md` |
| Go docs + comments | `go/README.md`, `go/docs/CONTRACT.md`, `go/client.go`, `go/errors.go`, `go/requests.go` (comment), `go/results.go` |
| Python docstrings | `python/mpesa/auth.py`, `python/mpesa/helpers.py` |
| TypeScript comment | `typescript/src/client.ts` |
| Historical spec | `docs/superpowers/specs/2026-11-28-money-grammar-parity-design.md` (dangling line removed) |

Version literals are untouched: none of the 12 authoritative version files appear in the diff, and `.bumpversion.toml` keeps its 12 scoped literals and 2 changelog heading moves.

## IV.4 Two-stage review status

- **Stage 1 — spec compliance:** initial ❌ for one comment-only test-file edit; reverted; **final ✅**.
- **Stage 2 — code quality:** no Critical or Important findings; ready. Two **Minor, non-blocking** notes, recorded and **not fixed** in this pass: the money-grammar historical-spec phrase in the superpowers spec document, and the narrow range at `python/mpesa/results.py:256-262`.

## IV.5 Verification evidence (main-agent fresh runs)

- `git rev-parse HEAD` = `89bf109ba025e0b01ea7454425f61296438f9dd4`; branch `fix/post-review-hardening`; **no staged changes**.
- `git diff --check` clean, exit 0.
- Root and python `CHANGES.md` byte-identical (74495 bytes each).
- 19 modified files; `git diff 89bf109 --name-only -- '*_test.go'` empty.
- Go: `go test ./... -count=1` ok, 1.801 s; `go vet ./...` no output; `go test -race ./... -count=1` ok, 4.856 s.
- Python: `python -m pytest -q` → 1256 passed, 1 skipped, 100 warnings.
- TypeScript: `npm run typecheck` clean; `npm test` → 24 files, 925 tests passed.
- `golangci-lint run` reports pre-existing SA5011 in `go/contract_test.go:123,134` and `go/helpers_test.go:195`; `golangci-lint run --new-from-rev=89bf109` clean — not introduced by this remediation (no test files touched). `ruff` was not on PATH for this final run, so no ruff-green claim is made.

## IV.6 Gate decision

**PASS.** The doc/comment remediation passes with only pre-existing lint noise and the two Minor notes above. No push, tag or publish.

---

*Prepared by: Security Reviewer & Architect, anthrodjear. Findings and verification runs above are the main agent's verified evidence on branch `fix/post-review-hardening` at `89bf109`; the seven reviews were read-only subagents and the two-stage review covered the remediation itself. The Python concurrent-`close()` residual (IV.1.b) and the Go duplication/dead-code items remain the deliberate open items for the next pass.*