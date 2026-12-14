# M-Pesa Daraja SDK — Independent Review (findings ledger)

> **⚠️ HISTORICAL — this ledger records the 2026-11-29 independent review
> (versions initially reviewed 0.9.0, final release line 0.11.0), not the
> current release.** See `CHANGES.md` for the current version; `SECURITY.md` tracks the latest published release. Findings, severities and "open" markers below describe
> that review at that time and are preserved for the record only; do not
> use this document as a current status report.

**Status:** 🔄 **REVIEW COMPLETE — final verdict CLEAN.** All 12 review agents reported; every finding below has
been re-verified by the coordinator against the cited `file:line` before being recorded. Review is
strictly **read-only**: `git status --porcelain` verified clean (only the two untracked docs) at the
time of writing. The only file written by this review is this ledger.

**Repo:** `C:\Users\user\Desktop\Shared\mpesa-sdk` · **Version initially reviewed:** 0.9.0 · **Final release line after fixes:** 0.11.0
**Date opened:** 2026-11-29

## Project context (what this SDK is, in one paragraph)

A production payments SDK for Safaricom's **M-Pesa Daraja API**, in **three languages with one wire
contract**:

| Engine | Path | Runtime deps | Notes |
|---|---|---|---|
| Go 1.26.11+ | `go/` | none (stdlib only) | module `github.com/anthrodjear/mpesa-sdk/go` |
| Python 3.11+ | `python/` | `requests`, `cryptography` | PyPI `mpesa-daraja-core`, import name `mpesa` |
| TypeScript (Node ≥ 20) | `typescript/` | none (native `fetch` + `node:crypto`) | npm `@mpesa-sdk/core` |

15 calls across 12 endpoint families (STK Push/Query, B2C, C2B register/simulate, Transaction
Status, Reversal, Account Balance, Dynamic QR, B2B Express Checkout, Tax Remittance, 4× Bill
Manager) + OAuth token lifecycle. Money-moving, credential-bearing, and it parses **unsigned
gateway callbacks** — so the review concentrates on: money-path correctness, secret/PII handling,
SSRF/transport hardening, callback/async parsing, cross-engine wire parity, concurrency, and
supply chain. Shared cross-engine fixtures live in `contract/fixtures/` and are enforced by
`go/contract_test.go`, `python/tests/test_contract.py`, `typescript/test/contract.test.ts`.

## Prior review history (context, not a substitute for this review)

- `CODE_REVIEW_REPORT.md` — 0.4.0 review (D1–D10) + 0.6.0 re-review (R1–R9), all fixed.
- `docs/security-audit-0.8.0.md` — Capslock capability run + CodeQL triage (0.8.0).
- `docs/SECURITY_AUDIT_2026-11-22.md` — 44 raw findings across 8 scopes, fixed.
- `contract/known-divergences.md` — documented, deliberately-kept divergences (do NOT re-raise as
  defects without new evidence; several are test-pinned as intentional).
- Current release 0.9.0 shipped **new** code since each of those audits: `env.go` / env loaders
  (all three), `Config.AllowOpaqueHTTPTransport` (Go), the M1 divergences fixes, plus the whole
  0.7.0 endpoint families (B2B / Tax / Bill Manager) reviewed only by their own test suites.

**Rule applied throughout:** a claim matching an item already fixed in `CHANGES.md`/a prior report
was re-verified against 0.9.0 source before reporting; intentional divergences in
`contract/known-divergences.md` are recorded as rejected unless new evidence shows the code
contradicts the recorded intent.

## Skills loaded (review-time guidance)

| Skill | Used for |
|---|---|
| `owasp-audit` | security hunt workflow — per-surface coverage ledger, per-finding refutation verdicts |
| `code-reviewer` | general code-quality pass + language-specific checklists (Go/Python/TS) |
| `go-concurrency-review` | goroutine lifecycle, mutex scope, race patterns in `go/client.go`, `go/limits.go` |
| `go-coding-standards` | Go idioms: error handling, receivers, struct tags, naming |
| `verification-before-completion` | evidence-before-claims gate for every reported finding |

## Review discipline (locked)

1. **Read-only.** Reviewers read code and run read-only analysis (`go vet`, `staticcheck`,
   `ruff`, `tsc --noEmit`, test suites — all non-mutating to tracked files). No repo file was
   modified by any agent; coordinator verified `git status` clean.
2. **Every candidate finding is verified**: the coordinator re-read the cited `file:line` (or
   re-ran the check) before it is recorded as `confirmed`. Verdicts: `confirmed`,
   `needs_validation` (with blocker + owner-run check), `rejected`, `hardening_note`.
3. **Only findings that exist are reported.** Intentional/test-pinned divergences are recorded as
   `rejected` with reason, so re-runs don't re-raise them.
4. Nothing is claimed fixed, clean, or passing without fresh evidence in the same session.
5. Severity is assigned by the coordinator and may differ from the reporting agent's rating.

## Ground truth (Daraja) — verified against Safaricom/community references

STK `ResultCode` semantics — `0` success, `1032` cancelled by user, `1037` timeout/no response,
`1` insufficient funds, `2001` wrong PIN; per-transaction cap KES 250,000 (STK/B2C), per-day
customer cap KES 500,000; B2C band KES 10–250,000; **B2C cannot be reversed via the Reversal
API**; Transaction Status accepts receipt XOR original conversation ID. All match the SDK's
documented catalogs and caps.

---

# FINDINGS LEDGER (all entries coordinator-verified against source)

## Security / credential / PII

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| S1 | **HIGH** | confirmed (wave-2 verified; reproduced in a compiled external consumer) | Go secret disclosure | `Client`'s `GoString`/`Format` hooks are pointer-receiver only (go/client.go:283, :300), so a **value** render — `fmt.Printf("%v", *client)`, `log.Printf("%+v", *c)`, or a struct embedding `Client` by value — bypasses redaction: fmt walks the struct and prints the credential contents (the `cfg` field is named+unexported at go/client.go:225, so contents print without field labels and `Config.Format` never runs for it). Reproduced: `%v`/`%+v`/`%#v` on `*c` and on a value-embedding struct all emit `ConsumerKey`/`ConsumerSecret`/`Passkey` cleartext. Wave-2 aggravating facts: the same copy path is also a **data race** (the struct holds a mutex — client.go:281 concedes it); `go vet`'s copylocks flags it but is NOT in the default `go test` vet subset (verified: `go test` ran the leaking render with zero warnings); `json.Marshal(*c)` → `{}` (not a vector). go/README.md:209-212 advertises redacted rendering under `%v`/`%+v`/`%#v` — true only for the pointer | Verified receivers + wave-2 reproduction | open |
| S2 | MEDIUM | confirmed | PII / policy gap | `C2BSimulateRequest.Msisdn` (a customer phone number) survives every log-safe rendering in all three engines: go/requests.go:291-297 (no hooks), python/mpesa/requests_sync.py:657-676 (no `__repr__`), typescript/src/helpers.ts:366-372 (`msisdn` absent from `REDACTED_FIELDS`) — while `PayerNumber` IS redacted everywhere. Related asymmetry: STK Push `PhoneNumber`/`PartyA` kept in cleartext by Go/TS, omitted by Python's whitelist repr | Verified all cited structs/sets | open |
| S3 | INFO | note | Python object boundary | `dataclasses.asdict`/`astuple`/`vars()` and pickle/`json.dumps` of a `Config` or model emit raw secrets; documented only in the module docstring (python/mpesa/config.py:15-18), not in SECURITY.md next to the redaction claim | Verified docstring | open |
| S4 | INFO | note | TS mask units | `maskCredential` (typescript/src/config.ts:157-160) counts UTF-16 code units (`value.length`), so a >8-unit non-BMP key would render 4 secret runes — unreachable today because `Config.validate` requires ASCII consumerKey (config.ts:398); Go measures runes | Verified both lines | open |
| S5 | LOW | confirmed | Python typed errors | `security_credential` raises bare `AttributeError` on a non-string password (python/mpesa/helpers.py:146-147 `.strip()` before any isinstance check); TS has the explicit type guard (typescript/src/helpers.ts:258-262), Go fails typed. Reproduced with int/None/bytes passwords | Verified helpers.py; fail-closed, no credential emitted | open |
| S6 | LOW | confirmed | Go crypto test gap | Go's non-RSA rejection (go/helpers.go:119-122) and >245-byte password refusal (go/helpers.go:129-146) have no test pins, while Python (test_helpers.py:179) and TS (helpers.test.ts:300-332, real EC P-256 cert) pin both. Regression-protection gap only — behaviour verified correct by the reviewer's standalone replication | Verified code; engines' pins verified to exist | open |

## Docs truth (doc-vs-code contradictions)

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| D1 | **HIGH** | confirmed (wave-2 verified; reachability proved from an external module) | docs assert a missing control that exists | go/examples/callbacks/main.go:94-98, SECURITY.md:125, SECURITY.md:161-166 and context7.json:24 assert Go has **no** capped async-Result parser / "no SDK-side cap to audit", and the shipped Go example hand-rolls uncapped `json.Unmarshal` (:98, no MaxBytesReader). Reality: `ParseAsyncResultBody` is exported, package-root, untagged, caps at 1 MiB pre-parse (go/results.go:270, :287-297), is covered by substantive tests, and was proved reachable+capping from an external module (a 1,048,604-byte body rejected). The README's Go async snippet (README.md:414-421) likewise teaches the uncapped `json.Unmarshal`. Landed in c31795a with no CHANGES.md entry; go/results.go:15-23's own doc correctly points at the parser, so the artifacts disagree with their sibling file. Drift direction is safe (docs understate code) but the example teaches the uncapped pattern and context7.json feeds the false claim to coding agents | Verified all locations + grep + wave-2 reproduction. **Correction of record:** the docs auditor cited `go/README.md:94-96` as a denial site — verified false (those lines are the STK handler); the README is implicated only via its async snippet at :414-421 | open |
| D2 | **HIGH** | confirmed | Go snippet does not compile | go/README.md:124 `paid = settle(order, rcpt, res.Amount())` passes a two-value call as the third of three arguments — Go permits a multi-value call only as the sole argument; the Go quick-start exemplar fails to build (`multiple-value res.Amount() in single-value context`). `Amount()` returns `(int64, bool)`; the sibling example (go/examples/callbacks/main.go:69) does it correctly | Verified snippet + signature | open |
| D3 | **HIGH** | confirmed | TS snippets do not typecheck | README.md:370 and typescript/README.md:91 pass `result.mpesaReceiptNumber()` (`string | null`, typescript/src/callbacks.ts:293) and `result.amount()` (`number | null`, :262) into `settle(order, receipt: string, amount: number)` (README.md:377, typescript/README.md:98) — two TS2345 errors under the repo's own strict tsconfig. Reproduced by the reviewer by compiling the snippet against the repo's compiler options | Verified signatures + reviewer's compile | open |
| D4 | MEDIUM | confirmed | env-var matrix wrong | README.md:57 and README.md:689 (FAQ) claim TypeScript's `MPESA_ENVIRONMENT` accepts "exactly sandbox or production" and the env var does not accept `prod`. Code: typescript/src/client.ts:917-941 — when no explicit arg is given, `raw` IS the env var and `"prod"` is an accepted switch arm; tests pin it (typescript/test/client.test.ts:138-144, :326-329) | Verified the switch + test names | open |
| D5 | MEDIUM | confirmed | behaviour-guarantee table wrong | README.md:62-63 and README.md:592 claim "values ≤ 0 are clamped back to 30 s in all three engines". Python **refuses**: python/mpesa/client.py:372-375 raises `ValueError` on non-positive/non-finite `timeout_seconds` (deliberate, pinned by python/tests/test_client.py:477-485). Go/TS do clamp | Verified Python guard + test | open |
| D6 | MEDIUM | confirmed | SECURITY.md scope table wrong (2 engines) | SECURITY.md:119 + :129-132 state Python `close()` does no token erasure and TS has no `close()`. Reality: TypeScript has `close()` aborting in-flight requests (typescript/src/client.ts:982-996); Python's `close()` clears the cached bearer (python/mpesa/client.py:399-412 → auth.py:233-249) — changed after the doc was written (git: 3d812af "fix(python): close clears bearer"). SECURITY.md calls itself "the authoritative scope" | Verified all symbols; the same false claims appear in context7.json:24 (finding D7) | open |
| D7 | MEDIUM | confirmed | agent-facing doc false claims | context7.json:24 tells coding agents "Python close() does not erase tokens, and Go has no SDK-side async-result cap" — both false (see D1, D6). The SPKI-pinning clause of the same rule is correct | Verified file + both code facts | open |
| D8 | MEDIUM | confirmed | CHANGES.md claim vs examples | CHANGES.md:11 claims all three callback **examples** "gate on the URL token first, cap bodies, dedup, mark pending reconciliation and ACK malformed bodies". The files the README example table links as "Callbacks + settlement" (go/examples/callbacks/main.go, python/examples/callbacks.py, typescript/examples/callbacks.ts) are parser demos over canned constants: no token gate, no body cap, no dedup, no ACK, no reconcile — only the engine READMEs carry the full handlers | Verified by reading all three example heads + their `main()` shape. **Correction of record:** the adversarial reviewer's "checked-clean" claim that the examples follow the safe pattern conflated them with the README handlers | open |
| D9 | MEDIUM | confirmed | snippet does not run | README.md:323-324 and python/README.md:106-107 call `json.dumps(...)` with no `import json` in the snippet's imports (README.md:265-266, python/README.md:51-52) — `NameError` at the settlement write, contradicting README.md:73 "Every snippet below is complete enough to run" | Verified snippet text | open |
| D10 | LOW | confirmed | stale line reference | CHANGES.md:51 cites `typescript/src/index.ts:95` for the `NotDispatchedError` re-export; the actual export is at index.ts:86 (verified) | Verified | open |
| D11 | LOW | confirmed | over-general claim | README.md:65 says all three env loaders "read the four `MPESA_*` variables". Go's `ConfigFromEnv` requires only key+secret; shortcode/passkey are optional (go/env.go:44-46 `readOptional`) — a Go user then fails later at STK Push with the passkey error | Verified env.go | open |
| D12 | LOW | confirmed | cross-engine snippet inconsistency | README.md:286 (Python) uses `str(result.classify())` → `"ResultClass.INDETERMINATE"`, while README.md:351/:217 (TS) `String(result.classify())` → `"indeterminate"` — the parallel dedup-key snippets build different key components for identical inputs | Verified enum kinds (python/mpesa/classification.py:27 plain enum; TS string enum) | open |
| D13 | LOW | confirmed | masking divergence | README.md:65 claims consumerKey is "masked to first-4/last-4 in all three engines"; the shapes diverge at the edges (Go: empty→`""`, ≤8 runes→`****`; TS: ≤8→`****` incl. empty; Python: 1–7 runes → same-length `*` run, documented at python/mpesa/config.py:50-52) | Verified Go/TS shapes | open |
| D14 | INFO | note | pseudo-code gap | README.md:469 B2C Python snippet references an undefined `client` (pre-existing pseudo-code; the Go equivalent at :493 likewise) | Verified | open |

## Money path / engine correctness

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| M1 | **REJECTED (wave-2)** | rejected | Go daily-ledger ordering | Two agents reported "Go burns the daily reservation before derivation". The ordering asymmetry is real (Go `checkDaily` → `GeneratePassword` at go/client.go:1525→:1531; Python derives first at client.py:696-701; TS derives before `_enforceLimits` at client.ts:1334-1342), and Go has no rollback on the derivation error. **The impact claim is refuted**: the blank-passkey path is unreachable (guarded at :1510), and the only surviving derivation error — a zero injected clock — keys the ledger to `"0001-01-01"` (go/client.go:948 + go/limits.go:300-301), a bucket no real-day request can ever spend from; the ledger rolls **forward-only** (go/limits.go:334-337), so the next live-clock request discards that bucket entirely. Wave-2 empirical proof (real compiled module): a zero-clock attempt charges "0001-01-01"; the next real-day request PASSES the gate and reaches dispatch — no real-day quota is ever lost. The reverse order would instead produce a spurious denial (recorded as M17) | Ruled out by: day-key bucketing + forward-only roll (go/limits.go:300-337), verified by execution | rejected |
| M2 | **HIGH** | confirmed (wave-2 verified; process-death proof) | TS process-kill on hostile upstream | `resp.body?.cancel()` is unguarded on the Content-Length over-cap path: typescript/src/client.ts:1190 and typescript/src/auth.ts:565 (OAuth leg). No `process.on("unhandledRejection")` handler exists anywhere in `src/` (only in tests), and the floated promise sits in a `try/finally` that attaches no handler. A real undici response whose body stream errors (TCP reset after headers — the normal way an over-cap advert arrives) returns a rejected promise from `cancel()` → unhandled rejection → **process termination** after the typed 413 was already delivered (reproduced end-to-end: caller observed the 413, process exit code 1, both legs, real socket). The streamed path in _bounded-read.ts guards its cancel (:127/:137) and the repo PINS the rejecting-cancel case as an anticipated condition (test/audit-core.test.ts:100-124) — the two Content-Length sites simply omit the same guard, and their tests use healthy bodies so the hazard is invisible | Verified both call sites + wave-2 A/B probe on real undici + end-to-end process-death reproduction | open |
| M3 | MEDIUM | confirmed | TS validate-vs-send | `stkPush` validates the **trimmed** shortcode shape (typescript/src/client.ts:1294-1304) but the payload/Password use the **untrimmed** `r.businessShortCode`/`r.partyB` (:1334-1338, :1347-1359). `" 174379 "` passes the gate and ships padded; Go rejects untrimmed (go/requests.go:626), Python trims and uses the trimmed value. `stkQuery` does trim (:1415) — internally inconsistent | Verified all cited ranges | open |
| M4 | MEDIUM | confirmed | Go internal inconsistency | `PartyA`/`ReceiverParty` shape gates: Go uses `requireNonEmpty` on B2C (go/requests.go:773), TransactionStatus (:818), AccountBalance (:886) but `requireShortcode` on B2B (:1081) and Tax (:1215); Python gates all five (`_shortcode("PartyA")` at requests_async.py:133/212/344/431/535). **Not a new cross-engine divergence** — contract/known-divergences.md:48 already records "B2C PartyA: Python only"; this is Go's internal inconsistency on the same field | Verified all gate sites | open |
| M5 | MEDIUM | confirmed | Go Remarks printable gate | `Remarks` is length-capped only on B2C (go/requests.go:781), TransactionStatus (:821), Reversal (:865), AccountBalance (:889) — no `requirePrintable` — while B2B (:1099) and Tax (:1233) call it and Python gates all six (`_free_text`). Control characters in a gateway-echoed field reach downstream logs | Verified all eight sites | open |
| M6 | MEDIUM | confirmed | Go latent redaction trap | `stkPushPayload.GoString()` = `redactCredentials(p, "Password")` (go/client.go:1608-1610); because `stkPushPayload` embeds `STKPushRequest` and JSON flattens embedded fields, `CallBackURL` lands at the map top level and is NOT redacted (reproduced by structural probe). The outer method shadows the embedded `STKPushRequest.GoString()` (requests.go:34) which does redact it. **Latent**: the type is unexported and the live path marshals via `json.Marshal` (which bypasses `fmt.Formatter`) — no live leak today | Verified code + embedding semantics | open |
| M7 | MEDIUM | confirmed | QR Size gate | go/requests.go:982-988: `strconv.Atoi` accepts non-canonical forms (`"+300"` ships verbatim; Python's `isdigit` and TS's `/^\d+$/` reject it) and there is no length cap (Python caps 12 digits; documented rationale at requests_sync.py:750-758) | Verified code | open |
| M8 | LOW | confirmed | Environment alias | Go `Environment.BaseURL()` (go/enums.go:18-23): any value other than exactly `Production` silently resolves to the **sandbox** URL — `Config.Validate`'s allowlist cannot detect an out-of-range enum value (e.g. 2 from an untrusted marshalled config). Fail-safe (no real money), operationally hazardous | Verified enum + alias logic | open |
| M9 | LOW | confirmed | trimmed-check / untrimmed-wire | go/requests.go:781/:821/:865/:889 measure `len(strings.TrimSpace(r.Remarks))` but ship the untrimmed value (a 102-byte Remarks with 2 leading spaces passes and ships 102 bytes); Python explicitly fixed this class (requests_async.py:209-211 comment) | Verified code | open |
| M10 | LOW | confirmed | IdentifierType gates | `IdentifierType`/`RecieverIdentifierType` have printable+12-cap gates on B2B (go/requests.go:1107-1118) and Tax (:1268-1279) but none on TransactionStatus, AccountBalance, Reversal in Go; Python gates all three. TxStatus/Reversal caps are already in known-divergences.md:50 ("Python only"); AccountBalance is not | Verified gate presence per site | open |
| M11 | MEDIUM | confirmed | TS typed-error taxonomy | `parseAsyncResult` (typescript/src/types.ts:815-816) and its delegate `parseAsyncResultJson` (:906) throw raw `TypeError` on malformed shape, while `parseAsyncResultBody` (:1211) throws `MpesaDecodeError` — contradicting index.ts:47-49's "never as raw SyntaxError/TypeError escaping the MpesaError contract". A `catch (e instanceof MpesaError)` caller crashes on a forged callback | Verified both entry points | open |
| M12 | MEDIUM | confirmed | unrecorded 3-way divergence | Async-Result required scalars: TS requires only `["ResultCode","ResultDesc"]` (typescript/src/types.ts:923), Python requires all six and raises naming the missing ones (python/mpesa/results.py:199-205), Go's `json.Unmarshal` errors on none (go/results.go:29-56). Structurally identical to the recorded "STK callback without ResultDesc" entry but with **no** entry in contract/known-divergences.md | Verified all three | open |
| M13 | LOW | confirmed | TS closed-client quota | TS `_enforceLimits` accrues (typescript/src/client.ts:1051-1053) before the closed-client check (:1110), and the refund hook covers only OAuth transport failures — Go has the same order (`checkDaily` → `post` → `ErrClientClosed` is not `ErrNotDispatched`); Python checks open first (client.py:690) | Verified Python + TS orders | open |
| M14 | LOW | confirmed | stale divergence row | contract/known-divergences.md:51 says QR `Size` digit-length cap is "Python only (Go/TS: numeric parse only)" — TS now enforces `/^\d+$/` with no length cap (typescript/src/client.ts:2341-2351), so the row is wrong about TS | Verified row + code | open |
| M15 | LOW | confirmed | TS doc-vs-code | typescript/src/callbacks.ts:117-118 documents `ResultCode` normalization (`"0.0"` → `"0"`) the code does not perform (`coerceWireString` passes strings through; `"0.0"` survives while `classify()` still says SUCCESS) | Verified comment + reviewer's execution | open |
| M16 | INFO | note | TS hygiene | Dead condition at typescript/src/client.ts:1136 (`businessAttemptDispatched` can't be true there; set only at :1207); enum class objects not frozen at runtime (instances and `ALL` are) | Verified | open |
| M17 | LOW | confirmed (residual from M1's refutation) | Go false-positive denial + ordering hygiene | Under a zero injected `Config.Now()`, Go's `checkDaily` keys the ledger to `"0001-01-01"` (go/client.go:948) — and if the clock recovers before the *next* call, that bucket's used amount can produce a **spurious daily denial** for the real day (wave-2 sequence B2: a live-clock amount 6 request rejected with "daily total 11 exceeds max 10" although no real-day spend occurred — the 5 came from the zero-clock bucket before the forward roll). Also the divergence itself (Go accrues before deriving; Python/TS derive first) is a parity-hygiene item worth a one-line ordering tidy-up. No quota is lost (see M1's rejection) | Wave-2 empirical sequence + code | open |

## SSRF / URL validation (cross-engine)

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| SS1 | MEDIUM | confirmed (wave-2 verified; scope wider than first recorded) | Python fail-open | Signed numeric hosts fail OPEN in Python: `_inet_aton_part("-1")` falls through the octal and digit branches to `_NotNumericHost` (python/mpesa/requests_sync.py:142-144) — and `_NotNumericHost` is **not** a `ValueError` (verified via `__mro__`), so the fail-closed `except ValueError` branch at :357 structurally cannot fire; `_ip_literals` returns `[]` (:290) → `_non_routable_reason` sees an empty list → `_url` accepts (:356-364). Reproduced: `http://-1/`, `https://+1/`, `http://-1.1/`, `http://1.-1/` (one non-numeric part short-circuits the WHOLE host to "DNS name"), `http://-1.example.com/` all ACCEPTED; only `_BadNumericHost` shapes (`0x-1`) fail closed. Go rejects (`numericHostShapeRe` explicitly names the sign forms, go/requests.go:379; pinned green) and TypeScript rejects via `/^[+-]\d+$/` (typescript/src/client.ts:321; reproduced). No test pins the shape. glibc `inet_aton("-1")` = 255.255.255.255, `"+1"` = 0.0.0.1 — constrained exploitability, but a fail-open break in a documented-fail-closed parity surface, unrecorded in contract/known-divergences.md | Verified all three code paths + wave-2 reproduction | open |
| SS2 | LOW | confirmed | Python fail-open (trailing-dot form) | `http://-1./` also accepted by Python (same path: `rstrip(".")` at requests_sync.py:284 preserves the sign shape → non-numeric → `[]` → DNS name) while Go/TS reject `http://-1/`. Same one-line fix as SS1 | Verified code path | open |
| SS3 | LOW | confirmed | TS control characters | TypeScript `requireURL` checks only `/\s/` (typescript/src/client.ts:401) — `\s` does not cover C0 controls, and WHATWG `new URL` strips/percent-encodes them, so a NUL/control byte in path/fragment passes validation (e.g. `"\x00http://example.com/"` → host example.com). Go rejects (`net/url: invalid control character in URL`) and Python's `_URL_RE` rejects `[^\s\x00-\x1f]+`. 3-way divergence, unrecorded | Verified the guard + both sibling behaviours | open |
| SS4 | LOW | confirmed | Python `%`-host passthrough | A `%`-delimited tail on a non-IPv6 host (`8.8.8.8%09`, `127.0.0.1%xy`) is neither stripped (zone strip gated on `:`, python/mpesa/requests_sync.py:280-283) nor rejected — it passes the blocklist as an opaque "DNS name" to the resolver. Go rejects any `%` outright (go/requests.go:554 — verified) and TS slices at the first `%`. The in-code comment (:277-279) explains the IPv4-`%` intent but the implementation neither normalizes nor rejects. Resolver-level exploitability unproven (needs a live probe) | Verified all three; recording the network consequence as unvalidated | open |
| SS5 | REJECTED | — | dist/ supply chain | Agent claim: "typescript/dist/ is committed to the repo and contains compiled copies of the audited surfaces" | Ruled out: `git ls-files typescript/dist` → **0 tracked files**; `git check-ignore` confirms dist is gitignored (the 0.4.0 report's note agrees). The npm tarball is built from src by `prepublishOnly` — not a committed-code divergence | rejected |

## Cross-engine drift (final report; the rest of the parity surface verified clean)

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| W1 | **HIGH** | confirmed (wave-2 verified; full requireURL trace + end-to-end reproduction) | TS URL validator accepts `https:///host` | `new URL("https:///cb")` parses to `hostname:"cb"` (WHATWG's special-authority-slashes state skips all slashes — verified by executing node), so TypeScript's non-empty-host guard (typescript/src/client.ts:426-429) passes; the full `requireURL` trace (client.ts:391-477) shows every later check passes for a DNS-name host — the custom `authority` recomputation at :421-422 yields `""` for this shape, so its `@`-check is vacuous (the same blind spot would admit `https:///user:pass@host/`). Reproduced end-to-end on a fresh compile with an injected fetch: `https:///cb`, `https:///internal.example/cb`, `https:////cb` all reached dispatch, while IP-literal and localhost forms are correctly rejected (the literal guard itself works). Go rejects (pinned green at go/requests_wire_test.go:258) and Python rejects (pinned at python/tests/test_url_ssrf_hardening.py:174); TypeScript has **zero** coverage for this shape. Same class as the historical trailing-dot TS SSRF bypass; the accepted forms need an attacker-resolvable DNS name, but the documented "identical blocked set" contract (SECURITY.md:122/:134-141) is breached | Verified node parse + wave-2 trace + sibling pins | open |
| W2 | MEDIUM | confirmed (wave-2 verified; narrowed) | TS spurious empty wire key | TypeScript sends `"TransactionID": ""` where Go omits (`omitempty`, go/requests.go:116) and Python drops (`_clean`, python/mpesa/requests_async.py:222): TS gates on `!== undefined` (typescript/src/client.ts:1805-1810; same shape at :1808 for originalConversationID) while the runtime XOR check uses **truthiness** — two different definitions of "present". Live wire body captured: `{transactionID:"", originalConversationID:"..."}` puts both keys on the wire. **Narrowing from wave-2:** the type-level XOR (types.ts:120-124) blocks a typed caller, and an empty-string *alone* is correctly rejected at runtime (client.ts:1775-1777) — so the divergent body is reachable only from untyped JS callers or an `as` cast. The comment at client.ts:1773-1774 says the XOR checks exist to "guard JS callers", so the guard is real but the payload builder uses a different predicate. Same class as the unfixed 0.4.0 item #20 | Verified TS gate + Go tag + Python `_clean` + live capture + wave-2 narrowing probes | open |
| W3 | LOW (severity corrected by wave-2) | confirmed | Go lacks URL whitespace gate (parity gap, not a security hole) | Python (`_URL_RE`, python/mpesa/requests_sync.py:51/:334) and TypeScript (`/\s/`, typescript/src/client.ts:401-403) reject embedded whitespace in URLs; Go's `requireURL` (go/requests.go:517-594) has no whitespace gate. Measured divergence: space in path/query/fragment, and NBSP (U+00A0) / U+2028 anywhere including the host — ACCEPT in Go, REJECT in Python/TS. **Wave-2 narrowing:** Go's `url.Parse` already rejects TAB/LF/CR and a space in the HOST, so the classic CRLF header-injection vector is NOT exploitable in Go; the existing Go pin (requests_wire_test.go:262, space-in-host) covers that. The residual is a contract-parity gap: identical integration code fails at a different layer — the class the repo's own divergence doc treats as a documented row, not a defect | Verified Go's guard composition + wave-2's 9-form three-engine measurement | open |
| W4 | LOW | confirmed | `[::ffff:0:127.0.0.1]` asymmetry | TypeScript slices the last colon-delimited segment of a mapped IPv6 host and blocks `::ffff:0:127.0.0.1` (typescript/src/client.ts:374-380); Go's `To4()` and Python's `ipv4_mapped` do not map that form, so both ACCEPT. Asymmetric toward strictness (TS false-rejects an exotic but legitimate endpoint); not a real-world SSRF hole. Likely a `known-divergences.md` entry rather than a code change | Verified TS slicing + the Go/Python mapping semantics | open |
| W5 | INFO | note | unit asymmetry unlisted | The free-text length-unit asymmetry (bytes in Go / characters in Python / code points in TS) is recorded in contract/known-divergences.md:323-331 only for `PayerName` and error-envelope caps — not for STK Push `AccountReference` (12) / `TransactionDesc` (13), which carry the same asymmetry. No money-path divergence demonstrable (gateway tolerates ~182 chars on TransactionDesc) | Verified caps in all three engines | open |
| W6 | LOW | confirmed | doc drift re-opened | `docs/apis/dynamic-qr.md:66-67` names methods `GenerateQR(req)` / `generateQr()` — neither matches any engine (`GenerateQRCode` / `generate_qr_code` / `generateQRCode`). Identical to the 0.4.0 report's item #23, never fixed | Verified doc text vs engine names | open |

## Python engine

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| P1 | MEDIUM (was HIGH; severity corrected by wave-2) | confirmed | total-deadline control ineffective (bounded overrun) | The slowloris watchdog cannot interrupt a blocked read: `_expire` calls `response.close()` (python/mpesa/_limits.py:134-142) and the docstrings (_limits.py:98-99, client.py:596-599) claim this "INTERRUPTS the blocked read" — it does not (mechanism chain verified in the installed urllib3 source: close() reassigns `fp` but never reaches the reader's in-flight C call; closing/shutting down a socket with a blocked `recv` does not wake it — reproduced on real sockets: deadline 0.05 s → TimeoutError at 0.516 s, i.e. the per-read timeout fires, not the deadline; the pinned test test_audit_regression.py:243-255 cannot catch it because `_TricklingResponse.close()` releases the read by construction). **Wave-2 severity correction:** the overrun is **bounded, not unbounded** — both call sites always hand `requests` a finite read timeout (client.py:609, auth.py:516, validated finite at client.py:364-376) which urllib3 applies per recv, so the deadline always lands first and the SDK still surfaces its typed `TimeoutError`, just late (worst case ≈ deadline + one read timeout ≈ 2× nominal). What remains: (a) the docstrings mechanically describe a control that does not work; (b) a bounded latency divergence from Go (http.Client.Timeout) and TS (AbortController), unrecorded in contract/known-divergences.md; (c) the pinned test provides false assurance | Verified code, docstrings, test-fake shape, both call sites + wave-2 real-socket reproduction and urllib3 source trace | open |
| P2 | MEDIUM | confirmed | injected-session isolation incomplete | `copy.copy(source)` (python/mpesa/client.py:325-326) shallow-copies `__dict__`; only `headers`/adapters/cookies/proxies/auth are rebound (verify/trust_env at :358-359). The caller's `hooks` and `params` stay shared by reference — a caller response hook runs on every SDK Daraja request and sees the `Authorization: Bearer` header and full gateway body; a retry-style hook on a non-idempotent B2C/B2B POST is a duplicate-payment hazard introduced from outside the SDK; caller `params` silently append to every Daraja call. Contradicts the isolation promise at client.py:247-259. Go rebuilds a hardened transport from scratch (go/client.go:809-865) | Verified the clone + the isolation comment block at :329-330 | open |
| P3 | LOW | confirmed | timeout divergence (code side of D5) | python/mpesa/client.py:363-376 raises `ValueError` on non-positive/non-finite `timeout_seconds` while Go clamps (go/client.go:799-801) and TS clamps (typescript/src/client.ts:813-815) — the undocumented divergence behind D5; neither recorded in contract/known-divergences.md nor the Python README | Verified code both sides | open |
| P4 | LOW | confirmed | unbounded free-text fields | Three request fields bypass the shared validator set: `occassion` (python/mpesa/requests_async.py:99→:150), `occasion` (:179→:230) flow into the payload with only None/"" dropping, and `receiver_party` gets `_require` only — no shape/length bound (:280, :296) — while the docstring at requests_sync.py:224-226 claims "ONE rule for every free-text field" and the same file bounds comparable fields | Verified all sites + docstring | open |
| P5 | LOW | confirmed | env parsing edge | python/mpesa/client.py:299: `MPESA_ENVIRONMENT=""` is treated as unset (sandbox) but `"   "` becomes a hard `ValueError` at construction (`Environment.from_config` has no strip) — one engine crashes at startup on a padded env file | Verified line + from_config semantics | open |
| P6 | INFO | note | error rendering | `repr()`/`%r` of a non-envelope `MpesaError` shows `MpesaError(500, None, None, None)` — `args` are frozen at super().__init__ (python/mpesa/exceptions.py:164) before the generic message substitution at :215; `str()` renders correctly. Traceback renderers/APM agents that use `%r` lose the message | Verified quote; no security/money impact | open |
| P7 | INFO | note | cap overshoot | read_capped aborts after up to MAX_BODY_BYTES+65535 bytes (check after chunk append, python/mpesa/_limits.py:160-166), not the "MAX+1" its docstring and Go's LimitReader claim — bounded and harmless, docstring overstates | Verified code | open |
| P8 | INFO | note | ACK echo edge | `_ack_body_with_originator` (python/mpesa/client.py:148-150) rewrites an *empty* `"OriginatorConversationID": ""` echo although the docstring says a present value is never overwritten — safer behaviour, contradicts the sentence | Verified code | open |

## Limits / amounts / settlement (verified clean where noted)

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| L1 | LOW | confirmed | docs: limits buckets | `docs/apis/limits.md:10-17` lists six of the nine service buckets — `b2b`, `tax`, `bill` (all implemented and tuned independently: go/limits.go:94-96; python/mpesa/limits.py:213-221; typescript/src/limits.ts:58-62) are missing, and `default` is mis-described. Consequence: a merchant on an approved higher B2B/Tax/Bill tier raises `default` and the B2B ceiling does not move (go/limits.go:173-194 routes per-service) — error messages point at `limits.b2b.*` paths the doc never documents | Verified doc table + Go routing | open |
| L2 | LOW | confirmed | Go env parsing | go/env.go:52-60 reads `MPESA_ENVIRONMENT` raw — no `TrimSpace`/`ToLower` — so `" sandbox"`, `"Production"`, `"PROD"` fail hard in Go while Python (enums.py:61) and TS (client.ts:917) normalize first. Fail-closed, but a trivially reachable deployment break and a 3-way parity divergence. The env.go:21 docstring "All four values are TrimSpace'd" reads as a blanket guarantee | Verified code + docstring | open |

## Transport / TLS / tokens

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| X1 | MEDIUM (conditional) | confirmed | TS TLS guard scope | (a) `assertTLSVerificationEnabled` runs once at construction (typescript/src/client.ts:810 — only call site) while Node re-reads `NODE_TLS_REJECT_UNAUTHORIZED` per connection, so a runtime `process.env` flip escapes it (precondition: in-process code execution/rogue module); (b) `TokenManager` is a public export (typescript/src/index.ts:86) that mints its own Basic-auth OAuth leg (typescript/src/auth.ts:527-551) with **no guard at all**. Python re-checks effective `verify` immediately before every OAuth GET (python/mpesa/auth.py:504-508) | Verified all cited lines + grep (guard: 2 matches) | open |
| X2 | LOW | confirmed | TS over-strict falsy set | typescript/src/client.ts:594-600 rejects `""`, `"false"`, `"no"`, `"off"` — spellings Node treats as **secure** (Node disables verification only on exactly `"0"`) — so a legitimate integrator gets an unactionable construction failure. Fail-closed; availability only | Verified code + Node semantics | open |
| X3 | LOW | confirmed | Python business-leg asymmetry | python/mpesa/client.py:607-611 does not re-assert `verify` at request time while the OAuth leg does (auth.py:504-508); construction forces `verify=True` on the SDK's own clone (client.py:359), so the residual needs the SDK's private session mutated — asymmetry, not exploitable | Verified all cited lines | open |
| X4 | INFO | note | Go ambient env trust | Go's SDK-owned transport clones `http.DefaultTransport` and re-sets `Proxy: http.ProxyFromEnvironment` (go/client.go:659-668), so ambient `HTTPS_PROXY`/`SSL_CERT_FILE` can reroute/downgrade the Go engine's TLS destination; Python forces `trust_env=False` (client.py:358) and TS has no env pickup. Documented deliberate choice (proxy/root-CA inheritance) — recorded for cross-engine awareness | Verified grep hits + Python line | open |
| X5 | LOW | confirmed | no local secret gate | No `.pre-commit-config.yaml` exists; the CI gitleaks gate (full history, hardened) catches leaks before merge, but the value already exists in the developer's local commit and any push before the PR gate runs | Verified absence | open |

## CI / supply chain / packaging

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| C1 | **HIGH** | confirmed (wave-2 verified) | required-gate integrity scope | required-checks.yml hashes **only its own file** (`WORKFLOW_PATH=".github/workflows/required-checks.yml"`, :171; single sha256 compare at :200-205) against `origin/main`, then judges the four check **names** with no provenance (`EXPECTED_CHECKS` :122, only `{name,status,conclusion}` read :238, name-based selection :263 — no filter on check_suite/workflow/run URL). A PR that edits `ci.yml` (adds `continue-on-error` to `security`, deletes a scan step) or adds a workflow with a job named `security`/`go` produces four green-named check runs from the PR head, and `required` goes green → promote.yml arms develop→main. No in-repo mechanism blocks a PR touching ci.yml: CODEOWNERS needs ruleset enforcement (not verifiable in-repo), and live main has no CODEOWNERS and no integrity check at all (see Process state) | Verified all cited lines + wave-2 refutation pass (fetch sources, gate-runs-from-PR-head analysis) | open |
| C2 | **HIGH** | confirmed (wave-2 verified) | live release pipeline is the weak version | The `publish-pypi.yml` on live `main` is the 54-line version: `actions/checkout@v4`, `actions/setup-python@v5` (tag-pinned, not SHA), `python -m pip install --upgrade build` (unpinned), `pypa/gh-action-pypi-publish@release/v1`, no skip-if-exists, no build/publish job split (the building job itself holds `id-token: write`), no twine check, no concurrency group, no artifact upload, and the tag-version check is gated so the manual trigger skips it. The working tree's hardened version (SHA-pinned, idempotent, ~210 lines) **has never executed**: every hardening commit is local-only (see Process state below) | Verified by fetching the live file (coordinator) + wave-2 verifier's line-by-line diff | open |
| C3 | MEDIUM | confirmed | publish re-run protection | The live publish workflow has no skip-if-exists logic (verified in the fetched file); CONTRIBUTING.md:85's "A genuinely failed first publish still attempts the upload" is impossible against immutable PyPI filenames. The audited version's byte-comparison skip (publish-pypi.yml:144-204 in tree) is correct but untested and not on main. (Run-history interpretation — attempts 1-2 uploaded — is `needs_validation`: logs need auth) | Verified live file + tree version | open |
| C4 | MEDIUM | confirmed | published sdist has no LICENSE/CHANGES | python/MANIFEST.in `include LICENSE` / `include CHANGES.md` are no-ops — python/ contains neither file (both live at repo root). **Verified on the live artifact**: downloaded `mpesa_daraja_core-0.9.0.tar.gz` from PyPI — contains README/setup.py/mpesa/ but no LICENSE, no CHANGES.md. A distributed payments SDK declaring MIT whose archive omits the license text | Verified locally + by downloading and listing the published tarball | open |
| C5 | MEDIUM | confirmed (wave-2 verified, gitleaks source-checked) | gitleaks allowlist over-broad | ci.yml:240-250's global `[[allowlists]] paths` (no `targetRules`) exempts `docs/`, `examples/`, `README.md`, `SECURITY.md`, `python/tests/`, `typescript/test/` from **every** detector incl. `useDefault` rules — verified against gitleaks v8.30.1's own source: `detect.go` runs `checkCommitOrPathAllowed` **before any rule** and skips the whole file, so the narrow placeholder regexes at ci.yml:235-237 (and the custom `mpesa-credential-value` rule at :222-228) never apply in those paths. A real consumer secret pasted into docs/examples/README passes the hard gate, contradicting SECURITY.md's own "never commit credentials" enforcement | Verified config text (coordinator) + wave-2 source/doc refutation pass | open |

## ⚠️ Process state — verified by git inspection (coordinator + wave-2)

The working tree is on **`fix/security-phase1`, unpushed**: `origin` holds only `main` and `develop`, both at `db9298f`; `merge-base --is-ancestor HEAD origin/main` exits 1 (verified by the coordinator). Every hardening commit (PyPI OIDC split, gate-integrity check, CODEOWNERS, gitleaks + CodeQL, App-token promote, idempotent publish) exists **only in local branches**. Consequences, each verified against `origin/main` or live fetches:

- Live `main` has **no gate-integrity check** (grep on origin/main's required-checks.yml: zero integrity lines), **no gitleaks**, **no CodeQL**, **no CODEOWNERS** (raw fetch → 404), and promote.yml still falls back to the long-lived `PROMOTE_PAT` (`secrets.PROMOTE_PAT || secrets.GITHUB_TOKEN`).
- So C1/C5/C7 as recorded are, for the *live* pipeline, if anything **understated**: the live pipeline is strictly weaker than the reviewed files.
- **Action implied for the owner (not a code defect):** push the hardening branch and complete the SECURITY.md:74-85 ruleset items (`required-workflow` sourced from the default branch, CODEOWNERS review enforcement) before relying on any of the C-series controls. The reviewed-and-verified hardening is correct but not in force.
| C6 | MEDIUM | confirmed | tag not checked against main | Neither the live nor the tree `publish-pypi.yml` verifies the tag is an ancestor of `main` (grep: no merge-base/compare); validate only checks the tag exists remotely and matches `setup.py --version`. SECURITY.md:107-108 requires "cut a release tag from main only" — unenforced mechanically; a tag on an unreviewed ref publishes via the `push: tags` trigger | Verified absence in both versions | open |
| C7 | MEDIUM | confirmed (wave-2 verified) | no Python SCA gate | The `security` job runs govulncheck (Go), bandit (Python SAST), npm audit (TS), CodeQL — **no dependency scanner for Python** (no pip-audit/safety/osv-scanner/trivy/`pip check` anywhere in the repo or any live workflow), while `requests`+`cryptography` are the only production runtime deps, resolved unpinned from ranges at ci.yml:83. Dependabot pip is weekly *version-update* PRs to `develop`, not a PR gate; CodeQL SAST carries no PyPI advisory data (and the job runs `upload: never`). Found independently by three agents | Verified the security step list + wave-2 refutation pass (probed all live workflow names + gitleaks docs/source) | open |
| C8 | MEDIUM | confirmed | Python 3.12 advertised, untested | ci.yml:81 and :286 pin a single `python-version: '3.11'` while python/setup.py:38 declares `python_requires=">=3.11"` and classifiers advertise 3.11 **and** 3.12 (also publish-pypi.yml pins 3.11). A 3.12-only incompatibility ships under a classifier telling pip 3.12 is supported | Verified ci.yml + setup.py | open |
| C9 | LOW-MEDIUM | confirmed | scanner installs not integrity-verified | ci.yml:97 (`ruff==0.16.9`), :341 (`bandit==1.9.4`) and publish-pypi.yml:106-107 (`--upgrade pip` unpinned, `build==1.6.1`/`twine==7.0.0`) are version-pinned only — while gitleaks in the same job IS sha256-verified (ci.yml:207) and npm/govulncheck are covered by lockfile/checksum DB. The pip installs are the unverified gap in a job that also runs untrusted PR code | Verified install lines | open |
| C10 | LOW | confirmed | classifier vs positioning | python/setup.py:61 `Development Status :: 4 - Beta` vs README.md:9 "production-grade" (and the live PyPI PKG-INFO carries Beta). Raised in the 0.4.0 report; never applied | Verified setup.py + live PyPI metadata | open |
| C11 | LOW | confirmed | no npm release automation | No publish workflow exists for typescript/ (five workflows, one PyPI publisher); `prepublishOnly` is the only gate. `@mpesa-sdk/core@0.9.0` exists on npm, so a release happened by a manual path with no CI gate (same for Go: no release workflow, legacy tags only) | Verified workflow list | open |
| C12 | LOW | confirmed | stale dev requirements | python/requirements-dev.txt (`pytest-cov>=7.1.0`) contradicts setup.py extras (`pytest-cov>=6`) and is never read by CI (which installs `-e .[dev]`) | Verified both + ci.yml:83 | open |
| C13 | INFO | note | stale gate comments | required-checks.yml:125-127 says security is "capped at 10 minutes" (ci.yml:187 is now 15) and ci.yml:319-320 says the toolchain is "1.26.10" (both pins and go.mod are 1.26.11). Pins are correct; comments invite future mis-sizing | Verified both comments vs pins | open |
| C14 | INFO | note | packaging hygiene | go/go.sum is committed empty (consistent with zero deps, but noise); publish-pypi.yml:208 pins `release/v1` — a branch tip (currently the claimed commit) so the label comment could mislead; dependabot-auto-merge's `Summary` step prints "production dependency (manual review required)" on a hard `resolve` failure (misleading message on an already-failed job) | Verified all three | open |
| C15 | INFO | note | committed SBOM snapshot | `organization-dependencies.json` is a tracked point-in-time Socket SBOM with no owner/date/regeneration mechanism; nothing in the tree reads it. Harmless today; dangerous if a future reviewer treats it as the inventory of record | Verified no importers | open |

## Tests / quality

| ID | Sev | Verdict | Area | Finding (file:line) | Evidence | Status |
|---|---|---|---|---|---|---|
| T1 | MEDIUM | confirmed | test coverage / money | The 12-digit string-shape cap (`{1,12}` in go/callbacks.go:135, python/mpesa/coercion.py:79, typescript/src/coercion.ts:148 — the rule contract/known-divergences.md:24-25 calls a parity guarantee) is pinned by an executable test **only in Go** (go/money_hardening_test.go:89-90); Python (test_coercion.py:175-177) and TS (money-hardening.test.ts:264-265) assert only the numeric magnitude, so a `{1,12}`→`{1,13}` widening passes both suites. Blast radius narrow (only the exactly-13-digit `"1000000000000"` body changes verdict) | Verified all six locations + both regexes | open |
| T2 | MEDIUM | confirmed | test coverage / Go | `AsyncResultBody.Classify()` (go/classification.go:110-113) has zero test coverage — every `.Classify()` call site in `go/*_test.go` is on `STKCallbackResult`/`STKQueryResponse`; the open remediation item #3 from CODE_REVIEW_REPORT.md:278 | Verified by grepping all `.Classify()` call sites | open |
| T3 | MEDIUM | confirmed | test coverage / Python | The real-`requests.Response` regression class (test_real_response_transport.py — the only file building genuine `Response`/`urllib3.HTTPResponse` objects) covers STK Push + OAuth only; B2C, Reversal, TransactionStatus, AccountBalance, C2B, QR, B2B, Tax, BillManager transport paths are defended by duck-typed fakes — the exact class that once let a live `AttributeError` slip through | Verified: no other python/tests file imports urllib3/Response | open |
| T4 | LOW | confirmed | test integrity | Content-conditional skip on a credential path: python/tests/test_helpers.py:112-113 skips the raw-DER `security_credential` assertion if the fixture is not PEM — currently dead (fixture is PEM), but a fixture replacement silently removes the assertion, contra the repo's own no-skip red-case policy (contract/README.md:194-197) | Verified the guard + fixture format | open |
| T5 | LOW | confirmed | test coverage | Zero fuzz/property tests in any engine (no `func Fuzz` in go/*_test.go, no hypothesis, no fast-check) — the four highest-need parsers (STK callback, async Result, error envelope, balance segments) rely on hand-written tables only | Verified by grep | open |
| T6 | LOW | confirmed | CI / examples | Go and Python examples are never exercised by CI (ci.yml has only "Typecheck examples" at :146-147; zero `import examples`/`runpy`/`subprocess` in python/tests; Go binaries only compile implicitly under `go test ./...`) | Verified ci.yml + grep | open |
| T7 | LOW | confirmed | test quality | python/tests/test_hardening_regressions.py:229-243 couples six assertions to private module globals (`cb_mod._MAX_BODY_BYTES` etc.) and includes `assert callable(mod._check_body_size)` — asserts symbol identity/name resolution, not behaviour | Verified exactly as quoted | open |
| T8 | INFO | note | CI / coverage | Coverage is measured in all three engines but gated nowhere (pytest-cov>=6 at setup.py:57, @vitest/coverage-v8 at package.json:57, `continue-on-error: true` at ci.yml:447) — the ungated state is honest and documented; not a defect | Verified tooling + CI | open |
| T9 | INFO | note | docs truth | CODE_REVIEW_REPORT.md:263 and :126 claim Python/TS coverage is "not measurable — pytest-cov and @vitest/coverage-v8 absent from dev dependencies" — both tools are now in dev deps and both jobs emit coverage; the file is marked superseded, so this is doc drift | Verified both tools present + both stale quotes | open |
| T10 | INFO | note | CI matrix | Single Python version in CI (upgraded to C8 — recorded there at MEDIUM) | — | merged into C8 |
| T11 | INFO | note | test quality | Two self-referential expectation strings in typescript/test/types.test.ts:841 and :849 interpolate `MAX_ASYNC_RESULT_BYTES` into the expected message — mitigated by the literal pin at :887-888, so hygiene only | Verified all three lines | open |

## Rejected / intentional-behaviour records (so re-runs don't re-raise them)

| ID | Claim | Ruled out by |
|---|---|---|
| R-01 | "Callbacks unsigned → SDK defect" | Platform reality; SDK documents the settle-via-query rule; all shipped **README handlers** follow it |
| R-02 | "Go async Result uncapped" as a code gap | The code HAS the cap (D1 records the docs being wrong, not the code) |
| R-03 | "B2C PartyA not shape-gated in Go" as a new divergence | Already recorded in contract/known-divergences.md:48 ("Python only"); recorded instead as Go's internal inconsistency (M4) |
| R-04 | "RSA PKCS#1 v1.5 is weak crypto" | Daraja-mandated wire format; nolint-scoped with rationale; verified implementation is correct in all three engines (2048-bit floor, non-RSA rejection, PEM/DER, 245-byte cap, no password in errors — all verified by execution) |
| R-05 | "Sandbox passkey literal in tests/docs is a leaked secret" | Public test value published on the portal's Test Credentials page (README:25); gitleaks allowlist regex covers it |
| R-06 | "SPKIVerifier compare not constant-time" | Compares a public value (SHA-256 of the server's public SPKI); no exploit |
| R-07 | "TS shared process-wide token cache leaks across instances" | Documented design difference (XLAN-01); injection always yields a private manager — verified by execution (2 default clients → 1 mint; injected clients never consume the shared cache) |
| R-08 | "Go's full raw body to ErrorLogger leaks" | Explicitly marked intentional and test-pinned in contract/known-divergences.md ("do NOT fix"); caller receives only the generic message |
| R-09 | "Python `close()` doesn't erase tokens" | Code changed (3d812af); recorded as the docs being stale (D6), not the code |
| R-10 | "Callback examples don't follow the safe pattern" (adversarial reviewer's opposite claim) | The **examples** are parser demos (D8 records the changelog overclaim); the safe pattern lives in the README handlers and is followed there |
| R-11 | M1 — "Go burns the daily STK reservation when derivation fails" (2 agents) | Impact refuted by wave-2 with an executed probe: the zero-clock case keys the ledger to `"0001-01-01"` (go/limits.go:300-301) which the forward-only roll (go/limits.go:334-337) discards on the next real-day request; blank passkey is guarded at go/client.go:1510. Residual recorded as M17 (false-positive denial), not quota loss |

## Coverage evidence — verified clean (proof of review, unit by unit)

**Money / amounts / settlement** (from the payments audit; ~30 adversarial inputs run through all
three engines): amount grammar agrees on every tested shape (fraction, whitespace, exponent,
10¹² boundary inclusive, 13-digit strings, 2⁵³, Unicode digits, NaN/Infinity, booleans/null);
`verify_amount`/`AmountMatches`/`amountMatches` fail closed identically (absent, duplicate-key,
non-positive, malformed, mismatched); terminal-failure catalog is the same 19 codes everywhere
with no code classified differently; INDETERMINATE never auto-failed; ResultCode zero-equivalents
classify SUCCESS in all three; STK password golden vector (EAT `20210628122408`) matches;
OriginatorConversationID generate-once/reuse-on-retry holds; limits buckets resolve per-service
everywhere (the historical Reversal/QR `default` bug is fixed), unset-inherit vs
0-means-unlimited identical, ceilings resolved once at construction, refund-only-when-not-
dispatched rule agreed, day rollover Nairobi/fixed-offset/forward-only in all three.

**Security surfaces** (adversarial + secret audits): all three README callback handlers follow the
documented hierarchy (token gate → framework body cap → dedup → query → stored-amount gate → ACK
malformed → reconcile); callback-token helpers sound in all three engines (128-bit CSPRNG,
constant-time, both-empty denies, type-strict, TS byte-length pre-guard); Go transport hardening
complete (Unwrap()-chain walk incl. unexported fields, panic/depth/visit-budget fail-closed,
AllowOpaqueHTTPTransport relaxes nothing else, no post-construction transport swap); Python
session hardening on the clone only; Go SPKI pinning additive-only verified against Go 1.26
source; error sanitizers bypass-shape-checked (overlong UTF-8, combining marks, surrogate-split
truncation) — no bypass; errorLogger sink wiring matches the divergence record exactly.

**Crypto** (verified by execution in all three engines): 2048-bit floor enforced before any
encryption; non-RSA rejection (TS exercised by a committed EC P-256 fixture); PEM and DER both
accepted with closed-on-failure; 245-byte password cap; error messages never echo the password;
callback tokens 128-bit CSPRNG with constant-time, type-strict comparison.

**Supply chain / CI**: all 24 `uses:` references are SHA-pinned with no mutable refs; no
`pull_request_target` anywhere; least-privilege permissions verified workflow-by-workflow; no
stored PyPI token (OIDC trusted publishing, `id-token: write` only on the publish job inside
`environment: pypi`); PROMOTE_APP GitHub-App token minted per-job, consumed in one `uses:`-free
step, read-only on the schedule path; fork guards re-asserted in-script with head-SHA TOCTOU
re-reads; the security gate genuinely fails on findings (gitleaks exit-2 over full history with a
sha256-verified binary, govulncheck with GOTOOLCHAIN=local matching the go directive, single-
invocation bandit, npm audit high, CodeQL refusing to pass without SARIF); version-parity gate
verified working across all six literals; TypeScript lockfile fully dev-only with integrity
hashes and no install scripts; npm tarball ships README+LICENSE.

**Go engine tool evidence** (fresh agent): `go vet ./...` clean · `go build ./...` exit 0 ·
`go test -race -count=1 -v .` → 239 tests, 0 failures, 0 race reports · 0.8.0 forced-refresh
single-lock fix verified in place · `Close()` vs in-flight refresh commit race closed and
test-pinned · lock scope never spans network I/O · all 15 endpoints validated before network I/O.

**Test-suite integrity**: all 9 contract fixtures read by all three harnesses via directory glob
(zero single-engine fixtures); duplicate-id detection loud in all three; the red-case policy holds
(zero xfail; exactly one skip repo-wide, recorded as T4); no test asserts a documented-as-wrong
behaviour (the historical wrong-bucket pin is gone); redirect/timeout/Content-Length assertions
present in all three engines; every previously-0%-coverage item from CODE_REVIEW_REPORT.md is now
covered except T2; every divergence-register pin named in known-divergences.md exists on disk.

**TS engine tool evidence** (fresh agent): `tsc --noEmit` clean under strict+exactOptional+
noUncheckedIndexedAccess; 401-retry exactly-once verified by execution (2 attempts, adoption
success-only); body caps both legs; `logSafeRequest` verified against a hostile payload (whole-URL
drop, case-insensitive, recursive, cycle-safe); every regex in src/ anchored with disjoint classes
(no catastrophic backtracking); private token-manager path verified by execution.

**Python engine tool evidence** (agent ran the package copy in temp, Python 3.11.9 + real
requests/urllib3): injected-session hardening verified by probe (verify forced on the clone only,
trust_env=False, auth=None, adapters rebuilt, cookies deep-copied, proxies snapshotted); 401-retry
ordering verified end-to-end incl. `retry_on_unauthorized=False`; daily accrue/rollback exact under
30 concurrent B2C payouts (25 accepted / 5 rejected, ledger correct) with refund only for
pre-dispatch failures; OAuth single-flight: **1 GET for 40 concurrent cold-start callers** and 1 for
40 concurrent forced refreshes; verify fail-closed at construction AND pre-GET; cadence formula
matches Go/TS; SSRF blocked set verified over 39 URL shapes (incl. every inet_aton alias, `%25`
zone id, `localhost.`, CGNAT/metadata ranges); `coerce_amount` verified over 30 inputs (never
rounds); `parse_balance_segments` skips AND counts >2⁵³; `StkCallbackResult.from_json` 1 MiB
UTF-8-byte cap pre-decode; `verify_amount` fail-closed; error envelope coercion/sanitization
correct; the "ONE validator set" claim literally true (requests_async imports all validators from
requests_sync); redirects refused both legs; no Python-specific smells (no mutable defaults, no
bare except, no %-logging, no pickle exposure beyond the documented boundary).

**SSRF/URL-validator evidence** (agent executed the bypass enumeration against all three engines,
not just read): trailing dots (all forms incl. double-dot), every `inet_aton` alias
(`0x7f000001`, `017700000001`, `2130706433`, `127.1`, mixed hex/octal octets), IPv6
expanded/compressed/`::ffff:`-mapped hex tail forms, zone IDs (incl. `%25`), userinfo forms, bare
`localhost` (all cases), port 0/>65535/`:000`/`:65536` with identical `1..65535` semantics,
uppercase scheme, non-default ports, 8192-byte cap in **bytes in all three** — all blocked or
accepted identically EXCEPT the four new divergences recorded as SS1–SS4. Base-URL allowlist: no
injectable path in any engine (enum-typed in all three, re-checked at construction in TS's two
constructors and Go's `NewClient`). Parser fail-closed: no raw `SyntaxError`/`TypeError` escapes any
parser surface; 1 MiB byte caps verified pre-parse with 1 048 577-byte (accepted) and 1 048 582-byte
(rejected) bodies; duplicate keys first-wins everywhere with amount gates refusing any duplicate.
Fail-open audit: no swallowed security-check exceptions anywhere (only the opt-in errorLogger sink
and the TS abort-release loop, both correct). ReDoS: the 0.8.1 linear claim holds — every TS regex
is an anchored character-class scan (no nested quantifiers), Go is RE2-linear, Python is
anchored-fullmatch; measured 1 MiB pathological JSON → 436 ms TS / 1.1 ms Go / ~0 ms Python;
bounded parser allocation under the byte cap (Go's json depth limit trips in 1.1 ms).

**Cross-engine drift evidence** (final agent built a differential harness importing all three
engines' real sources; ~220 adversarial probes): all 15 endpoint wire bodies captured from the real
serialization paths and diffed — **identical key set and key order in all three engines**, with every
documented quirk (`Occassion`/`Occasion`, `RecieverIdentifierType`, `OriginatorCoversationID`,
`Initiator` vs `InitiatorName`, `RefNo` un-aliased) correct in all three; all 12 `CommandID` + other
enum wire values identical (TS deprecated aliases carry canonical wire values); every
`known-divergences.md` validation-strictness row (lines 38-66) re-verified against 0.9.0 source with
**no drift beyond the record**; phone normalization identical across 23 adversarial inputs (same
verdict AND same wire value `254XXXXXXXXX`); amount grammar identical across 46 spellings (verdict
level); shortcode-default injection, OriginatorConversationID auto-fill, Bill Manager blank-omission
and partial-update unset spellings identical; the five response/ack shapes decode identically;
classification failure-code unions identical (19 codes). The drift that exists is confined to the
validator edge cases recorded as W1-W4, SS1-SS4, and the docs defects.

**Working-tree integrity**: `git status --porcelain` verified clean (only this ledger and one
pre-existing untracked plan doc); no staged or unstaged modifications to any tracked file at any
verified point. One agent reported a transient staged-state observation for
`.github/workflows/publish-pypi.yml` during its session; the final state is clean.

---

## Execution status

- **Hunt complete (12/12 reports received):** adversarial/TLS · money paths · secret/redaction ·
  crypto/supply-chain · CI/packaging · docs truth · TS engine · Go engine · test integrity ·
  Python engine · SSRF/parsers · cross-engine drift.
- **Verification wave 2:** three fresh-eyes verifier agents, each of a DIFFERENT type than the
  hunters of the findings it checks:
  - V-C (DONE — `engineering-platform-engineer`): **C1, C2, C7, C5 all CONFIRMED**, with the
    escalation that the live pipeline is strictly weaker than the reviewed files (see Process
    state). It also verified, at gitleaks source level, that the global path allowlist skips
    files before any rule runs.
  - V-A (DONE — `security-penetration-tester`): **S1, D1, W1, SS1 all CONFIRMED**, each with a
    compiled/executed reproduction from an external consumer (no refutation survived). It also
    corrected two recorded claims: S1's mechanism is worse than stated (the unexported named
    field's *contents* print; the value-copy is simultaneously a data race and `go vet`'s
    copylocks is not in the default `go test` subset), and D1's go/README.md:94-96 citation was
    mis-attributed (those lines are the STK handler; the README is implicated via its async
    snippet at :414-421 instead).
  - V-B (DONE — `engineering-code-reviewer`): **M2 CONFIRMED** (process-death proof on both legs);
    **P1 CONFIRMED with severity corrected HIGH→MEDIUM** (bounded ~2× overrun, typed error still
    surfaced late — the docstrings are the real defect); **M1 REJECTED** (impact refuted by an
    executed probe — day-key bucketing + forward-only roll; residual filed as M17);
    **W2/W3 CONFIRMED but narrowed** (W2: untyped-JS-callers only; W3: whitespace/NBSP parity gap,
    no CRLF vector — severity MEDIUM→LOW).
- **Wave 2 complete: 8 of the 9 recorded highs re-verified, 0 overturned, 1 rejected (M1), 2 severity-
  corrected (P1, W3).** One high (C2's live-file half) was verified directly by the coordinator.

---

# PRIORITIZED REMEDIATION PLAN

Ordered by credential/money impact, then blast radius, then fix cost. Every fix direction below was
verified against the live code by the coordinator; each identifies its finding ID in the ledger.

## P0 — before the next release

1. **M2** — two one-line guards: `void resp.body?.cancel().catch(() => {})` at typescript/src/client.ts:1190
   and auth.ts:565, matching _bounded-read.ts:127/137; add a test reusing the audit-core fake-reader
   trick. Closes the only confirmed process-termination path.
2. **S1** — stop the Go `Client` value-render leak: keep `cfg` (or its secret fields) behind a
   non-fmt-printable unexported carrier, or add a value-receiver `Format`; pin with a test that
   renders `*client` and an embedding struct and asserts the secrets are absent. Note the same copy
   is a data race — fixing the carrier fixes both.
3. **Process state / C2** — push `fix/security-phase1` (and `fix/idempotent-publish`): the live
   pipeline currently has no gitleaks, no CodeQL, no gate-integrity check, no CODEOWNERS, and the
   PAT-era promoter. None of the reviewed CI hardening is in force until this lands.
4. **C1** — extend required-checks.yml's integrity hash from its own file to every file under
   `.github/workflows/` (hash-set vs origin/main), and complete SECURITY.md:74-85's ruleset items
   (required-workflow from the default branch; CODEOWNERS review enforcement).
5. **W1** — TS `requireURL`: reject the `https:///host` authority shape (`u.host === ""` or an
   explicit pre-`new URL` authority check) and pin the case Go and Python already pin.
6. **SS1** — Python: treat a leading `+`/`-` on an otherwise-numeric host part as `_BadNumericHost`
   (fail closed) in `_inet_aton_part`; pin `http://-1/`, `https://+1/`, `http://-1.1/`, `http://1.-1/`.
7. **D1** — correct SECURITY.md:125/:161-166, go/examples/callbacks/main.go:94-98 and context7.json:24;
   route the Go example through `ParseAsyncResultBody`; add the missing CHANGES.md entry.
8. **P1** — either make the watchdog actually interrupt (socket teardown) or correct the docstrings
   (_limits.py:98-99, client.py:596-599, docs/SECURITY_AUDIT_2026-11-22.md:47) to what the code does;
   add a real-socket regression test. (Bounded overrun today — but the documented control is false.)

## P1 — this cycle

9. **D2 / D3** — fix the two non-compiling "settle only via query" exemplars (go/README.md:124
   multi-value call; README.md:370 + typescript/README.md:91 null-typed arguments), then add the
   snippet-compiling CI job the repo has planned.
10. **P2** — snapshot `hooks`/`params` on the Python session clone (or explicitly document sharing);
    extend the isolation test to both.
11. **X1** — re-assert `NODE_TLS_REJECT_UNAUTHORIZED` before credential-bearing dispatch (Python
    parity at auth.py:504-508) and add the guard to the exported `TokenManager` constructor path.
12. **W2** — TS payload builder: validate and build from the same predicate (`if (r.transactionID)`),
    pin with a JS-caller test.
13. **D4 / D5 / D6 / D7** — doc-truth corrections: TS env-var accepts `prod` (client.ts:917-941);
    Python refuses `timeout_seconds` ≤ 0 (client.py:372-375); SECURITY.md:119/:129-132 Close() row
    (TS has close(); Python clears the bearer since 3d812af); context7.json:24.
14. **D8** — reconcile CHANGES.md:11 with what the `examples/callbacks` files actually are, or add
    the handler properties to them.
15. **C7** — add a pinned `pip-audit` step over `python/` to the security job (the one ecosystem
    without SCA), and install Python deps hash-pinned.
16. **M4 / M5 / M7** — Go validation coverage: `requireShortcode("PartyA")` on B2C/TxStatus/Balance;
    `requirePrintable("Remarks")` on B2C/TxStatus/Reversal/Balance; QR `Size` digit-shape + 12-cap.
17. **M11 / M12** — route `parseAsyncResult`/`parseAsyncResultJson` through `MpesaDecodeError` (or
    record the divergence), and record the async-Result required-scalar set per engine.
18. **M3** — TS stkPush: validate, derive and send the same (trimmed) shortcode bytes.
19. **C5** — narrow the gitleaks global path allowlist to provable fixture dirs; let the placeholder
    regexes cover docs/examples/README.

## P2 — scheduled

20. **T1 / T2 / T3** — test pins: 13-digit string cap in Python/TS; `AsyncResultBody.Classify()`;
    real-`Response` transport coverage for B2C and Reversal first.
21. **C8 / C9 / C10 / C11 / C12** — Python 3.12 matrix or classifier fix; hash-pinned scanner
    installs; Beta-classifier decision; npm publish automation or documented manual status; delete or
    align `python/requirements-dev.txt`.
22. **C3 / C4** — the audited publish workflow's idempotency (once pushed) + `python/LICENSE` for the
    sdist (fixes the missing license text in the published artifact).
23. **Remaining doc-truth set:** D9–D14, W6, L1, L2, T9 — snippet imports, stale line refs, env-loader
    scope, dedup rendering, masking shapes, limits.md buckets, dynamic-qr method names.
24. **Remaining hygiene:** S2 (Msisdn PII policy decision + record), S3/S4 (SECURITY.md boundary note;
    mask units), S5/S6 (typed error + Go crypto pins), X2/X3/X5, M8–M10, M13–M17, SS2–SS4, W4/W5,
    T4–T7, T11, C13–C15, P3–P8, and the new divergence rows this review produced (SS1, W1, W3, W5,
    M12) for contract/known-divergences.md.

---

# FIX PHASE (2026-11-30) — status ledger

**Branch:** `fix/review-findings-2026-11-30` (created from `hotfix/pat-fallback-output`; **not pushed**).
Five specialized fix agents worked in parallel with disjoint write scopes, each under TDD
(failing test observed before production code) and a no-duplicate-helpers constraint. The
coordinator applied the centrally-owned leftovers and ran the gates.

| Fix scope | Findings fixed | TDD / gate evidence |
|---|---|---|
| TypeScript (senior-frontend-engineer) | M2 (coordinator), W1, W2, M3, M11, X1 + callbacks.ts:33 JSDoc | W1 RED: `https:///cb` accepted → GREEN 24/24; W2 RED: empty TransactionID on wire → GREEN; M3 RED: padded shortcode shipped → GREEN; M11 RED: raw TypeError → MpesaDecodeError (2 old TypeError assertions updated); X1 RED: 3 cases → GREEN via single new leaf `typescript/src/tls-guard.ts` (no cycle, no duplicate guard); M2 RED→GREEN by coordinator. Full: `tsc --noEmit` 0, vitest 896/896. |
| Go (engineering-code-reviewer) | S1, M4, M5, M7, M8, L2 + `go/examples/callbacks/main.go` doc (coordinator) | S1 RED: value/embedding renders leak secrets → GREEN via embedded unexported `*clientRedactor` (pointer methods promoted to value method set, no mutex copy); M4/M5/M7/M8/L2 each RED→GREEN table-driven. Full: `go vet` 0, `go build` 0, `go test -race` 0. |
| Python (code-reviewer) | P2, P4, P5, P1 docstring (plus new real-socket regression) | P2 RED: hooks/params shared by reference → clone now drops both; P4 RED: 11 failures on unbounded fields → `_free_text(minimum=0)`/`_printable(64)`; P5 RED: 5 padded-env failures → normalize; P1 docstring RED, real-socket test honestly passed before fix (regression guard). Full: 1219 passed, 1 skipped. |
| Docs (backend-engineer) | D1–D9, D12, D14; central: D10 line ref, Go example, TS JSDoc, python/README:71, PartyA divergence row, CHANGES.md entry | Each item verified present before edit; before/after text quoted in agent report; no duplicate claims added. L1/W6 confirmed already fixed and left untouched. |
| CI (engineering-platform-engineer) | C5, C7 | Global gitleaks path allowlist narrowed to two fixture dirs with one value-level exception; pinned `pip-audit==2.10.1` hard gate added. YAML + generated TOML parse; custom-rule replay clean; no duplicate steps. Actions cannot be run locally — agent did not claim they pass. |

**Skip list (verified already fixed / rejected / owner decision — do not re-fix):** SS1, SS2
(DNS fail-closed gate landed), D11, D13, L1, W6, C4, C2 (hardening merged to origin/main with SHA
pins + idempotent publisher), C1 (documented accepted-risk interim gap at SECURITY.md:70-89),
M1 (rejected by wave-2 with executed probe), P3 (divergence row already recorded), D6 code side
(close() token clearing already implemented in both Python and TS), SS4 (changed shape — blocked
pre-`%` literals now rejected by design).

**Gate regression caught and fixed by coordinator:** the first full gate after the central edits
failed `python/tests/test_packaging.py::test_license_files_are_mirrored_from_the_repository_root`
— root `CHANGES.md` had been edited without mirroring to `python/CHANGES.md`. Synced the mirror;
full Python suite back to 1219 passed / 1 skipped. All engine gates then green:
Go vet/build/`-race` 0 · TS typecheck 0 + 896 tests · Python 1219 passed · ci.yml YAML parse OK.

**Review pass 1 — CLEAN (after one CI re-fix and one docs re-review):**
- TS reviewer (`code-reviewer`, different type than the fix agent): **CLEAN** — all 12 fix-related
  tests empirically fail on reverted HEAD source (3 X1, 1 M2, 1 W2, 1 M3, 3 M11, 3 W1); no
  duplicated guard, weakened assertion or scope creep; typecheck 0, vitest 896/896.
- Go reviewer (`security-appsec-engineer`): **CLEAN** — all six new tests fail on reverted source;
  fmt redactor verified across value/embed/slice/map/interface forms; no mutex copy; vet 0, race 0.
  Nonblocking: inherent fmt limitation for `Client` inside *unexported third-party fields* (comment
  softened accordingly).
- Python reviewer (`security-secrets-credential-engineer`): **CLEAN** — P2/P4/P5 tests RED on old
  code; P1 real-socket guard honestly passed before fix; 1219 passed. Four docstring nits fixed.
- Docs reviewer (`product-dx-engineer`): first pass **NOT CLEAN** (3 blocking: uncapped Go async
  snippet, stale env paragraph, stale QR Size row) → fixed byte-safely → re-review **CLEAN**:
  exactly 2 lines changed in known-divergences.md, no corruption; CHANGES mirror byte-identical.
- CI reviewer (`security-compliance-auditor`): first pass **NOT CLEAN** (global-path narrowing
  produced 50 `generic-api-key` false positives → exit 2) → re-fix with `targetRules` scoping →
  **CLEAN**: pinned gitleaks v8.30.1 scans 338 commits = 0 findings/exit 0, worktree 0 findings,
  and a realistic `MPESA_CONSUMER_SECRET` under `docs/` still trips the custom rule (exit 2).

**Review pass 2 — two blockers found, both fixed, final re-review in flight:**
- Cross-engine reviewer (`specialized-codebase-archaeologist`): **NOT CLEAN** — my P4 fix capped
  `Occassion`/`Occasion` at 32 while docs specify 1–100, creating a new Python-vs-Go/TS divergence.
  Fixed TDD-style by the Python fix agent: cap 100 with `minimum=0`, tests updated to 100/101
  boundaries, full suite 1219 passed. A divergence row was added to known-divergences.md for the
  residual Go/TS leniency.
- Test-integrity reviewer (`testing-reality-checker`): **CLEAN** — independently reproduced every
  RED→GREEN claim in a detached worktree (Go 6/6, TS 12/12, Python 18 new tests fail on pre-fix
  production), 10× stability runs on timing-sensitive tests, no hidden skips/false pins. Four
  nonblocking hygiene notes only.
- Adversarial security reviewer (`security-penetration-tester`): **NOT CLEAN** — C5's path-scoped
  generic-api-key allowlist let a realistic `consumerSecret`/`client_secret` under `docs/apis/`
  pass the gate (exit 0), and a PR-added `.gitleaksignore` suppressed findings. Fixed by the CI fix
  agent: VALUE-scoped allowlist (9 exact fake values, zero `paths` keys), `rm -f .gitleaksignore` +
  explicit ignore-path flag + `--ignore-gitleaks-allow`; all 7 gates re-verified green with the
  pinned binary (history/worktree 0 findings, all synthetic bypasses exit 2). S1's residual leak for
  a `Client` in an *unexported foreign field* is inherent to Go fmt/reflect and documented in-code —
  not actionable by the SDK.
- **Final re-reviews (fresh sessions): both CLEAN.**
  - `specialized-codebase-archaeologist`: P4 cap is 100 for both fields with `minimum=0`, tests
    assert 100/101, docs still say 1–100/≤100, no stray 32-char association, new divergence row
    accurate and byte-clean, CHANGES wording matches ci.yml. One cosmetic blank line splitting the
    Markdown table was fixed. Full Python suite 1219 passed.
  - `security-penetration-tester`: independently re-downloaded the SHA-pinned gitleaks 8.30.1 and
    confirmed: zero `paths` keys, history 0 findings/exit 0, worktree 0 findings/exit 0, the exact
    pass-2 `consumerSecret`/`client_secret` bypass now exits 2 with 2 findings, a PR-added
    `.gitleaksignore` no longer suppresses, a realistic `MPESA_CONSUMER_SECRET` under `docs/` still
    trips the custom rule, and inline `gitleaks:allow` suppression is neutralized.
- **FINAL VERDICT: CLEAN.** Two full review passes plus targeted re-reviews of every blocker;
  no blocking finding remains. Final gates on the working tree: Go vet 0 / `-race` 0 · TS typecheck
  0 / 896 tests · Python 1219 passed / 1 skipped · YAML parse OK · `git diff --check` 0.

---

# FINAL VERIFICATION STATEMENT

- **Coverage:** 12 hunt agents + 3 wave-2 verifiers over all 48 checklist items; ~90 recorded
  findings; every row cites file:line and carries its verification history (hunter quote →
  coordinator re-read → wave-2 verdict where applicable).
- **Refutation discipline applied:** 1 multi-agent finding overturned by evidence (M1), 2 severities
  corrected toward the evidence (P1 HIGH→MEDIUM; W3 MEDIUM→LOW), 2 claims narrowed by verification
  (W2; D1's mis-attributed citation), 1 agent claim rejected outright (SS5, "dist/ is committed" —
  `git ls-files` proves it is not).
- **Tool evidence collected** (by agents, read-only): `go vet`/`go build`/`go test -race` (239 tests,
  0 races) · `tsc --noEmit` clean · vitest 799 passed · pytest 1020 passed · npm audit 0
  vulnerabilities · real-socket and compiled-consumer reproductions for S1, M2, P1, SS1, W1, D1 ·
  differential harnesses over ~260 adversarial inputs across all three engines.
- **Repository integrity:** `git status --porcelain` verified clean by the coordinator at three
  points during the review (last check before the final section: only this ledger + one pre-existing
  untracked doc). No code, workflow, or tracked file was modified by the coordinator or (per their
  reports) by any agent.
- **⚠️ CONCURRENT-MODIFICATION NOTICE (added at review close):** the final integrity check found
  `typescript/src/auth.ts` (mtime 15:40) and `typescript/src/client.ts` (mtime 15:46) modified and a
  new untracked `desc.py` (mtime 15:03, agent-probe scratch importing `mpesa.requests_sync` to test
  the TransactionDesc cap). The two tracked-file edits are a coherent implementation (token clearing
  on `close()`, abort classification, `{cause}` chains) in the last few minutes — concurrent with
  this review and most likely owner/parallel-session work implementing reported findings. **Nothing
  was reverted or removed by the coordinator.** Consequence for this report: every TypeScript row
  (D6, M2, X1, W2, M3, M11, M12, M16, TF rows, T11) describes the code as verified at its
  verification timestamp and **must be re-verified against the current tree before a fix lands**.
  The Go/Python/CI/docs rows are unaffected.
- **Known limits of this review:** no live Daraja calls (correctly); the resolver-level exploitability
  of SS4 and the live GitHub ruleset/CODEOWNERS enforcement state are `needs_validation` items with
  owner-run checks named in their rows; the PyPI run-history interpretation behind C3's timeline
  needs authenticated logs.
- **Coordinator tasks:** C1 (Daraja ground truth) DONE. C2 differential sweep — subsumed: the SSRF
  and drift agents both ran full differential harnesses across the three engines (~220 + ~40 probes).
- **Coordinator tasks:** C1 (Daraja ground truth) DONE — see "Ground truth" section. C2
  (differential SSRF/amount sweep in temp) still pending, folded into the SSRF agent's scope.
- **Verification wave 2:** fresh-eyes verifier agents for high-severity candidates — pending until
  all reports are in.
- **Note:** two first-wave agents (Go reviewer, drift agent) initially completed but their final
  reports were lost as transcript fragments by the harness, and the `sessionID` follow-up channel
  is broken in this environment (the parameter truncates to `ses`), so both were re-dispatched as
  fresh sessions with identical prompts. Two agent names did not exist here (`security-senior-seops`,
  `senior-devops`) and were replaced by the closest specialists.