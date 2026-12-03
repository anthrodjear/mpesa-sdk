# Review Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land every legitimate finding from the consolidated security review & external-review adjudication (`docs/security-review-0.12.0.md`, Part III) as a small, independently-testable change.

**Architecture:** Two tracks. **Track A** applies documentation-only corrections to the pending 0.12.0 release branch `chore/post-release-followups` (no version bump, no behavior change, no code). **Track B**, on a new branch `fix/post-review-hardening`, applies code + test + changelog changes targeting a follow-up **0.12.1** release; each task is test-first (write failing test → run → implement → run → commit). Nothing is pushed, tagged, or published at any point in this plan.

**Tech Stack:** Go 1.26.11 (stdlib only, `go vet` + `golangci-lint`, `go test -race`); Python 3.11+ (`pytest`, `ruff`); TypeScript 5.9 / Node ≥20 (`tsc`, `vitest`).

**Spec:** `docs/security-review-0.12.0.md` — especially Part II (15-claim adjudication, Part II.Claims cited as "Claim N") and Part III (findings C-1…C-5, T-1…T-5, D-1…D-14). This plan argues from that spec; read both.

## Global Constraints

- **Do not push, tag, or publish** — every step commits locally only; the owner pushes. ("dont push until i tell you so".)
- **No new dependencies** in any engine; Go stays stdlib-only; `go.mod` untouched.
- **No wire-contract change**; no version literal touched in Track A; Track B bumps coordinated literals once at the end via `bump-my-version`, never by hand.
- **Fail-closed only**: every behavior change makes previously-accepted *invalid* shapes get rejected; no previously-accepted *valid* shape can break. Each is disclosed in the changelog. `Limit(0)` semantics unchanged; `LimitFromConfig` unchanged; `ErrorLogger`/`error_logger` stays **opt-in**.
- **Known divergence caveat:** `go/results.go` async `Result` is a value-typed field today; B1 rejects a missing wrapper but no caller reading a zero `Result` after `err == nil` breaks, because previously a missing wrapper produced `err == nil` + zero value. Callers that *relied* on `{}`/flat bodies being accepted break — that is the point; they are not valid callbacks.
- **Two-stage review before every commit:** (1) spec-conformance review, (2) security review; then run that task's gate.
- **Gates per task:** Go `gofmt -l` on changed files + `go vet ./...` + `go test -race -count=1 ./...` (+ `golangci-lint run ./...` for code); Python `python -m pytest -q` + `python -m ruff check .`; TypeScript `npm run typecheck` + `npm run typecheck:examples` + `npm test` (+ `npm run build`); `git diff --check`. gofmt CRLF checkout noise is pre-existing; LF-normalized changed files must be clean.
- **Changelogs:** root `CHANGES.md` and `python/CHANGES.md` mirrors must stay **byte-identical** (`git hash-object` parity); Go entries go in `go/CHANGES.md`. Track A lands in the 0.12.0 section; Track B lands in `# Unreleased`-equivalent → 0.12.1 section created by `bump-my-version`. **Remember the repo's current shape: after 0.12.0, `# Unreleased` was REMOVED at the owner's instruction** — `bump-my-version`'s `search = '# Unreleased'` on `CHANGES.md`/`python/CHANGES.md` will fail on the 0.12.1 bump until `# Unreleased` (empty) is restored at the top of both files first (see B13).
- **Conventional Commits**, one commit per task, separate per engine.
- **No secrets** in tests or docs; documented fakes already in-repo are fine.
- Version floors must not be raised; no API removals (`ErrNotDispatched` message text stays byte-identical; `ErrRefreshRateLimited`'s message keeps its existing prefix).

---

## Triage: which claims are legit and will be fixed

From `docs/security-review-0.12.0.md`, the claims/findings below are **legit and in scope**; everything else is either already verified correct or deliberately defended (see "Not fixed").

| Claim / finding | Source | Verdict | Task |
|---|---|---|---|
| Stale sentence: `NewOriginatorID` says key "is never returned" | Claim 1; D-1 | legit (misled an external reviewer; contradicts shipped ACK echo) | **A1** |
| B2B/Tax don't carry the persist-and-reuse retry guidance B2C has | Claim 1; D-2 | legit | **A2** |
| Package doc (`go/doc.go`) never states payout idempotency / `ErrNotDispatched` ≠ non-payment | Claims 1–2; D-3 | legit | **A3** |
| `ErrNotDispatched` name/message overstates; no "not proof of non-payment" caveat; no `DeadlineExceeded` pointer | Claim 2; D-4 | legit | **A4** |
| `go/README.md` never names `LogSafe()`; no `ErrorLogger` example; no Observability subsection; Testing section omits the system-proxy corollary | Claims 4, 5, 11, 14; D-5 | legit | **A5** |
| Credential caching is a caller responsibility, never stated in docs | Claim 8; D-6 | legit | **A6** |
| Go handler example lacks POST-only | Claim 4 of Part I §I.4; D-7 | legit | **A7** |
| Multi-replica one-owner rule missing from `go/README.md` auth section | D-8 | legit | **A8** |
| `Config.Now` doc comment lists the rate-limit path it doesn't control | D-9 | legit | **A9** |
| Padded-quoted `" 0 "` ResultCode divergence not in contract ledger | I-3; D-12 | legit | **A10** |
| Stale `D8` "no token zero" entries in old implementation-plan docs | I-7; D-14 | legit | **A11** |
| `json.Marshal`-leaks-by-design not recorded | Claim 14; D-10 | legit (recorded in report; codify in `go/CHANGES.md` note) | **A12** |
| Go async `{"Result":{…}}` wrapper not enforced (Py/TS are; 0.10.0 says "all three engines") | Part I §I.4; L-2; C-4 | legit code fix | **B1** |
| `ErrRefreshRateLimited` sentinel missing | Claim 11; C-3 | legit code fix | **B2** |
| Closed client can still mint a bearer (Python `TokenManager` no closed gate) | M-1; C-1a | legit code fix (Medium) | **B3** |
| Closed TS client `token()` can still mint a bearer | M-1; C-1b | legit code fix (Low-Medium) | **B4** |
| TS refresh rate-limit gate uses wall clock, not monotonic | L-1; T-3 | legit code fix (Low) | **B5** |
| TS zeroes nothing after encryption; password `Buffer` remains | C-5 | legit hardening | **B6** |
| Python `token()` can't cancel an in-flight OAuth mint (TS parity) | I-1 (TS); noted | **NOT in scope** — see Not fixed | — |
| Zero-*time* rejection missing (Py + TS; Go has `IsZero`) | L-5; D-11 | legit code fix (Low) | **B7** |
| No test: mutating POST sent exactly once after timeout | L-7; T-1 | legit test | **B8** |
| No in-flight cancellation test for a business POST | T-2 | legit test | **B9** |
| No PKCS#1-v1.5-vs-OAEP decrypt round-trip test | T-4; report | legit test (3 engines) | **B10** |
| Go pool tuning constants only loosely pinned | T-5 | legit test | **B11** |
| Supplied invalid `IdentifierType` not allowlisted | Claim 10; C-2 | legit code fix, **approved** | **B12** |
| Password zeroing Python (L-4) | security review | **NOT in scope** — inherent to `str` | — |
| Python two-step `close()` non-atomic (L-6; D-13) | security review | partially: document window + close ordering in B3 | **B3** (doc) |
| Per-call `AbortSignal` on TS `token()` | I-1 | **NOT in scope** | — |
| Python retry policy copied verbatim on injected session | I-2 | **NOT in scope** (already documented; caller config) | — |

### Not fixed — deliberate, defended in the report (do not add tasks)

The two-entry base-URL allowlist; opaque-transport refusal; no automatic payout retries; app-side settlement; per-client token caches; default amount ceilings; `json.Marshal` leaking on dispatched types (it is pinned as intentional; `LogSafe()` is the remedy); `Error`/`MpesaError` alias; `ErrNotDispatched` **message text** (kept byte-identical; only a *doc caveat* + sentinel are added); Pull Transactions / Ratiba (roadmap, not defect); Go 1.26.11 floor; dense API surface. `M-1` is fixed (B3/B4); `L-3` doc-only (A7).

---

## File structure

**Track A touches only docs:** `go/helpers.go` (one comment), `go/client.go` (three doc-comment insertions — no code), `go/errors.go` (one doc block), `go/doc.go` (two additions), `go/config.go` (one comment), `go/README.md`, `docs/apis/b2b.md`, `docs/apis/tax-remittance.md`, `docs/apis/getting-started.md`, `go/docs/CONTRACT.md`, `contract/known-divergences.md`, `docs/IMPLEMENTATION_PLAN_MISSING_APIS.md`, `docs/IMPLEMENTATION_PLAN_MISSING_APIS_v0.6.0.md`, `CHANGES.md`, `python/CHANGES.md`, `go/CHANGES.md`. No `.go` logic changes.

**Track B:**
- `go/results.go`, `go/results_async_settlement_test.go`, `go/CHANGES.md`
- `go/errors.go`, `go/errors_test.go`, `go/client.go`, `go/client_test.go`, `go/README.md`, `go/contract…known-divergences`, `contract/known-divergences.md`, `go/CHANGES.md`
- `go/requests.go`, `go/client.go`, `go/CHANGES.md`, `go/README.md`, `contract/known-divergences.md`, `go/requests_wire_test.go`
- `go/limits.go`, `go/limits_test.go`, `go/CHANGES.md`, `go/README.md`, `contract/known-divergences.md`
- `go/client_test.go` (B8, B11), `go/helpers_test.go` + `python/tests/test_helpers.py` + `typescript/test/helpers.test.ts` (B10), `go/limits_test.go` (B8)
- `python/mpesa/auth.py`, `python/mpesa/client.py`, `python/tests/test_auth.py`, `python/tests/test_lifecycle_monotonic.py`, `python/CHANGES.md`
- `python/mpesa/helpers.py`, `python/tests/test_helpers.py`, `python/CHANGES.md`
- `typescript/src/client.ts`, `typescript/src/auth.ts`, `typescript/src/helpers.ts`, `typescript/test/*`, `typescript/CHANGES.md` (none — TS has no separate changelog; TS changes go in root `CHANGES.md` + mirror)
- `CHANGES.md`, `python/CHANGES.md`, `go/CHANGES.md`, `.bumpversion.toml`, version literals (via `bump-my-version`)
- `docs/security-review-0.12.0.md` (append remediation status)

---

# Track A — Documentation-only fixes on the pending 0.12.0 branch

Branch: `chore/post-release-followups` (unchanged; no version bump). Each task is independent. No tests are added; verification is text accuracy + links + `git diff --check` + `git hash-object` parity on the changelogs + `go vet` (doc-comment edits must not break compilation).

### Task A1: Remove the stale "is never returned" sentence from `NewOriginatorID`

**Files:**
- Modify: `go/helpers.go:164-171` (the `// NewOriginatorID …` doc block; function body unchanged)

**Interfaces:** none.

- [ ] **Step 1: Confirm current text**

Current (`go/helpers.go:164-171`):
```go
// NewOriginatorID mints a fresh <20-char idempotency key for async APIs.
// Python and TypeScript already export the same helper. Callers that may
// RETRY a payout after an ambiguous timeout should generate the key ONCE per
// business operation and reuse it on every attempt: the auto-generated key
// applied when the request field is empty is minted on the client's value
// copy and is never returned, so a retry would otherwise be a new payout.
func NewOriginatorID() (string, error) { return newOriginatorID() }
```
Grep first: `grep -n "is never returned" go/` — the phrase appears once.

- [ ] **Step 2: Replace with accurate text**

```go
// NewOriginatorID mints a fresh <20-char idempotency key for async APIs.
// Python and TypeScript already export the same helper. Callers that may
// RETRY a payout after an ambiguous timeout should generate the key ONCE per
// business operation and reuse it on every attempt: the gateway de-duplicates
// on it, so a reused key cannot pay twice.
//
// Leaving OriginatorConversationID empty lets the client mint one on a value
// copy; the effective key is then echoed in the response ACK (see B2CPayout,
// B2BPayment, TaxRemittance). Persist that ACK key before relying on it: an
// attempt that receives no ACK at all (a timeout after dispatch) leaves a
// minted key unrecoverable, and a retry would mint a new one. (Formerly this
// comment claimed the auto-generated key "is never returned"; that was true
// before the ACK echo shipped and is no longer.)
func NewOriginatorID() (string, error) { return newOriginatorID() }
```

- [ ] **Step 3: Verify + commit**

Run: `grep -rn "is never returned, so a retry" go/ python/ typescript/` → no matches (the retraction quote inside the new comment legitimately still contains the bare phrase, as do two unrelated amount-bucketing comments); `go vet ./...` in `go/`.
```bash
git add go/helpers.go
git commit -m "docs(go): correct stale \"never returned\" claim on NewOriginatorID"
```

### Task A2: Propagate persist-and-reuse retry guidance to B2B / Tax (and B2C docs where missing)

**Files:**
- Modify: `go/client.go:2024-2032` (`B2BPayment` doc comment), `go/client.go:2072-2076` (`TaxRemittance` doc comment)
- Modify: `docs/apis/b2b.md` (row for `OriginatorConversationID`, currently `optional — auto-generated (16-char CSPRNG) when empty`, ~line 17)
- Modify: `docs/apis/tax-remittance.md` (the `OriginatorConversationID` mention ~line 16)

**Interfaces:** none.

- [ ] **Step 1: Confirm** B2C already has the sentence (`go/client.go:1844-1850` + `docs/apis/b2c.md:20,61-65,129-134`); mirror its wording.

- [ ] **Step 2: Add to `B2BPayment` doc** (and matching tax doc) after the existing "idempotency key for retries" line:
```text
// The ACK always carries the effective OriginatorConversationID: persist it
// and reuse it on every retry. An attempt that receives no ACK at all (a
// timeout after dispatch) leaves a minted key unrecoverable; a retry without
// reusing the same key can pay twice.
```

- [ ] **Step 3: Update `docs/apis/b2b.md` row** to: `optional — auto-generated (16-char CSPRNG) when empty; **persist the ACK's effective `OriginatorConversationID` and reuse it on every retry** (gateway de-duplicates on it)`.
- [ ] **Step 4: Update `docs/apis/tax-remittance.md`** with the same clause.

- [ ] **Step 5: Verify + commit**
```bash
git diff --check && go vet ./...   # in go/
git add go/client.go docs/apis/b2b.md docs/apis/tax-remittance.md
git commit -m "docs(go): persist-and-reuse payout retry guidance on B2B and Tax"
```

### Task A3: `go/doc.go` safety notes — payout idempotency + `ErrNotDispatched` ≠ non-payment

**Files:** Modify: `go/doc.go` "Safety notes" section (the block listing indeterminate codes, one shared EAT instant, callbacks).

**Interfaces:** none.

- [ ] **Step 1: Add two sentences** at the end of Safety notes:
```text
// Payout idempotency is caller-side: mint one OriginatorConversationID per
// business operation (NewOriginatorID) and reuse it on every retry; the
// gateway de-duplicates on it, and a timeout after dispatch is not proof
// nothing was paid. ErrNotDispatched means no gateway ANSWER was received —
// not that a payout did not happen — so never retry a B2C/B2B/Tax call on it
// without reusing the same OriginatorConversationID.
```
- [ ] **Step 2: Verify + commit**
```bash
go vet ./... && git add go/doc.go && git commit -m "docs(go): package-doc payout idempotency and ErrNotDispatched safety notes"
```

### Task A4: `ErrNotDispatched` caveat + `DeadlineExceeded` pointer

**Files:**
- Modify: `go/errors.go:12-27` (doc comment above `ErrNotDispatched`; **do not change the sentinel message** `"mpesa: request was never dispatched"`)
- Modify: `go/README.md` `ErrNotDispatched` row + Refund-semantics section (~lines 242-258)

**Interfaces:** none.

- [ ] **Step 1: Append to `errors.go` doc** (keep existing text intact):
```go
// NOTE — answer-based, not payment-based: "never received a gateway answer"
// does NOT prove nothing was paid. A timeout or cancellation after the
// request left this process produces ErrNotDispatched while Safaricom may
// still process the payout. Never retry B2C/B2B/Tax on ErrNotDispatched
// without reusing the same OriginatorConversationID. One cancelled call can
// satisfy both errors.Is(err, ErrNotDispatched) and
// errors.Is(err, context.DeadlineExceeded); use the latter to distinguish an
// ambiguous timeout from a provable pre-send failure. (The error VALUE name
// "request was never dispatched" refers to the client-side dispatch answer,
// not to gateway-side processing.)
```
- [ ] **Step 2: `go/README.md` `ErrNotDispatched` row** — append the same caveat and add `errors.Is(err, context.DeadlineExceeded)`. **Note:** the current table says *"the request provably never received a gateway answer"*; keep that, add the non-payment caveat; do NOT touch the "Refund semantics" numbers.
- [ ] **Step 3: Verify + commit** `go vet ./...`; `git diff --check`.

### Task A5: `go/README.md` — `LogSafe()`, `ErrorLogger`, Observability, testing proxy corollary

**Files:** Modify: `go/README.md` (Credential hygiene bullet ~212-215; `Config.HTTPClient` paragraph ~217-225; Testing ~260-263).

**Interfaces:** none.

- [ ] **Step 1: Credential hygiene** — extend the bullet: `… renders redacted under %v/%+v/%#v …; Close() zeroes the cached bearer.` **append:** `For STRUCTURED logging use LogSafe() on credential-bearing requests: never json.Marshal a request for logging — the struct is the wire payload and a raw marshal emits the secret.`
- [ ] **Step 2: Observability subsection** (after the `Config.HTTPClient` paragraph): three ways to observe without losing TLS inspection — (a) keep `*http.Transport` inspectable (configure `Proxy`, `DialContext`, `RootCAs`; wrapper exposes inner transport via `Unwrap()`); (b) pinning users wrap with `SPKIVerifier`; (c) in-SDK observability needs no transport: `Config.SecurityEventSink` (non-secret events) + `Config.ErrorLogger` (bounded sanitized snippet; opt-in). Link SECURITY.md.
- [ ] **Step 3: `ErrorLogger` 3-line example:**
```go
mpesa.NewClient(mpesa.Config{
    // …,
    ErrorLogger: func(status int, contentType string, snippet []byte) {
        slog.Warn("mpesa.non_envelope_error", "status", status, "content_type", contentType, "snippet", string(snippet))
        // snippet is control-rune-stripped, PII-scrubbed, capped at 200 bytes
    },
})
```
- [ ] **Step 4: Testing section** — append: `The base URL is a two-entry allowlist by design; the SDK-cloned default transport still honors http.ProxyFromEnvironment and the system dialer, and injected *http.Transport keeps Proxy/DialContext — so OS-level and proxy-level rerouting works unchanged.`
- [ ] **Step 5: Verify links + `git diff --check` + commit.**

### Task A6: Credential build-once-and-reuse note

**Files:** Modify: `docs/apis/getting-started.md` SecurityCredential section (~20-29); `go/docs/CONTRACT.md` (~85-88).

- [ ] **Step 1: Add** one sentence: `SecurityCredential(cert, password) parses the certificate and performs the RSA encryption on every call and does NOT cache; build the credential ONCE per process (read the cert once, call SecurityCredential once) and reuse the returned string for every credentialed request, as the examples do.`
- [ ] **Step 2: Verify + commit.**

### Task A7: POST-only in the Go handler example

**Files:** Modify: `go/README.md` `stkCallback` example (~line 74).

- [ ] **Step 1: Add as first lines inside the handler** (before token gate):
```go
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
```
Also update `docs/apis/getting-started.md` if it duplicates the handler. Currently token-gate-first is already line 1 inside; POST-only becomes line 0. Note ordering choice in a comment (method gate first is cheapest and cannot be bypassed by path parsing).
- [ ] **Step 2: Verify + commit.**

### Task A8: `go/README.md` auth — multi-replica one-owner sentence

**Files:** Modify: `go/README.md` OAuth paragraph (~185-190).

- [ ] **Step 1: Append:** `Across replicas, treat ONE process as the logical token owner per credential per deployment: Daraja invalidates every previously issued token when any process mints a new one, and sibling refreshes invalidate each other's cached tokens by design. (Same rule as `go/doc.go`; no pluggable shared token store exists.)`
- [ ] **Step 2: Verify + commit.**

### Task A9: `Config.Now` comment correction

**Files:** Modify: `go/config.go:24-29` (comment above `Now`).

- [ ] **Step 1: Replace** `and calls Now from token-freshness, rate-limit, daily-ledger and password-generation paths` with: `and calls Now from token-freshness, daily-ledger and password-generation paths. The OAuth refresh rate-limit gate deliberately reads a raw time.Now() monotonic reading, NOT this injected clock.`
Keep the rest (`An injected Now MUST therefore be safe for concurrent use`).
- [ ] **Step 2: `go vet ./...` + commit.**

### Task A10: Contract ledger — record the padded-quoted `" 0 "` ResultCode divergence

**Files:** Modify: `contract/known-divergences.md` (append an entry in the file's numbered style; check the highest number first).

- [ ] **Step 1: Add** an entry titled `## ResultCode " 0 " (padded-quoted) classification`, citing `go/classification.go:42` (spaces→quotes→spaces re-trim → SUCCESS), Python `coercion.py:204-206` (quote-pair strip + inner strip → SUCCESS), `typescript/src/classification.ts:120-127` (single quote strip, no re-trim → INDETERMINATE, safe direction); note it is not a fixture because it is not a *wire* divergence to normalize, it is an intentional strictness difference; note settlement still requires the STKQuery round-trip in every engine. Mark **no-fixture** like the neighboring entries.
- [ ] **Step 2: Verify + commit.**

### Task A11: Retire stale `D8` entries

**Files:** Modify: `docs/IMPLEMENTATION_PLAN_MISSING_APIS.md`, `docs/IMPLEMENTATION_PLAN_MISSING_APIS_v0.6.0.md` (~line 40-42 each).

- [ ] **Step 1: Mark** `D8: Python close() no token zero — Documented gap` as **closed** (current code: `clear()` + `ClientClosedError`; note inherent `str` immutability) or remove the row per the file's conventions. Check each file's table conventions first.
- [ ] **Step 2: Verify + commit.**

### Task A12: Record the `json.Marshal`-leaks-by-design property

**Files:** Modify: `go/CHANGES.md` (or the review doc if Track A is committed separately); add one sentence under a known-differences note referencing `security_hardening_test.go:92-96` and `LogSafe()`. **No code change.**
- [ ] **Step 1: Add + verify + commit.**

### Track A changelog for 0.12.0

- [ ] Add a short bullet in the `# 0.12.0 (2026-11-30)` section of `CHANGES.md` + `python/CHANGES.md` (byte-identical mirror) and `go/CHANGES.md`: "Doc corrections: stale `NewOriginatorID` wording fixed; payout retry guidance propagated; `ErrNotDispatched` caveat; `LogSafe`/`ErrorLogger`/Observability/proxy recipes; padded-quoted divergence recorded; stale plan entries retired." No version bump. **Do not re-add `# Unreleased`.**

---

# Track B — Code + tests on `fix/post-review-hardening` (target 0.12.1)

Create branch `fix/post-review-hardening` from the 0.12.0 release commit **after** Track A lands. Every task: TDD, two-stage review, per-task gate.

### Task B1 (Go): Enforce the `{"Result":{…}}` async wrapper in `ParseAsyncResultBody`

**Files:**
- Modify: `go/results.go:341-347` (`ParseAsyncResultBody`)
- Test: `go/results_async_settlement_test.go` (or `go/results_test.go` — match existing async-parse test placement)
- Changelog: `go/CHANGES.md`, `CHANGES.md`, `python/CHANGES.md`

**Interfaces:** `func ParseAsyncResultBody(body []byte) (*AsyncResult, error)` signature unchanged; behavior tightened. **Consumes:** `maxAsyncResultBodyBytes`, `AsyncResult`. **Produces:** error `mpesa: async result body missing Result wrapper` for a body without a `"Result"` key.

- [ ] **Step 1: Write failing test**
```go
func TestParseAsyncResultBodyRejectsMissingResultWrapper(t *testing.T) {
	for name, body := range map[string]string{
		"empty object":     `{}`,
		"flat forged":      `{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","ConversationID":"c","TransactionID":"t"}`,
		"null result":      `{"Result":null}`,
		"result wrong type": `{"Result":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ParseAsyncResultBody([]byte(body))
			if err == nil || res != nil { t.Fatalf("%s: got res=%v err=%v, want typed rejection", name, res, err) }
		})
	}
}
```
Decision to lock: `"Result":null` and `"Result":[]` are rejected too (wrapper must be an object). Keep `"Result":{}` *accepted* (present-but-empty object still parses to zero value — still safe).
- [ ] **Step 2: Run test to verify it fails** — `cd go && go test -run TestParseAsyncResultBodyRejectsMissingResultWrapper ./...` → FAIL (no error today).
- [ ] **Step 3: Implement** in `ParseAsyncResultBody`, after the size gate and before `json.Unmarshal(body, &res)`:
```go
var probe struct{ Result *json.RawMessage `json:"Result"` }
if err := json.Unmarshal(body, &probe); err != nil { return nil, fmt.Errorf("mpesa: parse async result body: %w", err) }
if probe.Result == nil { return nil, fmt.Errorf("mpesa: async result body missing Result wrapper") }
// also require object shape:
var obj map[string]json.RawMessage
if err := json.Unmarshal(*probe.Result, &obj); err != nil { return nil, fmt.Errorf("mpesa: async result body: Result must be an object") }
```
(Adjust so a single unmarshal path is used; the probe unmarshal error reproduces the existing `mpesa: parse async result body: %w`.)
- [ ] **Step 4: Run test + full Go suite** `go test -race -count=1 ./...`.
- [ ] **Step 5: Changelog + commit** (note the one rejected shape explicitly; note it matches Python `results.py:256-262` and TS `types.ts:1010-1021`; note no valid caller breaks). `gofmt -w go/results.go` first.

### Task B2 (Go): `ErrRefreshRateLimited` sentinel

**Files:**
- Modify: `go/errors.go` (add `var ErrRefreshRateLimited = errors.New("mpesa: refresh rate limited")`), `go/client.go:1454-1458` (wrap with `%w`)
- Test: `go/errors_test.go`, `go/client_test.go` (extend `TestRefreshRateLimit` at ~1250-1352)
- Docs: `go/README.md` (replace the `plain fmt.Errorf` row + `strings.Contains` recipe with `errors.Is(err, mpesa.ErrRefreshRateLimited)`; note message unchanged), `contract/known-divergences.md:81-98` (update: Go now typed; Python `RefreshRateLimitedError` (`exceptions.py:333`) and TS `MpesaError(429)` still differ; note cross-engine convergence)
- Changelog.

**Interfaces:** `ErrRefreshRateLimited` new exported sentinel; message keeps existing prefix.

- [ ] **Step 1: Failing test** — after 3 failures + within window, `if !errors.Is(err, mpesa.ErrRefreshRateLimited) { t.Fatal }`, **and** `err.Error()` still contains `"mpesa: refresh rate limited after"`. Run → FAIL.
- [ ] **Step 2: Implement**: `return "", fmt.Errorf("mpesa: refresh rate limited after %d consecutive failures (last attempt %v ago, need %v): %w", failures, since.Round(time.Millisecond), refreshRateLimit, ErrRefreshRateLimited)`.
- [ ] **Step 3: Run + full Go suite.**
- [ ] **Step 4: Update docs + `go/CHANGES.md` + root mirror + `known-divergences`.**
- [ ] **Step 5: Commit.**

### Task B3 (Python): Closed client cannot mint a bearer

**Files:**
- Modify: `python/mpesa/auth.py` (`TokenManager.__init__`, `_single_flight`, commit block; new `mark_closed()`; closed check)
- Modify: `python/mpesa/client.py` (`close()` order: set `_closed`, then `tokens.mark_closed()`, then `clear()`, then session close; document atomicity)
- Test: `python/tests/test_auth.py`, `python/tests/test_lifecycle_monotonic.py`
- Changelog: `python/CHANGES.md` + mirror root.

**Interfaces:** new `TokenManagerClosedError(RuntimeError)` in `auth.py`; `TokenManager.mark_closed()`. `MpesaClient.close()` contract strengthened. **Consumes:** `_single_flight`, `_refresh`, `_fresh_error`.

Decision locked (from the security review's sketch): two checks, both holding `_lock`, because `close()` holds `_state_lock` and the manager holds its own `_lock` — **document the two-lock ordering** and pick one order everywhere (`_state_lock` → manager `_lock`).

- [ ] **Step 1: Failing test** `test_closed_manager_refuses_mint`:
```python
tm = TokenManager(base_url="https://sandbox.safaricom.co.ke", consumer_key="k", consumer_secret="s", session=fake)
tm.mark_closed()
with pytest.raises(TokenManagerClosedError):
    tm.get_token_with_gen()
assert len(fake.calls) == 0
```
and `test_closed_client_cannot_mint_via_tokens` — `client.close(); with pytest.raises(...): client._tokens.get_token_with_gen()` (or the public `client.tokens` accessor, whichever exists); assert no OAuth call. Run → FAIL.
- [ ] **Step 2: Implement**
  - `self._closed = False`; `def mark_closed(self): with self._lock: self._closed = True; self._notify_all()`.
  - pre-flight in `_single_flight`, before rate gate: `if self._closed: raise TokenManagerClosedError(...)`.
  - commit re-check under `_lock` before `_token = ...`: `if self._closed: raise TokenManagerClosedError(...)`.
  - `MpesaClient.close()`: `self._tokens.mark_closed()` **before** `self._tokens.clear()`.
- [ ] **Step 3: Run + full Python suite** `python -m pytest -q`.
- [ ] **Step 4: Also document** the `close()` ordering + any residual in-flight refresh that may commit before `mark_closed()` runs (close it atomically in B3; then assert in test that after `close()` returns, no later commit occurs).
- [ ] **Step 5: Changelog + commit.**

### Task B4 (TypeScript): `token()` fails closed after `close()`

**Files:** Modify `typescript/src/client.ts:1206-1208` (`async token()`); test `typescript/test/*` (lifecycle tests). Changelog root + mirror.

**Interfaces:** `token()` signature unchanged; adds a thrown `NotDispatchedError` after close.

- [ ] **Step 1: Failing test** `await client.close(); await expect(client.token()).rejects.toThrow(/closed/); expect(fetchCalls).toBe(0)` — and for a pure-default client assert no OAuth request after close. Run → FAIL.
- [ ] **Step 2: Implement** `if (this._closed) throw new NotDispatchedError("mpesa: MpesaClient is closed; no further requests are accepted");` first in `token()`, mirroring `_post`'s check.
- [ ] **Step 3: Run typechecks + `npm test`.**
- [ ] **Step 4: Changelog + commit.**

### Task B5 (TypeScript): rate-limit gate uses a monotonic clock

**Files:** Modify `typescript/src/auth.ts` (`_now` vs new `_monotonicNow`; gate sites); test `typescript/test/auth.test.ts`. Changelog.

**Interfaces:** `TokenManagerOptions` gains optional `monotonicNow?: () => number` (default `performance.now`-based, falling back to `Date.now`); **injected `now` (wall clock) no longer influences the rate-limit window**, matching Go (`go/client.go:1569`, "never cfg.Now()"). Expiry continues to use injected `now`.

- [ ] **Step 1: Failing test** `test_rate_gate_immune_to_wall_clock_step`: inject `now` + `monotonicNow`; after 3 failures, move `now` backward 1 hour, forward 1 hour; assert the gate still refuses; assert expiry still uses `now`. Run → FAIL.
- [ ] **Step 2: Implement.** `const monotonicNow = typeof performance !== "undefined" && typeof performance.now === "function" ? () => performance.now() : () => Date.now();`. **Update existing gate tests** (`auth.test.ts:484-580`) to inject `monotonicNow` rather than driving `_now` for the gate; **correct the comment at `auth.ts:275-276`** that cites a non-existent Go field (`lastRefreshAttempt`) → `lastRefreshFailureMono`.
- [ ] **Step 3: Run typechecks + `npm test`.**
- [ ] **Step 4: Changelog + commit.**

### Task B6 (TypeScript): zero the password `Buffer` after encryption

**Files:** Modify `typescript/src/helpers.ts` (`securityCredential`, ~line 292 + `publicEncrypt` call ~302-305). **No behavior change.**

- [ ] **Step 1:**
```ts
const passwordBytes = Buffer.from(initiatorPassword, "utf-8");
try { ...encrypt... } finally { passwordBytes.fill(0); }
```
- [ ] **Step 2: Run existing helpers tests + typechecks.** (Zeroing is not externally observable; do not add a tautological test.)
- [ ] **Step 3: Commit** with a note that Python's `str` cannot be zeroed (inherent), matching the report's memory-hygiene framing.

### Task B7 (Python + TypeScript): zero-*time* rejection for EAT generation

**Files:**
- Python: `python/mpesa/helpers.py` (`generate_password`, ~line 65-66): reject the year-1 instant. `python/tests/test_helpers.py`.
- TS: `typescript/src/helpers.ts` (`eatTimestamp`/`formatEAT`, ~line 48, 85-87): reject year ≤ 1. `typescript/test/helpers.test.ts`.
- Changelog both + mirror.

**Parity with Go** (`go/helpers.go:31`, `t.IsZero()`).

- [ ] **Step 1: Failing tests** Python: `with pytest.raises(ValueError): generate_password("s","p", datetime(1,1,1,tzinfo=timezone.utc))`. TS: `expect(() => securityPassword(...new Date("0001-01-01"))).toThrow()`. Run → FAIL. (Keep the existing naive-datetime rejection; keep NaN rejection.)
- [ ] **Step 2: Implement minimal check** (`at.year <= 1` / `at.getUTCFullYear() <= 1`).
- [ ] **Step 3: Run full suites.**
- [ ] **Step 4: Changelog + commit per engine.**

### Task B8 (Go, test-only): mutating POST sent **exactly once** after timeout

**Files:** Modify `go/client_test.go`. No code change.

- [ ] Build an `httptest.Server` whose handler blocks past `Config.Timeout`, count hits; call `B2CPayout` (and STKPush); assert `atomic.LoadInt32(&hits) == 1`, error is `ErrNotDispatched`, `errors.Is(err, context.DeadlineExceeded)`, and **no second request**; assert the daily reservation refund behavior per `client.go` (refunded on `ErrNotDispatched`; document that a timed-out-but-actually-paid request is the caller's idempotency concern — see B1/B2 docs). Run + full suite + commit.

### Task B9 (TypeScript, test-only): in-flight cancellation for a business POST

**Files:** Modify `typescript/test/client.test.ts`. No code change.

- [ ] `const ctrl = new AbortController(); const p = client.stkPush(req, {signal: ctrl.signal}); ctrl.abort(); await expect(p).rejects...; assert server saw at most one request, no retry, no reservation double-count`. Run + `npm test` + commit.

### Task B10 (Go + Python + TypeScript, test-only): PKCS#1 v1.5 decrypt round-trip

**Files:** `go/helpers_test.go`, `python/tests/test_helpers.py`, `typescript/test/helpers.test.ts`. No code change.

- [ ] Each engine already can generate a self-signed key in tests (`selfSignedCertPEM`, Python's `rsa.generate_private_key`, a generated Node key). Produce credential via the engine helper, `base64-decode`, `rsa.DecryptPKCS1v15` / `key.decrypt(..., padding.PKCS1v15())` / Node `privateDecrypt(...RSA_PKCS1_PADDING)`, and assert the **plaintext initiator password** round-trips. This pins PKCS#1 v1.5 against a "modernize to OAEP" refactor. Run suites + commit per engine.

### Task B11 (Go, test-only): pin pool constants

**Files:** `go/client_test.go`. No code change.

- [ ] Assert the SDK-owned transport has `MaxIdleConns == 100`, `MaxIdleConnsPerHost == 32`, `IdleConnTimeout == 90s`, `MaxConnsPerHost == 0`, `Proxy != nil` (cloned `ProxyFromEnvironment`), `TLSClientConfig.InsecureSkipVerify == false`. Run + commit.

### Task B12 (Go): allowlist supplied `IdentifierType` / `Sender`/`ReceiverIdentifierType`  *(approved)*

**Files:** Modify `go/requests.go`; test `go/requests_wire_test.go` / `go/requests.go`-level tests; changelog.

**Interfaces:** no signature change. **Behavior tightening (fail-closed):** a *supplied* non-empty identifier-type value not in the documented set is rejected with `*MpesaError`-free `fmt.Errorf` naming the valid set, before any network I/O. Empty still means "use client default".

Sets (from `docs/apis/*`, `go/enums.go`):
- `TransactionStatusRequest.IdentifierType`: `{"4"}` (docs flag legacy `"1"`/`"2"` as **unverified — treat as unsupported**; rejecting them implements the documented stance; callers on those must pin a releasing version).
- `AccountBalanceRequest.IdentifierType`: `{"4"}`.
- `ReversalRequest.ReceiverIdentifierType`: `{"11"}` (empty already defaults to `"11"`, `client.go:1915-1916`).
- `B2BExpressCheckoutRequest`/`TaxRemittanceRequest` `SenderIdentifierType`/`ReceiverIdentifierType`: `{"4"}` (empty defaults `"4"`, `client.go:2044-2048, 2085-2089`).

- [ ] **Step 1: Failing tests** — table: `"99"`, `"abc"`, `"4x"` rejected; `"4"`/`"11"` accepted; empty accepted; B2C unaffected. Run → FAIL.
- [ ] **Step 2: Implement** allowlist maps mirroring `c2bResponseTypes` (`requests.go:985`) / `qrTrxCodes` (`:1032`); check in each `ValidateWithLimits`, pre-network.
- [ ] **Step 3: Full Go suite + `golangci-lint`.**
- [ ] **Step 4: Changelog + note in `known-divergences` + `docs/apis/*` that previously-unsupported values now fail closed.**
- [ ] **Step 5: Commit.**

### Task B13: Coordinated 0.12.1 bump

- [ ] **Step 1: Restore `# Unreleased`** at the top of `CHANGES.md` and `python/CHANGES.md` (empty), per Global Constraints. (`go/CHANGES.md` already has `# Unreleased`… it does NOT after 0.12.0 removal — restore it too.)
- [ ] **Step 2:** `bump-my-version bump --verbose patch` (0.12.0 → 0.12.1; patch: fail-closed tightenings + hardening, no working caller breaks; note in release notes). The tool moves 12 literals + changelog headings; it does NOT touch `go/CHANGES.md`, `go/version.go` inside it, or `docs/`.
- [ ] **Step 3: `git diff --check`; `git hash-object CHANGES.md python/CHANGES.md` parity; version-parity grep over all 12 literals.**
- [ ] **Step 4: Commit.**

### Task B14: Final gates + two-stage review + report (no push)

- [ ] Run every gate in Global Constraints once on the final tree; `git diff --check`.
- [ ] Two-stage review of the full diff (spec vs this plan; security vs money/credential/transport invariants).
- [ ] Append remediation status to `docs/security-review-0.12.0.md`.
- [ ] Produce PR description; **stop. Do not push, tag, or publish.**

---

## Self-review (skill checklist)

**Spec coverage:** Part III findings map to tasks: C-1→B3/B4, C-2→B12, C-3→B2, C-4→B1, C-5→B6; T-1→B8, T-2→B9, T-3→B5, T-4→B10, T-5→B11; D-1→A1, D-2→A2, D-3→A3, D-4→A4, D-5→A5, D-6→A6, D-7→A7, D-8→A8, D-9→A9, D-10→A12, D-11→B7, D-12→A10, D-13→B3, D-14→A11. Nothing in Part III is unassigned. Deliberately-not-fixed list is explicit.

**Placeholder scan:** no "TBD"/"implement later"; every code step contains real code; every doc step contains exact replacement text; new symbols (`ErrRefreshRateLimited`, `TokenManagerClosedError`, `mark_closed`, `monotonicNow`, `ErrNotDispatched`, `NotDispatchedError`, `LogSafe`, `Unwrap`, `SPKIVerifier`, `SecurityEventSink`, `PKCS1v15`) are defined by the task that introduces them or already exist in the cited files; no forward references to undefined tasks.

**Type consistency:** `ErrRefreshRateLimited` (B2) vs `ErrNotDispatched` (existing) distinct; `TokenManagerClosedError` (B3) vs `ClientClosedError` (existing Python, `client.py:128`) distinct and documented; `mark_closed()` vs `clear()` both called in `close()`; `monotonicNow` (B5) vs `now` (existing injected wall clock) distinct.

**Known trap recorded:** after Track A leaves no `# Unreleased`, restore an empty `# Unreleased` at the top before B13's `bump-my-version`, because `.bumpversion.toml` searches for that literal in **`CHANGES.md` and `python/CHANGES.md` only** (verified, lines 91-103); `go/CHANGES.md` is **not** in the tool's file list, so its `# Unreleased`/`# 0.12.1` heading for the Go changelog is a manual edit. (Note: on Track B, which itself carries unreleased 0.12.1 work, restoring `# Unreleased` is mechanically required; it was removed only from the pending 0.12.0 release branch. If the owner prefers the current "no `# Unreleased` on top" shape there, B13 can instead run `bump-my-version bump` after adding the heading inside the tool invocation — but the tool cannot bump without it, so restoring is the path.)

**Release mapping:** Track A → no bump; Track B → 0.12.1 patch with explicit disclosure of the four fail-closed tightenings (B1, B7, B12, B3/B4-closed-mint) as a caution, since anyone calling `ParseAsyncResultBody` on forged input, `TokenManager` directly, or relying on calendar-minimum timestamps would see a change.

## Execution handoff

**Plan complete and saved to `docs/superpowers/plans/2026-12-02-review-remediation.md`. Two execution options:**

**1. Subagent-Driven (recommended)** — fresh subagent per task + two-stage review, dispatch Track A and Track B tasks in parallel where files are disjoint (Track A docs and Track B code touch different files except shared `CHANGES.md`/`go/CHANGES.md`, which are ordered last).

**2. Inline Execution** — execute in this session with `executing-plans`, batch + checkpoint.

**Which approach?** (Either way: everything stays local; no push until you say so.)
