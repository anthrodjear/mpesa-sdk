# Verified Fixes Plan — 2026-12-11

Source: 8-agent audit followed by 5 fresh adversarial verifier subagents.
Only findings adjudicated **REAL + WORTH FIXING** are in scope. Adjudicated
low-value items are in scope only where marked cheap/hygiene; overstated/false
items are explicitly out of scope (see Waivers).

Base commit: `d870a26` (0.12.1 line), clean tree.
Orchestrator owns all git operations. **No commits without explicit user approval.**

## Global policy decisions (contracts — implementers must not re-decide)

- **C1 STK callback (Go):** require all four scalars
  (`ResultCode`, `ResultDesc`, `MerchantRequestID`, `CheckoutRequestID`), matching
  Py/TS. Reject case-variant keys (probe exact-case keys before decode, as the
  async wrapper probe does). Empty inner envelope rejects.
- **C2 Async result:** require all **six** scalars everywhere (Py rule:
  `ResultType`, `ResultCode`, `ResultDesc`, `OriginatorConversationID`,
  `ConversationID`, `TransactionID`). Fail-closed; real Daraja bodies carry all six.
- **C3 ResponseCode:** coerce present scalar values to string in Go (`FlexString`)
  and TS (`coerceWireString` on the ACK decode path, QR-decoder pattern).
  Do not change missing-key semantics in this module.
- **C4 `expires_in`:** one grammar — strict-int string (`^[+-]?[0-9]+$`) or bare
  number. `"120.0"`/`"1e3"` strings and >2^53/>int64 values fall back to the
  existing 50-min cadence in **all** engines; never hard-fail OAuth decode.
  Go tolerance is at the OAuth boundary only; keep `FlexInt64` strict elsewhere.
- **C5 Amounts:** Go gains the unconditional 10^12 magnitude guard (Py/TS parity),
  applied even when per-transaction ceilings are unlimited.
- **C6 TS validators:** add printable gate to the four `requireLengthRange`
  Remarks sites (B2C/TxStatus/Reversal/AccountBalance); route PartyA through
  `requireShortcode` for B2C/TxStatus/AccountBalance; cap QR `Size` to 1–12 digits.
  **Not** in scope: IdentifierType allowlists in Py/TS (documented divergence, waived).
- **C7 Trim:** Go/TS assign the trimmed free-text value they validate (Py pattern)
  for Remarks-class fields they measure trimmed. Wire-visible by design.
- **C8 `billUpdate`:** TS treats `amount: 0` as unset and omits the key (Go/Py parity).
- **C9 Errors/renders:** Go coercion errors become type/length-only (never echo the
  token); Go `ErrorCode` is PII-scrubbed at parse (401 probe uses a separate decode);
  validation echoes become length/type-only at the cited sites; render scrubbers
  strip Cc/Cf/Zl/Zp control classes at `log_safe`/`toString`/`LogSafe` boundaries.
- **C10 Python adapters:** standard-adapter clone forces `Retry(total=0, redirect=0)`;
  non-standard adapters still pass by reference (documented trust transfer in
  SECURITY.md — refusing them would break tracing middleware). Business leg asserts
  live `verify` before dispatch, mirroring the OAuth leg.
- **C11 Separator grammar:** allow `sep*` (zero or more) between any digits
  including inside prefixes; add U+2013, U+2014, U+2060, U+FEFF to the separator
  class in all engines. Existing safe-value tests (timestamps, shortcodes,
  `401.003.01`) must still pass — widening redaction must not over-redact those.
- **C12 SSRF parity (cheap subset):** Python rejects non-ASCII-digit (Nd) labels
  and IDNA-folded numeric/blocked literals; all engines reject `*.localhost`
  hosts; TS rejects `%2e`-suffixed hosts; Go/Py block `::ffff:0:a.b.c.d`
  embedded-v4 form like TS. Exotic forms (6to4, IPv4-compatible `::/96`,
  Py `%`-suffixed public hosts) are ledger-rowed only — waived.

## Units (exclusive file scope — no overlaps)

### U-GO — backend-engineer — all Go fixes
Scope: `go/**` code + `go/*_test.go` only. Not: `go/README.md`, `go/CHANGES.md`,
`go/go.mod`, `go/examples/**`, any other tree.
Items: C1, C2 (Go side), C3 (Go side), C4 (Go OAuth boundary), C5, C7 (Go side),
C9 (Go coercion errors, `ErrorCode` scrub, validation echoes in Go sites),
C11 (`go/pii.go`), C12 (Go `*.localhost` + `::ffff:0:`), ACK/`BalanceSegment`/
sub-object safe renders (`String`/`LogSafe` whitelist, scrubbed), recursive
`SafeMetadataMap` incl. keys + `RawMessage` decode-or-redact, quota fixes
(derive-password-before-accrue; cancelled waiter joins `ErrNotDispatched` so the
refund fires), `ErrorLogger` panic recovery, `ResultCode` bare-number dejunking
(`0.0`→`"0"`, `1e2`→`"100"` for bare tokens only), year-≤1 rejection in
`GeneratePassword` (match Py/TS), bearer-token control-char rejection at decode,
direct-`MpesaError.Error()` render scrubbing, B2B/Tax identifier-validation
extraction (behaviour-preserving), Go test pins (retry opt-out, async
`Classify()`, garbage-`expires_in` end-to-end reusing C4 fallback semantics).
Note: B2C/TxStatus `PartyA` shortcode gates already exist in Go — verify, don't duplicate.

### U-PY — backend-engineer — all Python fixes
Scope: `python/mpesa/**`, `python/tests/**`, `python/examples/**` only.
Not: `python/pyproject.toml`, `python/ruff.toml`, `python/README.md`,
`python/CHANGES.md`, `python/setup.py`.
Items: `safe_repr` scrub-raw-before-repr (C9-adjacent headline), `log_safe`
control stripping, separator grammar (C11, `python/mpesa/_redaction.py`),
`callback_token_equal` surrogate fail-closed, `isinstance` guards in
`security_credential`/`generate_password` (raise `TypeError`), strip
`.request`/`.response` before re-raise at both transport sites, adapter clone
retry-zeroing + business-leg `verify` assertion (C10), backward-clock refund
return ledger day (mirror Go), NaN/Infinity rejection in callbacks/results
parsers (`parse_constant`), metadata-name 4096 caps, huge-int `phone_number()`
digit-guard → `None`, `MpesaError` example prints `str(exc)` only
(`python/examples/stk_push.py`), delete `_ascii_snippet` + `_read_capped` alias,
barrel-export `new_originator_id`, C2 already satisfied (verify), C4 already
satisfied (verify), Py test pins (signed SSRF hosts, `"1e3"`/13-digit strict
accessors, softened nothing-if-already-pinned: check first).

### U-TS — senior-frontend-engineer — all TypeScript fixes
Scope: `typescript/src/**`, `typescript/test/**` only.
Not: `typescript/package.json`, `typescript/tsconfig*.json`,
`typescript/README.md`, `typescript/examples/**`.
Items: C2 (TS side: six scalars), C3 (TS ACK coercion), C6, C7 (TS side), C8,
C9 (TS render control-stripping, `logSafeRequest` field set + snake_case +
non-plain/numeric-leaf handling, direct-constructor render scrubbing,
`MetadataMap` key scrubbing), C11 (`typescript/src/errors.ts` separator class),
C12 (TS `*.localhost`, `%2e` host rejection), `limitsFor()` delete (unreachable
via package exports) **or** barrel-export — pick delete, note in report;
consolidate duplicated async cap/decode blocks in `types.ts`
(behaviour-preserving); `CallOptions` barrel export; remove unused `OAuthToken`
import in `src/auth.ts` (CI unit enables `noUnusedLocals` — run
`tsc --noEmit --noUnusedLocals --noUnusedParameters` locally and fix src findings);
`TokenManager.clear()` generation guard (in-flight refresh from prior generation
must not commit; manager stays usable); bearer-token control-char rejection;
`enums.ts` jsdoc example swap `BillPayGoods`→`PayBillOnline`; test pins
(`SECURITY_EVENT_SDK_VERSION == package.json` version, vacuous export/not-wired
tests made real, `"1e3"`/13-digit accessor pins, bare `2541…` passthrough literal).

### U-DOCS — general — all documentation fixes
Scope: `README.md`, `go/README.md`, `python/README.md`, `typescript/README.md`,
`SECURITY.md`, `ADR-010-m-pesa-adapter.md` (banner only), `docs/**`,
`contract/**`, and deleting `organization-dependencies.json`.
Not: `CHANGES.md` files (orchestrator), this plan file, any code.
Items, written against the policy decisions above as final state: OAuth doc
corrections (Go sentinel, TS monotonic); `amountBucket` ledger row (3 formats);
PEM-handling ledger row; SSRF residual ledger rows + qualify SECURITY.md
“identical set” and injected-transport heading, sink tenancy (process-wide
last-wins Py/TS), object-boundary redaction sentence (asdict/vars/pickle);
ADR-010 banner (consumer blueprint, referenced ADRs external) + “never store
`Password`/`SecurityCredential`; minimise/encrypt persisted callbacks” guidance
in ADR + all three README exemplars; exemplar ordering (TS token middleware
before `express.raw`; per-IP limiter before token gate); Go exemplar uses
client-scoped `ParseSTKCallback`/`VerifyCallbackToken`; publish SHA-256 DER
fingerprints of both certs in `assets/certs/` (compute, label precisely);
update `contract/known-divergences.md` rows superseded by C1–C12 (STK
ResultDesc row, validation matrix TS rows, phone-units row, separator-scope
claim `:404-413`); fix `_redaction.py`-adjacent doc claims only where docs-owned
(the comment itself is U-PY); version-pointer updates (0.12.1) in
`CODE_REVIEW_REPORT.md`/`docs/security-audit.md` banner lines + HISTORICAL
banner for `REVIEW_FINDINGS.md` if absent; delete
`organization-dependencies.json`. Do not rewrite historical bodies beyond pointers.

### U-CI — engineering-platform-engineer — workflows & config
Scope: `.github/workflows/**`, `scripts/check-release.sh`,
`typescript/package.json`, `typescript/tsconfig.json` (+ any other
`typescript/tsconfig*.json`), `python/pyproject.toml`, `python/ruff.toml`.
Not: `package-lock.json`, source/test files, docs.
Items: enable `noUnusedLocals`/`noUnusedParameters` (+`noFallthroughCasesInSwitch`
if it stays green with U-TS fixes) in tsconfig and fix the CI “Lint” step to a
real gate or rename it honestly to the tsc duplicate it is until U-TS lands
(the flags are the gate — keep step name “Lint” only if a real linter config is
added; adding ESLint/Biome deps is out of scope); Node floor `>=20.19` in
`engines` (require(esm) availability) with `@types/node` left as-is (cosmetic);
Python CI matrix add 3.12 + 3.13 (publish job stays single-version build);
pyright: add `[tool.pyright]` basic config + pinned pyright install step in the
Python CI job mirroring the existing pinned `ruff==0.16.9` pattern — run it
locally if available; if basic mode surfaces mass errors, scope config to
import/undefined checking and report the waiver (do not mass-annotate);
setuptools pin sync 84.1.0→84.2.1 in the pip-audit job; `ci.yml` comment fix
1.26.10→1.26.11; extend version-parity checks in `ci.yml` + `check-release.sh`
to all 12 `.bumpversion.toml` literals (derive the list from that file) and fix
“every/five literals” wording to match reality.

## Test-first obligations (every unit)

For each behaviour change: add/adjust the test **first**, run it, observe the
failure (red evidence: test name + failure line), then implement minimally,
re-run (green). Existing tests that pinned the *old* divergent behaviour must be
updated deliberately and listed in the report. Each unit reports: red evidence,
green evidence (exact commands + counts), files changed, decisions taken,
anything waived. A unit showing only green tests is sent back.

## Integration (orchestrator, after Batch 1 lands)

1. `git status`/`git diff --stat` review; run all suites:
   `go test -count=1 ./...` (in `go/`), `pytest` (in `python/`),
   `npm test` + both typechecks (in `typescript/`); `ruff check` if available.
2. Append `CHANGES.md` Unreleased entry summarising the verified fixes.
3. Re-run global cache clean only if disk pressure requires it (caches currently
   ~886 MB after the previous clean; test runs will regrow Go/npm caches).

## Review phase (fresh reviewers, read-only, after integration)

- **R1 `engineering-code-reviewer`** — modern quality, correctness, duplication:
  logic errors, missed edges, dead code introduced/left, helper duplication
  across units, doc-vs-code match on policy decisions C1–C12.
- **R2 `testing-reality-checker`** — test evidence: every behaviour change has a
  test that was watched failing; coverage of edge cases; complexity regressions
  on hot paths (parser/recursion/allocation), unbounded growth (sink dispatch).
- **R3 `security-senior-secops`** — security lens: no new PII/secret paths,
  fail-closed behaviour preserved, scrubbing didn't break the 401 probe or
  callback-token compare, SSRF changes didn't open new spellings, no
  over-redaction breaking safe values.

Every review finding is fixed or recorded as a waiver with rationale.
Re-run suites after review fixes.

## Waivers / explicitly out of scope

IdentifierType allowlists in Py/TS and Occassion cap in Go/TS (documented
divergences); TS ceilings semantics (documented, not a vuln); ADR-010 deletion
(banner only); cert fingerprint *helper* API (docs only); bounded Go sink queue
(recover() lands; queue deferred); coverage floors, fuzz tests, format gates
beyond tsconfig flags, examples-run CI (documented measure-first / P4);
TS 245-byte `securityCredential` cap (2048-bit fleet reality); 6to4/IPv4-compatible
SSRF forms and Py `%`-host legacy allowance (ledger rows); ESLint/Biome adoption;
`go.mod` minor-only pin (cosmetic churn); `organization-dependencies.json`
regeneration (delete instead). No new runtime dependencies anywhere.

## Exit criteria

All units landed with red→green evidence; full suites green in all engines;
3 review lenses complete with findings dispositioned; CHANGES.md updated;
report to user with commit proposal drafted but **not committed** without
explicit approval (Phase 4 gate).
