# 1.0.0 (2026-12-14)

- **1.0.0 — first stable release line (all three engines, strict `1.0.0`, no prerelease suffix).** Coordinated major bump via `bump-my-version bump major` across the authoritative literals (`.bumpversion.toml` `current_version`, `go/version.go`, `python/setup.py`, `python/pyproject.toml`, `python/mpesa/__init__.py`, `typescript/package.json` and both `typescript/package-lock.json` copies, `typescript/src/index.ts`, `typescript/src/types.ts` `SECURITY_EVENT_SDK_VERSION`, `python/mpesa/config.py` `_SDK_VERSION`), with the manual version pointers (`README.md` layout, `go/README.md` badge, `go/CHANGES.md`, `SECURITY.md` supported-versions) swept in the same PR. The Python distribution now advertises `Development Status :: 5 - Production/Stable` with Python 3.11/3.12/3.13 classifiers matching the CI matrix. The entries below are the first published record of the verified-fixes round and, for registry discoverability, also carry the changes that shipped in the `0.12.1` release (tagged 2026-12-05: release-path ancestry+CI gating and verification details, Go padded-identity dedup-key normalization, Go URL-parse/`stkPushPayload` redaction, TypeScript `logSafeRequest` leaf scrubbing (the `MpesaError` requestId/errorCode scrub is first published here), trimmed-passkey binding, and the `branch-policy.yml` flow fallback) — recorded under `# Unreleased` when `v0.12.1` was cut. The `cryptography` ceiling raise below dates from after `v0.12.1` (2026-12-07/08) and is first published here. The npm contents-comparison refinement in the release-path bullet below (a byte-different but content-identical tarball skips with a warning) likewise dates from after `v0.12.1` (2026-12-05) and is first published here — the workflow as tagged hard-failed on any byte difference. **Node floor:** TypeScript now requires Node `>=20.19` (changed in the verified-fixes round; the published `0.12.1` npm artifact predates it). **Upgrade caution:** the tightenings detailed in the bullets below are first published here — Go callback/async parsing now requires the wire scalars the gateway always sends and rejects case-variant keys, Go padded `MerchantRequestID`/`CheckoutRequestID`/`ResultCode` values normalize — shipped in `0.12.1`, so callers upgrading from ≤0.12.0 who persisted dedup/order keys from raw padded spellings (including the still-raw `MetadataMap()` receipt) must re-key or dual-lookup during migration (build dedup keys on `MpesaReceiptNumber()`/trimmed values, never on raw padded spellings), TypeScript `billUpdate(amount: 0)` is now "unset" instead of an error, and untyped-JS callers now get field-named errors instead of raw `TypeError`s. No previously valid Daraja shape is rejected.
- **Verified-fixes round from the 2026-12-11 adversarial audit (all three engines + docs/CI).** Every item below was reproduced by execution or exhaustive caller search before landing, and is pinned by a new regression test (`go/verified_fixes_test.go`, `python/tests/test_verified_fixes_upy.py` with 82 pins, and the TypeScript additions taking the suite from 938 to 996 tests). Disclosed tightenings: Go STK callback parsing now requires all four wire scalars and rejects case-variant keys and empty envelopes, and async-result parsing requires all six scalars in **all three engines** (previously Go accepted `{"Result":{}}` with empty identifiers); TS request validators now reject control characters in `Remarks`, non-shortcode `PartyA` on B2C/TxStatus/AccountBalance, and QR `Size` over 12 digits, and TS now ships the trimmed `Remarks` value it measures (Go parity; Python already trimmed); Go gains the unconditional 10^12 outbound amount magnitude guard Python/TypeScript already enforced; TS `billUpdate(amount: 0)` is now "unset" like Go/Python instead of a hard error. No previously *valid* Daraja shape is rejected by these tightenings: the six async scalars and four callback scalars are always sent by the gateway, and Python already required them. TypeScript's untyped-JS tightening is also disclosed here: `typeof` guards on validators and enum derefs turn raw `TypeError`s into field-named errors for JS callers who pass untyped values.
- **PII/log-render hardening.** Go coercion decode errors no longer echo the raw gateway/callback token, and Go `MpesaError.ErrorCode` is PII-scrubbed at parse (the 401 probe uses a separate decode and is unaffected; `401.003.01` is not PII-shaped); validation errors across engines report lengths/types instead of echoing caller values. Python `safe_repr` now scrubs raw values before repr-escaping (separator-split MSISDNs no longer leak through `\u200b`-style escapes), render scrubbers in all engines strip control classes at `log_safe` boundaries, Go `SafeMetadataMap` scrubs recursively including keys and `RawMessage` values, Go sync ACKs/`BalanceSegment`/result sub-objects gain scrubbed whitelist renders, TS `logSafeRequest` widens its credential field set (incl. snake_case) and redacts non-plain/numeric leaves, and the separator grammar now tolerates repeated separators between any digits (including inside prefixes) plus U+2013/2014/2060/FEFF — timestamps, shortcodes and `401.003.01` are pinned unredacted. Python transport exceptions no longer retain `.request`/`.response`, `callback_token_equal` fails closed on lone surrogates instead of raising, and the standard-adapter clone forces `Retry(total=0, redirect=0)` while the business leg re-asserts live TLS verification like the OAuth leg.
- **Quota, clock and lifecycle parity.** Go derives the STK password before accruing the daily reservation (a zero injected clock no longer burns quota) and a cancelled token-refresh waiter now joins `ErrNotDispatched` so its reservation refunds; Python's backward-clock rollback now refunds against the ledger day (Go parity, forward-crossing refusal preserved); TS `TokenManager.clear()` carries a generation guard so an in-flight pre-clear refresh cannot resurrect a cleared token, and Go's `ErrorLogger` invocation is panic-recovered like the other sinks. Bearer tokens containing control characters are rejected at decode in all engines. Numeric `ResponseCode` acknowledgements now coerce in Go (`FlexString`) and TypeScript (TS `isAccepted()` no longer reports an accepted push as refused), and OAuth `expires_in` handling is one grammar everywhere: strict-int strings or bare numbers, everything else falls back to the 50-minute cadence and a garbage TTL can no longer brick Go OAuth.
- **SSRF parity (cheap subset) and dead surface removed.** Python rejects non-ASCII-digit and IDNA-folded numeric host labels, all engines reject `*.localhost` callback hosts, TS rejects `%2e`-suffixed hosts, and Go/Py block the `::ffff:0:` embedded-IPv4 form TS already blocked; the residual spellings that remain accepted (6to4, IPv4-compatible `::/96`, Python's legacy `%`-suffixed public hosts) are now rowed in `contract/known-divergences.md` and `SECURITY.md`'s identical-set claim is qualified accordingly. Deleted: Python `_ascii_snippet` and the `_read_capped` alias, TS `limitsFor()` (unreachable through the package exports map), and the stale `organization-dependencies.json` snapshot nothing read. Added: Python `new_originator_id` and TS `CallOptions` barrel exports (both were used/documented but not importable from the package root), duplicated TS async cap/decode blocks consolidated, and Go B2B/Tax identifier validation extracted to one helper.
- **Docs and CI gates.** `docs/apis/oauth.md` and the README error table now record the Go `ErrRefreshRateLimited` sentinel and TS monotonic gate clock; ADR-010 gains a consumer-blueprint banner (its referenced ADRs live outside this repo) plus "never persist outbound `Password`/`SecurityCredential`; minimise and encrypt-at-rest persisted callbacks" guidance mirrored in all three README exemplars, whose callback handlers now rate-limit before the token gate (TS: token middleware before body parsing; Go: client-scoped parsers so security events emit); both Safaricom certificates' SHA-256 DER fingerprints are published in `docs/apis/getting-started.md` for pre-use verification; `amountBucket` per-engine formats and the PEM first-block/scan-past divergence are ledger-rowed. CI: tsconfig gains `noUnusedLocals`/`noUnusedParameters`/`noFallthroughCasesInSwitch` (and the duplicate no-op "Lint" step is removed), Node floor is `>=20.19`, the Python job runs a 3.11/3.12/3.13 matrix, a pinned pyright basic-mode gate joins ruff (with two documented rule waivers for the duck-typed transport code), the pip-audit setuptools pin is synced to the build backend, and both version-parity guards now cover the authoritative literals from `.bumpversion.toml` (the TS test pin derives its version from `package.json`, so it needs no literal). No new runtime dependency in any engine.
- **Python: the `cryptography` ceiling is raised to `<52` (dependabot), and the packaging guardrail no longer hard-codes the ceiling.** Bumping `cryptography>=48.0.1,<51` to `>=48.0.1,<52` moves the resolved version into the 51.x series; the CVE floor is unchanged, and the only APIs the SDK touches — `cryptography.x509` (`load_pem_x509_certificate` / `load_der_x509_certificate`) and `cryptography.hazmat.primitives.asymmetric` (`rsa.RSAPublicKey`, `padding.PKCS1v15`) — are long-stable public API, so the encryption path and its tests run unchanged. What the bump DID break was the guardrail itself: `test_runtime_dependencies_keep_their_cve_floors` asserted the literal string `"<51"`, so a routine dependabot ceiling raise reddened the Python gate. The test now asserts the relation that is actually policy — the floor stays where the CVE fix landed, and the exclusive ceiling stays ABOVE the floor's major — so the next raise stays green while a ceiling that closes the fixed series back up still fails. `ci.yml`'s pip-audit comment that quoted the old range is updated to match; the dated `0.8.0` audit snapshot is deliberately left untouched as the historical record it is. No wire-contract change and no new dependency in any engine.
- **The release path now gates on ancestry AND CI (both publish workflows).** `publish-pypi.yml` and `publish-npm.yml` both trigger on a bare `push: tags: ["v*"]`, which accepted a version tag pushed from ANY commit — with no CI on it and no check that it was ever merged. Both files gain a `release-gate` job that runs before anything is built: it reads the `main` ref through the read-only `GITHUB_TOKEN` (`gh api …/git/refs/heads/main` — never an unauthenticated `ls-remote`, which shared-IP rate limits or a future private repo would fail closed) and requires `git merge-base --is-ancestor HEAD <main-tip>` (equality allowed), then polls the commit's check runs (`checks: read`, mirroring `promote.yml`'s `reverse-sync` scoping) for up to 15 minutes — the budget the CI it waits on actually needs — and requires `go`, `python`, `typescript` and `security` all `success` for the tagged SHA; `build` and `publish` now `need: release-gate`. As belt and braces `ci.yml`'s `push:` trigger also fires on `tags: ["v*"]`, so the tag SHA gets the full security pipeline (the four scans previously ran only on branch events and would never exist for a tag).
- **Go: whitespace-padded callback identity fields collapse to one dedup key.** A gateway (or an intermediary) that pads the wire scalars presented one transaction under two spellings: Go decoded `MerchantRequestID`, `CheckoutRequestID` and `ResultCode` verbatim and exposed the raw padded receipt, so a caller building the append-only ADR-010 dedup key on them could settle twice. Both decode paths (`UnmarshalJSON` and the bare-shape assembly in `ParseSTKCallback`) now normalise those identity fields, and the new exported `STKCallbackResult.MpesaReceiptNumber()` returns the TRIMMED receipt — the Python `mpesa_receipt()` / TypeScript `mpesaReceiptNumber()` parity — which `go/README.md`'s dedup-key snippets now use. The metadata map stays raw and `Amount` is still REFUSED rather than trimmed: a whitespace-padded amount (`" 100"`) is malformed money, and that rejection stays pinned.
- **Go: a URL parse failure no longer echoes the callback URL, and the dispatched STK payload no longer un-redacts it.** `requireURLPolicy`'s `url.Parse` error used `%w`, which unwraps `*url.Error` and hands back the entire URL — capability token in path and query included — to whatever log surfaces the validation error; it is now the value-free `mpesa: <field> is not a valid URL`. `stkPushPayload.GoString()` redacted only `Password`, so a debug render of the value actually dispatched printed the live `CallBackURL` (and the embedded `STKPushRequest`'s own `CallBackURL`/`PartyA`/`PhoneNumber` redaction was bypassed, because that type does not promote the embedded hooks); it now names all four. The existing `TestSTKPushPayloadRendersRedacted` pin is extended with a token-bearing callback URL so it would have caught this.
- **TypeScript: `logSafeRequest` has a final value scrub, and the error render tail is scrubbed.** `redactValue` now sends every string LEAF through `scrubPiiFromMessage`, so an MSISDN or receipt smuggled into `accountReference`, `remarks`, a nested object or an array element no longer survives into a log line just because the field NAME is not in the redaction sets (Go's `LogSafe` and Python's `safe_repr` already did this). `MpesaError.fromResponse` scrubs the coerced `requestId` and `errorCode` before constructing the error, because both are interpolated into `message` as `requestId=<value>` — a gateway echoing a payer number there reached every log line. Python's attribute split (raw attribute, scrubbed `str`/`args`) is unchanged and stays documented. The pinned `pii-hygiene.test.ts` expectations that asserted the verbatim `requestId` attribute are updated to the scrubbed form.
- **All three engines: `generatePassword` binds the TRIMMED passkey, and TypeScript refuses an un-representable instant.** A `" pk "` passkey passed the blank gate and was concatenated raw into the base64 plaintext, embedding padding nobody can see; the trimmed key is now bound identically in Go, Python and TypeScript. TypeScript additionally rejects an instant that leaves the representable `Date` range after the +3h EAT shift (`mpesa: timestamp out of representable EAT range`) instead of rendering "NaNNaNNaN…" into a well-formed-looking credential.
- **Release-path verification details.** `publish-npm.yml` installs with `npm ci --ignore-scripts` (no install script needs to run in a job that later mints a publishing credential); its registry idempotency check now HARD-FAILS when the registry holds the version with different **contents** (different container bytes with identical contents skip with a warning) — previously warn-and-skip left the job green while the published bytes were not the ones built, which made `SECURITY.md`'s "skip only on a byte-identical artifact" claim untrue; `publish-pypi.yml`'s build checkout sets `persist-credentials: false` like the npm path. `required-checks.yml`'s comment that credited `pull_request_target` with protecting the gate is corrected — the trigger is `pull_request`, and the CODEOWNERS stopgap plus the owner-configured REQUIRED WORKFLOW remain the mitigation. `branch-policy.yml`'s `flow` check now runs for every `pull_request` and FAILS a fork head (`head_repository.full_name != github.repository`) in-script — a job-level fork filter was deliberately NOT used, because GitHub counts a job skipped by `if:` as a *successful* required check, which would have left fork PRs bypassing the very gate it closed (name-only was fork-bypassable via a fork branch named `develop`). `dependabot-auto-merge.yml` carves the build/test toolchain (`typescript`, `vitest`, `@types/node`) out of the auto-merge class with a visible skip: a compiler or test-runner patch is a development dependency that shapes the published `dist/` and must be human-reviewed.
- **`branch-policy.yml`'s `flow` check no longer fails the repository's own promotion PRs.** The `develop -> main` promotion PR is minted by `promote.yml` through the GitHub App token, and a bot-created PR reports a **null `head_repository`** in its `pull_request` event payload — so the fork guard's `HEAD_REPO` requirement failed closed on the missing field and reddened the check on the one PR the flow policy exists to permit (flow#20, PR #134). The env expression now falls back to `github.repository` when the event supplies no head repository; a fork PR always carries the fork's own repository name, so the in-script fork guard still rejects every real fork. Verified against all six PR shapes: bot promotion, same-repo web PR, fork named `develop`, fork from any other branch, feature branch, and `hotfix/*`.
- **New regression tests pin this batch.** Go: padded-receipt and padded-everything callbacks collapse to the same dedup key while the `" 100"` amount rejection stays pinned, the bare decode path normalises identically to the envelope path, the URL parse error carries neither token nor URL, the dispatched payload redacts the callback URL and MSISDN, and `GeneratePassword` derives the trimmed-passkey credential. TypeScript: `logSafeRequest` value-scrubs free-text/nested/array MSISDNs and receipts, `generatePassword` binds the trimmed passkey and rejects an out-of-range instant, and `MpesaError` scrubs PII out of `requestId`/`errorCode`. Python: the same trimmed-passkey derivation pin. No wire-contract change and no new dependency in any engine.

# 1.1.0 (2026-12-24)

- **1.1.0 — post-1.0.0 hardening round across all three engines (additive; no breaking change, no wire-contract change, no new runtime dependency).** This minor ships the 1.0.0 review-hardening batch that landed after the stable tag, plus the CodeQL gate iteration and the TypeScript 7.1.2 toolchain move. Every item is pinned by new regression tests and was verified locally across the full Go/Python/TypeScript suites before merge.
- **Go: lifecycle, validation and transport hardening.** `ValidateWithLimits` now applies partial overlays, the token leg refunds only pre-dispatch failures and the daily reservation is kept on 401 retry failures, security-event dispatch is bounded, custom `DialTLS` opacity checks stay readable, STKQuery validates the effective shortcode, and callback/async/URL/ACK parity plus QR and `BillRefNumber` validation close the review findings.
- **Python: refunds, auth, validation and session isolation.** TransactionStatus wires `Remarks`, callback metadata is copy-isolated, money contexts are pinned `Decimal`, single-flight token hardening suppresses clear-epoch and retry markers, daily-quota refunds happen only for pre-dispatch failures, session clones isolate adapter/headers/cookies, limits/config are validated, error attributes are scrubbed, and exports are widened — plus the amount-bucket timestamp assertion is deflaked against the wall-clock substring collision.
- **TypeScript: refunds, PII handling, validation and packaging.** Retry-leg refunds are gated, PII state moves into `WeakMap`s with immutable parsed views, reader cancellation/timeout values are bounded, forged/mismatched enum inputs are rejected across ESM and CJS builds, BOM/Content-Length/timer/signal handling is hardened, and dual ESM/CJS exports ship with `typecheck:tests`. The compiler moves 5.9.3 → 7.1.2 (node types declared, `baseUrl` removed, `moduleResolution: "Bundler"` for CJS emit — TS7-only config), and the example `js/clear-text-logging` suppressions are aligned with the actual sink lines so full-scan and PR CodeQL results agree.
- **CI: release idempotency and the CodeQL gate.** PyPI publish compares sdist content digests and bounds artifact downloads; the CodeQL gate now honors SARIF suppressions (accepted `inSource`/`external` kinds and `level: "none"`, with a rejected-suppression veto), prefers the post-processed SARIF tree when present (raw as fallback), and — because CLI SARIF marks comment-suppressed results with neither signal — checks the source lines immediately above the alert location for a matching `// codeql[<rule>]` comment, scoped to the exact rule and adjacent lines, fail-closed elsewhere. `golangci-lint`/pyright gates are satisfied.
- **Docs and toolchain.** README/SECURITY/CONTRIBUTING and the API docs align with the landed hardening (refund policy, raw-body fixture fidelity, known-divergences ledger reconciled, shared contract fixtures added). Dependabot: `actions/create-github-app-token` 3.4.0 → 3.5.0, `github/codeql-action` 4.39.6 → 4.39.7, `@types/node` 26.6.11 → 26.6.12, `typescript` 5.9.3 → 7.1.2.

# Unreleased

# 0.12.1 (2026-12-03)

- **Fail-closed tightenings and lifecycle/hardening fixes from the 0.12.0 security-review round (all three engines).** Every item either rejects a previously-accepted *invalid* shape, closes a lifecycle hole, or removes residual secret material — no wire-contract change, no new dependency, no version-floor or API-removal change, and no previously-accepted *valid* shape can break. Go's own record for its entries is the `0.12.1` section of `go/CHANGES.md`; the three Go bullets below summarize it, the Python and TypeScript bullets are recorded here in full.
- **Go: the `{"Result":{…}}` async wrapper is now ENFORCED (fail-closed).** `ParseAsyncResultBody` keeps its 1 MiB pre-parse cap, then structurally probes the top-level shape BEFORE the typed decode: a body carrying no `Result` object — `{}`, a flat forged envelope (`{"ResultType":0,"ResultCode":0,"ResultDesc":"ok","ConversationID":…}`, exactly what a forged `ResultURL` POST would send), or a non-object `"Result"` (`null`, `[]`, a string, a number) — is rejected with a hard error instead of parsing with NO error into a zero-value `AsyncResult.Result`; a decoding failure still wraps the underlying `*json.SyntaxError` / `*json.UnmarshalTypeError` for `errors.As`, and a present-but-empty `{"Result":{}}` stays accepted. Python (`AsyncResult.from_json`) and TypeScript (`parseAsyncResultBody`) already refused these shapes, so the "required in all three engines" claim of the 0.10.0 entry is now exact for the Go engine too.
- **Go: the refresh rate-limit gate failure is now classifiable.** `ErrRefreshRateLimited` is exported and joined into the failure with `%w`, so `errors.Is(err, mpesa.ErrRefreshRateLimited)` works — the shape the README error table previously called out as the one failure with no sentinel, forcing callers to match the message string. The historical message prefix `mpesa: refresh rate limited after N consecutive failures (last attempt … ago, need …)` is kept byte-for-byte; a `: mpesa: refresh rate limited` suffix is appended by `fmt.Errorf`, and the sentinel is joined with `%w`, so caller-visible text changed by that appended suffix — use `errors.Is`, not full-string equality. Parity: Python still raises the typed `RefreshRateLimitedError` and TypeScript still `MpesaError(429)`.
- **Go (disclosed tightening): a SUPPLIED identifier-type value outside the documented set is refused before any network I/O, fail-closed.** The identifier-type fields are allowlists mirroring the existing `c2bResponseTypes` / `qrTrxCodes` pairs: `TransactionStatusRequest.IdentifierType` and `AccountBalanceRequest.IdentifierType` accept `{"4"}`, `ReversalRequest.ReceiverIdentifierType` accepts `{"11"}`, and `B2BRequest` / `TaxRemittanceRequest` `SenderIdentifierType` / `ReceiverIdentifierType` accept `{"4"}`. A value outside its field's set — `"99"`, `"abc"`, a whitespace-padded `"4 "`, or a documented value on the WRONG field (`"11"` where `"4"` is required) — is rejected locally with `mpesa: <Field> not in {<set>} (got <n> bytes)` — length only, never the value — instead of being forwarded to Daraja, which could only answer `500.001.1001` / `500.002.1001`; the comparison is exact rather than trimming, so a value that would have to be guessed into shape is refused rather than silently corrected, and callers who supplied an undocumented value and relied on the gateway rejecting it now get a local error. **Empty still means the client-side default** — each client method injects `"4"`/`"11"` *before* it calls the validator and `requireIdentifierType` returns `nil` for an empty string, so a caller who omits the field is unaffected; the legacy codes (`1` MSISDN, `2` Till) remain unverified and therefore unsupported, as documented.
- **Python: a closed client can no longer mint a bearer.** `TokenManager` gains a `_closed` flag set by `mark_closed()`, which wakes every in-flight waiter, and `TokenManager.get_token()` / `get_token_with_gen()` refuse with the new `mpesa.auth.TokenManagerClosedError` (a `RuntimeError`, not re-exported at top level) — re-checked at the commit point, so a mint already in flight when `close()` lands still fails closed instead of publishing a bearer for a dead client. `MpesaClient.close()` now closes in the documented order (client flag → `tokens.mark_closed()` → `clear()`) and every endpoint raises `ClientClosedError` (`mpesa: client is closed`) once closed; the non-atomicity window and the required close ordering are recorded in the docstrings. Python still holds no token to zero after `close()` (it never cached a plaintext bearer) — password zeroing stays out of scope there because `str` is immutable, while Go and TypeScript zero their buffers.
- **TypeScript: `token()` fails closed after `close()`.** A closed client mints no new bearer and dispatches no OAuth round-trip: the closed check runs BEFORE the token manager is touched, so neither a pure-default client's shared process-wide manager nor an injected client's cleared private cache can put the Basic credential back on the wire. It throws `NotDispatchedError` with the same message the endpoint `_post` guard uses — Go parity (`ErrClientClosed` on every path after `Close()`) and Python parity is separate names — Python has no `MpesaClient.token()`: a closed `MpesaClient` endpoint raises `ClientClosedError`, and a closed `TokenManager` raises `mpesa.auth.TokenManagerClosedError`.
- **TypeScript: the refresh rate-limit gate now reads a MONOTONIC clock.** The gate stamps its last-attempt reading from a new private monotonic clock that defaults to `performance.now()` (falling back to `Date.now()` only where it is unavailable) and is injectable via `TokenManagerOptions.monotonicNow` — never the caller-injectable wall clock, so a backward NTP/clock step can no longer make an old OAuth failure look recent and spuriously throttle callers (or the reverse). Token expiry stays on the wall clock, unchanged. This is parity with Go and Python, which already measured the gate monotonically.
- **TypeScript: the initiator password `Buffer` is zeroed after encryption.** The UTF-8 plaintext copy handed to RSA PKCS#1 v1.5 encryption is scrubbed in a `finally` (`passwordBytes.fill(0)`) on every path, so the recoverable plaintext of the `SecurityCredential` no longer lingers in the client's heap after `securityCredential` returns. Go parity (`go/helpers.go` zeroes `pwBytes` in a `defer`); Python cannot, by design, because `str` is immutable.
- **Python + TypeScript: a zero *time* is rejected when producing an EAT timestamp.** `python/mpesa/helpers.py` raises `ValueError("mpesa: zero time cannot produce an EAT timestamp")` and `typescript/src/helpers.ts` throws `Error("mpesa: zero time cannot produce an EAT timestamp")` — Go parity (`go/helpers.go` refuses a zero `time.Time`, `mpesa: zero time.Time cannot produce an EAT timestamp`). Python has no zero `datetime`; `datetime.MINYEAR`, year 1, is the calendar minimum, rejected by `at.year <= 1`, and `datetime.MINYEAR` itself is not broken. TypeScript has no zero `Date`; `new Date(0)` is the Unix epoch, a legitimate instant, and is accepted; an invalid `Date` is separately rejected (`Number.isNaN(at.getTime())`, `mpesa: invalid Date cannot produce an EAT timestamp`); `at.getUTCFullYear() <= 1` rejects year ≤ 1. A zero `time.Time` in Go vs a zero `time` in Python/TypeScript.
- **New regression tests pin this release's behavior.** Exactly-once dispatch: a mutating POST whose dispatched request times out is never silently re-sent (Go `go/client_test.go`, TypeScript `typescript/test/client.test.ts` — plus separate mid-flight `AbortSignal` cancellation and reservation-sticks pins in `typescript/test/phase3-lifecycle.test.ts`), the PKCS#1 v1.5 decrypt round-trip is pinned in all three engines (`go/helpers_test.go`, `python/tests/test_helpers.py`, `typescript/test/helpers.test.ts`), and the SDK-owned Go transport pool constants are pinned exactly (`go/client_test.go`).
- **Coordinated 0.12.1 bump** across exactly 12 authoritative version literals plus the two mirrored changelog heading moves (not version literals) (`.bumpversion.toml` lists each scoped occurrence: `.bumpversion.toml` `current_version`, `go/version.go`, `python/setup.py`, `python/pyproject.toml`, `python/mpesa/__init__.py`, `typescript/package.json`, both `typescript/package-lock.json` version copies, `typescript/src/index.ts`, `typescript/src/types.ts` `SECURITY_EVENT_SDK_VERSION`, `python/mpesa/config.py` `_SDK_VERSION`, and the pinned `typescript/test/security-events.test.ts` `SDK_VERSION`); `CHANGES.md`/`python/CHANGES.md` move only the top `Unreleased` heading, and docs badges and historical release sections are untouched; the mirrored Python changelog follows and `go/CHANGES.md` records the Go-relevant entries. No new dependency and no wire-contract change rode along, and the only behavior changes in this release are the intended fail-closed ones above. **Upgrade caution for callers on the edge of a tightening:** anyone who fed the Go `ParseAsyncResultBody` a `{}` or flat forged body and relied on the zero-value path, who called `token()` on a closed TypeScript client (`MpesaClient.token()` after `close()` throws `NotDispatchedError`; the Go and Python closed-client paths raise their own typed errors — Python endpoints `ClientClosedError`, a closed `TokenManager` `mpesa.auth.TokenManagerClosedError`), or who supplied an undocumented identifier-type value now gets a local refusal instead of a forwarded request — those were invalid inputs, not working callers. Separately, Go refresh-rate-limit callers relying on full-string equality / full-rendering matching must adjust: the historical message prefix `mpesa: refresh rate limited after N consecutive failures (last attempt … ago, need …)` is retained byte-for-byte, a `: mpesa: refresh rate limited` suffix is appended, and `ErrRefreshRateLimited` is joined with `%w` (use `errors.Is`, not full-string equality); `strings.Contains` on the retained prefix still works; this is NOT a new rejection or local refusal for a previously valid caller.

# 0.12.0 (2026-11-30)

- **`ErrorLogger` / `error_logger` diagnostics are bounded and sanitized (all three engines).** The opt-in sink for a non-envelope gateway error (a WAF page, an HTML error page, a truncated body) now receives length-capped, control-rune-stripped, PII-scrubbed content instead of the raw body, so oversized or hostile gateway output can neither flood a log store nor forge a log record. Caller-facing errors keep their generic message (`unexpected error response from gateway`); nil still means silence and the hook stays opt-in. Consumers who log the raw body themselves keep working — they simply no longer receive it.
- **Go: new `LimitFromConfig` helper** (`go/limits.go`). It maps a plain `int64` config value onto the three-state `ServiceLimits` pointer grammar: `0` and every negative value return `nil` (INHERIT the Safaricom baseline), a positive value returns `Limit(v)`. It exists for configs whose zero value can only mean "unset" — environment variables, command-line flags, JSON config files, per-deployment overrides — where resolving `0` to "unlimited" would silently disarm a ceiling the caller never filled in. An *explicit* unlimited is still `Limit(0)`; the three-state grammar, limit semantics and every existing signature are unchanged.
- **PII redaction is now separator-tolerant (all three engines).** MSISDNs and receipts split by whitespace, hyphens/en-dashes, soft hyphens, zero-width characters or replacement characters (`2547 05912645`, `NLJ7-RT61SV`) are masked, while safe values (timestamps, `2024Q3`, `Order42`, shortcodes) keep their existing safe-render behavior. Full-width (non-ASCII) digits remain unredacted by design, as before.
- **Python receipt-shape floor pinned.** The separator-tolerant receipt scrubber (`python/mpesa/_redaction.py`, pinned by `python/tests/test_redaction.py`) compacts each candidate before the original shape rules apply: a compacted run outside 6–20 characters is left verbatim, a candidate must carry at least two ASCII letters and one digit — Python applies no letter-dominance test — and short hyphenated identifiers such as `INV-001` keep their existing safe-render behavior, so the wider separator grammar redacts split receipts without masking caller reference codes. Python's floor is also one character lower than Go's and TypeScript's, which compact to 7–20 characters and additionally require letter-dominance (more letters than digits): a six-character candidate such as `NLJ7RT` is masked in Python and left verbatim in Go and TypeScript, while all three engines still agree on separator tolerance and on leaving full-width (non-ASCII) digits unredacted.
- **TypeScript type safety and idiom modernization (behavior-neutral).** WeakMap credential/state reads throw a typed internal error instead of non-null-asserting a lookup; `timeoutMs` resolution narrows instead of asserting; enum coercion, wire-string coercion and IPv6 hex parsing drop over-assertions; a dead `Number.isInteger` ternary collapsed; `normalizePhone` uses `replaceAll`; duplicate/late imports merged; the async-result envelope gate reuses the shared `isPlainObject` guard and now rejects array bodies at the envelope; the telemetry microtask scheduler is resolved from `globalThis` with a promise fallback rather than referencing the `queueMicrotask` global directly.
- **Python typing and idiom modernization (behavior-neutral).** `typing.Optional`/`typing.Callable` replaced with `X | None` and `collections.abc.Callable`, module-level `TypeAlias` for the sink callables, redundant quoted annotations dropped under `from __future__ import annotations`, the `set.add`-in-boolean duplicate-detection idiom replaced with set-length arithmetic, `read_capped`'s stream boundary typed with a structural `Protocol` (no runtime gate), and `Config.log_safe()` returns a parameterized `dict`.
- **Cross-language regression suites** pin the new behavior: split-token scrubbing and non-masking of timestamps/quarters, scrubber idempotence, the bounded/sanitized sink payload, and the `LimitFromConfig` translation (including no aliasing of caller memory).
- **The Go module ships its own release history.** New `go/CHANGES.md` records the Go-relevant releases through `0.12.0` — cross-engine notes are summarized there rather than duplicated — so a `go get github.com/anthrodjear/mpesa-sdk/go` consumer has the history inside the module it pulls. This file remains the tri-language record.
- **The Go module ships a condensed contract reference.** New `go/docs/CONTRACT.md` summarizes the supported endpoints, the auth/clock model, the callback hierarchy and its five controls, result-code classification and the critical wire-field casing (including Safaricom's `Occassion` / `RecieverIdentifierType` / `OriginatorCoversationID` misspellings). The per-endpoint contracts stay in `docs/apis/*.md`.
- **Go documentation pointers fixed.** `go/README.md` and `go/doc.go` now point at the module-local `CHANGES.md` and `docs/CONTRACT.md` instead of dead-end repo-root `docs/apis/*.md` paths.
- **Go error taxonomy documented.** `go/README.md` gains an "Error surface" section enumerating `*MpesaError`, `*LimitError`, `*OversizeError`, `ErrNotDispatched`, `ErrClientClosed` and the plain-string refresh-rate-limited path, with the daily-ledger refund semantics of `ErrNotDispatched`.
- **Fresh Capslock capability run (Go engine).** `docs/security-audit-0.12.0.md` re-measures the Go engine exactly as it ships in this release, including the new `LimitFromConfig` helper, the separator-tolerant scrubber and the bounded diagnostics sink. The library package reports NETWORK, READ_SYSTEM_STATE (the documented `MPESA_*` environment loaders — the only capability class new since the 0.8.0 baseline), UNANALYZED and REFLECT, all mapped to documented behavior; no `FILES`, `ARBITRARY_EXECUTION` or `UNSAFE_POINTER` is reachable by an importer, and this release's code adds no new capability class. The Go engine remains dependency-free. This discharges the fresh-run item the v0.5.1 report left open.
- **Coordinated 0.12.0 bump** across every version literal: `.bumpversion.toml`'s `current_version`, `go/version.go`, `python/setup.py`, `python/pyproject.toml`, `python/mpesa/__init__.py`, `typescript/package.json` and both `package-lock.json` version copies, and `typescript/src/index.ts`, with the telemetry literals `SECURITY_EVENT_SDK_VERSION` / `_SDK_VERSION` and the pinned `security-events` test literal moving alongside; the mirrored Python changelog follows. No new dependency and no wire-contract change rode along, and the only behavior changes in this release are the intended ones — sanitized diagnostics content and wider PII redaction. The release is published: npm serves `@mpesa-sdk/core@0.12.0`, PyPI serves `mpesa-daraja-core==0.12.0`, and the Go module proxy serves `github.com/anthrodjear/mpesa-sdk/go@v0.12.0` from the same commit as the `v0.12.0` tag.
- **Documentation corrections from the review round.** Payout idempotency: the stale "`NewOriginatorID` … never returned" claim is fixed (the effective key is echoed in the ACK), the persist-and-reuse retry guidance now covers B2B and Tax alongside B2C, and `go/doc.go` states the caller-side idempotency contract. `ErrNotDispatched` is now explicitly an answer-based classifier — not proof a payout did not happen — with the `errors.Is(err, context.DeadlineExceeded)` distinguishing pointer, in `go/errors.go`, the package doc and the README error table. The Go README gains the `LogSafe()` structured-logging path, an `ErrorLogger` wiring example, an "Observability" section (inspectable transports, `SPKIVerifier`, `SecurityEventSink`) and the testing-proxy corollary; the callback handler example now method-gates POST first; the auth section states the multi-replica one-owner token rule; the `Config.Now` comment states the rate-limit gate reads a raw monotonic clock. The credential build-once-and-reuse note is recorded in `docs/apis/getting-started.md` and `go/docs/CONTRACT.md`; the padded-quoted `" 0 "` ResultCode divergence is recorded in `contract/known-divergences.md`; the stale "Python `close()` no token zero" entries are retired; and the `json.Marshal`-leaks-by-design limitation (with `LogSafe()` as the remedy) is recorded in `go/CHANGES.md`.

# 0.11.1 (2026-11-30)

- **Changelog placement corrected.** The released `0.11.0` notes now sit under their own `# 0.11.0 (2026-11-30)` heading instead of under the Unreleased heading; the empty `Unreleased` section was restored (commit `2a012e9`, PR #106).
- **npm publishing is idempotent.** In `.github/workflows/publish-npm.yml`, the pre-publish registry check recomputes the artifact digest locally and defines four outcomes: version absent → publish, then verify the uploaded bytes; identical bytes → skip; divergent bytes → warn and skip (npm versions are immutable); registry unavailable → hard fail. This behaviour is also recorded in the `0.11.0` entry below.
- **Automatic `go/vX.Y.Z` tag.** In `.github/workflows/publish-pypi.yml`, the `go-tag` job creates `go/vX.Y.Z` from the same commit as the `vX.Y.Z` release tag after publish, leaves an already-existing tag untouched, and refuses to advertise a version that `go/version.go` at that commit does not declare. Tags created with `GITHUB_TOKEN` do not re-trigger publishing. This behaviour is also recorded in the `0.11.0` entry below.
- **Earlier review findings are not repeated here.** The correctness/security, CI and documentation fixes reviewed in the `0.11.0` line are already recorded in that section below; this entry does not restate them.
- **Coordinated 0.11.1 bump** across all six version literals and the mirrored Python changelog; documentation "current source version" pointers follow. No wire-contract or dependency change.

# 0.11.0 (2026-11-30)

- **Review findings fixed (all three engines, docs, CI).** Correctness/security: Go client value renders can no longer expose credentials; Go B2C/TxStatus/Balance `PartyA` now enforces shortcode shape, four `Remarks` fields reject control characters, QR `Size` requires ≤12 ASCII digits, out-of-range `Environment` values fail closed, `MPESA_ENVIRONMENT` is trimmed/lowercased; TypeScript rejects `https:///` callback URLs, omits an empty `TransactionID` from XOR payloads, trims shortcodes before password derivation, raises `MpesaDecodeError` from all async-result entry points, and re-checks the TLS-downgrade flag before each credential-bearing dispatch (including hand-built `TokenManager`s); a rejecting `cancel()` on the Content-Length over-cap path can no longer terminate the process; Python clones no longer share caller `hooks`/`params`, bounds the three previously-unbounded free-text fields, treats whitespace-only `MPESA_ENVIRONMENT` as unset, and documents the watchdog's actual mechanism. CI: gitleaks' noise allowlist is now value-scoped to the nine exact documented fake values (no path exemptions, with `.gitleaksignore` and inline-allow suppression neutralised) and a pinned `pip-audit` step gates Python dependencies. Docs: corrected the engine-scope table and several quick-start/typing defects (see the review ledger for per-finding evidence).
- **Changelog line reference corrected:** the `NotDispatchedError` re-export is at `typescript/src/index.ts:86`.
- **Release automation:** pushing `vX.Y.Z` now also creates the required `go/vX.Y.Z` module tag from the same commit; npm publishing is idempotent (absent → publish + verify, identical → skip, divergent → warn + skip, registry unavailable → fail).

# 0.10.1 (2026-11-29)

- **Release-CI corrections only.** The first `0.10.0` publish runs failed before upload because of two verification bugs: a `tar | grep -q` pipeline tripped `pipefail` with SIGPIPE in the PyPI artifact check, and the npm pack step checked a repo-relative tarball path after already `cd`-ing into `typescript/`. Both checks are now deterministic, and CodeQL's 9 high-severity cache-poisoning alerts were resolved by making both publish workflows tag-only (no `workflow_dispatch`). No runtime SDK behaviour or wire contract changed.
- **Coordinated 0.10.1 bump** across all six version literals and the mirrored Python changelog. Publishing remains CI-only and tag-triggered; no manual upload path exists.

# 0.10.0 (2026-11-29)

- **Go injected transports gain a narrow opt-in.** `NewClient` still fails closed by default when an injected `http.RoundTripper` cannot be inspected for TLS verification; the new `Config.AllowOpaqueHTTPTransport` (default `false`) lets callers of genuinely opaque wrappers accept that risk explicitly. It does **not** relax the refusal of insecure TLS on an inspectable transport or an insecure process-wide `http.DefaultTransport`, the trusted base-URL allowlist, or `TLSPinningEnabled`'s refusal of custom/wrapped `RoundTripper`s. Injected `*http.Transport`s (including `TLSClientConfig`) are cloned so post-construction mutation cannot weaken TLS. Documented in `SECURITY.md`.
- **Release workflow.** `publish-pypi.yml` now skips the upload when the version already exists on PyPI, so a rerun of a successful publish stays green instead of failing on an immutable filename. Documented in `CONTRIBUTING.md`.
- **Settlement and async-result hardening (all three engines).** Async callbacks require the `{"Result":{…}}` wrapper; Go gains a 1 MiB-capped `ParseAsyncResultBody` and a strict `AmountMatches`, TypeScript rejects forged flat Result envelopes and settles only via originator binding → amount gate → authoritative `transactionStatus` → CAS. Padded/quoted result codes classify as `INDETERMINATE`. Callback-handler docs now ACK before any settlement and show an atomic CAS+outbox transition. Effective `OriginatorConversationID` is echoed into B2C/B2B/Tax ACKs.
- **Lifecycle and concurrency.** TypeScript captures token+generation atomically, clears privately-owned token managers on `close()` (never the shared process-wide cache), and supports per-call `AbortSignal`; Python `close()` marks the client closed and clears the bearer; the refresh rate-limit gate uses monotonic time in all three engines. Env loaders hard-require only key+secret — shortcode/passkey are lazily enforced with field-specific errors.
- **Supply chain and CI.** PyPI publishing is split into an OIDC-free build job and an `environment: pypi` publish job with hash-checked idempotency; `publish-npm.yml` prepares provenance publishing (owner authorisation still required before any publish/tag). The required gate now self-checks its file hash, workflows are CODEOWNER-protected, promotion uses short-lived GitHub App tokens instead of a long-lived PAT, and gitleaks + CodeQL are hard CI gates. No push, tag or publish was performed by this work.
- **Observability and privacy (opt-in, dependency-free).** All three engines expose a fixed-schema, non-secret `SecurityEvent` sink; Go/Python/TypeScript wire the events their own decision points can observe (documented coverage differences). Safe renders and error envelopes scrub MSISDNs/receipts, callback URL blocklists add NAT64, site-local, CGNAT and reserved ranges, production callbacks require HTTPS, and Python packaging ships PEP 639 metadata with LICENSE/CHANGES.md in both artifacts.
- **Documentation corrections.** async wrapper, env requirements, limits buckets, dynamic QR method names, shortcode length, monotonic rate-limit wording, timeout/masking/environment parity and the updated blocklist now match the code; `contract/known-divergences.md` records the remaining presentational differences.
- **Coordinated version bump to 0.10.0.** All six version literals (Go, Python package/pyproject/setup shim, TypeScript package/index/lockfile) move together; the Python changelog mirror is refreshed. No wire/fixture or dependency change. npm and Go publication remains a separate, explicitly authorised owner action — CI reports registry lag informationally.

---

# 0.9.0 (2026-11-29)

- **First-run DX parity.** Go gains `ConfigFromEnv()` / `NewClientFromEnv()`, Python gains `MpesaClient.from_env()`, and TypeScript's `fromEnv()` now names every missing `MPESA_*` variable. All three error with the same `mpesa: missing required env var(s): …` shape and accept the documented environment spellings. Manual `Config` constructors are unchanged and never read the environment.
- **Storefronts.** `python/README.md` now exists (PyPI reads it as `long_description`); the Go, Python and TypeScript engine READMEs each carry a one-call quick start and a complete callback handler. Callback examples gate on the URL token first, cap bodies, require a query verdict plus a stored-amount check before settlement, mark every non-paid outcome pending reconciliation, and ACK malformed bodies. `ResultClass.INDETERMINATE` is canonical in docs; `INCONCLUSIVE` is a deprecated alias. `contract/README.md` was corrected to match.
- **Contributor documentation.** `CONTRIBUTING.md` now owns setup, local checks, branch workflow, promotion, contract rules and code standards; the root README keeps user-facing content and a short Development stub. Contributor process is linked, not copied, so CI and security files remain the source of truth.
- **Discovery / agent usability.** Added `context7.json` to configure coding-agent documentation retrieval from the repository (owner submission to Context7 is still pending), and tightened npm/PyPI descriptions to lead with one hardened core in three languages under one executable wire contract. The zero-runtime-dependency label is **retained** for Go and TypeScript but paired with the tri-language contract because other SDKs now make the same claim. Deliberately not adopted: `llms.txt`/`robots.txt`/JSON-LD (no docs domain we control), programmatic comparison-page fleets, social/content calendars, paid tiers, hosted callback capture, and money-moving MCP tools. Read-only agent tooling is deferred until typed outcomes are available.
- **PyPI distribution named `mpesa-daraja-core`** (import package remains `mpesa`; the `mpesa-sdk` name is already taken by an unrelated project). Added `.github/workflows/publish-pypi.yml` for OIDC trusted publishing in the `pypi` GitHub environment, with a tag/version consistency check; no API token is stored. Publishing steps are documented in `CONTRIBUTING.md`.
- Coordinated minor bump to 0.9.0 across all six version literals (npm lockfile regenerated, not hand-edited). No dependency, wire/fixture, or base-URL change. The only workflow addition is the PyPI publisher described above.

---

# Changes — 0.8.1 (2026-11-29)

- **Security hardening from CodeQL triage.** Replaced quadratic backtracking regexes with linear parsing in TypeScript (`classification.ts`, `config.ts`, `auth.ts`, `client.ts`). The worst shape — trailing dots in a caller-supplied callback host — took ~20 s at 100 KB; it is now O(n). No suppression or CodeQL config change was used.
- **Inbound amount cap parity at 10^12.** Numeric `1000000000000` now verifies identically in Go, Python and TypeScript; Python also accepts the integral float `1e12`. Digit strings remain capped at 12 integer digits in all three. The shared corpus now asserts the typed accessor (`expect.amount`) so this cannot silently regress.
- **Developer diagnostics in TypeScript examples.** All seven examples now call one bounded `reportAndExit` helper: sanitized gateway fields (`errorMessage`, `errorCode`, `requestId`) plus bounded SDK/runtime-authored messages, so decode failures and transport errors remain diagnosable without logging raw gateway bodies.
- **Documentation.** Added `docs/security-audit-0.8.0.md` (fresh Capslock capability run + CodeQL triage), linked from `SECURITY.md`; corrected stale current-release pointers. No new dependency or privileged capability.

---

# Changes — 0.8.0 (2026-11-29)

- **Canonical whole-KES inbound amount grammar (all three engines, minor version).** Go now accepts `"100.00"` / `"1.0"` (all-zero fractions) in callback `Amount()`; Python and TypeScript now REJECT fractional amounts such as `"10.50"`, `0.01` and `Decimal("10.50")` and cap inbound money at 10^12 (was 2^53). No rounding, no outbound wire change, no public signature change. Calls that previously verified a fractional amount now fail closed; settle via STK Query and reconcile against the statement. All three engines also refuse surrounding whitespace in money strings. Requested and approved by Anthrodjear (Security Reviewer).
- **Go 1.26.11** — updated toolchain. The `go` directive in `go/go.mod` and
  **both** `setup-go` pins in `.github/workflows/ci.yml` (the `go` job *and*
  the `security` job) move from `1.26.10` to `1.26.11`, with the README
  badge/table and `go/README.md` following. The two CI pins must agree: the
  `security` job runs `GOTOOLCHAIN=local`, so a pin older than the `go`
  directive fails `govulncheck` outright — the build/scan drift the comment
  block above those pins exists to prevent. Consumers on an older patch must
  upgrade (or let `GOTOOLCHAIN=auto` fetch 1.26.11) before `go get` will
  resolve. No SDK API changed.
- **Stale `golang.org/x/crypto` indirect requirement dropped**
  (`go/go.mod`, `go/go.sum`): nothing in the module imports it (the Go engine
  is dependency-free), so `go mod tidy` removes it — go.mod now matches the
  documented "none (stdlib only)" runtime dependency claim.
- **TypeScript now refunds the daily reservation when the 401-refresh-leg OAuth transport fails** (parity with Go/Python).
- **Go `readCapped` now refuses (io.ErrNoProgress) on readers that make no progress instead of spinning forever** (guard: 8 consecutive zero reads).
- **Python `TokenManager` now fails closed at construction when the session has no `verify` attribute** (was: only request-time); symmetric with the pre-GET recheck.
- **TS free-text length caps count code points** (`[...value].length`, unchanged) — kept the documented unit.
- **TS callback/result URLs now reject port 0** (Go/Python parity).
- **TS `MpesaEnum.coerce` error message is safe to build for BigInt inputs** (`safeStringify`).
- **Python Config warning text updated** (message-only).
- **TS `NotDispatchedError` now re-exported from the package index** (`typescript/src/index.ts:86`).
- **Go callback/result URLs are capped at 8192 BYTES** (`requireURL` in go/requests.go) — the divergence row is confirmed accurate: TS still counts UTF-8 bytes (`Buffer.byteLength`), not units (the B1 change was the free-text length counter, not the URL cap).
- **Go `requirePrintable` on `BillRefNumber` is documented on Bill Query and Bill Delete** (the constraint predates this review — `BillQueryRequest.Validate` requests.go:1419, `BillDeleteRequest.Validate` requests.go:1554; now noted in `docs/apis/bill-manager.md` Query/Delete).
- **TS `billUpdate` omits whitespace-only `ExpiryDate`/`CallBackURL` from the wire** (Go/Python blank-and-omit parity; the omission itself is pre-existing — the new part is the doc note in `docs/apis/bill-manager.md`, Update section).
- **Go forced 401.003.01 refresh no longer issues a redundant third OAuth request under concurrency** (`go/client.go`): the generation guard used to read `gen` under RLock in `refreshAfterInvalidToken`, then claim leadership in `leadForcedRefresh` under a separate Lock — a peer could commit and clear `refreshing` in between, making a stale caller fetch again. Both decisions now happen under one lock in `leadForcedRefreshAfterGen`; regression test in `go/token_race_test.go`.

---

# Changes — 0.7.1 (2026-11-04)

A **patch** release: no API or wire change — the only functional edits are
the version literals themselves. It exists so the **Go module's published
documentation** is correct at the tagged version: `go/v0.7.0` was cut before
the Go README's badge and endpoint table were updated, so that tag ships an
overview still reading 0.6.0 and listing only the original nine endpoints
(the generated package docs at v0.7.0 were already correct). Tags are
immutable once `sum.golang.org` records their hash, so this patch ships the
correction rather than re-pointing the old tag.

- `go/README.md`: version badge 0.6.0 → 0.7.1, the endpoint table gains the
  six new calls (`B2BPayment`, `TaxRemittance`,
  `BillRegister`/`BillQuery`/`BillUpdate`/`BillDelete`), and the intro
  counts the twelve families / fifteen calls.
- All six version literals + `package-lock.json` move together
  (the CI parity step enforces it, lockfile included).
- `@mpesa-sdk/core@0.7.1` is published to npm alongside this tag;
  `go get github.com/anthrodjear/mpesa-sdk/go@v0.7.1` resolves the corrected
  module.

---

# Changes — 0.7.0 (2026-11-03)

All three engines ship `0.7.0` together. A **minor** bump: new endpoints and
one new public type per family. Existing APIs are unchanged — `Config`,
`Config.Limits` and every existing method behave exactly as they did in
0.6.0 — so `^0.6.0` / `~=0.6.0` ranges will **not** auto-upgrade into it; pin
`0.7.0` explicitly.

## Features — three new endpoint families

- **B2B Express Checkout** — `POST /mpesa/b2b/v3/paymentrequest`
  (`B2BPayment` / `b2b_payment` / `b2bPayment`). `CommandID`
  `BusinessPayBill` · `BusinessBuyGoods`; the wire key is **`Initiator`**,
  not B2C's `InitiatorName`. [b2b.md](docs/apis/b2b.md)
- **Tax Remittance** — `POST /mpesa/b2b/v1/remittax`
  (`TaxRemittance` / `tax_remittance` / `taxRemittance`). `CommandID`
  `TaxRemittance` (a non-`TaxRemittance` value is rejected client-side in
  all three engines) plus `TaxPeriod`, `TaxObligation`, `TaxPayerPIN`.
  [tax-remittance.md](docs/apis/tax-remittance.md)
- **Bill Manager** — `POST /mpesa/billmanager/v1/{register,query,update,delete}`
  (`BillRegister`/`BillQuery`/`BillUpdate`/`BillDelete` and the snake/camel
  equivalents). No initiator or credential; `ShortCode` defaults to the
  configured shortcode; `billUpdate` is a partial update — Go spells "unset"
  `Amount: 0`, Python `amount=None`, TypeScript omits the key (TS rejects
  `amount: 0`). [bill-manager.md](docs/apis/bill-manager.md)

All six endpoints return the standard ACK envelope; Bill Manager adds
`BillAckResponse` with an optional `BillRefNumber` (absence is tolerated;
only Python's decoder enforces the four required keys).

## Security

- **PII and secret redaction**: `TaxPayerPIN` is treated as a secret and
  `PayerName`/`PayerNumber` as PII — masked in every rendered form (Go
  `GoString`/`Format`/`LogSafe`, Python `repr`, TypeScript `logSafeRequest` /
  `JSON.stringify`), while `BillRefNumber` stays visible as an identifier.
- **Spend controls**: dedicated `b2b` / `tax` / `bill` limit buckets (250,000
  per transaction / 500,000 per day by default) for BOTH the
  per-transaction ceiling and the daily ledger; `Default` overrides do not
  reach them; the reservation is refunded only when the request provably
  never reached the gateway — the same rule as every existing endpoint.
- Validation, SSRF-hardened URL checking, typed errors, the 1 MiB caps and
  the 401-retry-once path are the existing shared machinery — the new
  endpoints route through it rather than reimplementing any of it.

## Behavior notes

- Bill Manager's optional fields: a whitespace-only `PayerNumber`/
  `PayerName` is dropped from the wire (all three engines).
- Identifier types (`SenderIdentifierType`/`ReceiverIdentifierType`) default
  to `"4"` and are length-capped at 12 when supplied.
- `ExpiryDate` is shape-checked (≤ 10 chars); the gateway owns the date
  format. `TaxObligation` is free text, not an enum.

## Publishing

- **`@mpesa-sdk/core@0.7.0` published to npm** — the tarball ships the
  package README + LICENSE and the standard manifest metadata (keywords,
  author, repository, bugs, `publishConfig.access: "public"`); the
  `prepublishOnly` gate (build + full test suite) runs on every publish.
- The Go engine is tagged `go/v0.7.0`, in the subdirectory-module convention
  used by the earlier releases, so
  `go get github.com/anthrodjear/mpesa-sdk/go@v0.7.0` resolves through the
  module proxy and pkg.go.dev.

---

# Changes — 0.6.0 (2026-11-02)

All three engines ship `0.6.0` together. A **minor** bump, per the 0.x rule
0.4.0 already stated: under SemVer 0.x breaking changes increment the minor
version, so existing `^0.5.1` / `~=0.5.1` ranges will **not** auto-upgrade
into it — pin `0.6.0` explicitly. Two TypeScript public APIs changed their
observable behaviour, and one Go security fix changed when a daily
reservation is refunded; everything else is a bug fix toward the documented
contract.

## BREAKING

- **TypeScript `coerceAmount` accepts at most TWO fraction digits**
  (`coercion.ts`): `"10.123"` used to return `10.123` and now returns
  `null`, matching Python's `coerce_amount` (pinned there since 0.5.0). The
  3–6dp acceptance was a cross-engine drift that let the same wire body
  settle in one engine and be dropped in the other; `amount()` accessors on
  STK callbacks and async `Result` envelopes now report `null` for sub-cent
  values instead of a silently wrong number. This helper had no TypeScript
  test coverage at all before this release — it has some now.
- **TypeScript `Config` no longer requires a non-empty `passkey` at
  construction** (`config.ts`): a B2C-only merchant — who never calls STK
  Push/Query — can build a client without one. The requirement moved to
  where the passkey is actually used: `stkPush`/`stkQuery` throw
  `mpesa: Config.passkey is required for STK Push/Query (it is bound into
  the request Password)` before any network I/O. Go and Python already
  behaved this way, so this closes the "one contract" gap. Code that caught
  the construction-time `ConfigError` for a missing passkey must now handle
  the STK-path error (or set the passkey).

## Behavior changes

- **TypeScript `stkPush` validates `BusinessShortCode`/`PartyB` shape**
  (5–10 ASCII digits) before any network I/O — `stkQuery`, Go and Python
  already did, so a malformed shortcode used to reach the gateway and fail
  there as `500.001.1001`.
- **SSRF outcomes (TypeScript)**: trailing-dot hosts
  (`https://127.0.0.1../cb`) are rejected like every other engine;
  signed/malformed numeric hosts (`-1`, `+1`, `0xzz`) fail closed instead
  of being handed to the resolver as DNS names; and **IPv4-mapped IPv6
  hosts with a public tail (`https://[::ffff:8.8.8.8]/cb`) are now
  accepted** — the old first-hextet classifier refused every mapped host.
  Go/Python parity restored, and `SECURITY.md`'s "identical blocked set"
  claim is now true.
- **Go callback/result URLs with an out-of-range port** (`:99999`, `:0`,
  `:-1`) are rejected at validation instead of failing at dial time
  (Python parity).
- **Python `retry_on_unauthorized`** — added on `Config`, defaulting to
  `true`; `Config(retry_on_unauthorized=False)` surfaces the first
  `401.003.01` without the forced refresh and retry. Go spells it
  `Config.DisableRetryOnUnauthorized` (inverted) and TypeScript
  `MpesaClientOptions.retryOnUnauthorized`. The 0.5.0 changelog documented
  this option prematurely — it exists as of this release.
- **Python refuses a whitespace-only passkey**, matching Go
  (`strings.TrimSpace`) and TypeScript (`.trim()`).

## Security

- **TypeScript SSRF bypass closed**: appending one trailing DNS-root label
  to a numeric callback host (`http://127.0.0.1../cb`) bypassed both the
  numeric-literal normalization and the blocklist and reached `fetch` —
  confirmed pre-fix. The dot-strip now runs before every host guard,
  matching Go/Python ordering.
- **Go `stkQueryPayload` renders redacted**: it was the one
  credential-carrying type without `GoString`/`Format` hooks, so a
  `%v`/`%+v`/`%#v` render of the dispatched payload exposed the `Password`
  — base64(shortcode + passkey + timestamp), from which the long-lived
  `Config.Passkey` is directly recoverable.
- **Go daily-ledger rollback no longer refunds requests the gateway
  answered**: the classifier was "roll back unless the error is
  `*MpesaError`", so an oversize 2xx body and an undecodable 2xx both handed
  the reservation back — real day-spend could exceed `MaxPerDay` without
  bound. The rollback now fires only on the new `ErrNotDispatched`
  sentinel (a request that provably never got a gateway answer), which is
  Python's `RequestException` rule and fails closed for every future error
  type.
- **TypeScript `logSafeRequest(req)`**: request objects are plain
  interfaces, so `JSON.stringify(req)` used to print the live
  `securityCredential`; the new helper masks it and drops callback-token
  query strings (Go `LogSafe()` / Python redacting `repr()` parity).

## Docs

- README uses the canonical TypeScript enum names (`PayBillOnline`, not the
  deprecated `BillPayGoods` the SDK itself marks `@deprecated`); the enum
  cross-reference gains `ResponseType` and C2B `CommandID` rows, including
  the `c2bRegisterURL` trap that rejects TS's deprecated `Success`/`Fail`
  aliases.
- New **docs/testing.md**: the base URL is a two-entry allowlist by design,
  so the transport/clock injection seams (`Config.HTTPClient`/`Now`,
  `Config.http_client`/`now`, `MpesaClientOptions.fetch`/`.now`) are now
  documented as the mock-testing recipe.
- A "Choosing the environment" section replaces the overloaded
  `MPESA_ENVIRONMENT` table cell (the one knob whose accepted values differ
  per engine); the timeout placement note moves out of the config preamble;
  README snippets compile again (missing `import os`, undeclared
  `certBytes`, a `parseInt(res.ResultCode, 10)` type error).
- `contract/known-divergences.md` records the validation-strictness and
  typed-error divergences that shared fixtures cannot express;
  `docs/apis/oauth.md` no longer documents SDK methods that do not exist.

## CI

- The `python` job now checks that the five version literals
  (`go/version.go`, `python/setup.py`, `python/mpesa/__init__.py`,
  `typescript/package.json`, `typescript/src/index.ts`) agree, so one
  engine can no longer ship a stale version silently.

---

# Changes — 0.5.1 (2026-10-22)

- **Go 1.26.10** — updated toolchain (fixes CVE GO-2026-6809 in crypto/x509); CI updated.
- **npm audit vulnerabilities fixed** — 18 packages updated, 0 vulnerabilities remaining.
- **TypeScript example fixed** — uses `TransactionType.PayBillOnline` (replaces deprecated `BillPayGoods`).
- **Staticcheck fix** — `fmt.Sprint` → `fmt.Sprintf` in Go test to satisfy QF1010.
- **Go toolchain** — updated to 1.26.10 in CI (was 1.26.9).

# Changes — 0.5.0 (2026-10-22)

- **Reversal and Dynamic QR get their own limit buckets** (`reversal`, `qr`) instead of sharing `default` — for BOTH the per-transaction ceiling and the per-day bucket. Only affects users who had overridden `default` limits — their Reversal/QR now inherit the Safaricom defaults unless explicitly configured.
- **A numeric `errorCode` survives** — a gateway that sends `"errorCode": 401` as a number now yields `error_code == "401"` instead of `None`, and the generic "unexpected error response from gateway" message no longer replaces the envelope.
- **Balance rows beyond ±2⁵³ are skipped and counted** — an amount that cannot survive a float64 round-trip is dropped from the balance instead of being returned rounded, and the skipped count says how many were dropped.
- **`BillRefNumber` is required for PayBill simulations only** — a C2B simulate request for `CustomerPayBillOnline` must carry it; `CustomerBuyGoodsOnline` is unaffected (the key is omitted, not null).
- **`retryOnUnauthorized` (Go) / `retry_on_unauthorized` (Python) / `retryOnUnauthorized` (TypeScript) option added** — defaults to `true`; set to `false` to surface the first `401.003.01` without the automatic single retry. Go: `Config.DisableRetryOnUnauthorized` (inverse spelling); Python: `Config(retry_on_unauthorized=False)`; TS: `new MpesaClient({ ..., retryOnUnauthorized: false })` (`MpesaClientOptions`).
- **Daily budget refunded on transport error only** — a failed network request (timeout, connection error) no longer consumes the daily ceiling; gateway errors (4xx/5xx) still consume it. Mirrors the "attempt was made" principle. Doc: `docs/apis/limits.md:59-61`.
- **Refresh cadence floor raised to 60 seconds** across all three engines (was ~1 s) — a hostile/buggy gateway `expires_in` can no longer drive a sub-second OAuth storm.
- **Forward-only day rollover** — a backward clock step across Nairobi midnight can no longer silently reset the daily accumulator (fail-open → fail-closed).
- **Oversize responses are typed errors** — Go now returns a typed error with HTTP 413 semantics (matching TypeScript's `MpesaError(413)` and Python's `MpesaError(413)`); Go consumers can use `errors.As` to detect it.
- **STKQuery validates `BusinessShortCode` client-side** — parity with Python (was Go-only omission).
- **`MpesaClientOptions.errorLogger` option added (TypeScript)** — an opt-in sink for the RAW body of a non-2xx response whose body is NOT a Daraja error envelope (a WAF page, an HTML error page, a truncated body). It is called as `(statusCode, contentType, body)` and only on the non-envelope branch, so it is the single place upstream bytes can surface. A sink that throws synchronously, or whose returned promise rejects, is swallowed — it can never mask the gateway error the caller has to handle. The OAuth leg is minted by `TokenManager` and does NOT reach it (Go's OAuth leg DOES; Python has no client-level sink at all).
- **A non-envelope error body no longer rides along in the exception (TypeScript)** — **CHANGED**: `MpesaError.errorMessage` for a body that is not a Daraja error envelope is now the generic `unexpected error response from gateway` (the Go/Python wording), where it previously interpolated up to 200 characters of the upstream body. **Log parsers that matched on the old body text must be updated** — take the raw bytes from the new `errorLogger` option instead. The reason: an exception object is logged by every logger on the call path, so embedding upstream text shipped raw gateway payloads (customer MSISDNs, WAF internals) off-box.
- **A boolean error-envelope member is coerced to its JSON text (TypeScript)** — `{"errorCode": true}` now yields `errorCode === "true"` instead of `null`, matching Go `FlexString` and Python `_envelope_value`. A boolean is a value the gateway SENT — dropping it as if it were absent could lose the `requestId` the 401 retry probe keys on.
- **Certificates with an RSA key below 2048 bits are refused (all three engines)** — `securityCredential` (TypeScript), `SecurityCredential` (Go) and `security_credential` (Python) now ERROR on such a certificate, where they previously encrypted with it. The official M-Pesa certificates ship 2048-bit keys, so only a misconfigured or tampered certificate is affected; the error names the size actually found.
- **An 8-rune consumer key renders as `****` in Go (CHANGED log output)** — the first-4/last-4 mask used to render an 8-rune key as `abcd…efgh`, which was the WHOLE key (4 + 4 == 8) — the anchor handed back the secret it existed to hide. Go now collapses it to the fixed `****`, matching TypeScript. Do not scrape the consumer key out of logs.

# Changes — 0.4.0 (2026-10-13)

All three engines ship `0.4.0` together. This is a **minor** bump, per the
0.x rule `0.3.0` already stated: under SemVer 0.x, breaking changes increment
the minor version, so existing `^0.3.0` / `~=0.3.0` ranges will **not**
auto-upgrade into it — pin `0.4.0` explicitly. The headline is
**configurable transaction limits**: all three engines now refuse an amount
above a configured ceiling *client-side*, where before the gateway was the
only enforcer.

## BREAKING

- **Go minimum toolchain raised to 1.26.9** (`go/go.mod`,
  `.github/workflows/ci.yml`): the `go` directive and both `setup-go` pins move
  from `1.26.8` to `1.26.9` — the 1.26.9 patch fixes nine reachable
  standard-library CVEs the SDK calls into (GO-2026-6603/6605/6607/6608/6610/
  6611/6612/6613/6617 in `net/http`, `net/textproto`, `crypto/tls`), which is
  what fails the `govulncheck` gate on a 1.26.8 build. Consumers on an older
  patch must upgrade their Go install (or let `GOTOOLCHAIN=auto` fetch 1.26.9)
  before `go get` will resolve. A full patch floor, not `1.26`, on purpose —
  the 0.3.0 toolchain note explains why. No SDK API changed.

- **Amount ceilings are now enforced client-side.** The gateway used to be the
  only enforcer; each engine now refuses an amount above a per-service ceiling
  *before any network I/O* (default 250,000 KES per transaction for every
  bucket — STK Push, C2B, B2C, and the `default` bucket that also covers
  Reversal, Transaction Status and Dynamic QR). A flow that used to fail at the
  gateway now fails locally with a typed error naming the config path to raise;
  set the service ceiling to `0` (unlimited) to restore the old pass-through.
  Per-day ceilings apply only when daily tracking is switched on (off by
  default). Reference: `docs/apis/limits.md`.
- **B2C defaults to the published Safaricom caps** (250,000 per transaction,
  500,000 per day). A paybill on a Safaricom-approved higher tier must raise
  `b2c` explicitly instead of relying on the old in-flight 500k default.
- **A 401-triggered forced refresh now advances the OAuth rate-limit clock**
  (all three engines): a crash-loop of forced failures can no longer leave the
  window stale, so the next unforced refresh can now be refused with
  `refresh rate limited` where previously it never was.
- **`repr()`/`log_safe()` of Python `Config` masks the consumer key**
  (first-4/last-4), as Go and TypeScript already did — do not scrape it from
  logs.
- **Smaller break-shaped changes**: TypeScript oversize-response errors are now
  typed `MpesaError` (HTTP 413) and render `mpesa: HTTP 413 …`; TypeScript
  `Config.limits` is deep-frozen at construction (later mutation is a silent
  no-op); Python now validates `STKQueryRequest.business_short_code`
  client-side, rejects a naive `Config.now` under daily tracking, and rejects a
  non-numeric `timeout_seconds` with `ValueError` instead of `TypeError`; Go
  rejects an empty STK passkey client-side; callback URLs with an uppercase
  scheme (`HTTP://…`) are now accepted by the Python validator.

## Features

- **Configurable per-service transaction limits (all three engines)**
  (`go/limits.go`, `python/mpesa/limits.py`, `typescript/src/limits.ts`): every
  amount-carrying request is gated on a per-transaction ceiling and — only when
  daily tracking is switched on — a per-day ceiling, per service bucket: STK
  Push, C2B, B2C, and a `default` bucket that also covers Reversal, Transaction
  Status and Dynamic QR. Configuration is a **partial overlay** on the Safaricom
  baseline, resolved once when the client is built: a field left unset
  *inherits* the default, while an explicit `0` (`Limit(0)` in Go,
  `ServiceLimits(max_per_transaction=0)` in Python, `maxPerTransaction: 0` in
  TypeScript) means **unlimited**. A partially-filled config therefore cannot
  silently disarm a ceiling it never mentioned, and a merchant on an unlimited
  tier can still say so. Go reads `Config.Limits` (merged in `NewClient`),
  Python `Config(limits=...)`, TypeScript the `limits` option on `Config`. The
  per-transaction check runs before any network I/O, and a rejection is one
  typed error per engine (`*LimitError` / `ValueError` / `MpesaError` 400) that
  names the exact config path to raise, e.g. `Config.Limits.STK.MaxPerTransaction`.
- **Opt-in daily accumulation (all three engines)**: `Config.TrackDaily` (Go),
  `Config(track_daily=True)` (Python), `trackDaily` (TypeScript) — **off by
  default**. One process cannot observe the replicas that share its shortcode, so
  a local accumulator under-counts the platform-wide cap: treat it as a circuit
  breaker for the single worst-case process, not as a control. Check and
  increment are atomic in all three (Go's ledger mutex, Python's daily lock,
  TypeScript's synchronous gate), and the day rolls at Africa/Nairobi (UTC+3, no
  DST) midnight — the day Daraja's merchant reporting uses. A request rejected
  before dispatch consumes no quota; an amount that passes is consumed on
  attempt.
- **B2C default now the published Safaricom caps (all three engines)**
  (`docs/apis/b2c.md`): B2C defaults to 250,000 KES per transaction and 500,000
  KES per day, replacing the old hardcoded `[10, 250000]` per-transaction
  literal; the documented 10 KES minimum is unchanged. A merchant on a
  Safaricom-approved higher tier raises the ceiling explicitly through the
  config override above instead of waiting for an SDK release. The gateway stays
  the final authority — an amount above your tier still fails there with
  `ResultCode 3`.
- **TypeScript STK callback parser shipped** (`typescript/src/callbacks.ts`):
  `parseSTKCallback(raw)` accepts the full `{"Body":{"stkCallback":{…}}}`
  envelope **or** a bare `stkCallback` result object, measures the raw body in
  UTF-8 bytes and refuses anything over 1 MiB *before* `JSON.parse`, and raises a
  typed `MpesaDecodeError` (never a bare `SyntaxError`/`TypeError`) on a
  malformed shape. It returns a `StkCallback` with first-wins `metadata()`,
  `amount()`, `mpesaReceiptNumber()`, `transactionDate()`, `phoneNumber()`,
  `duplicateKeys()` and `classify()` — Go `ParseSTKCallback` / Python
  `StkCallbackResult.from_json` parity. This closes the entry the 0.2.0
  changelog left under "Deferred (need design first)".

## Security

- **OAuth refresh rate-limit clock hardened (all three engines)**
  (`go/client.go`, `python/mpesa/auth.py`, `typescript/src/auth.ts`): a
  401-triggered **forced** refresh still bypasses the guard, but it now also
  advances the attempt clock, so a crash-loop of forced failures can no longer
  leave the clock stale and let the next unforced refresh slip through the
  3-in-5s gate. A *refused* refresh is not an attempt, so it leaves both the
  clock and the failure counter untouched.
- **Forced-refresh bypass made safe (TypeScript)** (`typescript/src/auth.ts`):
  adoption is success-only — a forced refresh that finds an in-flight *unforced*
  refresh runs its own attempt rather than inheriting a rate-limited rejection,
  and that rejection is a typed `MpesaError` (HTTP 429) rather than a bare
  `Error`. The clock parity above now holds here too: a forced attempt advances
  the window like any other.
- **Go single-flight waiters honour their own context** (`go/client.go`): a
  caller blocked on another goroutine's in-flight refresh now selects on
  `ctx.Done()`, so a hung OAuth endpoint can no longer pin a waiter past its own
  deadline. The leader keeps refreshing; only the waiter returns.
- **Consumer keys masked in every rendered form (all three engines)**
  (`go/config.go`, `python/mpesa/config.py`, `typescript/src/config.ts`):
  `consumerKey` now renders first-4/last-4 in `GoString`/`Format`/`MarshalJSON`,
  in `repr()`/`log_safe()` and in `toString()`/`toJSON()`/`logSafe()`, while
  `consumerSecret` and `passkey` stay omitted. A consumer key authenticates
  every token request, so it is a secret rather than an identifier — see
  [SECURITY.md](SECURITY.md).
- **TLS verification posture made loud (Python)** (`python/mpesa/auth.py`): a
  `TokenManager` handed a session whose `verify` is falsy now warns
  (`UserWarning`) before any OAuth traffic. It never mutates `session.verify`
  itself — `MpesaClient` clones the injected session and forces `verify=True` on
  its own clone, so the guarantee stays client-side.
- **Callback URL validator edges (Python)** (`python/mpesa/requests_sync.py`):
  the scheme match is case-insensitive, and the zone-id strip is IPv6-only, so
  an IPv4 literal carrying a `%` suffix is no longer silently rewritten into a
  bare address ahead of the SSRF check.
- **Callback-token comparison is type-strict (Python)**
  (`python/mpesa/callback_token.py`): `callback_token_equal` returns `False` for
  any non-string operand instead of comparing across types.
- **Python wheels now ship the PEP 561 marker** (`python/mpesa/py.typed`,
  `MANIFEST.in`, `python/setup.py`): the `mpesa` package carries inline type
  annotations, and without the marker mypy/pyright resolve every import to
  `Any`. Installed consumers now get real checking against the SDK's types
  (sdist verified to include `mpesa/py.typed`).

# Changes — 0.3.0 (2026-10-01)

All three engines ship `0.3.0` together. This is a **minor** bump on purpose: under
SemVer 0.x, breaking changes increment the minor version. Publishing the breaking
changes below as `0.2.1` would have let existing `^0.2.0` / `~=0.2.0` consumers
auto-upgrade into an incompatible release — pin `0.3.0` explicitly.

## BREAKING

- **Go minimum toolchain raised to 1.26.8** (`go/go.mod`): the `go` directive moves
  from `1.22` to `1.26.8`, so consumers on an older patch must upgrade their Go
  install (or let `GOTOOLCHAIN=auto` fetch 1.26.8) before `go get` will resolve.
  No SDK API changed. The floor is a full patch version, not `1.26`, on purpose:
  the advisories that forced this bump are stdlib CVEs fixed *within* the 1.26
  line (`net/url` GO-2026-6218 and `crypto/tls` GO-2026-6090 are both fixed in
  1.26.6), so a `go 1.26` floor would still admit toolchains that carry them. See
  the Security entry below.
- **TypeScript `securityCredential` arg order swapped to `(certificatePem, initiatorPassword)` for Go/Python parity** (`helpers.ts`): swap your two call-site args. The old `(password, cert)` order now throws a fail-fast `TypeError`.
- **Go `Error` renamed to `MpesaError`**: update `var merr *mpesa.Error` to `*mpesa.MpesaError`. A deprecated `Error` type alias is kept for compatibility.

## Security

- **govulncheck now scans the toolchain we actually ship** (`.github/workflows/ci.yml`,
  `go/go.mod`): the `security` job built on Go 1.22 but scanned with `go-version:
  stable`, and govulncheck matches standard-library CVEs against the Go version
  that compiled the packages. Scanning the shipped line with a scanner built for a
  different release reported **zero** findings while that same code reached **28**
  reachable stdlib vulnerabilities under Go 1.22.12 — including
  `crypto/tls` handshake DoS, `crypto/x509` chain-building work, `encoding/asn1`
  recursion depth, `net/url` quadratic parse, and `net/http` request smuggling.
  The `security` job now uses one pinned `setup-go` (1.26.8) shared with the `go`
  job, `GOTOOLCHAIN: local` so the scanner can never silently fetch a different
  toolchain, and `go/go.mod` raises the floor so the guarantee holds for consumers
  too. No application code was reachable only through the old release, so this is
  a toolchain-floor change rather than a patch to the SDK.
- **`rsa.EncryptPKCS1v15` deprecation acknowledged, not "fixed"** (`go/helpers.go`):
  Go 1.26 marks the function deprecated as general crypto hygiene. Daraja
  specifies the initiator password as RSA/ECB/PKCS1Padding over the certificate's
  public key, so switching to OAEP would emit ciphertext Safaricom cannot decrypt.
  The call keeps PKCS#1 v1.5 with a scoped `//nolint:staticcheck` and an inline
  rationale; this is a wire-format constraint, not an oversight.

- **TLS SPKI certificate pinning, opt-in (Go)** (`go/client.go`, `go/config.go`):
  `PinSPKI(host, sha256SPKI)` registers an expected SubjectPublicKeyInfo hash;
  `Config.TLSPinningEnabled` installs a `VerifyPeerCertificate` callback that
  rejects any mismatch. Off by default — opt in per host you pin. Pinning is
  skipped while the chain fails ordinary verification, so it is additive to
  (never a replacement for) normal TLS validation. **Go only** in this release.
- **Token memory zeroing + explicit `Close()` (Go only)**: `go/client.go` is the
  only engine that erases token bytes. `setToken()` zeroes the previous buffer
  before replacement, and `Client.Close()` zeroes the cached bearer and clears
  its expiry. **Python's `MpesaClient.close()` releases the connection pool
  only** — it calls `self._session.close()` and performs no token erasure, so
  `TokenManager._token` is left intact. **TypeScript has neither**: no
  `close()` and no zeroing primitive. Consumers who need token erasure on
  shutdown should scope the client to a short-lived process or container.
- **Trusted base-URL allowlist (all three engines)** (`go/config.go`,
  `python/mpesa/auth.py`, `typescript/src/config.ts`, `typescript/src/auth.ts`):
  TypeScript enforces it in **both** files — `config.ts` at `Config`
  construction, `auth.ts` in the `TokenManager` constructor — so a
  hand-built `TokenManager` cannot bypass it. The OAuth leg
  sends `Basic key:secret` to `Environment.BaseURL()`, so a non-allowlisted base
  URL is now rejected at construction — before any credential leaves the process
  — rather than at request time. Only the two Safaricom hosts are accepted.
- **OAuth refresh rate limiting (all three engines)** (`go/client.go`,
  `python/mpesa/auth.py`, `typescript/src/auth.ts`): after 3 consecutive
  refresh failures a client refuses further OAuth attempts for a 5s window,
  breaking a crash-loop that would otherwise hammer the token endpoint. A
  401-triggered forced refresh still bypasses the limit. Documented for users
  in [docs/apis/oauth.md](docs/apis/oauth.md).
- **SSRF-hardened callback URL validation (all three engines)** (`go/requests.go`,
  `python/mpesa/requests_sync.py`, `typescript/src/client.ts`): `CallBackURL`
  (and every other SDK-supplied URL) rejects embedded `user:pass@` credentials,
  a bare `localhost`, and loopback/private/link-local/multicast/unique-local/
  unspecified IP literals — including IPv6 forms and `::ffff:`-embedded IPv4
  tails. Python reached full parity in this release: `requests_sync.py` gained
  `_BLOCKED_NETWORKS`/`_BLOCKED_EXACT`, `_ip_literals()` and
  `_non_routable_reason()`, enforced from `_url()` on both the sync and async
  credential paths, and `python/tests/test_url_ssrf_hardening.py` (293 lines,
  13 tests) pins the behaviour against the Go and TypeScript validators. Like
  the other two engines, this guards the host **literal** only — a DNS name
  that resolves to a private address still passes, so it is not a DNS-rebinding
  filter.
- **Generic error messages (all three engines)** (`go/errors.go`,
  `python/mpesa/exceptions.py`, `typescript/src/errors.ts`): non-2xx responses
  surface a generic caller-facing message; content-type, body snippets and
  response size stay in diagnostics instead of leaking into the returned error.
  Python and TypeScript additionally sanitize every wire-derived error field
  (Unicode Cc/Cf control runes stripped, length-capped) so a hostile gateway
  cannot inject control sequences into logs.

## CI

- Go tests now run under the **race detector** (`go test -race -count=1 ./...`).
- A dedicated **security** job runs `govulncheck ./...` (Go), `bandit -r mpesa/ -ll`
  (Python) and `npm audit --audit-level=high` (TypeScript). It is a **hard gate**:
  the job-level `continue-on-error` is gone, so a real finding fails the workflow,
  and a 10-minute timeout on the job is itself a failure rather than a silent pass.
- `develop` is promoted to `main` only on a green CI run (`promote.yml` opens the
  PR with auto-merge once the CI `workflow_run` concludes `success`), so the
  `go`, `python`, `typescript` and `security` jobs gate what lands on `main`. A
  fifth `required` job, running only on `pull_request`, is the check the `main`
  ruleset actually requires; it fails unless all four of those jobs concluded
  `success`, so a push run can no longer satisfy a `main` merge.

# Changes — 0.2.0 (2026-09-17)

All three suites pass: Go `go vet` + `go test` ✅ · Python `479 passed` ✅ ·
TypeScript `typecheck` + `403 passed` ✅.

## Second batch (re-review findings)

Security (act on these):

- **Go request `LogSafe()`** (`go/requests.go`): the four credentialed
  requests now expose `LogSafe()` (wire shape with
  `SecurityCredential:"[REDACTED]"`) — `json.Marshal(req)` still emits the
  live credential because the wire needs cleartext, so never log a raw
  request; use `LogSafe()`. `oauthTokenResponse` redacts the bearer
  (length-only). `Config.MarshalJSON` now uses an explicit safe struct
  (no `Now`/`HTTPClient` leak surface).
- **Go transport walk** (`go/client.go`): `InsecureSkipVerify` refusal now
  descends `Unwrap()` wrapper chains (tracing/retry transports); custom
  `RoundTrippers` must preserve verification and expose `Unwrap()`.
- **Python session trust boundary** (`client.py`): the injected-session clone
  deep-copies cookies, clears `auth`, snapshots `proxies`, forces
  `trust_env=False` (+`verify=True` as before) — env/netrc credentials and
  attacker proxies can no longer ride along.
- **`TokenManager` base-URL allowlist** (Python `auth.py`): only the two
  Safaricom hosts accepted; direct `TokenManager` use with any other URL
  raises before any `Basic key:secret` is sent. Prefer `MpesaClient`.
- **TS bounded async entry** (`types.ts`): new `parseAsyncResultJson`
  (1 MiB cap before `JSON.parse`) — never parse uncapped callback bodies.
- **TS RSA gate** (`helpers.ts`): non-RSA certs rejected, passwords over
  245 UTF-8 bytes rejected (RSA-2048 PKCS#1 v1.5 limit), never echoed.
- **Config colon/ASCII everywhere**: Python + TS `Config` now reject `:`
  in the key and non-ASCII credentials at construction (Go parity).

Behavior / parity (known changes):

- **Python `generate_qr_code` no longer mutates the caller** (`client.py`):
  copies before validating like the other 8 endpoints.
- **Python `mpesa/_limits.py`**: single `MAX_BODY_BYTES` + `check_body_size`
  + shared `read_capped` streaming reader; amount/phone lookups are O(1)
  dict gets (was O(k·n) re-scans).
- **TS `stkQuery` coerces numeric `ResultCode`** (`client.ts`, `types.ts`):
  `string | number` normalized via `String()`.
- **TS `transactionStatus` `""` gets defaults** (`client.ts`): `??` → `||`
  (Go/Py parity).
- **TS `Config.shortcode` optional** (`config.ts`): defaults to `""`.
- **TS `MetadataMap.duplicateKeys()`** added; `set()` deprecated;
  dead `OAUTH_PATH`/`requirePositive` deleted (`parseIntSafe` kept —
  public API); `ALL` memoized frozen statics; `MpesaEnum` frozen;
  sanitizer is now `/[\p{Cc}\p{Cf}]/u`; non-breaking aliases
  (`PayBillOnline`, `BuyGoodsOnline`, `TransactionReversal`,
  `B2CPayoutRequest`, `QRCodeRequest`).
- **Go classification quote order** (`classification.go`): `' "0" '`
  now succeeds (spaces→quotes→spaces).
- **Go `FlexInt64` accepts integral floats** (`coercion.go`): `3599.0`
  works like Python/TS.
- **Go balance parser hardened** (`results.go`): ASCII gate + NaN/Inf +
  `>2⁵³` rejection (Python parity).
- **`OriginatorConversationID` length enforced** (all three): non-blank,
  max 19 chars (contract `<20`); client auto-fill unaffected.
- **README fixes**: Go snippet handles the `NewClient` error return;
  enum table corrected (`TransactionTypeBuyGoodsOnline` /
  `CUSTOMER_BUY_GOODS_ONLINE` / `BuyGoodsOnline`; `QRTrxPaybill`);
  body cap worded as UTF-8 bytes.

Deferred (need design first): C2B validation/confirmation parsers,
STK poll helper, `{segments, skipped}` return change,
`client.ts`/`types.ts` module splits.

## Security fixes (act on these)

- **Go `Config` JSON redaction** (`go/config.go`): added `MarshalJSON` —
  `json.Marshal(cfg)` now emits `"[REDACTED]"` for `ConsumerSecret`/`Passkey`.
  Previously only `fmt` verbs were redacted, so any structured log that
  JSON-encoded a `Config` shipped live secrets. Log via `Config` itself
  (never a shadow struct); raw struct copies still carry secrets.
- **Go refuses `InsecureSkipVerify` transports** (`go/client.go`): `NewClient`
  returns an error if the injected `*http.Transport` has
  `TLSClientConfig.InsecureSkipVerify=true` (fail-closed, Python `verify=True`
  parity). A test-only insecure transport can no longer silently reach
  production and MITM OAuth/callback traffic.
- **Go rejects `:` in `ConsumerKey`** (`go/config.go` `Validate`): the key is
  the OAuth Basic-auth username (`key:secret`); a colon splits credentials
  ambiguously at the gateway/proxy. Python/TS already gated this.
- **Python ingestion cap now measured in bytes** (`callbacks.py`,
  `results.py`, `responses.py`): `str` bodies are measured as UTF-8 bytes, not
  chars — 1M CJK chars (~3 MiB) can no longer bypass the 1 MiB bound
  (Go/TS byte parity).
- **TypeScript `securityCredential` arg guard** (`helpers.ts`): fail-fast
  `TypeError` when the first arg is not a string (catches the
  Go/Python `(cert, password)` vs TS `(password, cert)` order trap).
  Order is unchanged (`password` first); Go/Python keep `(cert, password)`.

## Behavior / parity fixes (known changes)

- **Go `AsyncResultBody.Parameters()` is now first-wins** (`go/results.go`):
  duplicate `Key` entries keep the FIRST value (was: last wins), matching
  `MetadataMap()`, Python and TypeScript. Duplicate-key payloads now resolve
  identically across SDKs.
- **Python shared `coerce_amount` + `first_wins`** (`coercion.py`): the two
  verbatim `amount()` implementations (callbacks/results) are now one helper;
  no behavior change, prevents future drift. `_ensure_validated` deduplicated
  (`requests_async.py` imports it from `requests_sync`).
- **TypeScript amounts must be whole numbers** (`client.ts`): new
  `requirePositiveInt` (`isInteger`-gated) on STK/B2C/Reversal/C2B-sim/QR
  amounts. Floats like `10.5` are now rejected (Go/Python + `stk-push.md`
  already required whole numbers).
- **TypeScript `parseAsyncResult` coerces numerics** (`types.ts`):
  numeric `ResultCode`/`ResultDesc` are `String()`-coerced instead of throwing
  (Go `FlexString` parity); `StkCallbackResult.ResultCode` is now
  `string | number` — normalize with `String()` before comparing.
- **TypeScript `ResponseType.Completed`/`Cancelled`** (`enums.ts`): wire-correct
  members added (Go/Py parity); `Success`/`Fail` kept as `@deprecated`
  aliases. `c2bRegisterURL` accepts all four and maps to the wire values.
- **TypeScript `C2BSimulateRequest.shortCode` optional** (`types.ts`,
  `client.ts`): cfg-shortcode default injected (Go/Py parity).
- **TypeScript `Config` allows empty shortcode** (`config.ts`): validated only
  when non-empty (Go/Py parity) for per-request shortcode flows.
- **TypeScript `isNumericString` widened to `{1,19}`** (`coercion.ts`):
  Go int64 / Python 19-digit parity; still route through `safeJsonInt` for the
  ±2⁵³ guard.
- **TypeScript balance parser hardened** (`types.ts`): ASCII digit gate before
  `parseFloat` (rejects `1_000`, `0x10`, Unicode digits — Python parity) and
  new `BalanceSegment.raw` field. Return stays `BalanceSegment[]`;
  a `{segments, skipped}` return is a planned breaking change (Go/Py already
  return the count).

## Docs

- Inline docs expanded everywhere touched: OWASP/PKCS#1 v1.5 rationale
  (OAEP recommended generally, v1.5 Daraja-mandated), 245-byte credential
  limit, EAT single-clock rule, unsigned-callback posture, wire-misspelling
  preservation (`Occassion`, `RecieverIdentifierType`,
  `OriginatorCoversationID`).
- **`.gitignore`**: added local tooling/skill/memory patterns (`.agents/`, `agents/`,
  `.skills/`, `skills/`, `.claude/`, `.opencode/`, `opencode.json*`,
  `.cursor/`, `MEMORY.md`, `memory/`, `state.md`, `context-snapshot.json`,
  `*.skill`) so assistant workspaces never get pushed to GitHub.
