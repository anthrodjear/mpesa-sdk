# Security Policy

## Supported Versions

The source tree tracks `1.0.0` in all three engines. The latest published registry release is `1.0.0` — npm `@mpesa-sdk/core`, PyPI's `mpesa-daraja-core` and the Go module all serve `1.0.0`. Security fixes are applied to the **current source line (`1.0.0`) only** — older released lines do not receive backports.

| Engine     | Path         | Version | Supported                          |
|------------|--------------|---------|------------------------------------|
| Go         | `go/`        | 1.0.0   | :white_check_mark: latest only     |
| Python     | `python/`    | 1.0.0   | :white_check_mark: latest only     |
| TypeScript | `typescript/`| 1.0.0   | :white_check_mark: latest only     |

The table lists the **supported source line** for all three engines: security fixes land on `1.0.0` only. npm, PyPI and the Go module all serve `1.0.0`, the latest published release. Report vulnerabilities against either the published version you run or the current source line.

## Reporting a Vulnerability

**Do not open a public issue for a security report.**

Please use GitHub's private vulnerability reporting — the **"Report a vulnerability"** button on this repository's **Security** tab (GitHub Security Advisories). Reports submitted there remain private until a fix is available.

- **Expected response time:** within **72 hours** of your report.
- **Fix target:** **14 days** for critical vulnerabilities; best-effort scheduling for lower severities.
- Please include affected engine(s), version, a minimal reproduction, and your assessment of impact.

## Scope

**In scope:** vulnerabilities in the SDK code itself, in any of `go/`, `python/`, or `typescript/`.

**Out of scope:** behavior of Safaricom's Daraja service (availability, API-side handling of transactions, M-Pesa platform incidents). Issues with the Daraja service itself should be raised with Safaricom through their developer support channels.

## Release automation

### Branch promotion

The intended flow is **PR → `develop` → CI → promote to `main`**. Promotion is fully automated and runs on every green `develop` build; direct merges into `main` are the exception, not the rule.

- **`develop` is the integration branch.** All normal changes land there; it is the only branch with automated promotion. `main` receives code by promotion from `develop` (or by an explicit hotfix — see below), never by a feature branch opening a PR straight into it.
- **Owner approves into `develop`.** Nothing merges to `develop` without either an owner review or the single narrow automated exception below (Dependabot patch bumps of development dependencies only). Read the next sentence together with the *Dependency update automation* section: "nothing merges without owner review" means no **human-authored** change and no **production/GitHub Actions** change bypasses review — the only self-merging class is the development-dependency patch bump described there. Everything else, including every `.github/` change, requires an owner review.
- **A `flow` check enforces the direction into `main`.** `.github/workflows/branch-policy.yml` runs on `pull_request` into `main` only and reports the bare check context `flow`. It passes only when the PR head is `develop` (the normal promotion path) or matches `hotfix/*`. It never checks out or executes PR code and uses a read-only token. **This check only blocks merges once the owner adds `flow` as a required status check in the `Protect main` ruleset** — see *Required checks and gate integrity* below.
- **Hotfix escape hatch.** A genuine emergency may merge a `hotfix/<description>` branch directly into `main`; that is the one head-ref pattern `flow` permits besides `develop`. It still needs normal review and all required checks. Because a hotfix lands on `main` without first going through `develop`, follow up by merging `main` back into `develop` (or let the reverse-sync safety net below do it when safe) so the integration branch does not fall behind.
- **Green CI auto-promotes `develop` to `main`.** When the `go`, `python`, `typescript` and `security` jobs pass on `develop` (six check contexts: `go`, `python (3.11)`, `python (3.12)`, `python (3.13)`, `typescript`, `security`), `.github/workflows/promote.yml` opens (or reuses) a `develop` → `main` pull request and enables auto-merge, which merges once the required checks are green. The `security` job (full-history gitleaks secret scan, CodeQL across Go/Python/TypeScript with a local SARIF gate, govulncheck, bandit, Python pip-audit, npm audit) is a hard gate, not advisory — a real vulnerability finding blocks the promotion. The CodeQL gate runs before any PR-controlled install and fails closed on unresolved rules (rules are indexed from both `tool.driver` and `tool.extensions`), unparseable/missing SARIF, and High/Critical findings; SARIF is not uploaded to Code Scanning, keeping the job on a read-only token. All CI checkouts set `persist-credentials: false`. `ci.yml` also runs on pushes to `main`, so a commit that reaches `main` directly gets its own check runs; the reverse-sync gate below checks those runs on that exact SHA.
- **Reverse-sync safety net heals `main` → `develop` drift.** `promote.yml` also triggers on a `push` to `main`. Its `reverse-sync` job first verifies that `go`, `python (3.11)`, `python (3.12)`, `python (3.13)`, `typescript` and `security` are **all `success` for that exact pushed SHA** (using a read-only token); only then may it move a ref. When `develop` is an ancestor of `main` it fast-forwards `develop` to `main` with `force=false`, using the same short-lived App token pattern below. If `develop` has commits that are not on `main` (diverged), it does **not** force-push: it opens a `sync: main -> develop` pull request with the tree-diff details for human review, or emits a notice and opens nothing if such a PR is already open. A timer never moves a ref — the pre-existing hourly `schedule` path in `promote.yml` remains report-only. Fast-forwarding `develop` fires CI on `develop`, which re-enters `promote.yml`, but identical `develop`/`main` trees are an explicit no-op there, so this cannot loop.
- **A short-lived GitHub App installation token performs the writes, not a long-lived token.** Both `.github/workflows/promote.yml` and `.github/workflows/dependabot-auto-merge.yml` mint the token with the pinned first-party `actions/create-github-app-token` action from two config entries: the App client ID in the repository variable **`PROMOTE_APP_CLIENT_ID`** (public config — *Settings → Secrets and variables → Actions → Variables*) and the App private key in the repository secret **`PROMOTE_APP_PRIVATE_KEY`** (*Settings → Secrets and variables → Actions → Secrets*). The token is short-lived and scoped to **this repository only**, limited to `contents:write` and `pull-requests:write` (read-only on `promote.yml`'s scheduled, report-only path). The preferred path stores no long-lived token; the temporary PAT exception is documented below.
- **Owner and rotation.** The **repository maintainer** owns the GitHub App registration and both config entries (shared by the two workflows). To rotate: generate a new private key in the App's GitHub settings, update the `PROMOTE_APP_PRIVATE_KEY` repository secret with the new key, then **revoke the old key** in the App settings. Rotate immediately if the key may have leaked. Because a GitHub App installation token creates events that **do** trigger workflow runs, the promotion pull request receives its `required` check and auto-merge does not stall.
- **TEMPORARY PAT fallback in `promote.yml` only.** Until the App variables above are configured, the write-capable credential is the existing `PROMOTE_PAT` repository secret, injected **directly** into the write step's `env` (never via a job output — GitHub skips outputs containing secret values, which previously produced an empty token and a 401). The App token wins whenever configured; the scheduled/report-only path uses a read-only App token or the read-only `GITHUB_TOKEN`, never a write PAT. This is a deliberate, time-boxed exception to the "no long-lived token" rule — **owner action:** create/install the GitHub App, set `PROMOTE_APP_CLIENT_ID` and `PROMOTE_APP_PRIVATE_KEY`, rotate/revoke the PAT, then remove the fallback expressions. `dependabot-auto-merge.yml` remains App-only.

### Dependency update automation

- **Dependabot targets `develop`, never `main`.** `.github/dependabot.yml` covers npm (`/typescript`), pip (`/python`), gomod (`/go`) and `github-actions` (`/`) on a weekly schedule. Targeting `main` would bypass the `develop` → `main` promotion flow and the owner's review, so it is deliberately not done.
- **Auto-merge is deliberately narrow.** `.github/workflows/dependabot-auto-merge.yml` merges **only** a `version-update:semver-patch` bump of a **development** dependency, and only for Dependabot-authored PRs against `develop`. Skipped-by-policy, and left for **manual owner review**:
  - **production dependency patches** (e.g. Python `requests`, `cryptography`) — these are in the request path, so a patch still needs a human read;
  - **all minor bumps** and **all major bumps**, development or not;
  - **GitHub Actions bumps** — workflow changes are supply-chain-relevant by definition and are always reviewed by a person.
- **Every skipped case emits a step summary.** A skipped auto-merge is reported in the run's job summary rather than silently ignored, so a stalled queue is visible.
- **The same GitHub App token applies here.** `.github/workflows/dependabot-auto-merge.yml` mints the same short-lived, repository-scoped installation token from `vars.PROMOTE_APP_CLIENT_ID` and `secrets.PROMOTE_APP_PRIVATE_KEY`. An App-created merge creates events that **do** trigger workflow runs, so the push to `develop` fires CI and `promote.yml` still promotes the update to `main`.

## Required checks and gate integrity

The substance gate is the check context `required` that the `Protect main`
ruleset (ruleset ID 23525701) requires. It is produced by
`.github/workflows/required-checks.yml`, which runs on `pull_request` only and
reports success after the six check contexts from `ci.yml` — `go`,
`python (3.11)`, `python (3.12)`, `python (3.13)`, `typescript` and `security`
— have all concluded `success` for the PR head SHA. It never
checks out or executes PR code and uses a read-only `GITHUB_TOKEN`.

A second context, `flow`, is produced by `.github/workflows/branch-policy.yml`
and must be added as a required status check in the same ruleset (see below).
`required` judges *whether the code passed CI*; `flow` judges *whether the PR
took the right route into `main`*. Both are needed — green CI on a feature
branch is not permission to skip `develop`.

**Why the self-hash check was removed (interim state).** The earlier revision
compared its own file hash at the PR head with `origin/main` and failed when
they differed. That caught a naive `echo pass` rewrite, but it also made every
legitimate PR that edits the gate go RED — including the PR that hardens it —
and a PR replacing the whole file could remove the check anyway. The gate now
reports only on the substance of ci.yml's four jobs (six check contexts), so
workflow-edit PRs are not judged by a misleading "gate was edited" failure. The job keeps the bare
id `required` (no `name:` override) so branch protection still sees the same
context. `workflow_run` and `push` triggers remain forbidden: each would create
a second `required` check on refs the PR never evaluated.

**A PR can still rewrite this gate under `pull_request` — this is the known
interim gap.** The authoritative fix is an owner-configured ruleset *Require
workflows to pass* entry that takes the workflow definition from `main`, or a
switch of this job to `pull_request_target` once that ruleset exists. The
trigger cannot be switched first: doing so stops the `required` check from
running on the PR that makes the change, and the repository ruleset then
blocks the merge (a bootstrap deadlock). `.github/CODEOWNERS` requires owner
review for every workflow edit in the meantime. Treat the ruleset entry as an
open owner-owned action, not a resolved control.

**The `flow` context (branch direction) — owner action.** GitHub rulesets are
not configurable from repository files, so the check from
`.github/workflows/branch-policy.yml` does **not** block anything by itself.
The owner must open *Settings → Rules → Rulesets → Protect main* and add
`flow` to the required status checks list, next to `required`. Until that is
done the job still reports `::error::` on a violating PR, but GitHub will
allow the merge. Order matters: first land `branch-policy.yml` on `main` (it
reaches `main` via the normal `develop` promotion), confirm a `flow` check run
appears on a PR into `main`, and only then add it to the ruleset — requiring a
check that can never run would block every PR into `main`. The job id is
deliberately bare (`flow`, no `name:` override) so the check context stays
exactly `flow`; renaming the job or adding a `name:` silently breaks the
ruleset requirement. The workflow has
exactly one trigger, `pull_request` into `main` — no `push`,
`workflow_dispatch` or `workflow_run`, each of which would place a `flow`
check on a ref this policy never evaluated. It shares the `required` gate's
interim gap: under `pull_request` a PR could rewrite the workflow definition,
so `.github/CODEOWNERS` owner review is the stopgap and the same owner-owned
"Require workflows to pass from `main`" ruleset entry is the authoritative
fix. Keep `flow` a flow check only: it does not replace review, the `required`
gate, or the reverse-sync safety net.

**Workflow files are CODEOWNER-protected.** `.github/CODEOWNERS` assigns
`.github/workflows/` and `.github/dependabot.yml` to `@anthrodjear`, so any
change to the gate, to `branch-policy.yml`, to `ci.yml`, to
`publish-pypi.yml`, or to the Dependabot schedule/scope requires owner review
before merge. This is also why GitHub Actions bumps from Dependabot are never
auto-merged (see above).

## Release and tag contract

- Tags are **exactly `vX.Y.Z`** (for example `v0.9.0`) and must equal the
  version reported by `python/setup.py --version`; `publish-pypi.yml` enforces
  this before it builds or uploads anything.
- **Never create `v/*` tags** (for example `v/0.9.0`). A slash-containing tag
  is out of contract: it does not match the `vX.Y.Z` convention and is not a
  valid distribution version. A `v/0.9.0` tag exists from a past mistake; do
  not repeat, imitate, or promote it.
- Cut a release tag **from `main` only**, after the automated `develop` →
  `main` promotion has completed. Never tag a `develop` commit.
- **A tag publishes only when it is a CI-green ancestor of `main`.**
  `publish-pypi.yml` and `publish-npm.yml` both run a `release-gate` job
  before anything is built or published: it requires the tagged commit to be
  an ancestor of (or equal to) `main`, and requires the `go`,
  `python (3.11)`, `python (3.12)`, `python (3.13)`, `typescript` and
  `security` check runs to all report `success` for that exact SHA. `ci.yml`
  also runs on `v*` tag pushes, so those six check runs exist for the tag
  itself. A tag on an unreviewed commit, or one with any of those checks not
  green, blocks the release with nothing built or published.
- A tag alone is **not** a publication: PyPI and npm publishing are separate,
  explicitly authorised owner actions. `publish-npm.yml` uses npm trusted
  publishing (OIDC, `npm publish --provenance`, environment `npm`); no
  `NPM_TOKEN` is stored in the repository, and both npm jobs pin the npm CLI to
  exactly `npm@11.5.1` (no range, no `latest`). Both publish workflows require
  an existing `vX.Y.Z` tag and a version equal to the checked-in literals, and
  compare **packaged contents**, not only container bytes:
  - **npm**: an identical tarball digest skips; a byte-digest difference alone —
    caused by npm-CLI tarball generation, which is not byte-reproducible across
    CLI versions — is compared file-by-file, and when the packaged contents are
    identical it is surfaced as a warning and skipped. Genuinely different
    published content, or an uninspectable/remote-unreachable comparison,
    blocks the release.
  - **PyPI**: the wheel is built byte-reproducibly with `SOURCE_DATE_EPOCH` and
    must match PyPI byte-for-byte (a wheel byte difference is a hard failure,
    even when its contents match). The sdist is **not** byte-reproducible
    (setuptools does not clamp its gzip header / `PKG-INFO` mtimes), so a
    byte-different sdist is compared by a deterministic digest of its extracted
    regular-file contents (names, sizes, per-file SHA-256; tar mtimes, uid/gid,
    mode, member order and gzip framing excluded). A byte-different sdist with
    identical contents skips with a warning (byte-identical sdist and wheel
    skip silently); differing sdist contents, a missing one-sided artifact, a
    metadata digest mismatch, or an unreadable remote comparison fails closed
    and refuses the upload.
  `go/vX.Y.Z` is created automatically by the `go-tag` job from the same commit
  as `vX.Y.Z`; CI reports registry lag informationally.

## Engine scope of the security controls

Some controls in this release are deliberately **not** at parity across engines. A reviewer auditing
from this document should treat the table below as the authoritative scope — a control marked
*Go only* is **absent** from the other engines, not merely undocumented there.

| Control | Go | Python | TypeScript |
|---|---|---|---|
| SPKI certificate pinning (`PinSPKI`, `Config.TLSPinningEnabled`) | ✅ | ❌ absent | ❌ absent |
| Token memory clearing / explicit `close()` | ✅ `Close()` clears the cached bearer | ✅ `close()` clears the cached bearer and closes the session | ⚠️ `close()` aborts in-flight calls and clears the cached bearer **only for a privately-owned `TokenManager`**; the shared process-wide manager is deliberately left intact for sibling clients |
| Trusted base-URL allowlist | ✅ `go/config.go` | ✅ `python/mpesa/auth.py` | ✅ `typescript/src/config.ts` **and** `typescript/src/auth.ts` (TypeScript enforces it in both, so a hand-built `TokenManager` cannot bypass it) |
| OAuth refresh rate limiting (3 failures / 5 s) | ✅ | ✅ | ✅ |
| SSRF-hardened callback URL validation | ✅ plus Unicode Cf gate and DNS-name fail-closed | ✅ with Unicode Cf strip and IDNA DNS validation | ✅ with explicit Unicode Cf gate and DNS-name fail-closed (WHATWG URL normalization alone is not sufficient) |
| Client-side transaction limits (per-transaction ceiling; per-day ceiling opt-in) | ✅ `go/limits.go`, enforced through `ValidateWithLimits` | ✅ `python/mpesa/limits.py`, enforced through each model's `validate()` | ✅ `typescript/src/limits.ts`, enforced through `MpesaClient._enforceLimits` |
| 1 MiB body cap enforced before parsing — STK callback | ✅ `ParseSTKCallback` | ✅ `StkCallbackResult.from_json` | ✅ `parseSTKCallback` |
| 1 MiB body cap enforced before parsing — async `Result` envelope | ✅ `ParseAsyncResultBody` (package-level and `Client`-scoped) | ✅ `AsyncResult.from_json` | ✅ `parseAsyncResultJson` / `parseAsyncResultBody` |
| TLS-downgrade guard before credential-bearing dispatch | ✅ injected transports with `InsecureSkipVerify` are refused | ✅ effective `verify` re-checked immediately before the OAuth GET and before each Bearer POST | ✅ re-checked at construction, before each Bearer POST and before the Basic-auth GET, including hand-built `TokenManager`s |
| Injected transport/session isolation | ✅ deep-cloned `*http.Transport`, opaque opt-in only (custom `DialTLS`/`DialTLSContext` treated as opaque) | ⚠️ clone strips credential-bearing default headers, does not forward cookies (fresh jar), snapshot-copies non-sensitive headers, drops `hooks`/`params`/`auth`/`trust_env`, and (standard `HTTPAdapter` only) forces `Retry(total=0, redirect=0)`; **non-standard adapters pass by reference — a documented trust transfer** (see below) | ⚠️ any injected `fetch`/`now`/`timeoutMs` keeps a private `TokenManager`; an injected `fetch` itself is a trust transfer — it sees every credential-bearing request |

**On injected Go transports:** the OAuth leg sends the Consumer Key and Secret as HTTP Basic credentials and every business call sends a bearer token, so an injected `Config.HTTPClient` is part of the trust boundary. By default `NewClient` fails closed: it deep-clones an injected `*http.Transport` (including a separate clone of its `TLSClientConfig`), refuses any reachable transport with `InsecureSkipVerify` set — including one reached through `Unwrap()` or a struct field, and failing closed on a panicking or over-deep chain — and refuses a custom `RoundTripper` whose TLS settings cannot be inspected (for example a wrapper hiding an inner transport behind a func/closure field). An injected `*http.Transport` that sets `DialTLS` or `DialTLSContext` performs its own handshake, so it is treated as opaque and refused unless `Config.AllowOpaqueHTTPTransport` is set (and still refused under `TLSPinningEnabled`). The supported approach for proxies, tracing and tests is to configure the underlying `*http.Transport` (`Proxy`, `DialContext`, `RootCAs`, etc.) directly, or expose it through `Unwrap()`/a field so the check can see it; a default refusal names the concrete transport type. For genuinely opaque custom `RoundTripper`s — tracing or service-mesh wrappers and test doubles that cannot expose their inner transport — `Config.AllowOpaqueHTTPTransport` (default `false`) is an explicit power-user escape hatch: setting it lets `NewClient` accept an uninspectable transport, and the caller then guarantees that the wrapper performs proper TLS verification. That guarantee matters because an unverified TLS peer can take the Basic credential or a live bearer and act as the merchant. The flag relaxes **nothing else**: an inspectable transport with `InsecureSkipVerify` is still refused, an insecure process-wide `http.DefaultTransport` is still refused (a nil injected `Transport` uses the SDK's checked transport), the trusted base-URL allowlist still applies, and `Config.TLSPinningEnabled` still refuses custom/wrapped `RoundTripper`s (install `VerifyPeerCertificate` via `mpesa.SPKIVerifier` yourself if you pin your own transport). Prefer an inspectable transport whenever you can — the flag is a last resort, not a configuration shortcut. Mutating the caller's original `*http.Transport` after `NewClient` also cannot weaken TLS on the live client, which uses its own clones (including a cloned `TLSClientConfig`); a custom wrapper `RoundTripper` (exposed for inspection via `Unwrap()`/a field, or accepted through `AllowOpaqueHTTPTransport`) is inspected only at construction and held by reference afterwards, so the caller must not mutate it after `NewClient`.

**On injected Python/TypeScript transports (trust transfers, not isolation):** Python's clone of a *standard* `HTTPAdapter` is pool-isolated, drops the caller's `hooks`/`params`/`auth`/`trust_env`, and forces `Retry(total=0, redirect=0)` so a cloned adapter cannot silently retry or redirect credential-bearing traffic. The cloned session also strips credential-bearing default headers (Authorization, Cookie, API-key/token headers), snapshot-copies non-sensitive custom headers, and starts with a fresh empty cookie jar rather than forwarding the caller's cookies — but a **non-standard adapter (subclass or exotic) is passed through by reference**, because rebuilding it as a plain `HTTPAdapter` would silently drop the behaviour the caller mounted it for (tracing middleware included). That adapter therefore remains inside the trust boundary and can observe or alter requests; refusing exotic adapters outright was rejected for exactly that tracing use-case. TypeScript is analogous: an injected `fetch` is caller code in the request path and sees the same headers and bodies. Inject transports only from code you trust, in every engine.

**On `close()` semantics (not at parity):** Python's `MpesaClient.close()` clears the cached bearer
via `TokenManager.clear()` and then closes its session; Go's `Client.Close()` clears the cached
bearer too. TypeScript's `MpesaClient.close()` marks the client closed, aborts its in-flight requests
and clears the cached bearer **only when the client owns its `TokenManager` privately** (any injected
`fetch` / `now` / `timeoutMs` makes it private) — a pure-default client uses a process-wide shared
`TokenManager` that `close()` deliberately leaves intact for sibling clients. TypeScript's `close()`
also does not cancel an OAuth refresh already in flight; the closed client will not use its result.

**On the callback-URL guard:** the blocked set (loopback, private, link-local, multicast,
unique-local, unspecified, IPv6 and `::ffff:`-embedded IPv4 tails, bare and `*.localhost`
hosts, embedded
`user:pass@` credentials, and every `inet_aton` alias — `0x7f000001`, `017700000001`,
`2130706433`, `127.1`, including one appended with a trailing DNS root label) is identical
across engines for the shared CIDR/name policy, and all three enforce it — with three
waived residual spellings that "identical" does **not** cover: 6to4 `2002::/16` and
IPv4-compatible `::/96` literals embedding a private IPv4 are accepted in all three, and
Python additionally keeps a `%`-suffixed public host (`8.8.8.8%09`) accepted as a legacy
name after judging the pre-`%` part. See `contract/known-divergences.md` ("SSRF residual
spellings") for the ledger rows. The shared policy was verified identical by a ~22,500-case programmatic
comparison in the 0.6.0 re-review (0.4.0's TypeScript divergences, including the trailing-dot
bypass and the over-broad refusal of public IPv4-mapped hosts, are closed). Go and Python reject
Unicode Cf-decorated URLs and malformed DNS names; TypeScript now has the same two guards
explicitly — it rejects any Unicode Cf rune before the URL parser runs (WHATWG normalization
alone is not sufficient: it removes Cf from the host but not from the rest of the URL) and
fails closed on a host that is neither an IP literal nor a well-formed ASCII DNS name, so
"-bad.example", "bad..example.com" and "exa_mple.example.com" no longer pass there. Raw
non-ASCII IDN remains Go-rejected (strict ASCII LDH, fail-closed) while Python and TypeScript
accept it — TypeScript punycodes it via WHATWG URL — as a fail-safe, documented divergence.
But it guards the host **literal** only — a DNS name resolving to a private address
passes in all three. It is not a DNS-rebinding filter, and should not be audited as one.

**On the transaction limits:** these are a LOCAL guard, not a control — the gateway stays the final
authority, and an amount above your tier still fails there. All three engines check the
per-transaction ceiling before any network I/O and resolve the configured overrides exactly once, at
client construction (`NewClient` / `MpesaClient.__init__` / `Config`), so a live client's ceilings
cannot move under it. Python validates limit field types at construction (`ServiceLimits` accepts
only `int`/`None`; `bool`, `float`, `str` raise `ValueError`; each `TransactionLimits` bucket must
be a `ServiceLimits`), and TypeScript `Config` rejects non-number and fractional/unsafe positive
ceilings with `ConfigError`. Daily accumulation is opt-in and off by default (`Config.TrackDaily` /
`Config(track_daily=True)` / `Config.trackDaily`): one process cannot observe the replicas sharing
its shortcode, so a per-process total under-counts a platform-wide cap. Treat it as a circuit breaker
for the single worst-case process, not as an enforced quota. The day rolls at Africa/Nairobi (UTC+3,
no DST) midnight in all three engines, and reservation accounting is **consumed on attempt**: a
request rejected before dispatch consumes nothing, and a dispatched attempt keeps its reservation
once the gateway may have answered. A 401.003.01 retry is post-dispatch — the first business
attempt already reached the gateway — so a failure on the forced-refresh or retry leg keeps the
reservation in **all three engines** (enforced in TypeScript by the `businessAttemptDispatched`
gate, and fixed to match in Go and Python). Cold-start (first-attempt) pre-business failures are
refunded per engine: Go and Python use an **answer-based** rule — Go refunds when the error joins
`ErrNotDispatched`; Python refunds failures tagged by the `_mark_not_dispatched` marker (not just
`RequestException`), including a closed/rate-limited client, OAuth non-2xx, OAuth decode and failed
verify gates, transport errors and body-read failures — so an ambiguous timeout still refunds in
Go and Python. TypeScript refunds genuine transport failures through the `onTransportError` hook
on the first business attempt and the cold-start OAuth leg, but not for aborts (including its
internal timeout) or injected-fetch errors, and it keeps typed cold-start OAuth gateway errors.
That remaining split
between the answer-based rule (Go/Python) and the dispatch/content-based rule (TypeScript) is an
intentional divergence recorded in `contract/known-divergences.md` (F-04). A gateway rejection, an
oversize response or an undecodable 2xx all prove the gateway answered, so they keep the spend:
refunding those let real day-spend exceed `MaxPerDay` without bound.

**On the body caps:** the bound is 1 MiB measured in BYTES (UTF-8), applied before any decode, so a
multi-byte payload cannot slip past a character count. Every engine caps the STK callback body inside
its own parser, and the async `Result` envelope too: Go via `mpesa.ParseAsyncResultBody` (also
`Client.ParseAsyncResultBody`, `go/results.go`), Python via `AsyncResult.from_json`, TypeScript via
`parseAsyncResultBody` / `parseAsyncResultJson`. All three reject an oversize raw `ResultURL` body
before decoding. If you bypass the SDK parser and unmarshal the body yourself in your own handler,
apply the same cap yourself (e.g. `http.MaxBytesReader` before `json.Unmarshal`).

## Operator detection (opt-in security event sink)

All three engines expose an opt-in, dependency-free sink for a fixed, non-secret
event record. It is a detection aid, **not** a security control: the SDK never
forwards raw callback bodies, bearer tokens, consumer keys/passkeys, URLs with
query strings, MSISDNs, receipts or exact amounts into it.

| Field | Meaning |
|---|---|
| `event` | One of the fixed names below |
| `sdk` / `sdkVersion` | `"go"` / `"python"` / `"typescript"` plus the SDK version |
| `timestampUTC` | UTC time of emission (RFC 3339 / ISO 8601 string) |
| `sequence` | Monotonic counter, safe to use as an ordering key: per-client in Go, process-wide in Python and TypeScript |
| `service` | Bucket name (e.g. `stk`, `b2c`, `b2b`, `tax`, `bill`, `oauth`, `callback`) |
| `outcome` | e.g. `rejected`, `rate_limited`, `forced`, `retried` |
| `statusCode` | HTTP status when one is known, otherwise absent/0 |
| `gatewayErrorCode` | Daraja `errorCode` only (no `errorMessage`) when available |
| `generation` | OAuth token generation, when the event relates to a token |
| `amountBucket` | Coarse magnitude bucket, never an exact amount (rendering is per-engine — Go `"1e5"`/`"0"`, Python `"10^5"`/`None`, TypeScript `5`/`null`; see `contract/known-divergences.md`) |

Events: `callback_parse_rejected`, `callback_token_mismatch`, `refresh_forced`,
`refresh_rate_limited`, `unauthorized_retry`, `daily_limit_rejected`,
`transaction_limit_rejected`, `oversize_rejected`, `url_rejected`,
`tls_pin_failed`. An engine that cannot observe a condition does not emit that
event instead of inventing behaviour — Go emits all ten; Python emits nine
(no `tls_pin_failed`: no pinning site exists); TypeScript emits eight (no
`callback_token_mismatch` in the wired files and no `tls_pin_failed`, which is
Go-only). See `contract/known-divergences.md` ("Security event sink coverage")
for the per-engine detail.

**Responsibility split.** The SDK emits the record into your callback and
never writes to disk, logs, or the network itself. Your application owns
sink registration, delivery, retention, alert thresholds and correlation with
its own callback-outbox ledger. A sink exception is swallowed so it cannot
turn a rejected request into an outage; alert on missing events as well as
spikes, because a silent sink is indistinguishable from no attack. **Sink
tenancy is process-wide in Python and TypeScript:** registration is a single
process-wide slot, so the last explicit registration wins for every client in
the process (Go's sink is per-`Client` via `Config`). Constructing a client
*without* a sink never clears another client's registration — unregister
explicitly (`configure_security_event_sink(None)` / `configureSecurityEventSink(null)`)
when a process genuinely retires its observer, and do not co-host tenants
with different sinks in one Python/TypeScript process.

## User-Facing Hardening Notes

Brief guidance when integrating this SDK:

- **Callbacks are UNSIGNED — rank your controls.** Daraja callbacks carry no cryptographic signature: anyone who learns your endpoint URL can POST a body that parses cleanly. Defend in this order:
  1. **PRIMARY — pull-verification.** Treat every callback as a *hint*. Settle only via `stkQuery`/`STKQuery` with `ResultCode == 0`, bound to the `CheckoutRequestID` record you persisted when you fired the push. A forged body cannot survive the round-trip — this kills forged-callback settlement outright. STK Query does **not** return an amount, so also require the callback's amount to match the amount stored on your own order via `verify_amount` / `AmountMatches` / `amountMatches`. Those helpers refuse missing, duplicated-key, non-positive, malformed and mismatched amounts; the raw `amount()` / `MetadataMap()` value is display-grade only.
  2. **ENDPOINT control — bearer-capability URL tokens.** Embed an unguessable token in your registered path and gate every hit on it: Go `NewCallbackToken()`/`CallbackTokenEqual()`, Python `new_callback_token()`/`callback_token_equal()`, TypeScript `newCallbackToken()`/`callbackTokenEqual()`. This proves the caller knows the URL — nothing more. Scrub tokens from access logs/APM traces. Prefer opaque/randomized callback paths.
  3. **ANTI-REPLAY ONLY — `CheckoutRequestID` binding/dedup.** Matching an inbound ID against your records prevents duplicate processing of one event. It authenticates NOTHING against forgery: the ID rides inside the unsigned body, so a replayed or guessed ID passes any binding check.
  4. **Defense-in-depth — IP allowlisting.** Restrict ingress to Safaricom's published gateway ranges (maintained by you; they can change without notice). Never the primary control.

  Sign callback bodies yourself **only if you run your own signing relay** between Daraja and your service — Daraja signs nothing. Include a timestamp or nonce in signed payloads and reject stale signatures.
- **Never log credentials.** Consumer Key, Consumer Secret, Passkey, and Security Credential must never appear in application logs, log aggregation systems, APM traces, or debug output. The SDK's redaction helpers (`repr()`/`log_safe()` in Python, `GoString`/`Format` in Go — including the STK Query dispatch payload, whose `Password` would otherwise expose the passkey — `toString()`/`toJSON()`/`logSafe()` in TypeScript) mask these values automatically — always use them when serializing `Config` or request objects for logging. TypeScript request objects are plain interfaces with no render hook, so pass them through `logSafeRequest(req)`: it redacts the WHOLE URL value (a callback token may sit in the path, not only the query), matches secret/URL field names case-insensitively in camelCase and PascalCase, and recurses through nested objects and arrays, matching Go's `LogSafe()` and Python's redacting `repr()`. Logging raw credentials — even at debug level — creates a persistent record that outlives the process and may be shipped to centralized log stores. **Object boundary:** that redaction applies only at the SDK's render/log boundaries (`repr`/`log_safe`/`LogSafe`/`GoString`/`Format`/`toString`/`logSafeRequest` and their kin). Bypassing them exposes the raw fields by design: in Python, `dataclasses.asdict()`, `vars()`/`__dict__`, pickling, or raw `json.dumps` of a model/`Config` carry secrets verbatim (the redacting `repr` is not consulted); in Go, `json.Marshal` of a request/`Config` likewise emits the wire secrets — use `LogSafe()`/`%+v`-safe renders instead. Never persist or log an object through a raw serializer.
- **Consumer Keys are secrets, not identifiers.** Treat `MPESA_CONSUMER_KEY` and `MPESA_CONSUMER_SECRET` with the same care as database passwords. They authenticate every OAuth token request and grant full access to your Daraja app. Never embed them in client-side code, commit them to source control, or expose them in error messages. Rotate them immediately if you suspect leakage.
- **Gateway-echoed error text is sanitized and PII-shape-scrubbed, not recognised-secret-redacted.** A non-2xx body's `errorMessage`/`requestId` fields are Cc/Cf-sanitized and length-capped in all three engines, so a hostile gateway cannot inject newlines or ANSI escapes into your logs, and MSISDN/receipt-shaped values echoed into those fields (and, in Go, into `errorCode` at parse) are scrubbed by the same PII patterns as safe renders — a reflected phone number does not ride through in cleartext. What the SDK cannot do is recognise an *arbitrary* reflected secret (a token or password string that matches no PII shape): such text is forwarded as-is. Treat error messages as untrusted input at your log boundary; the SDK never interpolates the raw response body itself.
- **Indeterminate results must not auto-fail.** Timeouts or ambiguous Daraja responses should be recorded as *pending* and reconciled via the transaction status query — auto-marking them as failed risks double-charging customers.

## Security Audit

> **⚠️ HISTORICAL MEASUREMENT — v0.5.1, NOT the current release.** The
> capability counts in the table below are reproduced from the
> [historical v0.5.1 Capslock report](docs/security-audit.md). They were
> measured against `go/` at `v0.5.1` and have **not** been re-measured for
> `0.11.0`. In particular, the **B2B Express Checkout, Tax Remittance and
> Bill Manager** code paths that shipped in `0.7.0` are **not included** in
> these numbers. Treat the table as a historical baseline only — it is not a
> statement about the current release's capability footprint, and no new
> audit result is asserted here.

The 0.8.0 capability run and CodeQL triage in [docs/security-audit-0.8.0.md](docs/security-audit-0.8.0.md) cover the fixes shipped in 0.9.0; [docs/security-audit.md](docs/security-audit.md) is the historical v0.5.1 measurement, preserved for the record. A fresh Capslock capability run for the `0.12.0` line — covering that release's new limit helper, separator-tolerant PII scrubber and bounded diagnostics sink, with no new capability class reachable in the library package — is recorded in [docs/security-audit-0.12.0.md](docs/security-audit-0.12.0.md). The independent review of the `0.11.0` line (12 parallel reviewers, two verification passes, plus re-reviews of every blocker) is recorded in [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md) — now a historical ledger carrying a HISTORICAL banner — which records the findings confirmed at that time as fixed and re-verified for that release line, and no new Capslock capability run was performed for `0.11.0`.

**Summary (v0.5.1 report):** All capabilities are expected and justified for a payment SDK. No capabilities indicate vulnerabilities or over-privilege.

| Capability | References | Assessment |
|------------|------------|------------|
| NETWORK | 24 | ✅ Required — HTTPS to Daraja API |
| FILESYSTEM | 1 | ✅ Certificate parsing only |
| READ_SYSTEM_STATE | 1 | ✅ Time access for token expiry |
| ARBITRARY_EXECUTION | 1 | ✅ CSPRNG for security tokens |
| UNANALYZED | 21 | Stdlib internals (TLS, HTTP, JSON) |
| UNSAFE_POINTER | 55 | Stdlib internals (TLS, crypto, JSON) |
| REFLECT | 48 | JSON + FlexString/FlexInt64 coercion |

**No capabilities indicate vulnerabilities or over-privilege** *(v0.5.1 report)*. The SDK implements defense-in-depth at every layer.

---

*Audited by: anthrodjear*
