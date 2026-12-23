# Contributing

Thanks for helping improve the M-Pesa Daraja SDK. This repository has three engines (Go, Python, TypeScript) that share one wire contract, so a change usually has to land in all three.

## Before you open a pull request

- Work on a branch off `develop` and open your PR into `develop`. **Never commit or push to `main`** — it is a release branch fed only by automated promotion from green `develop` CI.
- Owner review is required on every `develop` PR.
- For a vulnerability, **do not open a public issue**. Use GitHub's private vulnerability reporting and follow [SECURITY.md](SECURITY.md).

## Local development

Install each engine's dev dependencies, then run the same checks CI runs:

```sh
# Go (from go/)
go vet ./...
go test -race -v -count=1 -cover ./...

# Python (from python/)
pip install -e ".[dev]"
python -m pip install ruff==0.16.9
python -m pytest tests -v --cov=mpesa --cov-report=term-missing
ruff check .

# TypeScript (from typescript/)
npm ci
npm run typecheck
npm run typecheck:examples
npm test
```

`-race`, `-v` and `-count=1` are not optional for Go: a race fails the build, `-v` gives subtest names, and `-count=1` stops the Go cache replaying an old green result. Ruff is not in the Python dev extra; CI installs it separately at the pinned version, hence the explicit `pip install ruff==0.16.9`. The exact commands, tool versions and triggers live in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — **if this guide and the workflow disagree, the workflow wins**.

To test against a mock without calling Daraja, use the transport/clock injection seams described in [docs/testing.md](docs/testing.md). There is deliberately no configurable base URL: the OAuth leg carries Basic credentials, so the two-host allowlist is part of the security model.

## CI and required checks

Four jobs run on pushes to `develop` **and `main`**, and on PRs into `develop` or `main`: `go`, `python`, `typescript` and `security`. The `python` job is a 3.11/3.12/3.13 matrix, so its check contexts are `python (3.11)`, `python (3.12)` and `python (3.13)` (there is no bare `python` context). The `security` job (full-history `gitleaks`, CodeQL with a local SARIF gate, `govulncheck`, `bandit`, `pip-audit`, `npm audit`) is a hard gate, not advisory; the CodeQL gate fails closed on unresolved rules and High/Critical findings and runs before PR-controlled installs. A separate PR-only `required` check fails unless all six contexts (`go`, the three `python` matrix legs, `typescript`, `security`) concluded `success`; a missing, skipped or cancelled check does not satisfy it. PRs into `main` additionally produce a `flow` check that requires the head branch to be `develop` or `hotfix/*` (the owner must add `flow` to the `Protect main` ruleset before it blocks merges).

Do not rename the `required` or `flow` jobs, add a `name:` override, or add `push`/`workflow_run`/`workflow_dispatch` triggers to [`required-checks.yml`](.github/workflows/required-checks.yml) or [`branch-policy.yml`](.github/workflows/branch-policy.yml). Do not add `uses:` steps to the promotion, reverse-sync or Dependabot-merge jobs — their token is deliberately scoped to a single step.

Promotion to `main` is automated by [`promote.yml`](.github/workflows/promote.yml) on green `develop` CI. It uses `--merge` (not squash) and a short-lived GitHub App installation token (`PROMOTE_APP_CLIENT_ID` / `PROMOTE_APP_PRIVATE_KEY`). **Temporary:** while the App is not configured, `promote.yml` falls back to the existing `PROMOTE_PAT` secret (masked, non-scheduled paths only); see [SECURITY.md](SECURITY.md#release-automation) for the owner action to remove it. A push to `main` also drives a reverse-sync that fast-forwards `develop` only when it is a clean ancestor, or opens a sync PR on divergence. Do not hand-merge to `main` and do not change those workflow guards.

## Changing behaviour or contracts

- Wire contracts are documented in [docs/apis/](docs/apis/README.md) and pinned by the executable fixture corpus in [contract/](contract/README.md). All three engines read the same fixtures.
- A red contract case is **never** marked `xfail` or skipped. Fix the engine, never weaken the assertion.
- Every behavioural fix lands with a fixture case; fixture ids are unique kebab-case and duplicates fail all three harnesses.
- Do not "fix" a documented divergence in `contract/known-divergences.md` without updating that file and its engine-specific pins.
- One EAT timestamp must feed both the STK password and the request body — the two-clock bug is designed away. Only result code `0` is success; timeout-class codes (`1037`, `1001`) are indeterminate and must never be auto-failed.

## Code standards — do and don't

Do:

- Keep the three engines at wire parity; use the shared fixtures, not a new local convention.
- Keep credential redaction intact on every new config or request type: Go `LogSafe()`/formatters, Python redacting `repr()`/`log_safe()`, TypeScript `logSafeRequest(req)`.
- Treat callback bodies as unsigned hints. Settle only via a query bound to your stored `CheckoutRequestID` with `ResultCode == 0`, using `verify_amount`/`AmountMatches`/`amountMatches` against the stored order — not the display-grade raw `amount()` value. A callback token authenticates the URL, never the payload or the payment. Full ranking: [SECURITY.md#user-facing-hardening-notes](SECURITY.md#user-facing-hardening-notes).
- Keep 1 MiB caps, redirect refusal, and TLS verification on any new parsing or transport path.
- Use the canonical names in docs and examples: `ResultClass.INDETERMINATE` (TypeScript), not the deprecated `INCONCLUSIVE` alias.

Don't:

- Don't log Consumer Key, Consumer Secret, Passkey, Security Credential, callback tokens, or raw gateway bodies. Consumer Key is a secret, not an identifier.
- Don't add a configurable base URL, a third-party SDK dependency, or a plugin boundary; the engines stay dependency-light and in-process. ADR-010 records the adapter decision.
- Don't claim capability parity or a fresh audit result. [SECURITY.md](SECURITY.md#engine-scope-of-the-security-controls) is the authoritative scope table: a control marked Go-only is absent elsewhere, and the historical v0.5.1 capability table is not a current measurement.
- Don't hand-edit `typescript/package-lock.json` or any other version literal. One `bump-my-version` command moves them all together — see [Releasing](#releasing). npm regenerates the lockfile; the bump config only moves its two package-version copies.
- Don't put process detail back into `README.md`. Link to the source of truth instead.
- Don't enable `Config.AllowOpaqueHTTPTransport` casually, or use it to weaken TLS. It is an off-by-default power-user escape hatch for genuinely opaque wrappers, and the caller then owns TLS verification for Basic credentials and bearer tokens. Prefer configuring the underlying `*http.Transport` (`Proxy`, `DialContext`, etc.) so the SDK can inspect it. See [SECURITY.md](SECURITY.md).

## Dependency updates

Dependabot targets `develop`, never `main`. Only patch bumps of development dependencies auto-merge; production patches, all minor/major bumps and GitHub Actions bumps need owner review. Policy and schedule: [SECURITY.md](SECURITY.md#dependency-update-automation) and [`.github/dependabot.yml`](.github/dependabot.yml).

## Releasing

One command performs the whole bump; do not hand-edit version files:

```sh
bump-my-version bump --verbose patch   # or: minor | major
```

**Bump class:** patch = no observable behaviour change; minor within 1.x =
additive surface or a disclosed tightening of previously-invalid shapes
(with an Upgrade-caution note in the release entry); major = removal or an
incompatible behaviour change, and breaking changes ship only as 2.0.0.
The 0.x rule (breaking changes shipped as a minor) no longer applies at 1.x.

Rehearse it first with `bump-my-version bump --dry-run --verbose patch`. Run it from the repository root on a clean tree. It rewrites every authoritative literal (`go/version.go`, `python/setup.py`, `python/pyproject.toml`, `python/mpesa/__init__.py`, `python/mpesa/config.py`, `typescript/package.json`, both copies in `typescript/package-lock.json`, `typescript/src/index.ts`, `typescript/src/types.ts`), advances the `# Unreleased` heading in `CHANGES.md` and its `python/CHANGES.md` mirror, and updates `current_version` in [`.bumpversion.toml`](.bumpversion.toml). It does **not** commit, tag, push or publish — that is intentional, and the config comments explain why. Historical changelog sections, docs version badges and dependency `0.10.x` floors are out of scope.

Then, in this order:

1. Open the bump PR into `develop`; get owner review and all required checks green (`go`, `python (3.11)`, `python (3.12)`, `python (3.13)`, `typescript`, `security`, plus the PR-only `required` aggregate).
2. Promote to `main` with the automated `promote.yml` job — never hand-merge (see [SECURITY.md](SECURITY.md#release-automation)). **The tag must come from that exact promoted `main` commit.** A tag cut from a stale `main` commit has already broken a release here.
3. From `main`, run `./scripts/check-release.sh X.Y.Z`. It is read-only: it fails unless the tree is clean, `HEAD` is the real tip of `origin/main`, every literal equals `X.Y.Z`, neither tag exists locally or remotely, and PyPI/npm still report an older version. Then push **one** tag:

   ```sh
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```

4. CI publishes PyPI and npm from `vX.Y.Z`, then the `go-tag` job in `publish-pypi.yml` creates `go/vX.Y.Z` from the **same commit**, idempotently, after verifying `go/version.go` declares that version. Go resolves `github.com/anthrodjear/mpesa-sdk/go` from that tag. Publishing is **tag-only — there is no `workflow_dispatch` trigger** (a manual dispatch would run in the default branch's write-capable cache scope while checking out a caller-selected ref, which CodeQL flags as a cache-poisoning path). The tag push is the explicit owner authorisation.
5. Once PyPI, npm and the Go module all serve `vX.Y.Z` (spot-check each registry), land a docs commit flipping `SECURITY.md` §Supported Versions from 'published = previous release / no `X.Y.Z` cut yet' to 'latest published release is `X.Y.Z`' (and refresh the `REVIEW_FINDINGS.md` banner pointers in the same commit). Do not make that flip before publishing succeeds on all three registries.

**Tag names are exact, not stylistic:**

- `X.Y.Z` (bare) matches neither the publish workflows' `v*` trigger nor Go's module-version rule: nothing is published.
- `v/X.Y.Z` matches `v*`, but the workflows strip the `v` and strictly require `^[0-9]+\.[0-9]+\.[0-9]+$`; the leading slash fails validation and the publish job aborts. The historical `v/0.9.0` tag is a mistake, not a pattern to copy.
- `vX.Y.Z` alone is right for PyPI/npm but wrong for Go: `go.mod` lives in `go/`, so the Go proxy requires `go/vX.Y.Z`; a root `vX.Y.Z` points at a directory with no `go.mod`. Push both from the same commit.

## Publishing to PyPI

The Python distribution is `mpesa-daraja-core`; its import package is `mpesa`. Publishing uses PyPI Trusted Publishing (OIDC), so no PyPI API token is stored in this repository.

- The version comes from the single bump above; `setup.py --version` stays the legacy read path the workflow asserts against the tag.
- `.github/workflows/publish-pypi.yml` verifies that the tag equals `setup.py --version`, builds the sdist and wheel, and publishes with `pypa/gh-action-pypi-publish@release/v1`.
- The job runs in the `pypi` GitHub environment. Configure that environment in repository settings with required reviewers; only maintainers who should be able to publish may approve it.
- The PyPI trusted publisher is registered with owner `anthrodjear`, repository `mpesa-sdk`, workflow `publish-pypi.yml`, environment `pypi`, project `mpesa-daraja-core`.
- Reruns are idempotent by content, not by container bytes: the wheel rebuilds byte-for-byte with `SOURCE_DATE_EPOCH`, while an sdist is not byte-reproducible (setuptools does not clamp its gzip header / `PKG-INFO` mtimes). When the version already exists on PyPI, the publish job compares the built wheel byte-for-byte and the sdist by a deterministic digest of its extracted file contents (names, sizes, per-file SHA-256; tar metadata and gzip framing excluded). Identical wheel bytes plus identical sdist contents skip the upload (a byte-different sdist with identical contents logs a warning and skips). Any differing wheel bytes, differing wheel/sdist contents, a one-sided artifact, or an unreadable remote comparison **fails closed** (the upload is refused, never skipped). A genuinely failed first publish still attempts the upload.
