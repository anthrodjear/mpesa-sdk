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

Four jobs run on pushes to `develop` and PRs into `develop` or `main`: `go`, `python`, `typescript` and `security`. The `security` job (`govulncheck`, `bandit`, `npm audit`) is a hard gate, not advisory. A separate PR-only `required` check fails unless all four concluded `success`; a missing, skipped or cancelled check does not satisfy it.

Do not rename the `required` job, add a `name:` override, or add `push`/`workflow_run`/`workflow_dispatch` triggers to [`required-checks.yml`](.github/workflows/required-checks.yml). Do not add `uses:` steps to the promotion or Dependabot-merge jobs — their token is deliberately scoped to a single step.

Promotion to `main` is automated by [`promote.yml`](.github/workflows/promote.yml) on green `develop` CI. It uses `--merge` (not squash) and requires a fine-grained `PROMOTE_PAT`; see [SECURITY.md](SECURITY.md#release-automation). Do not hand-merge to `main` and do not change those workflow guards.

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
- Don't hand-edit `typescript/package-lock.json`. A version bump moves all six literals together (`go/version.go`, `python/setup.py`, `python/mpesa/__init__.py`, `typescript/package.json`, `typescript/src/index.ts`, `typescript/package-lock.json`), with the lockfile regenerated by npm.
- Don't put process detail back into `README.md`. Link to the source of truth instead.
- Don't enable `Config.AllowOpaqueHTTPTransport` casually, or use it to weaken TLS. It is an off-by-default power-user escape hatch for genuinely opaque wrappers, and the caller then owns TLS verification for Basic credentials and bearer tokens. Prefer configuring the underlying `*http.Transport` (`Proxy`, `DialContext`, etc.) so the SDK can inspect it. See [SECURITY.md](SECURITY.md).

## Dependency updates

Dependabot targets `develop`, never `main`. Only patch bumps of development dependencies auto-merge; production patches, all minor/major bumps and GitHub Actions bumps need owner review. Policy and schedule: [SECURITY.md](SECURITY.md#dependency-update-automation) and [`.github/dependabot.yml`](.github/dependabot.yml).

## Publishing to PyPI

The Python distribution is `mpesa-daraja-core`; its import package is `mpesa`. Publishing uses PyPI Trusted Publishing (OIDC), so no PyPI API token is stored in this repository.

- Bump all six version literals together and commit to `develop`; promotion to `main` stays automated.
- Once the release is on `main`, push the matching `vX.Y.Z` tag. `.github/workflows/publish-pypi.yml` verifies the tag equals `setup.py --version`, builds the sdist and wheel, and publishes with `pypa/gh-action-pypi-publish@release/v1`.
- The job runs in the `pypi` GitHub environment. Configure that environment in repository settings with required reviewers; only maintainers who should be able to publish may approve it.
- The PyPI trusted publisher is registered with owner `anthrodjear`, repository `mpesa-sdk`, workflow `publish-pypi.yml`, environment `pypi`, project `mpesa-daraja-core`.
- Releases are **tag-only**: there is no `workflow_dispatch` trigger. A manual dispatch runs in the default branch's write-capable cache scope while checking out a caller-selected ref, which CodeQL flags as a cache-poisoning path. Push `vX.Y.Z` (and `go/vX.Y.Z` for the Go module) from `main` instead; the tag push is the explicit owner authorisation.
- Reruns are idempotent: if the version already exists on PyPI, the publish step is skipped with a log line instead of failing on PyPI's immutable-file rule. A genuinely failed first publish still attempts the upload.
