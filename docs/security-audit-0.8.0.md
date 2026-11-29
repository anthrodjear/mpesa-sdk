# Security Audit Report: M-Pesa Daraja SDK v0.8.0

> This is a **fresh capability run plus security-scan triage** for release 0.8.0. The fixes it records shipped in **0.8.1**; the capability run was not repeated because no dependency or privileged capability changed. It does not modify or supersede the historical v0.5.1 Capslock report in `docs/security-audit.md`; that file remains a record of what was measured at v0.5.1.

**Version:** 0.8.0
**Date:** 2026-11-29
**Release commit:** `9f799f5a50f4c13cd08538d631333bd1390520cd` (promotion of `develop` to `main`)
**Follow-up commits:** `1fec089` (historical audit pointer correction), `bd84134` (linear quote/slash parsing), `6bfe802` (linear trailing-dot trim), `cdfcc8a` (test that reaches that trim), `4b8be3f` (shared bounded error diagnostics for all examples), `c87e17c` (inclusive 10^12 cap parity), `8286125` (typed amount assertion in the shared corpus)
**Module:** `github.com/anthrodjear/mpesa-sdk/go`
**Analysis tool:** Google Capslock v0.3.4 — confirmed the latest published module version at analysis time (`go list -m -versions github.com/google/capslock` ends at `v0.3.4`)
**Toolchain:** Go 1.26.11 (Capslock binary compiled with Go 1.26.10, Go tools v0.51.0)
**Target platform:** `CGO_ENABLED=0 GOOS=linux GOARCH=amd64` (matches the CI runner's platform)

---

## Method

Two scopes were analysed with the default classifier, no custom capability map and without `-noisy`:

```bash
# Library only (the published Go module root)
CGO_ENABLED=0 capslock -goos=linux -goarch=amd64 -output=v -packages='.'

# All packages in the module, including example binaries
CGO_ENABLED=0 capslock -goos=linux -goarch=amd64 -output=v -packages='./...'
```

`-packages='.'` is the comparable baseline for consumers: it analyses only the `mpesa` library package. `-packages='./...'` additionally loads the `examples/*` main packages, which is useful for seeing what a developer running the examples can reach, but those binaries are not what downstream services import.

---

## Capability results — library only (`-packages='.'`)

| Capability | References | Direct | Transitive | Assessment |
|---|---:|---:|---:|---|
| **NETWORK** | 33 | 33 | 0 | ✅ Required — HTTPS calls to Daraja (OAuth, STK Push/Query, B2C, C2B, Transaction Status, Reversal, Balance, QR, B2B, Tax, Bill Manager) |
| **UNANALYZED** | 29 | 29 | 0 | ✅ Expected — stdlib internals (`net/http`, `crypto/tls`, `encoding/json`, `io`) |
| **REFLECT** | 82 | 82 | 0 | ✅ Expected — `encoding/json` decoding of callbacks/results and metadata maps |

Example call path for NETWORK:

```text
(*Client).Token -> tokenWithGen -> leadRefresh -> runRefresh -> refresh
  -> net/http.NewRequestWithContext
```

Example call path for REFLECT:

```text
(STKCallbackResult).AmountMatches -> Amount -> DuplicateKeys
  -> buildSTKMetadataCache -> (MetadataItem).decodedValue -> encoding/json.Unmarshal
  -> reflect.MakeMap
```

No `FILES`, `READ_SYSTEM_STATE`, `ARBITRARY_EXECUTION`, `UNSAFE_POINTER` or other capability was reported for the library package by this run's default classifier. The 0.5.1 report listed some of those; it was a different code version and a differently scoped run, so the counts are a new baseline rather than a like-for-like delta.

## Capability results — all packages (`-packages='./...'`)

| Capability | References | Direct | Transitive | Assessment |
|---|---:|---:|---:|---|
| **FILES** | 8 | 8 | 0 | Example binaries writing to stdout/stderr via `log.Fatalf`; not part of the shipped library |
| **NETWORK** | 40 | 33 | 7 | Same 33 library references + 7 from example call paths |
| **READ_SYSTEM_STATE** | 7 | 7 | 0 | `os.Getenv` in example programs only |
| **UNANALYZED** | 36 | 29 | 7 | Stdlib internals plus example paths |
| **REFLECT** | 89 | 82 | 7 | JSON/metadata reflection plus example paths |

The extra capabilities in the all-packages run come from `examples/*` reading environment variables and logging; they do not describe the dependency footprint of an application importing the module.

---

## Supply chain and runtime footprint

- Go module: `go.mod` declares only `go 1.26.11` — no third-party runtime dependencies.
- TypeScript: `@mpesa-sdk/core@0.8.0` has no runtime `dependencies`; only `devDependencies` (Vitest, TypeScript, types). Verified from the published registry manifest and by installing the package into a clean project (`npm ls --omit=dev --all` → empty).
- Python: `install_requires` is limited to `requests>=2.32.4,<3` and `cryptography>=48.0.1,<51`; test tooling lives in `extras_require["dev"]`.

---

## Other security checks on this release

CI run `46194951573` (push to `develop`, 2026-11-28) completed successfully:

- `go vet`, golangci-lint, `go test -race -v -count=1 -cover ./...`
- `pytest` with coverage, `ruff`, and the cross-engine version-parity gate
- `tsc` typechecks, Vitest, lint
- `security` job: `govulncheck` (Go), `bandit` (Python), `npm audit` (TypeScript) — all clean

## CodeQL triage

At the time of review, GitHub CodeQL reported 10 open alerts:

| Alerts | Rule | Verdict | Status |
|---|---|---|---|
| #1 | `js/polynomial-redos`, `classification.ts:105` | Legitimate — quadratic quote trimming on unsigned callback `ResultCode`; ~566 ms at 1 MB input | **Fixed in `bd84134`** with a linear two-pointer trim |
| #2–#4 | `js/polynomial-redos`, base-URL normalization in `auth.ts`, `config.ts`, `client.ts` | Low risk — input is an `Environment` value that is immediately allowlisted; still cheap to remove | **Fixed in `bd84134`** with a shared linear `normalizeBaseUrl` helper |
| #5–#10 | `js/clear-text-logging`, `typescript/examples/*` | False positives — examples are not published (`files: ["dist"]`) and no plaintext password was logged, but the pattern was still worth restructuring | **Fixed in `4b8be3f`** — all seven examples now call one bounded `reportAndExit` helper that emits sanitized gateway fields and SDK/runtime-authored messages, with no raw `${err}` stringification |

The original 10 alerts were closed by the next CodeQL analysis. That analysis raised three new `js/clear-text-logging` alerts on the shared helper (`_report_error.ts:17`, `:24`, `:32`) because CodeQL taint-tracks `passwordBytes` through `err.message` even though the helper logs only bounded, SDK/runtime-authored text and sanitized gateway fields. These are false positives: the examples are not published (`files: ["dist"]`) and no plaintext password is emitted. They are documented with inline `// codeql[js/clear-text-logging]` suppression comments carrying justifications rather than by removing the diagnostics a developer needs. No raw gateway body is logged anywhere.

A separate linear-time fix in `6bfe802` replaced the same-shaped pre-existing regex `host.replace(/\.+$/, "")` in `client.ts` (DNS root-label trimming). It showed the same quadratic curve — 10k → 111 ms, 50k → 4.68 s, 100k → 20.6 s, 200k → 99.7 s — and was reachable through caller-supplied callback/result URLs. After this change there are no live `/\/+$/`, `/\.+$/` or `^"+|"+$` backtracking regexes left in `typescript/src`; the remaining mentions are explanatory comments only.

---

## Relation to the historical report

`docs/security-audit.md` remains the v0.5.1 Capslock report. Its present-tense "current release" pointers were corrected to 0.8.0 in commit `1fec089`, but its measurements were deliberately left untouched. This document is the 0.8.0 baseline.

## Conclusion

The 0.8.0 capability profile is appropriate for a production payment SDK: network access to Daraja, JSON/reflection for Safaricom's inconsistent wire formats, and stdlib internals. The 0.8.0 money-grammar change narrowed accepted inputs and introduced no new dependency or privileged capability. No unexpected capability was introduced. All CodeQL findings were addressed in source — the real ReDoS cases were fixed with linear parsing rather than suppressed, and the false-positive logging alerts were resolved by routing every example through one bounded diagnostic helper that emits sanitized gateway fields plus bounded SDK/runtime-authored messages.
