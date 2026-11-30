# Security Audit Report: M-Pesa Daraja SDK v0.12.0

> This is a **fresh capability run plus security-scan triage** for release 0.12.0. It measures the Go engine exactly as it ships in this release — including the new `LimitFromConfig` helper, the separator-tolerant PII scrubber and the bounded/sanitized `ErrorLogger` diagnostics sink — and it is the run that the v0.5.1 report's "scheduled for the next release" note was waiting for. It does not modify or supersede the historical v0.5.1 Capslock report in `docs/security-audit.md`; that file remains a record of what was measured at v0.5.1. The previous fresh baseline is the 0.8.0 run in `docs/security-audit-0.8.0.md`.

**Version:** 0.12.0
**Date:** 2026-11-30
**Module:** `github.com/anthrodjear/mpesa-sdk/go`
**Analysis tool:** Google Capslock v0.3.4 — confirmed the latest published module version at analysis time (`go list -m -versions github.com/google/capslock` ends at `v0.3.4`)
**Toolchain:** Go 1.26.11 (Capslock binary compiled with Go 1.26.10)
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
| **NETWORK** | 34 | 34 | 0 | ✅ Required — HTTPS calls to Daraja (OAuth, STK Push/Query, B2C, C2B, Transaction Status, Reversal, Balance, QR, B2B, Tax, Bill Manager) |
| **READ_SYSTEM_STATE** | 4 | 4 | 0 | ✅ Expected and documented — `ConfigFromEnv` reads the `MPESA_*` environment variables (`env.go:52`). Reads only: no environment writes, no filesystem access, no process execution. |
| **UNANALYZED** | 31 | 31 | 0 | ✅ Expected — stdlib internals (`net/http`, `crypto/tls`, `encoding/json`, `io`) |
| **REFLECT** | 111 | 111 | 0 | ✅ Expected — `encoding/json` decoding of callbacks/results and metadata maps |

Example call path for NETWORK:

```text
(*Client).Token -> tokenWithGen -> leadRefresh -> runRefresh -> refresh
  -> net/http.NewRequestWithContext
```

Example call path for READ_SYSTEM_STATE:

```text
NewClientFromEnv -> ConfigFromEnv -> os.Getenv
```

Example call path for REFLECT:

```text
(STKCallbackResult).AmountMatches -> Amount -> DuplicateKeys
  -> buildSTKMetadataCache -> (MetadataItem).decodedValue -> encoding/json.Unmarshal
  -> reflect.MakeMap
```

No `FILES`, `ARBITRARY_EXECUTION`, `UNSAFE_POINTER` or other capability was reported for the library package by this run's default classifier.

---

## Capability results — all packages (`-packages='./...'`)

| Capability | References | Direct | Transitive | Assessment |
|---|---:|---:|---:|---|
| **FILES** | 8 | 8 | 0 | ✅ Example binaries only — `log.Fatalf` in the `examples/*` `main` packages writes diagnostics to stderr (`(*os.File).Write`). No file reads and no writes to caller-chosen paths; the library package reports no `FILES` capability. |
| **NETWORK** | 41 | 34 | 7 | ✅ Required — the 34 library references plus the example `main` packages reaching the same client. |
| **READ_SYSTEM_STATE** | 11 | 11 | 0 | ✅ Expected — the examples read the same `MPESA_*` variables through the documented env loaders. |
| **UNANALYZED** | 38 | 31 | 7 | ✅ Expected — stdlib internals reached through the example binaries. |
| **REFLECT** | 118 | 111 | 7 | ✅ Expected — JSON decoding in the library, reached through the examples. |

---

## Delta against the 0.8.0 baseline (library package)

| Capability | 0.8.0 | 0.12.0 | Delta | Explanation |
|---|---:|---:|---:|---|
| **NETWORK** | 33 | 34 | +1 | One additional Daraja call site across the releases since 0.8.0. |
| **READ_SYSTEM_STATE** | — | 4 | new class | `ConfigFromEnv`/`NewClientFromEnv` shipped in 0.9.0, after the 0.8.0 measurement. Read-only `os.Getenv` of the documented `MPESA_*` variables; the only genuinely new capability class, and it is a documented feature. |
| **UNANALYZED** | 29 | 31 | +2 | Two more stdlib-internal call paths (bounded reads/logging on the error paths). |
| **REFLECT** | 82 | 111 | +29 | More JSON decoding surfaces: the async-result envelope, `FlexString` coercion, callback metadata caches, and the string handling in the new scrubber/sanitizer. |

**No new capability CLASS in the library package.** The code this release added to Go — `LimitFromConfig` (pure arithmetic on a pointer), the separator-tolerant `scrubPII` (string handling), and `errorLogSnippet` (strip/scrub/cap on an in-memory body) — reaches no new sink: nothing touches the filesystem, spawns processes, executes code, or writes the environment. This release also changed no dependency: `go.mod` still declares no requires and the engine remains stdlib-only.

---

## Verdict

The capability profile is appropriate for a production payment SDK. Every reported capability maps to documented behaviour: NETWORK for the Daraja HTTPS calls the SDK exists to make, REFLECT/UNANALYZED for `encoding/json` decoding of gateway payloads, READ_SYSTEM_STATE for the documented opt-in environment loaders, and FILES confined to example-binary stderr logging. No `ARBITRARY_EXECUTION`, `UNSAFE_POINTER` or filesystem capability is reachable by a consumer importing the library, and the 0.5.1 report's open item — a fresh run for the current line — is discharged by this document.

*Report generated by Security Reviewer analysis using [Google Capslock](https://github.com/google/capslock) v0.3.4 + source code review.*