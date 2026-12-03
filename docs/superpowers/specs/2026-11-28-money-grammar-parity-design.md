# Design: canonical inbound money grammar across Go, Python and TypeScript

**Date:** 2026-11-28
**Status:** Approved for implementation — approved by Anthrodjear (Security Reviewer) on 2026-11-28
**Release intent:** next **minor** version of all three engines (public verification helpers reject inputs they previously accepted; no Daraja wire change)

## Background

Daraja charges whole Kenyan shillings: the documented `Amount` parameter accepts
whole numbers only, and sub-shilling amounts must be resolved in the caller's
ledger. Safaricom's callbacks and result envelopes, however, serialize the same
money inconsistently: `100`, `1.0`, `10`, `"5.00"`, `"100"`, and occasionally
exponent-form tokens. The SDK already separates loose parsing from strict
settlement verification, but the three engines do not agree on the strict part:

- Go's `STKCallbackResult.Amount()` accepts only `int64`, integral `float64`, and
  a digit-only string (`^[0-9]{1,12}$`). A string `"100.00"` fails closed.
- Python's `coerce_amount()` and TypeScript's `coerceAmount()` accept 1–2 decimal
  digits including non-zero cents (`"10.50"`, `Decimal("0.01")`), and their
  numeric magnitude cap is 2^53 versus Go/TypeScript request caps of 10^12.

A related documentation defect claims "Daraja money on the wire always carries
two decimal places" (`python/mpesa/coercion.py:23-24`), contradicted by the
captured fixtures. This design closes those gaps without changing any outbound
request shape or introducing a new public type.

## Goals

1. One canonical inbound money grammar, identical in all three engines.
2. Fail-closed verification that never rounds and never accepts fractional KES.
3. Correct documentation of both the wire reality and the SDK's policy.
4. Preserve the existing public API surface (names, signatures, return shapes).

## Non-goals

- Outbound request amounts: already whole-KES integers in all three engines.
- `parse_balance_segments` / `BalanceSegment`: display-only floats with a
  separate 2^53 gate; out of scope.
- C2B `TransAmount` models: handled by string coercion outside these accessors.
- Deferred items M7 (shared daily ledger), M8 (idempotency keys), M10 (Money /
  Currency type) recorded in `docs/superpowers/plans/2026-11-24-money-handling-fixes.md`.
- Changing callback/result classification or the unsigned-callback security
  posture (STK Query remains authoritative; callback amounts remain advisory).

## Canonical grammar (all three engines)

An inbound amount is valid if and only if it represents a **strictly positive
whole number of KES not exceeding 10^12**, delivered as:

- a JSON integer (`100`), or
- a JSON number with an all-zero fraction of one or two digits (`100.0`,
  `100.00`), or
- a string of 1–12 integer digits with an optional all-zero fraction of one or
  two digits (`"100"`, `"100.0"`, `"100.00"`).

Everything else is refused: non-zero fractions (`10.5`, `"10.50"`, `0.01`),
zero, negatives, explicit signs, surrounding whitespace, strings in exponent
notation (`"1e3"`), booleans, null, arrays, objects, non-finite values, and
values above 10^12. No value is ever rounded.

**Explicitly unchanged:** a bare numeric exponent token such as `1e3` is
decoded to the integral numeric value 1000 before the grammar check and remains
accepted (documented and pinned in Go today); the *string* `"1e3"` remains
rejected.

## Per-engine changes

### Go (`go/callbacks.go`, `go/money_hardening_test.go`)

- Replace `callbackAmountStringRE = ^[0-9]{1,12}$` with
  `^[0-9]{1,12}(\.0{1,2})?$`; parse the integer part before the dot with
  `strconv.ParseInt` and keep the existing `maxCallbackAmount = 1_000_000_000_000`
  bound.
- Leave the `int64` branch, the integral-`float64` branch (which already checks
  `v == math.Trunc(v)` and the bound), duplicate-key rejection, and the pinned
  `1e3` acceptance unchanged.
- Tests: add accepted `"100.00"`, `"1.0"`; add rejected `"100.50"`, `"0.01"`.

### Python (`python/mpesa/coercion.py`, `python/tests/test_coercion.py`)

- Introduce `_MAX_AMOUNT = 10**12` for amount paths only. Keep
  `_MONEY_MAGNITUDE = 2**53` for generic `coerce_str` / `coerce_int` behaviour.
- Apply `_MAX_AMOUNT` in `_quantize_money()` and in the float branch of
  `coerce_amount()`.
- In `_coerce_amount_text()`, reject a non-zero fraction before quantizing; do
  not rely on `Decimal.quantize` to round it away. The Decimal path already
  routes through `str(value)` and therefore inherits the same gate.
- Tests: flip the existing pins asserting acceptance of `Decimal("10.50")`,
  `Decimal("0.01")`, `Decimal("123456789012.34")`, `"10.50"`, `10.1` to
  rejection; add accepted `"100.00"` / `"1.0"`; add rejected `10**13` and
  `1e13`.

### TypeScript (`typescript/src/coercion.ts`, `typescript/test/money-hardening.test.ts`)

- Tighten `AMOUNT_RE` to `^[0-9]{1,12}(\.0{1,2})?$`.
- In `coerceAmount()`, require `Number.isInteger` on the parsed number/string
  value, parse with the shared `MAX_AMOUNT` (10^12) bound instead of 2^53, and
  keep the existing `String(value)` shape gate (which already rejects `1e21`).
- `amountMatches(expected)` stays unchanged: it already requires a safe
  positive integer, so fractional expected values already fail closed.
- Tests: flip `coerceAmount("10.50")` to `null`; add `coerceAmount("100.00")`
  and `coerceAmount(100.00)` → `100`; add a > `MAX_AMOUNT` rejection pin.

### Shared contract corpus

- Add `contract/fixtures/stk-callback-amount-decimal-string.json` with
  `Value: "100.00"` and `expect.metadata.Amount: 100`. The harness's
  type-tolerant numeric comparison (`contract/README.md:130-149`) treats this
  as equal money in all three engines, so the fixture should be green
  everywhere and pin the new string shape.

## Failure semantics and verification

- No new exception types and no signature changes. Rejection keeps today's
  shapes: Go `(0, false)`, Python `None`, TypeScript `null`.
- The stricter grammar reaches the settlement helpers automatically:
  `verify_amount(Decimal("10.50"))` → `False`; `AmountMatches(100)` → `True`
  for a `"100.00"` callback; `amountMatches(10.5)` stays `False`.
- Duplicate-key rejection, exponent-string rejection and the
  "callback amount is advisory; settle via STK Query" rule are preserved.
- Acceptance is strictly narrowed everywhere. Go gains only an all-zero
  fraction string inside its existing 10^12 bound; Python and TS lose fractional
  amounts and drop their money cap from 2^53 to 10^12. No rounding is added.

## Testing and release gates

Order: write failing tests first in each engine (existing repo TDD convention),
then implement. Required gates:

| Gate | Command |
|---|---|
| Go | `go test ./...` in `go/` |
| Python | `python -m pytest -q` in `python/` |
| TypeScript | `npm test`, `npm run typecheck`, `npm run typecheck:examples` |
| Contract | shared corpus harness in Go, Python and TypeScript |

Additional release work: a `CHANGES.md` unreleased entry that states plainly
that Python/TS now reject fractional inbound amounts; coordinated minor-version
bump of all six version literals plus `package-lock.json` (Go `version.go`,
Go README badge, Python `setup.py` and `__init__.py`, TS `package.json`,
`src/index.ts` and its index test), following the 0.7.1 pattern where CI parity
enforces that they move together. Update `SECURITY.md` and README version text
where it names the current release.

## Documentation changes

- `python/mpesa/coercion.py:23-24`: replace "Daraja money on the wire always
  carries two decimal places" with an accurate statement that wire shapes vary
  (`100`, `1.0`, `"5.00"`) and the SDK canonicalizes inbound amounts to whole
  KES with a 2dp display form.
- `docs/apis/stk-push.md:89-101` and the amount guidance in `README.md`:
  document the canonical grammar, the 10^12 cap, no rounding, and that the
  verification helpers remain mandatory before settlement.
- `contract/known-divergences.md`: add an "Inbound amount shape" historical recording
  the old Go digit-string-only rule, the unified grammar, and the pins.

## Risks and mitigations

- **Caller breakage:** integrations that passed fractional amounts to Python
  `verify_amount` now fail closed. Mitigated by the minor bump, an explicit
  changelog note, and the fact that fractional KES cannot be real M-Pesa money.
- **False rejection of a genuine callback:** a callback carrying `"100.50"` is
  refused rather than settled. This is the intended fail-closed outcome; the
  caller still settles via STK Query and reconciles against the statement.
- **Cross-engine drift:** mitigated by the shared corpus fixture and by
  engine-specific pins for the exponent-form exception.

## Acceptance criteria

1. All four test gates above are green, with new tests observed failing before
   the implementation (TDD evidence recorded in the implementation plan).
2. `"100"` / `100` / `100.0` / `"100.00"` / bare `1e3` verify as 100 in all
   three engines; `10.5` / `"10.50"` / `0.01` / `"1e3"` / `>10^12` fail in all
   three.
3. `contract/known-divergences.md` records the closed divergence; the Python
   docstring and API docs no longer overstate the wire format.
4. Version literals and `CHANGES.md` agree across all three engines.
