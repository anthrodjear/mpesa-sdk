# Canonical Inbound Money Grammar Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Go, Python and TypeScript accept exactly the same canonical whole-KES amounts on inbound callbacks/results, fix the overstated money documentation, and release the change as a coordinated minor version.

**Architecture:** The change is confined to the inbound amount recognizers and their existing verification helpers: Go widens its digit-string rule to allow `.00`/`.0`; Python and TypeScript narrow their 2dp rules to reject non-zero fractions and apply the shared 10^12 cap. No outbound request shape, public signature, or wire contract changes. Docs, a shared corpus fixture and a coordinated version bump travel with the code.

**Tech Stack:** Go 1.26 (stdlib only), Python 3.11+ (`decimal`, pytest), TypeScript 5.9 (Node >=20, vitest), shared JSON fixture corpus.

**Spec:** `docs/superpowers/specs/2026-11-28-money-grammar-parity-design.md`
**Approved by:** Anthrodjear (Security Reviewer) on 2026-11-28

## Global Constraints

- No wire-format changes: outbound `Amount` remains a whole-KES integer in all three engines.
- No public signature changes: `Amount()`/`AmountMatches()` (Go), `coerce_amount()`/`verify_amount()` (Python), `coerceAmount()`/`amountMatches()` (TS) keep their names and return shapes.
- Canonical inbound grammar: strictly positive whole KES ≤ 10^12; integer, `.0`/`.00` number, or digit string with optional all-zero fraction of 1–2 digits. No rounding.
- Bare exponent tokens such as `1e3` remain accepted; exponent strings (`"1e3"`) remain rejected.
- Duplicate-metadata-key rejection and the "callback amount is advisory; settle via STK Query" rule are preserved.
- TDD: write the failing test first, observe the failure, implement, then run the full suite for that engine.
- Release as a coordinated **minor** bump from `0.7.1` to `0.8.0` across all five version literals plus `package-lock.json`; the CI parity step enforces this.
- Do not change historical version references in `CODE_REVIEW_REPORT.md`, `docs/security-audit.md`, or older `CHANGES.md` sections.
- Test gates: `go test ./...`; `python -m pytest -q`; `npm test`, `npm run typecheck`, `npm run typecheck:examples`.

---

### Task 1: Go — accept all-zero-fraction amount strings

**Files:**
- Modify: `go/callbacks.go:131-178` (regex + string branch of `Amount()`)
- Test: `go/money_hardening_test.go:36-103`

**Interfaces:**
- Consumes: `MetadataItem.Value` raw JSON, `DuplicateKeys()`, `floatToInt64()` (all already defined in `go/callbacks.go` / `go/coercion.go`).
- Produces: `STKCallbackResult.Amount() (int64, bool)` and `AmountMatches(expected int64) bool` with the canonical grammar; no signature changes.

- [ ] **Step 1: Add the failing test cases**

In `go/money_hardening_test.go`, add two rows to the `cases` slice in
`TestSTKCallbackAmountAcceptsSupportedShapes` (after `{"string of digits", `"100"`, 100},`):

```go
		{"decimal string .00", `"100.00"`, 100},
		{"decimal string .0", `"1.0"`, 1},
```

Add two rows to the `cases` slice in `TestSTKCallbackAmountRejectsUnsupportedShapes`
(after `{"fractional string", `"100.5"`},`):

```go
		{"non-zero decimal string", `"100.50"`},
		{"cent string", `"0.01"`},
```

- [ ] **Step 2: Run the targeted tests to verify they fail**

Run: `cd go && go test ./ -run 'TestSTKCallbackAmount' -v`
Expected: FAIL for `decimal_string_.00` / `decimal_string_.0` with
`Amount() from "100.00" rejected, want (100, true)`.

- [ ] **Step 3: Implement the widened string grammar**

In `go/callbacks.go`, replace the regex line and its comment:

```go
// callbackAmountStringRE is ^[0-9]{1,12}(\.0{1,2})?$: canonical unsigned
// decimal text, no sign, no whitespace, no exponent, at most 12 integer
// digits. An all-zero fraction ("100.00") is the same whole KES as "100";
// a non-zero fraction is never valid M-Pesa money.
var callbackAmountStringRE = regexp.MustCompile(`^[0-9]{1,12}(\.0{1,2})?$`)
```

Replace the `case string:` branch of `Amount()` with:

```go
	case string:
		if !callbackAmountStringRE.MatchString(v) {
			return 0, false
		}
		if i := strings.IndexByte(v, '.'); i >= 0 {
			v = v[:i]
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 && n <= maxCallbackAmount {
			return n, true
		}
```

`strings`, `strconv` and `regexp` are already imported by this file. Leave the
`int64`, `float64`, duplicate-key and exponent-token branches unchanged.

- [ ] **Step 4: Run the full Go suite**

Run: `cd go && go test ./...`
Expected: PASS (`ok github.com/anthrodjear/mpesa-sdk/go`), including the
pre-existing `TestSTKCallbackAmountAcceptsExponentFormIntegralTokens` pin.

- [ ] **Step 5: Commit**

```bash
git add go/callbacks.go go/money_hardening_test.go
git commit -m "fix(go): accept whole-KES .00 strings in callback Amount()"
```

---

### Task 2: Python — canonical whole-KES grammar and 10^12 cap

**Files:**
- Modify: `python/mpesa/coercion.py:48-54,205-295` (constant, `_quantize_money`, `coerce_amount`, `_coerce_amount_text`, function docstring examples)
- Test: `python/tests/test_coercion.py:126-162`, `python/tests/test_callbacks.py:293-304`

**Interfaces:**
- Consumes: `_AMOUNT_RE`, `Decimal`, `_quantize_money()` (all in `python/mpesa/coercion.py`).
- Produces: `coerce_amount(value: Any) -> Decimal | None` with the canonical grammar; `verify_amount(expected)` inherits it without signature changes.

- [ ] **Step 1: Replace the acceptance pins with failing canonical-grammar tests**

In `python/tests/test_coercion.py`, replace lines 137-144 with:

```python
@pytest.mark.parametrize("raw,want", [
    (Decimal("1.00"), Decimal("1.00")),
    ("1.0", Decimal("1.00")),
    ("100.00", Decimal("100.00")),
])
def test_coerce_amount_accepts_whole_kes_decimal_forms(raw, want):
    assert coerce_amount(raw) == want


@pytest.mark.parametrize("raw", [
    Decimal("10.50"), Decimal("0.01"), Decimal("123456789012.34"),
    "10.50", 10.1,
])
def test_coerce_amount_refuses_fractional_kes(raw):
    assert coerce_amount(raw) is None
```

Replace lines 155-162 with:

```python
@pytest.mark.parametrize("raw,want", [
    ("1", Decimal("1.00")),
    (Decimal("1"), Decimal("1.00")),
])
def test_coerce_amount_positive_behaviour_unchanged(raw, want):
    assert coerce_amount(raw) == want


@pytest.mark.parametrize("raw", [10 ** 13, 1e13])
def test_coerce_amount_refuses_above_canonical_cap(raw):
    assert coerce_amount(raw) is None
```

In `python/tests/test_callbacks.py`, add `Decimal("10.50")` to the
`@pytest.mark.parametrize("expected", [...])` list at line 293, and replace
lines 301-304 with:

```python
def test_async_verify_amount_true_for_matching_stored_amount():
    assert _amount_async_result(b"100").verify_amount(100) is True
    assert _amount_async_result(b'"100.00"').verify_amount(
        Decimal("100.00")) is True
```

- [ ] **Step 2: Run the targeted tests to verify they fail**

Run: `cd python && python -m pytest -q tests/test_coercion.py tests/test_callbacks.py`
Expected: FAIL — fractional inputs still produce `Decimal('10.50')` instead of
`None`, and `10**13` is still accepted. The `"100.00"` acceptance pins already
pass before the change; they guard against regression.

- [ ] **Step 3: Implement the narrower money gate**

In `python/mpesa/coercion.py`, add after `_MONEY_MAGNITUDE = 2 ** 53`:

```python
#: Money verification cap, matching Go's maxCallbackAmount and TypeScript's
#: MAX_AMOUNT. Generic coercion keeps the wider +/-2**53 cap above.
_MAX_AMOUNT = 10 ** 12
```

In `_quantize_money`, change the guard to:

```python
    if not value.is_finite() or value <= 0 or abs(value) > _MAX_AMOUNT:
```

In `coerce_amount`'s float branch, change the guard to:

```python
        if not math.isfinite(value) or abs(value) > _MAX_AMOUNT:
```

Replace `_coerce_amount_text` with:

```python
def _coerce_amount_text(text: str) -> Decimal | None:
    """Shape-gate *text*, then parse it as bounded whole-KES money."""
    if not _AMOUNT_RE.fullmatch(text):
        return None
    _, sep, fraction = text.partition(".")
    if sep and any(digit != "0" for digit in fraction):
        return None
    try:
        return _quantize_money(Decimal(text))
    except (InvalidOperation, ValueError):
        return None
```

In the `coerce_amount` docstring examples, replace
`coerce_amount("10.50")   # -> Decimal('10.50')  (10.10 round-trips)` with:

```python
        coerce_amount("100.00")  # -> Decimal('100.00')  (.00 is whole KES)
        coerce_amount("10.50")   # -> None  (fractional KES is not money)
```

- [ ] **Step 4: Run the full Python suite**

Run: `cd python && python -m pytest -q`
Expected: PASS, all tests green (no failures; warnings unrelated to money).

- [ ] **Step 5: Commit**

```bash
git add python/mpesa/coercion.py python/tests/test_coercion.py python/tests/test_callbacks.py
git commit -m "fix(python): refuse fractional inbound amounts, cap at 10^12"
```

---

### Task 3: TypeScript — canonical whole-KES grammar and 10^12 cap

**Files:**
- Modify: `typescript/src/coercion.ts:131-196` (`MAX_AMOUNT` comment, `AMOUNT_RE`, `coerceAmount` and its examples)
- Test: `typescript/test/money-hardening.test.ts:246-260`

**Interfaces:**
- Consumes: `MAX_AMOUNT` (exported from `typescript/src/coercion.ts`).
- Produces: `coerceAmount(value: unknown): number | null` with the canonical grammar; `amountMatches()` unchanged.

- [ ] **Step 1: Update the failing test expectations**

In `typescript/test/money-hardening.test.ts`, keep the existing import at
line 22 (`import { coerceAmount } from "../src/coercion.js";`) and replace
line 259 (`expect(coerceAmount("10.50")).toBe(10.5);`) with:

```ts
    expect(coerceAmount("10.50")).toBeNull();
    expect(coerceAmount("0.01")).toBeNull();
    expect(coerceAmount("100.00")).toBe(100);
    expect(coerceAmount(100.00)).toBe(100);
```

- [ ] **Step 2: Run the targeted test to verify it fails**

Run: `cd typescript && npx vitest run test/money-hardening.test.ts`
Expected: FAIL — `coerceAmount("10.50")` still returns `10.5` and
`coerceAmount("0.01")` still returns `0.01`. The two `.00` pins already pass
before the change; they guard against regression. (The numeric `2**53` →
`10**12` bound change is defence in depth: the 12-digit `AMOUNT_RE` already
rejects larger values, so no new test can distinguish the two bounds here.)

- [ ] **Step 3: Implement the narrowed gate**

In `typescript/src/coercion.ts`, replace `AMOUNT_RE` with:

```ts
const AMOUNT_RE = /^[0-9]{1,12}(\.0{1,2})?$/;
```

Replace `coerceAmount` with:

```ts
export function coerceAmount(value: unknown): number | null {
  if (typeof value === "boolean") return null;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || Math.abs(value) > MAX_AMOUNT) return null;
    if (!AMOUNT_RE.test(String(value))) return null;
    return Number.isInteger(value) && value > 0 ? value : null;
  }
  if (typeof value === "string") {
    const text = value.trim();
    if (!AMOUNT_RE.test(text)) return null;
    const parsed = Number.parseFloat(text);
    return Number.isFinite(parsed) && Number.isInteger(parsed) && parsed > 0
      ? parsed
      : null;
  }
  return null;
}
```

Update the docstring examples to match:

```ts
 * coerceAmount("100.00"); // 100   (.00 is whole KES)
 * coerceAmount("10.50");  // null  (fractional KES is not money)
```

- [ ] **Step 4: Run the TypeScript gates**

Run: `cd typescript && npm test && npm run typecheck && npm run typecheck:examples`
Expected: all green; `coerceAmount("100.00")` is 100 and the `10.50` pin is null.

- [ ] **Step 5: Commit**

```bash
git add typescript/src/coercion.ts typescript/test/money-hardening.test.ts
git commit -m "fix(ts): refuse fractional inbound amounts, cap at 10^12"
```

---

### Task 3b: Refuse surrounding whitespace in money strings (all engines)

**Files:**
- Modify: `python/mpesa/coercion.py` (string branch of `coerce_amount`)
- Modify: `typescript/src/coercion.ts` (string branch of `coerceAmount`)
- Test: `python/tests/test_coercion.py`, `typescript/test/money-hardening.test.ts`

**Interfaces:**
- Consumes: `_coerce_amount_text()` (Python), `AMOUNT_RE` (TypeScript).
- Produces: whitespace-padded money strings rejected in all three engines; Go already rejects them via its anchored regex and needs no code change.

**Context:** The approved spec's canonical grammar explicitly rejects surrounding whitespace. Go's `Amount()` does; Python used `value.strip()` and TypeScript used `value.trim()` before their money shape gates, so `" 100 "` was accepted there. This is a pre-existing tri-engine divergence surfaced by Task 3's quality review. Generic coercion helpers keep their trimming behaviour; only money paths change.

- [ ] **Step 1: Write the failing tests**

In `python/tests/test_coercion.py`, add:

```python
@pytest.mark.parametrize("raw", [" 100", "100 ", " 100.00"])
def test_coerce_amount_refuses_surrounding_whitespace(raw):
    assert coerce_amount(raw) is None
```

In `typescript/test/money-hardening.test.ts`, add to the `coerceAmount` describe block:

```ts
    expect(coerceAmount(" 100 ")).toBeNull();
```

- [ ] **Step 2: Verify RED**

Run: `cd python && python -m pytest -q tests/test_coercion.py` and
`cd typescript && npx vitest run test/money-hardening.test.ts`.
Expected: the new whitespace cases fail in Python and TypeScript; Go is already green.

- [ ] **Step 3: Remove trimming from the money string paths**

Python, in `coerce_amount`:

```python
    if isinstance(value, str):
        return _coerce_amount_text(value)
```

TypeScript, in `coerceAmount`:

```ts
  if (typeof value === "string") {
    if (!AMOUNT_RE.test(value)) return null;
    const parsed = Number.parseFloat(value);
    return Number.isFinite(parsed) && Number.isInteger(parsed) && parsed > 0
      ? parsed
      : null;
  }
```

Do not change `coerce_str`, `coerceWireString`, `coerceInt` or any other helper.

- [ ] **Step 4: Run all gates**

Run `go test ./...` in `go/`, `python -m pytest -q` in `python/`,
`npm test && npm run typecheck && npm run typecheck:examples` in `typescript/`.
Expected: all green; Go's existing `{"whitespace string", `" 100"`}` pin remains green.

- [ ] **Step 5: Commit**

```bash
git add python/mpesa/coercion.py python/tests/test_coercion.py typescript/src/coercion.ts typescript/test/money-hardening.test.ts
git commit -m "fix: refuse whitespace in inbound money strings (go/py/ts parity)"
```

---

### Task 4: Shared fixture, divergence record and documentation

**Files:**
- Create: `contract/fixtures/stk-callback-amount-decimal-string.json`
- Modify: `contract/README.md:163-170`, `contract/known-divergences.md` (new section), `python/mpesa/coercion.py:22-30` (module docstring), `docs/apis/stk-push.md:94-101`, `README.md:297`
- Modify (review follow-ups from Task 2): `python/mpesa/coercion.py:57,184`, `python/mpesa/callbacks.py:176-181`, `python/mpesa/results.py:268-274`, `python/tests/test_coercion.py`, `python/tests/test_callbacks.py:37-39`, `python/tests/test_hardening_fixes.py:211`, `python/tests/test_hardening_regressions.py:382,396`

**Interfaces:**
- Consumes: the canonical grammar implemented in Tasks 1–3; the corpus comparison rule in `contract/README.md:130-149`.
- Produces: a green shared fixture for `"100.00"` and documentation that no longer claims Daraja always sends 2dp money.

- [ ] **Step 1: Add the fixture (its first harness run should pass after Tasks 1–3)**

Create `contract/fixtures/stk-callback-amount-decimal-string.json` with exactly:

```json
{
  "id": "stk-callback-amount-decimal-string",
  "kind": "stk_callback",
  "body": {
    "Body": {
      "stkCallback": {
        "MerchantRequestID": "1e1f6c30-6666-4a1b-9c6d-0123456789ab",
        "CheckoutRequestID": "ws_CO_22072024-666666-112233-445566",
        "ResultCode": 0,
        "ResultDesc": "Accept. Service is running successfully.",
        "CallbackMetadata": {
          "Item": [
            { "Name": "Amount", "Value": "100.00" },
            { "Name": "MpesaReceiptNumber", "Value": "QJG7X2K0QI" },
            { "Name": "TransactionDate", "Value": 20240720123456 }
          ]
        }
      }
    }
  },
  "expect": {
    "class": "success",
    "resultCode": "0",
    "metadata": {
      "Amount": 100,
      "MpesaReceiptNumber": "QJG7X2K0QI",
      "TransactionDate": 20240720123456
    }
  }
}
```

The harness compares `"100.00"` to `100` numerically
(`contract/README.md:130-149`), so this is green in all three engines.

- [ ] **Step 2: Run the three corpus harnesses**

Run (from repo root):

```bash
cd go && go test ./ -run TestContractFixtures -v && cd ..
cd python && python -m pytest -q tests/test_contract.py && cd ..
cd typescript && npx vitest run test/contract.test.ts && cd ..
```

Expected: PASS in all three, including the new fixture.

- [ ] **Step 3: Record the closed divergence**

Insert this section into `contract/known-divergences.md`, after the intro
paragraph and before the first existing `##` heading:

```markdown
## Inbound amount shape — CLOSED

**The divergence, for the record.** Go's `STKCallbackResult.Amount()` used to
accept only digit-only strings (`"100"`), while Python's `coerce_amount()` and
TypeScript's `coerceAmount()` accepted 1–2 decimal digits (`"10.50"`, `0.01`)
and applied a 2**53 numeric cap instead of the shared 10**12 cap. A callback
carrying `"100.00"` therefore failed settlement in Go but passed in the other
two engines.

**Status: CLOSED.** All three engines now accept strictly positive whole KES of
at most 10**12 as an integer, a `.0`/`.00` number, or a digit string with an
optional all-zero fraction, and reject every non-zero fraction. Bare exponent
tokens (`1e3`) remain accepted; exponent strings remain refused. Pinned by
`go/money_hardening_test.go`, `python/tests/test_coercion.py`,
`typescript/test/money-hardening.test.ts` and the shared fixture
`stk-callback-amount-decimal-string.json`.

**Why it is still here.** The body now has one outcome in all three engines,
so it could be an ordinary corpus case; the fixture pins the wire shape while
this entry keeps the history and the engine-specific fraction/cap pins.
```

Add this row to the corpus table in `contract/README.md` (after the
`stk-callback-amount-as-string` row):

```markdown
| `stk-callback-amount-decimal-string` | `stk_callback` | `"100.00"` is the same whole KES as `100` | green everywhere |
```

- [ ] **Step 4: Correct the documentation**

In `python/mpesa/coercion.py`, replace the module-docstring bullet beginning
`* Money is :class:`~decimal.Decimal` in canonical 2dp form` through
`strictly positive; zero and negatives are absent, not amounts.` with:

```python
* Money is :class:`~decimal.Decimal` in canonical 2dp form (see
  :func:`coerce_amount`): Daraja wire shapes vary (``100``, ``1.0``,
  ``"5.00"``), so the SDK canonicalizes inbound amounts to whole KES and
  keeps a float from re-introducing binary cent loss on the way INTO
  settlement. Generic numeric paths apply the SAME +/-2**53 magnitude cap;
  money paths use the narrower 10**12 cap shared with Go and TypeScript.
  Sub-cent and non-zero-fraction input is REFUSED, never rounded: rounding
  (implicitly with the context's ROUND_HALF_EVEN) is silent cent loss, so
  even a ``Decimal`` must pass the ASCII/whole-KES shape gate. Money is
  strictly positive; zero and negatives are absent, not amounts.
```

In `docs/apis/stk-push.md`, replace the `- \`Amount\` is **advisory**.` bullet
(first two sentences, keeping the rest of the paragraph) with:

```markdown
- `Amount` is **advisory** and whole KES only. Accepted forms: `100`, `100.0`,
  `100.00`, `"100"`, `"100.00"`; non-zero fractions, signs, exponent strings,
  zero and values above 10^12 are rejected. Nothing is rounded. Amounts are
  strictly positive; compare the callback amount with the value your order stored:
```

In `README.md`, replace

`All amount accessors reject non-positive and sub-cent values; all verification helpers additionally refuse duplicated metadata keys.`

with

`All amount accessors reject non-positive, fractional, sub-cent and above-10^12 values; all verification helpers additionally refuse duplicated metadata keys.`

Apply these review follow-ups from Task 2 (documentation/test-comment only, no behaviour change):

- `python/mpesa/coercion.py:184` — in `coerce_int`'s docstring replace "Money paths pre-gate at +/-2**53" with "Money paths pre-gate at 10**12".
- `python/mpesa/coercion.py:57` — `_MONEY_QUANTUM` comment: replace "Daraja money is always 2dp on the wire" with "Canonical output form is 2dp; inbound wire shapes vary (`100`, `1.0`, `\"5.00\"`)."
- `python/mpesa/callbacks.py:176-181` and `python/mpesa/results.py:268-274` — in `amount()` docstrings replace "over 2**53" with "above 10**12", "sub-cent precision" with "non-zero fractions (including sub-cent)", and replace the `10.10` decimal example with a whole-KES example (`100.00`).
- `python/tests/test_callbacks.py:37-39` — use `100.00` / whole-KES wording instead of `10.10`.
- `python/tests/test_hardening_fixes.py:211` — replace "The magnitude cap is symmetric" with "Every path refuses the same hostile magnitudes and signs."
- `python/tests/test_hardening_regressions.py:382,396` — relabel the `2 ** 53 + 1` / `-(2 ** 53) - 1` comments as "above canonical cap" / "negative above canonical cap".
- `python/tests/test_coercion.py` — add the direct parity pin `assert coerce_amount(1e3) == Decimal("1000.00")` next to the existing money tests.

- [ ] **Step 5: Run all four test gates again**

Run: `go test ./...` in `go/`, `python -m pytest -q` in `python/`,
`npm test && npm run typecheck && npm run typecheck:examples` in `typescript/`.
Expected: all green.

- [ ] **Step 6: Commit**

```bash
git add contract/fixtures/stk-callback-amount-decimal-string.json contract/README.md contract/known-divergences.md python/mpesa/coercion.py docs/apis/stk-push.md README.md
git commit -m "docs: record canonical inbound money grammar and close divergence"
```

---

### Task 5: Coordinated 0.8.0 minor release

**Files:**
- Modify: `go/version.go:5`, `go/README.md:4`, `python/setup.py:38`, `python/mpesa/__init__.py:79`, `typescript/package.json:3`, `typescript/package-lock.json:3,9`, `typescript/src/index.ts:196`, `typescript/test/index.test.ts:187-188`, `SECURITY.md:5,9-11`, `README.md:520,528`, `CHANGES.md:1`
- Modify (review follow-ups): `python/mpesa/coercion.py:253-257` (docstring), `docs/superpowers/specs/2026-11-28-money-grammar-parity-design.md:4`, `docs/superpowers/plans/2026-11-28-money-grammar-parity.md` (header)

**Interfaces:**
- Consumes: the completed, green code from Tasks 1–4.
- Produces: five agreeing version literals (`0.8.0`) plus the lockfile and all release docs; CI parity check passes.

- [ ] **Step 1: Replace the five version literals and lockfile entries**

Apply these exact replacements:

- `go/version.go`: `const Version = "0.7.1"` → `const Version = "0.8.0"`
- `go/README.md`: badge `version-0.7.1` → `version-0.8.0`
- `python/setup.py`: `version="0.7.1",` → `version="0.8.0",`
- `python/mpesa/__init__.py`: `__version__ = "0.7.1"` → `__version__ = "0.8.0"`
- `typescript/package.json`: `"version": "0.7.1",` → `"version": "0.8.0",`
- `typescript/package-lock.json`: both the top-level `"version": "0.7.1",`
  and the root package `"version": "0.7.1",` → `"version": "0.8.0",`
  (lines 3 and 9; other occurrences are dependency ranges and must not change)
- `typescript/src/index.ts`: `export const VERSION = "0.7.1";` → `export const VERSION = "0.8.0";`
- `typescript/test/index.test.ts`: `expect(VERSION).toBe("0.7.1");` → `expect(VERSION).toBe("0.8.0");`

- [ ] **Step 2: Verify the CI parity rule locally**

Run the same extraction the workflow uses (`.github/workflows/ci.yml:107-122`):

```bash
grep -oP 'Version = "\K[^"]+' go/version.go
grep -oP 'version="\K[^"]+' python/setup.py
grep -oP '__version__ = "\K[^"]+' python/mpesa/__init__.py
grep -oP '"version": "\K[^"]+' typescript/package.json
grep -oP 'VERSION = "\K[^"]+' typescript/src/index.ts
grep -oP '^  "version": "\K[^"]+' typescript/package-lock.json
```

Expected: every command prints `0.8.0`.

- [ ] **Step 3: Update release documentation**

In `CHANGES.md`, replace the first line `# Changes — unreleased` with:

```markdown
# Changes — 0.8.0 (2026-11-28)
```

and insert this bullet at the top of that section's bullet list:

```markdown
- **Canonical whole-KES inbound amount grammar (all three engines, minor version).** Go now accepts `"100.00"` / `"1.0"` (all-zero fractions) in callback `Amount()`; Python and TypeScript now REJECT fractional amounts such as `"10.50"`, `0.01` and `Decimal("10.50")` and cap inbound money at 10^12 (was 2^53). No rounding, no outbound wire change, no public signature change. Calls that previously verified a fractional amount now fail closed; settle via STK Query and reconcile against the statement.
```

In `SECURITY.md`, replace the current-release references on lines 5 and 9–11
(`0.7.1` → `0.8.0`). In `README.md`, replace the two current-release mentions
on lines 520 and 528 (`published 0.7.1` → `published 0.8.0`,
`0.7.1 is current` → `0.8.0 is current`). Do **not** edit the historical
sections of `CHANGES.md`, `CODE_REVIEW_REPORT.md` or `docs/security-audit.md`.

Apply the final review follow-ups:
- In `python/mpesa/coercion.py`, replace the `Decimal is the type, not a float`
  paragraph of the `coerce_amount` docstring (around lines 253-257) with:

```python
    Decimal is the type, not a float: it preserves the exact canonical
    ``100.00`` form handed straight to
    ``settle(order, amount=result.amount())`` and compares/arithmetic with
    ``int``/``float`` normally.
```

- In `docs/superpowers/specs/2026-11-28-money-grammar-parity-design.md`, replace
  `**Status:** Approved for implementation (design approved by user 2026-11-28)`
  with `**Status:** Approved for implementation — approved by Anthrodjear (Security Reviewer) on 2026-11-28`.
- Add this line to this plan's header, immediately after the `**Spec:**` line:
  `**Approved by:** Anthrodjear (Security Reviewer) on 2026-11-28`
- Append this sentence to the new `CHANGES.md` 0.8.0 bullet:
  `Requested and approved by Anthrodjear (Security Reviewer).`
  Generic uses of "user" (for example "user input", "cancelled by user",
  `user:pass@`) must NOT be renamed.

- [ ] **Step 4: Run every gate one final time**

Run: `go test ./...` in `go/`, `python -m pytest -q` in `python/`,
`npm test && npm run typecheck && npm run typecheck:examples` in `typescript/`,
and the three corpus harness commands from Task 4 Step 2.
Expected: all green.

- [ ] **Step 5: Commit**

```bash
git add go/version.go go/README.md python/setup.py python/mpesa/__init__.py python/mpesa/coercion.py typescript/package.json typescript/package-lock.json typescript/src/index.ts typescript/test/index.test.ts SECURITY.md README.md CHANGES.md docs/superpowers/specs/2026-11-28-money-grammar-parity-design.md docs/superpowers/plans/2026-11-28-money-grammar-parity.md
git commit -m "chore: release 0.8.0 with canonical inbound money grammar"
```

---

## Self-review notes

- Spec coverage: grammar → Tasks 1–3; shared fixture → Task 4; docstring/API doc corrections → Task 4; known-divergences entry → Task 4; fail-closed semantics and unchanged signatures → Global Constraints and each task; minor version + `CHANGES.md` → Task 5; TDD ordering and gates → every task and Global Constraints.
- Placeholder scan: no "TBD", "TODO", "implement later", "appropriate validation" or "similar to Task N"; every code step carries literal code or exact replacement text.
- Type consistency: Go `Amount() (int64, bool)` / `AmountMatches(int64)`, Python `coerce_amount → Decimal | None` / `verify_amount(int | Decimal)`, TypeScript `coerceAmount → number | null` / `amountMatches(number)` are used identically in every task and match the existing source.
