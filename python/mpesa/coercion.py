"""Lenient coercion of Safaricom's inconsistent JSON value types.

Daraja sends the same logical field with different JSON types depending
on endpoint and capture: ``ResponseCode`` arrives as the STRING "0" in
synchronous STK responses but as INTEGER 0 inside callbacks;
``expires_in`` is the STRING "3599" in official OAuth captures and a
bare number elsewhere; callback metadata ``TransactionDate`` is
numeric-typed (see docs/apis/stk-push.md, docs/apis/oauth.md). Parsing
such payloads with rigid types breaks on real traffic, so these helpers
accept every observed shape and canonicalize.

Divergences from go/coercion.go (intentional, documented):
* ``null`` -> ``None`` instead of Go zero values; ``coerce_int``'s
  ``None`` means "absent/unknown" -- Go's TTL-unknown signal.
* Inputs are decoded Python values, so ``coerce_str`` trims surrounding
  whitespace itself; unknown shapes are re-serialized via :func:`json.dumps`
  (Go's raw-token fallback).
* Floats beyond +/-2**53 are rejected by ``coerce_int`` (and by
  ``coerce_str``'s integral branch): their integer conversion silently
  corrupts precision (e.g. ``1e30`` carries ~19 spurious digits);
  ``float('inf')`` stringifies as ``'inf'`` here.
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
* Returned strings are hard-capped at 4096 chars -- silent truncation
  bounds memory/log amplification from hostile gateway bodies.
"""

from __future__ import annotations

import decimal
import json
import math
import re
import unicodedata
from decimal import Decimal
from typing import Any

# _redaction is dependency-free (re/unicodedata only), so importing its
# control-category set here cannot cycle: exceptions -> _redaction and
# coercion -> exceptions already run in that order at package import.
from ._redaction import _CONTROL_CATS
from .exceptions import InvalidTokenError

__all__ = ["coerce_str", "coerce_int", "safe_json_int", "coerce_amount",
           "coerce_token", "first_wins", "coerce_opaque_str"]

_MAX_STR_LEN = 4096
#: Explicit container-nesting cap for coerce_str's JSON branch. The C
#: recursion limits behind json.dumps changed across CPython versions
#: (3.12+ tolerates far deeper nesting than 3.11), so relying on
#: RecursionError made the refuse-deep-nesting behaviour version-dependent.
#: Wire scalars are shallow; anything nested past this is hostile shape.
_MAX_CONTAINER_DEPTH = 100
#: Magnitude bound shared by GENERIC numeric paths (coerce_str/coerce_int):
#: beyond +/-2**53 the difference between adjacent representable values
#: exceeds one cent, so a converted value could no longer round-trip.
#: Money paths use the narrower _MAX_AMOUNT below.
_MONEY_MAGNITUDE = 2 ** 53
#: Money verification cap, matching Go's maxCallbackAmount and TypeScript's
#: MAX_AMOUNT. Generic coercion keeps the wider +/-2**53 cap above.
_MAX_AMOUNT = 10 ** 12
#: Canonical output form is 2dp; inbound wire shapes vary (100, 1.0, "5.00").
_MONEY_QUANTUM = Decimal("0.01")

# ASCII digits only, max 19 (int64 range): kills Unicode-Nd digits,
# PEP 515 underscores, and overlong CPU-DoS digit runs on py<3.11.
_INT_RE = re.compile(r"[+-]?[0-9]{1,19}", re.ASCII)

# Shared amount shape: up to 12 int digits + optional 2dp fraction.
# THREE changes from the old 6dp shape, all deliberate:
#   * at most 2dp, because Daraja money is whole shillings -- a non-zero
#     fraction (0.29, 1.123456) is hostile noise that would be silently
#     rounded away = silent cent loss;
#   * strings keep the tighter 12-int-digit wire shape while every money
#     path is bounded by _MAX_AMOUNT (10**12), so one bound governs the
#     magnitude and the regex only narrows the documented wire shape;
#   * ASCII gate still rejects "1_000", "0x10", Unicode digits.
# The sign is gone: money is strictly positive, so "-500000" and "-0.00"
# are absent rather than amounts (zero is refused centrally in
# _quantize_money, which every path reaches). Single source for
# callbacks.amount() and results.amount() — previously duplicated verbatim
# (38 lines) and already at risk of drift.
_AMOUNT_RE = re.compile(r"[0-9]{1,12}(\.[0-9]{1,2})?", re.ASCII)


def safe_json_int(digits: str) -> int | None:
    """``json.loads(parse_int=...)`` hook shared by callback/result models.

    Integers up to 19 digits decode normally; anything longer becomes
    explicit absence (None) so one hostile magnitude can neither trip
    CPython's 4300-digit conversion guard nor survive as an unbounded
    precision-corrupted value.

    Example::

        json.loads(body, parse_int=safe_json_int)
    """
    return int(digits) if len(digits) <= 19 else None


def _container_depth_exceeds(value: Any, limit: int) -> bool:
    """True when a container nests deeper than ``limit`` levels.

    Cycle-safe by construction: a cycle consumes one budget level per lap
    and reports True instead of recursing forever. Recursion here is
    bounded by the budget itself (at most ``limit + 1`` frames).
    """
    if not isinstance(value, (list, tuple, dict, set, frozenset)):
        return False
    if limit <= 0:
        return True
    children = (
        (*value.keys(), *value.values())
        if isinstance(value, dict)
        else value
    )
    return any(
        _container_depth_exceeds(child, limit - 1) for child in children
    )


def coerce_str(raw: Any) -> str | None:
    """Canonical string form of any decoded JSON value, or ``None``.

    | Input             | Output        | Notes                       |
    |-------------------|---------------|-----------------------------|
    | ``"  x  "``       | ``"x"``       | whitespace trimmed          |
    | ``True/False``    | "true"/"false"|                             |
    | ``3599``/``3599.0``| ``"3599"``   | integral float de-junked    |
    | ``1.5``           | ``"1.5"``     |                             |
    | dict/list/other   | compact JSON  | JSON-serializable others    |
    | nested past 100   | ``None``      | explicit depth cap (all Py versions) |
    | unserializable    | ``None``      | e.g. Decimal/bytes/cycles   |
    | ``None``          | ``None``      |                             |

    Output longer than 4096 chars is silently truncated (rationale in
    module docstring). Example::

        code = coerce_str(payload.get("ResponseCode"))  # "0" or 0 both fine
    """
    if raw is None:
        return None
    if isinstance(raw, bool):
        out = "true" if raw else "false"
    elif isinstance(raw, str):
        out = raw.strip()
    elif isinstance(raw, int):
        try:
            out = str(raw)
        except ValueError:
            return None  # py3.11+ int_max_str_digits guard (>4300 digits)
    elif isinstance(raw, float):
        # Aligned with coerce_int's +/-2**53 gate: str(int(1e30)) prints
        # ~19 spurious binary digits ("1000000000000000019884624838656"),
        # so an integral float beyond the cap falls back to repr() -- the
        # honest "this magnitude is not an exact integer" rendering.
        if raw.is_integer() and abs(raw) <= _MONEY_MAGNITUDE:
            out = str(int(raw))
        else:
            out = repr(raw)
    else:
        if _container_depth_exceeds(raw, _MAX_CONTAINER_DEPTH):
            return None
        try:
            out = json.dumps(raw, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError):
            return None
    return out[:_MAX_STR_LEN]


def coerce_opaque_str(raw: Any) -> str | None:
    """Non-truncating coercion for opaque payload fields such as ``QRCode``.

    ``coerce_str``'s 4096-char cap is right for diagnostic/log-facing text but
    wrong for a data-URI/base64 QR payload: truncating it silently produces a
    broken QR. The whole response body is already bounded by the shared
    1 MiB ingestion cap, so retaining the field verbatim stays bounded.
    """
    if raw is None or isinstance(raw, (dict, list)):
        return None
    if isinstance(raw, bool):
        return "true" if raw else "false"
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, int):
        return str(raw)
    if isinstance(raw, float):
        return repr(raw)
    return str(raw)


def coerce_int(raw: Any) -> int | None:
    """Strict integer extracted from lenient wire shapes, else ``None``.

    | Input               | Output | Notes                            |
    |---------------------|--------|----------------------------------|
    | ``"3599"``/``'+3599'``/``"-7"`` | value | ASCII digits, sign ok |
    | ``'"3599"'``        | 3599   | one quote-pair stripped          |
    | ``" 3599 "``        | 3599   | whitespace trimmed               |
    | ``3599``            | 3599   | bare int                         |
    | ``3599.0``          | 3599   | integral float within +/-2**53   |
    | ``1e30``, >2**53    | None   | precision-corrupting floats      |
    | ``"1_000"``, Nd digits, >19 digits | None | ASCII gate        |
    | ``1.5``, ``"12x"``  | None   | non-integral / alphabetic        |
    | `'""3599""'`        | None   | doubled quoting is malformed     |
    | ``""``/``None``     | None   | absent/unknown (Go uses 0)       |

    The bare-``int`` path is unbounded BY DESIGN (a Python int has no
    width): huge ints pass through here and fail closed downstream --
    request amounts hit ``_MAGNITUDE_GUARD``/tier ceilings, oversized
    ``str(int)`` conversions trip CPython's 4300-digit guard, and
    ``safe_json_int`` caps decoded digit runs at 19. Money paths pre-gate
    at 10**12 (see :func:`coerce_amount`) so precision-corrupting
    magnitudes never reach settlement.

    Example::

        ttl = coerce_int(body.get("expires_in"))
        if ttl is None or ttl <= 0:
            refresh_token_now()
    """
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, float):
        if raw.is_integer() and -(2 ** 53) <= raw <= 2 ** 53:
            return int(raw)
        return None
    if isinstance(raw, str):
        text = raw.strip()
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            text = text[1:-1].strip()
        return int(text) if _INT_RE.fullmatch(text) else None
    return None


#: Deterministic Decimal context for ALL money parsing/quantization. The
#: host process may have changed the ambient ``decimal`` context (a tiny
#: ``prec=1``, a low ``Emax``, a different rounding mode, or a disabled
#: trap that lets NaN/Infinity through). Every operation below runs inside
#: ``decimal.localcontext(_MONEY_CONTEXT)`` so the result depends ONLY on
#: the input, never on whatever the application did to its thread context.
#: Precision 28 matches the stdlib default (ample for the 10**12 cap and
#: 2dp quantum); ``Emax`` is roomy; all traps stay at their defaults so
#: ``decimal.Overflow``/``InvalidOperation`` raise inside the local block
#: and are caught and converted to ``None`` (the public surface never
#: leaks a raw decimal exception or a NaN/Infinity).
_MONEY_CONTEXT = decimal.Context(
    prec=28,
    rounding=decimal.ROUND_HALF_EVEN,
    Emin=-999999,
    Emax=999999,
    capitals=1,
    clamp=0,
    flags=[],
    traps=[
        decimal.InvalidOperation,
        decimal.DivisionByZero,
        decimal.Overflow,
        decimal.Underflow,
    ],
)


def _quantize_money(value: Decimal) -> Decimal | None:
    """Bound-, finite- and positivity-check *value*; canonicalize to 2dp.

    One helper so these gates are IDENTICAL on every path: the old float
    branch checked finiteness only, so ``1e300`` sailed through while the
    int branch rejected it at 2**53. Money is strictly positive: zero and
    negatives return ``None`` here, for ints and Decimals as well as for
    the text-gated paths.

    Sub-cent inputs are refused by the SHAPE gate in
    :func:`_coerce_amount_text` before this helper is reached -- quantize
    would otherwise round them with the context's ROUND_HALF_EVEN default,
    which is silent cent loss (``Decimal("1.005")`` -> ``1.00``). Only
    already shape-gated Decimals should reach this helper: quantize itself
    rounds.

    MUST be called inside :func:`_money_context` (the public entry points
    wrap the whole parse/quantize sequence in one ``localcontext``) so
    ambient precision/traps/Emax cannot alter the outcome; any decimal
    ``ArithmeticError`` (``Overflow``, ``InvalidOperation``, ...) degrades
    to ``None`` and a non-finite result is rejected before returning.
    """
    try:
        if not value.is_finite() or value <= 0 or abs(value) > _MAX_AMOUNT:
            return None
        quantized = value.quantize(_MONEY_QUANTUM)
    except (ArithmeticError, ValueError, OverflowError):
        return None
    if not quantized.is_finite():
        return None
    return quantized


class _money_context:
    """Pinned deterministic Decimal context for :func:`coerce_amount`.

    A tiny context manager (avoids importing contextlib) so the host's
    ambient thread-local context -- precision, Emax, traps, rounding --
    cannot change parsing, comparison or quantization results.
    """

    __slots__ = ("_cm",)

    def __enter__(self) -> decimal.Context:
        self._cm = decimal.localcontext(_MONEY_CONTEXT)
        return self._cm.__enter__()

    def __exit__(self, *exc_info: Any) -> None:
        self._cm.__exit__(*exc_info)


def coerce_amount(value: Any) -> Decimal | None:
    """Canonical Daraja amount as a 2dp :class:`~decimal.Decimal`, or None.

    Shared by :meth:`callbacks.StkCallbackResult.amount` and
    :meth:`results.AsyncResult.amount` (previously duplicated verbatim).
    Guards, in order: bool -> None (bool is int subclass); money paths use a
    10**12 cap (generic coercion keeps +/-2**53); non-finite -> None; zero and
    negatives -> None; text (including ``str(Decimal)``) must fully match
    ``digits{1,12}(.0|.00)?`` (ASCII gate rejects signs, "1_000", "0x10",
    Unicode digits, exponent notation "1e30", and any non-zero fraction, and
    surrounding whitespace (" 100")); other types -> None.

    Float, Decimal and str all converge on :func:`_coerce_amount_text` for
    the shape gate; the int path alone bypasses the textual 12-digit wire
    shape because it already has its own 10**12 bound. Nothing is ever
    rounded: a Decimal is routed through ``str(value)`` so the SAME gate as
    strings applies, rather than quantizing a sub-cent value with the
    context's ROUND_HALF_EVEN default.

    Decimal is the type, not a float: it preserves the exact canonical
    ``100.00`` form handed straight to
    ``settle(order, amount=result.amount())`` and compares/arithmetic with
    ``int``/``float`` normally.

    Example::

        coerce_amount("100.00")  # -> Decimal('100.00')  (.00 is whole KES)
        coerce_amount("10.50")   # -> None  (fractional KES is not money)
        coerce_amount(10.1)      # -> None  (fractional KES is not money)
        coerce_amount(Decimal("1.00"))  # -> Decimal('1.00')
        coerce_amount(Decimal("1.005")) # -> None  (sub-cent, never rounded)
        coerce_amount("-500000") # -> None  (non-positive)
        coerce_amount(0)         # -> None  (non-positive)
        coerce_amount(1e300)     # -> None  (magnitude cap)
        coerce_amount("1.123456")  # -> None  (sub-cent precision refused)
        coerce_amount(True)      # -> None
    """
    if isinstance(value, bool):
        return None
    # EVERY Decimal operation (construction from int/str, comparisons,
    # quantize) runs under the pinned deterministic context so the host's
    # ambient ``decimal`` settings cannot change the result. NOTE: the
    # Decimal is built from the ORIGINAL str/Decimal, never from ``str()``
    # of a caller Decimal inside a small-precision context where str() is
    # unaffected anyway (Decimal.__str__ ignores context).
    with _money_context():
        try:
            if isinstance(value, Decimal):
                return _coerce_amount_text(str(value))
            if isinstance(value, int):
                try:
                    return _quantize_money(Decimal(value))
                except (ArithmeticError, ValueError, OverflowError):
                    return None
            if isinstance(value, float):
                # Integral floats go through the numeric path: a 13-digit repr
                # at the cap (1e12 -> "1000000000000.0") must not be rejected
                # by the 12-digit wire-shape gate. A non-zero fraction
                # ("10.1" -> "10.1") and noisy binary tails
                # ("0.30000000000000004") still fail that shape gate instead
                # of being silently rounded.
                if not math.isfinite(value) or abs(value) > _MAX_AMOUNT:
                    return None
                if value.is_integer():
                    return _quantize_money(Decimal(int(value)))
                return _coerce_amount_text(repr(value))
            if isinstance(value, str):
                return _coerce_amount_text(value)
            return None
        except (ArithmeticError, ValueError, OverflowError):
            return None


def _coerce_amount_text(text: str) -> Decimal | None:
    """Shape-gate *text*, then parse it as bounded whole-KES money.

    Caller must hold the pinned money context (see :class:`_money_context`);
    the parse and quantize are wrapped so a decimal ``ArithmeticError``
    (including ``decimal.Overflow`` from a hostile/huge context edge)
    degrades to ``None`` rather than escaping.
    """
    if not _AMOUNT_RE.fullmatch(text):
        return None
    _, sep, fraction = text.partition(".")
    if sep and any(digit != "0" for digit in fraction):
        return None
    try:
        return _quantize_money(Decimal(text))
    except (ArithmeticError, ValueError, OverflowError):
        return None


def coerce_token(raw: Any) -> str | None:
    """OAuth bearer from the wire: a JSON string, else explicit absence.

    | Input             | Output  | Notes                            |
    |-------------------|---------|----------------------------------|
    | ``"tok"``/``" t "``| ``"tok"``/``"t"`` | whitespace trimmed    |
    | ``None``          | ``None`` | JSON null = explicit absence     |
    | ``""``/``"   "``  | ``""``   | empty -> auth raises "missing"   |
    | bool/int/float/dict/list | raises | never stringified into a cache |
    | control runes anywhere (Cc/Cf/Zl/Zp) | raises | header-injection gate |

    Why a dedicated helper instead of ``coerce_str``: the generic coercion
    turns unknown shapes into compact JSON, so ``{"access_token": null}``
    became the literal string ``"None"`` -- truthy, so it passed the
    ``if not token_response.access_token`` gate and poisoned the process
    cache (FIX 1). A bearer is a CREDENTIAL, so it is the one field where
    "lenient re-serialization" is the wrong default: a non-string value
    raises instead of being cached, and only ``None`` is reported as
    absence. A string carrying control/format/line-separator runes
    (``Cc``/``Cf``/``Zl``/``Zp`` anywhere after the edge trim) likewise
    raises -- it would otherwise be interpolated into an ``Authorization``
    header verbatim -- and the error never echoes the token.

    Example::

        token = coerce_token(body.get("access_token"))
        if not token:
            raise ValueError("mpesa: oauth response missing access_token")
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        token = raw.strip()
        if any(unicodedata.category(ch) in _CONTROL_CATS for ch in token):
            # Value-free (length-only is the most that may travel): the
            # token itself is a credential and must never reach a log via
            # this message, however hostile its shape.
            raise InvalidTokenError(
                "mpesa: access_token contains control characters "
                f"({len(token)} characters) -- refusing to cache a "
                "non-cacheable bearer")
        return token
    raise InvalidTokenError(
        "mpesa: access_token must be a JSON string, got "
        f"{type(raw).__name__} -- refusing to cache a non-string bearer")


def first_wins(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Flatten ``(key, value)`` pairs first-wins (Go Parameters parity).

    Used by callback metadata and async-result parameters: on duplicate
    keys the FIRST value wins; later values are shadowed (count them with
    ``duplicate_keys()`` where available). O(n) single pass.

    Example::

        first_wins([("a", 1), ("a", 2)])  # -> {"a": 1}
    """
    out: dict[str, Any] = {}
    for key, value in pairs:
        out.setdefault(key, value)
    return out
