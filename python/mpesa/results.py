"""Async ``Result`` envelopes POSTed to ``ResultURL`` -- the FINAL verdicts
of B2C, Transaction Status, Reversal and Account Balance
(mirrors go/results.go).

Reminder: the earlier ``ConversationResponse`` was merely the queue ACK;
this envelope carries the actual outcome. Like every Safaricom push it
is UNSIGNED -- bind on ``originator_conversation_id`` against your own
records before acting, cap ingestion body size at the framework level,
and classify per ADR-010 (INDETERMINATE may still be retried via query).

Usage::

    result = AsyncResult.from_json(raw_body)
    if result.classify() is ResultClass.SUCCESS:
        receipt = result.transaction_receipt()
        funds = result.amount()
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from decimal import Decimal
from functools import cached_property
from typing import Any

# Back-compat re-export from mpesa._limits (see the NOTE below), pinned by
# tests/test_hardening_regressions.py::
#   test_limits_single_source_and_back_compat_reexports
# The cap is enforced by _check_body_size below, not by reading this alias, so
# the F401 suppression on the next line is scoped to it deliberately.
from ._limits import MAX_BODY_BYTES as _MAX_BODY_BYTES  # noqa: F401
from ._limits import check_body_size as _check_body_size
from ._redaction import safe_repr, scrub_text
from .classification import ResultClass, classify_result_code
from .coercion import coerce_amount, coerce_int, coerce_str, first_wins, safe_json_int
from .config import emit_security_event as _emit_security_event
from .responses import _reject_json_constant

__all__ = ["AsyncResult", "Parameter", "ReferenceItem", "BalanceSegment",
           "parse_balance_segments"]
# NOTE (limits centralisation): _MAX_BODY_BYTES / _check_body_size are
# re-exported from mpesa._limits (the single source of truth) so existing
# ``from mpesa.results import _MAX_BODY_BYTES`` imports keep working.
# Callers should pass label="result body" to preserve this module's
# historic error text ("mpesa: result body exceeds ...").
_BALANCE_NUM_RE = re.compile(r"[+-]?[0-9]{1,18}(\.[0-9]{1,6})?", re.ASCII)

#: Decimal rendering of 2**53 for the TEXTUAL magnitude compare below (Go
#: ``maxSafeBalanceStr`` parity).
_MAX_SAFE_BALANCE_STR = "9007199254740992"
#: Per-scalar diagnostic cap, matching ``coercion._MAX_STR_LEN`` (4096).
#: Applies to advisory ResultParameter/ReferenceData strings; the whole
#: body is already bounded at 1 MiB, but one huge scalar must not survive
#: into a parsed object (Phase 6.4 parity with the sibling engines).
_MAX_SCALAR_CHARS = 4096


def _scalar(value: Any) -> Any:
    """Cap an advisory scalar string at 4096 chars; other types unchanged."""
    if isinstance(value, str) and len(value) > _MAX_SCALAR_CHARS:
        return value[:_MAX_SCALAR_CHARS]
    return value


def _exceeds_safe_balance(text: str) -> bool:
    """Does the ASCII-gated decimal *text* exceed +/-2**53 in magnitude?

    The comparison is TEXTUAL, and it has to be: ``float("9007199254740993")``
    is ALREADY exactly ``9007199254740992`` -- the very rounding this gate
    exists to catch -- so a post-conversion ``abs(value) > 2**53`` test can
    never see the overflow it is meant to detect, and the row would come
    back with a silently wrong amount. Comparing the integer digits by
    LENGTH and then lexicographically (a numeric compare for equal digit
    counts) rejects the hostile text exactly. An integer part equal to
    2**53 with any non-zero fraction exceeds it as well.

    The SIGN is ignored: this is a magnitude gate, so a negative balance
    beyond the limit is skipped exactly like a positive one (Go
    ``exceedsSafeBalance``, go/results.go).

    Call only with text that passed :data:`_BALANCE_NUM_RE`.
    """
    s = text[1:] if text[:1] in ("+", "-") else text
    int_part, _, frac_part = s.partition(".")
    int_part = int_part.lstrip("0") or "0"
    if len(int_part) != len(_MAX_SAFE_BALANCE_STR):
        return len(int_part) > len(_MAX_SAFE_BALANCE_STR)
    if int_part != _MAX_SAFE_BALANCE_STR:
        return int_part > _MAX_SAFE_BALANCE_STR
    return frac_part.strip("0") != ""


@dataclass(frozen=True)
class Parameter:
    """One async-result Key/Value pair; Value kept as decoded JSON.

    The raw value stays available to callers; only its RENDERED forms are
    scrubbed (``repr``/``log_safe``), so a receipt token or MSISDN cannot
    reach a log through an item dump.
    """

    key: str
    value_raw: Any = None

    def __repr__(self) -> str:
        return (f"Parameter(key={safe_repr(self.key)}, "
                f"value_raw={safe_repr(self.value_raw)})")

    def log_safe(self) -> dict[str, Any]:
        return {"key": scrub_text(self.key),
                "value_raw": scrub_text(self.value_raw)}


@dataclass(frozen=True)
class ReferenceItem:
    """One echoed key/value entry of optional ``ReferenceData``."""

    key: str
    value: str = ""

    def __repr__(self) -> str:
        return (f"ReferenceItem(key={safe_repr(self.key)}, "
                f"value={safe_repr(self.value)})")

    def log_safe(self) -> dict[str, Any]:
        return {"key": scrub_text(self.key), "value": scrub_text(self.value)}


@dataclass(frozen=True)
class BalanceSegment:
    """One parsed Account Balance account row. Floats are DISPLAY-ONLY
    conveniences -- ``raw`` preserves the authoritative source verbatim."""

    account_name: str = ""
    currency: str = ""
    available: float = 0.0
    uncleared: float = 0.0
    reserved: float = 0.0
    min_amount: float = 0.0
    raw: str = ""

    def __repr__(self) -> str:
        return (f"BalanceSegment(account_name={safe_repr(self.account_name)}, "
                f"currency={safe_repr(self.currency)}, "
                f"available={self.available!r}, uncleared={self.uncleared!r}, "
                f"reserved={self.reserved!r}, min_amount={self.min_amount!r}, "
                f"raw={safe_repr(self.raw)})")

    def log_safe(self) -> dict[str, Any]:
        return {"account_name": scrub_text(self.account_name),
                "currency": scrub_text(self.currency),
                "available": self.available,
                "uncleared": self.uncleared,
                "reserved": self.reserved,
                "min_amount": self.min_amount,
                "raw": scrub_text(self.raw)}


def parse_balance_segments(
        text: str) -> tuple[tuple[BalanceSegment, ...], int]:
    """Split the balance blob (segments joined by '&', fields by '|').

    Tolerates trailing separators and unknown extra fields; MALFORMED
    ROWS ARE SKIPPED AND COUNTED, never fatal (docs/apis/account-balance.md).

    A numeric field beyond +/-2**53 is skipped as well: the magnitude
    cannot survive a float64 round-trip, so the row is counted instead of
    being returned with a silently wrong amount (Go ``exceedsSafeBalance``
    parity).

    Example::

        segments, skipped = parse_balance_segments(result_text)
    """
    segments: list[BalanceSegment] = []
    skipped = 0
    for seg in text.split("&"):
        fields = seg.split("|")
        if not "".join(fields).strip():
            continue  # blank gap between separators: ignored, not counted
        if len(fields) < 6:
            skipped += 1
            continue
        # ASCII gate: float() would otherwise accept "1_000" and Unicode
        # Nd digits ("١٢٣") that Go's ParseFloat rejects.
        texts = [f.strip() for f in fields[2:6]]
        if not all(_BALANCE_NUM_RE.fullmatch(t) for t in texts):
            skipped += 1
            continue
        # Precision gate BEFORE the float conversion: 9007199254740993
        # rounds to exactly 2**53, so the check must be textual.
        if any(_exceeds_safe_balance(t) for t in texts):
            skipped += 1
            continue
        try:
            nums = [float(t) for t in texts]
        except ValueError:
            skipped += 1
            continue
        if not all(math.isfinite(n) for n in nums):
            skipped += 1
            continue
        segments.append(BalanceSegment(
            account_name=fields[0].strip(), currency=fields[1].strip(),
            available=nums[0], uncleared=nums[1], reserved=nums[2],
            min_amount=nums[3], raw=seg))
    return tuple(segments), skipped


@dataclass(frozen=True)
class AsyncResult:
    """The shared async-result envelope. ``result_code`` normalized to
    str; parameters/reference sections tolerate absence."""

    result_type: int | None = None
    result_code: str = ""
    result_desc: str = ""
    originator_conversation_id: str = ""
    conversation_id: str = ""
    transaction_id: str = ""
    _parameters: tuple[Parameter, ...] = field(default=(), repr=False)
    _reference_items: tuple[ReferenceItem, ...] = field(default=(), repr=False)

    @classmethod
    def from_json(cls, data: dict | bytes | str) -> AsyncResult:
        """Parse ``{"Result": {...}}`` loudly about SHAPE (dotted-path
        errors naming every missing scalar), tolerant about TYPES.
        Bodies over 1 MiB (UTF-8 bytes) are rejected before parsing."""
        if isinstance(data, (bytes, bytearray, str)):
            try:
                _check_body_size(data, "result body")
            except ValueError:
                _emit_security_event(
                    "oversize_rejected", service="result", outcome="rejected")
                raise
        if isinstance(data, (bytes, bytearray)):
            data = data.decode("utf-8", errors="replace")
        if isinstance(data, str):
            try:
                data = json.loads(data, parse_int=safe_json_int,
                                  parse_constant=_reject_json_constant)
            except (ValueError, RecursionError) as exc:
                _emit_security_event(
                    "callback_parse_rejected", service="result",
                    outcome="parse_error")
                raise ValueError(
                    f"mpesa: unparseable result body "
                    f"({type(exc).__name__})") from None
        if not isinstance(data, dict):
            _emit_security_event(
                "callback_parse_rejected", service="result",
                outcome="bad_shape")
            raise ValueError("mpesa: unexpected AsyncResult shape: "
                             "missing or malformed Result")
        inner = data.get("Result")
        if not isinstance(inner, dict):
            _emit_security_event(
                "callback_parse_rejected", service="result",
                outcome="bad_shape")
            raise ValueError("mpesa: unexpected AsyncResult shape: "
                             "missing or malformed Result")
        wire = (("result_type", "ResultType"), ("result_code", "ResultCode"),
                ("result_desc", "ResultDesc"),
                ("originator_conversation_id", "OriginatorConversationID"),
                ("conversation_id", "ConversationID"),
                ("transaction_id", "TransactionID"))
        missing = [key for _, key in wire if key not in inner]
        if missing:
            _emit_security_event(
                "callback_parse_rejected", service="result",
                outcome="missing_keys")
            raise ValueError(f"mpesa: unexpected AsyncResult shape: "
                             f"missing {', '.join(missing)}")
        kwargs: dict[str, Any] = {
            attr: (coerce_int(inner[key]) if attr == "result_type"
                   else coerce_str(inner[key]) or "")
            for attr, key in wire}
        params = inner.get("ResultParameters")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ValueError("mpesa: unexpected AsyncResult shape: "
                             "ResultParameters must be an object")
        plist = params.get("ResultParameter")
        if plist is not None and not isinstance(plist, (list, tuple)):
            # Never iterate a scalar/str/dict: JSON ``ResultParameter: 7``
            # raised TypeError from ``for p in 7`` instead of ValueError.
            raise ValueError("mpesa: unexpected AsyncResult shape: "
                             "ResultParameter must be a list")
        # Keys join the 4096-char scalar cap their values already carried:
        # a dict-fed hostile Key otherwise survives into a parsed object
        # unbounded (JSON-fed keys were only ever bounded by the body cap).
        # Element-level tolerance (pinned behavior, same rule as
        # CallbackMetadata.Item): non-dict entries in an otherwise
        # well-shaped LIST are skipped; a non-list section shape raises.
        items = tuple(Parameter(key=_scalar(str(p.get("Key", ""))),
                                value_raw=_scalar(p.get("Value")))
                      for p in (plist or []) if isinstance(p, dict))
        ref = inner.get("ReferenceData")
        if ref is None:
            ref = {}
        if not isinstance(ref, dict):
            raise ValueError("mpesa: unexpected AsyncResult shape: "
                             "ReferenceData must be an object")
        rlist = ref.get("ReferenceItem")
        if isinstance(rlist, dict):  # single-object shape (b2c.md sample)
            rlist = [rlist]
        elif rlist is not None and not isinstance(rlist, (list, tuple)):
            # Scalar/str ReferenceItem is malformed: raise ValueError
            # instead of TypeError from iterating it.
            raise ValueError("mpesa: unexpected AsyncResult shape: "
                             "ReferenceItem must be a list or object")
        # Same element-level tolerance as ResultParameter above.
        refs = tuple(ReferenceItem(key=_scalar(str(r.get("Key", ""))),
                                   value=coerce_str(r.get("Value")) or "")
                     for r in (rlist or []) if isinstance(r, dict))
        return cls(_parameters=items, _reference_items=refs, **kwargs)

    def __repr__(self) -> str:
        """PII-safe: scalars only (scrubbed) plus item counts."""
        body = ", ".join(
            f"{name}={safe_repr(getattr(self, name))}"
            for name in ("result_type", "result_code", "result_desc",
                         "originator_conversation_id", "conversation_id",
                         "transaction_id"))
        return (f"AsyncResult({body}, parameters={len(self._parameters)}, "
                f"references={len(self._reference_items)})")

    def log_safe(self) -> dict[str, Any]:
        """PII-scrubbed dict for structured logging; no parameter values."""
        out: dict[str, Any] = {
            name: scrub_text(getattr(self, name))
            for name in ("result_type", "result_code", "result_desc",
                         "originator_conversation_id", "conversation_id",
                         "transaction_id")}
        out["parameters"] = len(self._parameters)
        out["references"] = len(self._reference_items)
        return out

    @cached_property
    def _parameter_map(self) -> dict[str, Any]:
        """Flattened Key/Value pairs, built ONCE per envelope.

        The docstrings of the accessors below promise "built once via a
        single O(n) pass": that was untrue -- every accessor called
        :meth:`parameters` afresh, so four accessors meant four O(n) rebuilds
        of the same dict. ``cached_property`` keeps the promise (and keeps
        the model frozen, because the cache is written into ``__dict__``
        directly, bypassing the frozen ``__setattr__``).
        """
        return first_wins([(p.key, p.value_raw) for p in self._parameters])

    def parameters(self) -> dict[str, Any]:
        """Flatten Key/Value pairs FIRST-WINS; absent section yields {}.

        Returns a COPY of the private cache: mutating it cannot affect
        :meth:`amount`, :meth:`verify_amount`, :meth:`transaction_receipt`
        or the other internal accessors, which read the private map.
        """
        return dict(self._parameter_map)

    def reference_items(self) -> tuple[ReferenceItem, ...]:
        """Echoed ReferenceItem entries (single-object shapes merged)."""
        return self._reference_items

    def classify(self) -> ResultClass:
        """ADR-010 bucket for ``result_code`` (never auto-fail unknowns)."""
        return classify_result_code(self.result_code)

    def transaction_receipt(self) -> str | None:
        """TransactionReceipt string, or None when absent.

        O(1) dict get over the once-built :attr:`_parameter_map` -- no
        per-key linear scan, no per-accessor rebuild.
        """
        return coerce_str(self._parameter_map.get("TransactionReceipt"))

    def transaction_status(self) -> str | None:
        """TransactionStatus string (status APIs), or None when absent.

        O(1) dict get over :attr:`_parameter_map` (see
        :meth:`transaction_receipt`).
        """
        return coerce_str(self._parameter_map.get("TransactionStatus"))

    def amount(self) -> Decimal | None:
        """TransactionAmount as a 2dp :class:`~decimal.Decimal` via the
        shared :func:`coerce_amount`; bools, values above 10**12,
        non-finite floats, non-zero fractions (including sub-cent),
        surrounding whitespace and non-decimal strings all yield None.

        Decimal, not float, because ``settle(order, amount=...)`` receives
        this value directly: Decimal preserves the exact canonical
        ``100.00`` form. O(1) dict get over :attr:`_parameter_map` (see
        :meth:`transaction_receipt`).

        Zero and negatives also yield None: money is strictly positive.
        """
        return coerce_amount(self._parameter_map.get("TransactionAmount"))

    def verify_amount(self, expected: int | Decimal) -> bool:
        """Safe settlement gate mirroring
        :meth:`callbacks.StkCallbackResult.verify_amount`.

        Async Results are UNSIGNED too: fail closed on absent/hostile or
        non-positive TransactionAmount, on duplicated parameter keys, and
        on a mismatch against the amount stored on your own request. Call
        only after binding ``originator_conversation_id`` to that request,
        and settle only on the authoritative ResultCode "0".
        """
        # Set-length arithmetic, not a ``seen.add``-in-a-comprehension trick:
        # ANY repeated key means the first-wins map is ambiguous, so the gate
        # must fail closed. Keys are always ``str`` (built with ``str(...)``
        # in from_json), hence hashable, and the outcome -- False exactly when
        # a key repeats -- is identical to the side-effecting idiom it replaces.
        keys = [p.key for p in self._parameters]
        if len(keys) != len(set(keys)):
            return False
        amount = self.amount()
        if amount is None or amount <= 0:
            return False
        try:
            want = coerce_amount(expected)
        except (TypeError, ValueError, OverflowError):
            return False
        return want is not None and amount == want
