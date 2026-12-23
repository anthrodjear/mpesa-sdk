"""Callbacks Safaricom POSTs to CallBackURL -- STK family
(mirrors go/callbacks.go).

SECURITY POSTURE: these payloads carry NO HMAC signature -- anyone who
can reach your endpoint can forge one. Ranked controls: settle ONLY via
STK Query (ResultCode == "0") bound to YOUR original request record --
a body that parses is never proof of payment; cap request bodies in the
web framework (chars; >=1 MiB analogue of Go's ``http.MaxBytesReader``)
before :meth:`from_json`; gate the endpoint with callback_token.py's
URL tokens; binding on ``checkout_request_id`` is a DEDUP/IDEMPOTENCY
control, NOT origin authentication (a forged body carries whatever IDs
its author likes); treat all metadata values as ADVISORY ONLY (a forged
first item is indistinguishable from genuine); classify per
ADR-010-m-pesa-adapter.md (INDETERMINATE outcomes may still settle
minutes later).

Go-divergence footnote: stdlib ``json.loads`` ACCEPTS NaN/Infinity
literals Go's encoder rejects; the parser refuses them via
``parse_constant`` (the shared response-body gate).

Usage::

    result = StkCallbackResult.from_json(raw_body)
    order = repo.by_checkout(result.checkout_request_id)   # dedup FIRST
    if order is None:
        return                                             # unknown: ACK, ignore
    if result.classify() is ResultClass.SUCCESS:           # HINT only --
        resp = client.stk_query(STKQueryRequest(           # settle via the query
            checkout_request_id=result.checkout_request_id))
        if resp.result_code == "0" and result.verify_amount(order.amount):
            settle(order, receipt=result.mpesa_receipt(), amount=result.amount())
    else:
        mark_pending_reconcile(order)   # stk_query decides; never refund on a hit
"""

from __future__ import annotations

import json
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
from .responses import _reject_json_constant

__all__ = ["StkCallbackResult", "MetadataItem"]
# NOTE (limits centralisation): _MAX_BODY_BYTES / _check_body_size are
# re-exported from mpesa._limits (the single source of truth) so existing
# ``from mpesa.callbacks import _MAX_BODY_BYTES`` imports keep working.
# Callers should pass label="callback body" to preserve this module's
# historic error text ("mpesa: callback body exceeds ...").
#: Per-scalar diagnostic cap, matching ``coercion._MAX_STR_LEN`` (4096) and
#: the callback/result scalar caps in the sibling engines. Metadata values
#: are advisory and JSON-decoded already; a hostile 1 MiB single string
#: must not survive into a parsed object just because the whole body fit.
_MAX_SCALAR_CHARS = 4096


def _scalar(value: Any) -> Any:
    """Cap an advisory scalar string at the shared 4096-character diagnostic
    cap; every non-string decoded JSON value passes through unchanged."""
    if isinstance(value, str) and len(value) > _MAX_SCALAR_CHARS:
        return value[:_MAX_SCALAR_CHARS]
    return value


def _item_name(entry: dict[str, Any]) -> str:
    """Name extraction surviving hostile values (unnameable -> "").

    The result joins the 4096-char scalar cap its sibling VALUE already
    carried (:func:`_scalar`): a dict-fed hostile name otherwise survived
    into a parsed object unbounded (JSON-fed names were only ever bounded
    by the 1 MiB whole-body cap).
    """
    value = entry.get("Name", "")
    if value is None or isinstance(value, str):
        return _scalar(value) if isinstance(value, str) else ""
    try:
        return _scalar(str(value))
    except (ValueError, TypeError):
        return ""


@dataclass(frozen=True)
class MetadataItem:
    """One ``CallbackMetadata.Item`` entry; Value kept as the decoded
    JSON value (int/float/str/bool/None).

    ``value_raw`` is intentionally still available to callers: the guard is
    on RENDERING, not on object access. ``repr``/``log_safe`` scrub PII-shaped
    tokens so a receipt or MSISDN cannot reach a log via a metadata dump.
    """

    name: str
    value_raw: Any = None

    def __repr__(self) -> str:
        return (f"MetadataItem(name={safe_repr(self.name)}, "
                f"value_raw={safe_repr(self.value_raw)})")

    def log_safe(self) -> dict[str, Any]:
        """PII-scrubbed dict for structured logging."""
        return {"name": scrub_text(self.name),
                "value_raw": scrub_text(self.value_raw)}


@dataclass(frozen=True)
class StkCallbackResult:
    """The ``Body.stkCallback`` outcome; metadata accessors tolerate its
    absence on failures. ``result_code`` normalized to str."""

    merchant_request_id: str = ""
    checkout_request_id: str = ""
    result_code: str = ""
    result_desc: str = ""
    _items: tuple[MetadataItem, ...] = field(default=(), repr=False)

    @classmethod
    def from_json(cls, data: dict | bytes | str) -> StkCallbackResult:
        """Parse the full envelope. Loud about SHAPE (missing keys raise
        ValueError naming them), tolerant about TYPES and about absent
        CallbackMetadata. Bodies over 1 MiB (UTF-8 bytes) are rejected
        before parsing."""
        if isinstance(data, (bytes, bytearray, str)):
            _check_body_size(data, "callback body")
        if isinstance(data, (bytes, bytearray)):
            data = data.decode("utf-8", errors="replace")
        if isinstance(data, str):
            try:
                data = json.loads(data, parse_int=safe_json_int,
                                  parse_constant=_reject_json_constant)
            except (ValueError, RecursionError) as exc:
                raise ValueError(
                    f"mpesa: unparseable callback body "
                    f"({type(exc).__name__})") from None
        if not isinstance(data, dict):
            raise ValueError("mpesa: unexpected STK callback shape: "
                             "missing or malformed Body")
        if "Body" in data:
            body = data.get("Body")
            inner = body.get("stkCallback") if isinstance(body, dict) else None
        else:
            # Bare shape (already-unwrapped Body.stkCallback): Go's
            # ParseSTKCallback and TypeScript's StkCallback.parse both
            # accept it. Replayed captures and upstream forwarders use it.
            inner = data
        if not isinstance(inner, dict):
            raise ValueError("mpesa: unexpected STK callback shape: "
                             "missing or malformed Body.stkCallback")
        wire_keys = (("merchant_request_id", "MerchantRequestID"),
                     ("checkout_request_id", "CheckoutRequestID"),
                     ("result_code", "ResultCode"),
                     ("result_desc", "ResultDesc"))
        missing = [key for _, key in wire_keys if key not in inner]
        if missing:
            raise ValueError(f"mpesa: unexpected STK callback shape: "
                             f"missing {', '.join(missing)}")
        meta = inner.get("CallbackMetadata")
        if meta is None:
            meta = {}
        if not isinstance(meta, dict):
            # Non-object CallbackMetadata (scalar/list/str) is a malformed
            # shape: raising ValueError keeps the documented "loud about
            # SHAPE" contract instead of silently dropping metadata.
            raise ValueError("mpesa: unexpected STK callback shape: "
                             "CallbackMetadata must be an object")
        item_list = meta.get("Item")
        if item_list is None:
            item_list = []
        if not isinstance(item_list, (list, tuple)):
            # Never iterate a scalar/str/dict here: a JSON ``"Item": 5``
            # raised TypeError from ``for e in 5`` instead of the
            # documented ValueError. A dict is also not the documented
            # list shape (only ReferenceItem on results has a single-object
            # alias), so it is rejected too.
            raise ValueError("mpesa: unexpected STK callback shape: "
                             "CallbackMetadata.Item must be a list")
        # Element-level tolerance (pinned behavior): a non-dict ENTRY in
        # an otherwise well-shaped Item LIST is skipped, never fatal --
        # the section shape above is strict, individual junk elements
        # are not. See test_scalar_and_nondict_items_dropped.
        items = tuple(MetadataItem(name=_item_name(e),
                                   value_raw=_scalar(e.get("Value")))
                      for e in item_list if isinstance(e, dict))
        return cls(_items=items,
                   **{attr: coerce_str(inner[key]) or ""
                      for attr, key in wire_keys})

    def __repr__(self) -> str:
        """PII-safe: scalars only (scrubbed), metadata COUNT, no values.

        ``_items`` is ``repr=False`` already, and the metadata items have
        their own scrubbed renderer, so neither the envelope nor a dump of
        its items can emit a payer MSISDN or receipt token.
        """
        body = ", ".join(
            f"{name}={safe_repr(getattr(self, name))}"
            for name in ("merchant_request_id", "checkout_request_id",
                         "result_code", "result_desc"))
        return f"StkCallbackResult({body}, items={len(self._items)})"

    def log_safe(self) -> dict[str, Any]:
        """PII-scrubbed dict for structured logging; no metadata values."""
        return {
            "merchant_request_id": scrub_text(self.merchant_request_id),
            "checkout_request_id": scrub_text(self.checkout_request_id),
            "result_code": scrub_text(self.result_code),
            "result_desc": scrub_text(self.result_desc),
            "items": len(self._items),
        }

    def items(self) -> tuple[MetadataItem, ...]:
        """Raw metadata items, duplicates included, order preserved."""
        return self._items

    def duplicate_keys(self) -> int:
        """Count of items shadowed by an earlier same-named item.

        Set-length arithmetic rather than a ``seen.add``-in-a-comprehension
        trick: every item beyond the first occurrence of a name is shadowed,
        so ``len(items) - len(set(names))`` is exactly that count. Names are
        always ``str`` (:func:`_item_name` never returns anything else), so
        they are hashable and the subtraction cannot raise -- and unlike the
        idiom it replaces, the side effect (``set.add`` inside ``or``) is
        gone while the returned count and its message are unchanged.
        """
        names = [item.name for item in self._items]
        return len(names) - len(set(names))

    @cached_property
    def _metadata_map(self) -> dict[str, Any]:
        """Flattened metadata items, built ONCE per callback.

        The accessors below promised "the metadata dict is built once via a
        single O(n) pass" while each of them called :meth:`metadata` afresh
        -- four accessors meant four O(n) rebuilds of the same dict.
        ``cached_property`` makes the promise true and keeps the model
        frozen, because the cache is written into ``__dict__`` directly and
        never goes through the frozen ``__setattr__``.
        """
        return first_wins([(i.name, i.value_raw) for i in self._items])

    def metadata(self) -> dict[str, Any]:
        """Flatten items FIRST-WINS; absent metadata yields {}. Example::

            md = result.metadata()   # {'Amount': 1.0, ...}
        """
        # Return a COPY: the cache stays private and the internal accessors
        # (amount/verify_amount/receipt/...) keep reading it, so a caller
        # mutating the returned dict cannot flip settlement decisions.
        return dict(self._metadata_map)

    def classify(self) -> ResultClass:
        """ADR-010 bucket for ``result_code`` (never auto-fail unknowns)."""
        return classify_result_code(self.result_code)

    def amount(self) -> Decimal | None:
        """Amount as a 2dp :class:`~decimal.Decimal` via the shared
        :func:`coerce_amount`; bools, values above 10**12, non-finite floats,
        non-zero fractions (including sub-cent), surrounding whitespace and
        non-decimal strings all yield None.

        Decimal, not float, because this value is handed straight to
        ``settle(order, amount=...)``: Decimal preserves the exact canonical
        ``100.00`` form. O(1) dict get over :attr:`_metadata_map` -- no
        per-accessor rebuild.
        """
        return coerce_amount(self._metadata_map.get("Amount"))

    def verify_amount(self, expected: int | Decimal) -> bool:
        """Safe settlement gate: does this callback match YOUR stored amount?

        A callback is UNSIGNED and its metadata is ADVISORY, so ``amount()``
        alone must never authorize settlement. This helper fails closed on
        every ambiguity: absent/unparseable/non-positive amount, any
        duplicated metadata key (first-wins in ``amount()`` is a dedup
        convenience, not proof of a single authoritative value), or a
        mismatch against *expected* -- the amount stored on your own order.

        ``expected`` must itself be a valid positive money amount; an
        unusable expected value also fails closed. Call this only AFTER
        binding ``checkout_request_id`` to a stored order, and still settle
        only on STK Query's ResultCode "0".
        """
        if self.duplicate_keys() > 0:
            return False
        amount = self.amount()
        if amount is None or amount <= 0:
            return False
        try:
            want = coerce_amount(expected)
        except (TypeError, ValueError, OverflowError):
            return False
        return want is not None and amount == want

    def mpesa_receipt(self) -> str | None:
        """M-PESA receipt string, or None when absent.

        O(1) dict get over :attr:`_metadata_map` (see :meth:`amount`).
        """
        return coerce_str(self._metadata_map.get("MpesaReceiptNumber"))

    def transaction_date(self) -> int | None:
        """YYYYMMDDHHMMSS stamp as int; string-encoded accepted via
        strict coercion; bools rejected.

        O(1) dict get over :attr:`_metadata_map` (see :meth:`amount`).
        """
        value = self._metadata_map.get("TransactionDate")
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value
        return coerce_int(value) if isinstance(value, str) else None

    def phone_number(self) -> str | None:
        """Payer MSISDN as ASCII-digit string; numeric encodings are
        stringified, hostile magnitudes decode to None via the parse_int
        hook, non-digit/non-ASCII refused.

        O(1) dict get over :attr:`_metadata_map` (see :meth:`amount`).
        """
        value = self._metadata_map.get("PhoneNumber")
        if isinstance(value, bool):
            return None
        if isinstance(value, str):
            text = value.strip()
        elif isinstance(value, int):
            # Digit-guard BEFORE str(): a dict-fed huge int (10**5000)
            # bypasses safe_json_int and str() on it trips CPython's
            # 4300-digit conversion guard -- degrade to None instead.
            try:
                text = str(value)
            except ValueError:
                return None
        else:
            text = ""
        return text if text.isascii() and text.isdigit() else None
