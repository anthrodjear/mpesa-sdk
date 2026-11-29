"""Synchronous acknowledgement payloads (mirrors go/responses.go).

Every model here is the INSTANT reply of an endpoint -- none confirms
money moved (settle via callbacks/classification). Build via
``Model.from_json(raw)`` (dict, JSON str or raw bytes); decoding is
lenient about TYPES (Safaricom flips str/int encodings) but loud about
SHAPE (missing wire key raises ValueError naming it -- never KeyError).
See docs/apis/<endpoint>.md per class.

Divergences from go/responses.go, deliberate and documented:
* ``OAuthToken`` is PUBLIC here (Go keeps its token struct unexported);
  field renamed ``expires_in`` -> ``expires_in_seconds`` (unit explicit).
* Missing wire keys RAISE here; Go zero-fills silently, hiding gateway
  contract drift -- ours surfaces it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, ClassVar, TypeVar

# Back-compat re-export from mpesa._limits (see the NOTE below), pinned by
# tests/test_hardening_regressions.py::
#   test_limits_single_source_and_back_compat_reexports
# The cap is enforced by _check_body_size below, not by reading this alias, so
# the F401 suppression on the next line is scoped to it deliberately.
from ._limits import MAX_BODY_BYTES as _MAX_BODY_BYTES  # noqa: F401
from ._limits import check_body_size as _check_body_size
from ._redaction import safe_repr, scrub_text
from .coercion import (
    coerce_int,
    coerce_opaque_str,
    coerce_str,
    coerce_token,
    safe_json_int,
)

__all__ = ["STKPushResponse", "STKQueryResponse", "ConversationResponse",
           "B2CResponse", "C2BAckResponse", "QRCodeResponse", "OAuthToken",
           "BillAckResponse"]
# NOTE (limits centralisation): _MAX_BODY_BYTES / _check_body_size are
# re-exported from mpesa._limits (the single source of truth) so existing
# ``from mpesa.responses import _MAX_BODY_BYTES`` imports keep working.
# _check_body_size keeps its (data, label="response body") signature via
# the shared mpesa._limits.check_body_size.

_R = TypeVar("_R", bound="_Response")


def _reject_json_constant(token: str) -> None:
    """Reject non-standard ``NaN``/``Infinity`` literals in response bodies.

    Python's json decoder accepts them by default while Go's and TypeScript's
    reject the same bytes; accepting them here lets nonsense such as
    ``response_code == "nan"`` reach classification and caching.
    """
    raise ValueError(f"mpesa: non-standard JSON literal {token!r} in response")


@dataclass(frozen=True, repr=False)
class _Response:
    """Shared fail-safe decoder; subclasses declare ``_WIRE``/``_COERCE``.

    Every model renders through :meth:`__repr__` and :meth:`log_safe`, so a
    gateway echo carrying a payer MSISDN or receipt token cannot travel into
    a log just because someone printed an ACK. The raw attributes remain
    available to callers (no wire-shape change).
    """

    _WIRE: ClassVar[dict[str, str]] = {}
    _COERCE: ClassVar[dict[str, Any]] = {}

    def __repr__(self) -> str:
        body = ", ".join(
            f"{attr}={safe_repr(getattr(self, attr))}" for attr in self._WIRE)
        return f"{type(self).__name__}({body})"

    def log_safe(self) -> dict[str, Any]:
        """PII-scrubbed dict for structured logging."""
        return {attr: scrub_text(getattr(self, attr)) for attr in self._WIRE}

    @classmethod
    def from_json(cls: type[_R], data: "dict | bytes | str") -> _R:
        if isinstance(data, (bytes, bytearray, str)):
            _check_body_size(data, f"{cls.__name__} response")
        if isinstance(data, (bytes, bytearray)):
            data = data.decode("utf-8", errors="replace")
        if isinstance(data, str):
            try:
                data = json.loads(data, parse_int=safe_json_int, parse_constant=_reject_json_constant)
            except json.JSONDecodeError as exc:
                raise ValueError(f"mpesa: unparseable {cls.__name__} body "
                                 f"({exc.msg} at position {exc.pos})") from None
            except RecursionError:
                raise ValueError(
                    f"mpesa: unparseable {cls.__name__} body "
                    "(RecursionError)") from None
        if not isinstance(data, dict):
            raise ValueError(
                f"mpesa: unexpected {cls.__name__} response shape: "
                "expected a JSON object")
        kwargs: dict[str, Any] = {}
        missing = [key for attr, key in cls._WIRE.items() if key not in data]
        if missing:
            raise ValueError(
                f"mpesa: unexpected {cls.__name__} response shape: "
                f"missing {', '.join(missing)}")
        for attr, key in cls._WIRE.items():
            value = data[key]
            if isinstance(value, int) and not isinstance(value, bool) \
                    and abs(value) > 2 ** 53:
                value = None  # unbounded magnitude -> explicit absence
            kwargs[attr] = cls._COERCE[attr](value) if attr in cls._COERCE \
                else (coerce_str(value) or "")
        return cls(**kwargs)


@dataclass(frozen=True, repr=False)
class STKPushResponse(_Response):
    """Sync ack of POST /mpesa/stkpush/v1/processrequest.

    ACCEPTED IS NOT PAID: ``response_code == "0"`` only means Safaricom
    took the request -- settle exclusively via callback or STK Query;
    persist ``checkout_request_id`` as the dedup/join key.
    Example::

        resp = STKPushResponse.from_json(body)
        if resp.is_accepted:
            order.attach(checkout_request_id=resp.checkout_request_id)

    See docs/apis/stk-push.md. Wire keys: MerchantRequestID,
    CheckoutRequestID, ResponseCode, ResponseDescription, CustomerMessage.
    """

    merchant_request_id: str = ""
    checkout_request_id: str = ""
    response_code: str = ""
    response_description: str = ""
    customer_message: str = ""

    _WIRE = {
        "merchant_request_id": "MerchantRequestID",
        "checkout_request_id": "CheckoutRequestID",
        "response_code": "ResponseCode",
        "response_description": "ResponseDescription",
        "customer_message": "CustomerMessage",
    }

    @property
    def is_accepted(self) -> bool:
        """True iff ResponseCode "0" -- acceptance, NEVER payment."""
        return self.response_code == "0"


@dataclass(frozen=True, repr=False)
class STKQueryResponse(_Response):
    """Reply of POST /mpesa/stkpushquery/v1/query (docs/apis/stk-query.md):
    carries ack AND outcome; ``result_code`` is normalized to str
    because captures flip between "1032" and 1032.

    Example::

        resp = STKQueryResponse.from_json(raw)
        classify_result_code(resp.result_code)  # -> ResultClass.FAILURE
    """

    response_code: str = ""
    response_description: str = ""
    merchant_request_id: str = ""
    checkout_request_id: str = ""
    result_code: str = ""
    result_desc: str = ""

    _WIRE = {
        "response_code": "ResponseCode",
        "response_description": "ResponseDescription",
        "merchant_request_id": "MerchantRequestID",
        "checkout_request_id": "CheckoutRequestID",
        "result_code": "ResultCode",
        "result_desc": "ResultDesc",
    }
    _COERCE = {"result_code": lambda v: coerce_str(v) or ""}


@dataclass(frozen=True, repr=False)
class ConversationResponse(_Response):
    """Shared sync ACK of the async APIs -- B2C/TxStatus/Reversal/Balance
    (docs/apis/b2c.md et al.). Usage::

        ack = ConversationResponse.from_json(raw)
        enqueue_poll(ack.originator_conversation_id)
    """

    originator_conversation_id: str = ""
    conversation_id: str = ""
    response_code: str = ""
    response_description: str = ""

    _WIRE = {
        "originator_conversation_id": "OriginatorConversationID",
        "conversation_id": "ConversationID",
        "response_code": "ResponseCode",
        "response_description": "ResponseDescription",
    }


B2CResponse = ConversationResponse
"""Alias: B2C payouts return this exact ACK shape (go type parity).

Usage::

    ack = B2CResponse.from_json(raw)
See docs/apis/b2c.md for the full payout flow.
"""


@dataclass(frozen=True, repr=False)
class C2BAckResponse(_Response):
    """ACK of C2B URL registration (docs/apis/c2b.md).

    WIRE TRAPS, both loud: Safaricom MISSPELLS the key as
    ``OriginatorCoversationID`` (single 's' in Coversation -- we accept
    ONLY their spelling so typos fail fast), and there is NO
    ``ConversationID`` field at all.

    Example::

        ack = C2BAckResponse.from_json(raw); assert ack.response_code == "0"
    """

    originator_conversation_id: str = ""
    response_code: str = ""
    response_description: str = ""

    _WIRE = {
        "originator_conversation_id": "OriginatorCoversationID",  # sic!
        "response_code": "ResponseCode",
        "response_description": "ResponseDescription",
    }


@dataclass(frozen=True, repr=False)
class BillAckResponse(_Response):
    """ACK of the Bill Manager endpoints (docs/apis/bill-manager.md):
    ``POST /mpesa/billmanager/v1/{register,query,update,delete}`` all
    answer with this same shape.

    OPTIONAL ``BillRefNumber``: Safaricom's published capture shows the
    ACK returning ``ResponseCode``/``ResponseDescription``/
    ``ConversationID``/``OriginatorConversationID`` but NOT the bill
    reference on every operation (register echoes it, query/update/delete
    captures do not). This model therefore tolerates its ABSENCE -- an
    omitted key decodes to ``""`` so a caller's truthiness check reads as
    "not echoed", never as a loud shape error. The reverse is NOT relaxed:
    the four required keys still raise ``ValueError`` when missing, so a
    genuinely malformed body still fails fast.

    ``response_code == "0"`` means the bill was ACCEPTED, never that money
    moved -- settle exclusively via the OperationResult callback.
    Usage::

        ack = BillAckResponse.from_json(raw)
        join(ack.originator_conversation_id, ack.bill_ref_number or bill_ref)
    """

    response_code: str = ""
    response_description: str = ""
    conversation_id: str = ""
    originator_conversation_id: str = ""
    bill_ref_number: str = ""

    _WIRE = {
        "response_code": "ResponseCode",
        "response_description": "ResponseDescription",
        "conversation_id": "ConversationID",
        "originator_conversation_id": "OriginatorConversationID",
        "bill_ref_number": "BillRefNumber",  # optional: see from_json
    }

    @classmethod
    def from_json(cls: type[_R], data: "dict | bytes | str") -> "BillAckResponse":
        """Tolerate a gateway reply omitting ``BillRefNumber``.

        Mirrors :meth:`OAuthToken.from_json`'s tolerance pattern exactly:
        the base decoder raises naming the missing keys, and that error is
        caught ONLY to retry with the OPTIONAL key defaulted to ``None``
        (which the shared coercion renders as ``""``). A body missing any
        of the four REQUIRED keys still propagates the ORIGINAL error --
        or re-raises it when the payload cannot even be re-decoded -- so
        optionality never widens to cover a malformed envelope.
        """
        try:
            return super().from_json(data)  # type: ignore[return-value]
        except ValueError as exc:
            if "BillRefNumber" not in str(exc):
                raise
            payload: Any = data
            if isinstance(payload, (bytes, bytearray)):
                payload = bytes(payload).decode("utf-8", errors="replace")
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload, parse_int=safe_json_int, parse_constant=_reject_json_constant)
                except (ValueError, RecursionError):
                    raise exc from None
            if not isinstance(payload, dict):
                raise exc from None
            if "BillRefNumber" in payload:
                raise exc from None
            return super().from_json(  # type: ignore[return-value]
                {**payload, "BillRefNumber": None})


@dataclass(frozen=True, repr=False)
class QRCodeResponse(_Response):
    """Dynamic-QR generation reply (docs/apis/dynamic-qr.md).

    DO NOT treat ``response_code`` as status: on this endpoint it is an
    OPAQUE alphanumeric tracking string (e.g. "AG_20191219_000043f...")
    preserved verbatim here. Usage::

        qr = QRCodeResponse.from_json(raw)
        render(qr.qr_code)
    """

    response_code: str = ""
    request_id: str = ""
    response_description: str = ""
    qr_code: str = ""

    _WIRE = {
        "response_code": "ResponseCode",
        "request_id": "RequestID",
        "response_description": "ResponseDescription",
        "qr_code": "QRCode",
    }
    # QRCode is an opaque base64/data-URI payload: never truncate it at the
    # generic 4096-char diagnostic cap (Go returns it verbatim).
    _COERCE = {"qr_code": lambda v: coerce_opaque_str(v) or ""}


@dataclass(frozen=True, repr=False)
class OAuthToken(_Response):
    """Payload of GET /oauth/v1/generate (docs/apis/oauth.md);
    ``expires_in_seconds`` coerces the observed "3599"/3599 shapes --
    None means TTL unknown, so refresh defensively. Usage::

        token = OAuthToken.from_json(raw)
        cache(token.access_token, ttl=token.expires_in_seconds)

    ``access_token`` is CREDENTIAL-SHAPED: JSON null decodes to ``None``
    (explicit absence -- the caller's falsy check raises) and any
    non-string value raises :class:`~mpesa.exceptions.InvalidTokenError`.
    The historical coercion was ``str``, so ``{"access_token": null}``
    yielded the truthy literal ``"None"`` and poisoned the token cache;
    see :func:`mpesa.coercion.coerce_token`.
    """

    access_token: str | None = None
    expires_in_seconds: int | None = None

    _WIRE = {
        "access_token": "access_token",  # nosec B105  # JSON key name, not a credential
        "expires_in_seconds": "expires_in",
    }
    _COERCE = {"access_token": coerce_token, "expires_in_seconds": coerce_int}

    @classmethod
    def from_json(cls, data: "dict | bytes | str") -> "OAuthToken":
        """Tolerate a gateway reply omitting ``expires_in``.

        Go leaves its FlexInt64 at 0 and TS maps a missing TTL to 0, both
        falling back to the 50-minute cadence; absent here maps to
        ``expires_in_seconds=None`` so :meth:`auth.TokenManager._cadence`
        already yields the same 3000s fallback. All other shape errors
        stay loud via the base decoder -- including the non-string
        ``access_token`` guard, whose message never mentions ``expires_in``
        so it is never mistaken for this tolerance path.
        """
        try:
            return super().from_json(data)  # type: ignore[return-value]
        except ValueError as exc:
            if "expires_in" not in str(exc):
                raise
            payload: Any = data
            if isinstance(payload, (bytes, bytearray)):
                payload = bytes(payload).decode("utf-8", errors="replace")
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload, parse_int=safe_json_int, parse_constant=_reject_json_constant)
                except (ValueError, RecursionError):
                    raise exc from None
            if not isinstance(payload, dict):
                raise exc from None
            if "expires_in" in payload or "access_token" not in payload:
                raise exc from None
            return super().from_json(  # type: ignore[return-value]
                {**payload, "expires_in": None})

    def __repr__(self) -> str:
        """Credential-safe: token length only, never the value."""
        token = f"<redacted {len(self.access_token or '')}ch>"
        return (f"OAuthToken(access_token={token}, "
                f"expires_in_seconds={self.expires_in_seconds!r})")

    def log_safe(self) -> dict[str, Any]:
        """Credential-safe dict: length only, never the bearer value."""
        return {
            "access_token": f"<redacted {len(self.access_token or '')}ch>",
            "expires_in_seconds": self.expires_in_seconds,
        }
