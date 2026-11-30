"""Typed errors for Daraja's standard error envelope (mirrors go/errors.go).

Every non-2xx response becomes one :class:`MpesaError`, whether the body
carried the wire envelope ``{requestId, errorCode, errorMessage}`` or was
hostile entirely (HTML WAF pages, truncated JSON, binary junk). Envelope
members are always sanitized -- Unicode Cc/Cf control runes and Zl/Zp
line/paragraph separators stripped, each field capped at 512 characters --
so corrupted gateway output can never inject newlines or ANSI escapes into
logs.

ERROR-BODY ISOLATION (go/errors.go ``parseError`` parity): a body that is
not the envelope at all yields a GENERIC ``error_message``. Diagnostics
for it go to the optional ``error_logger`` and are DISCARDED otherwise.
Rationale: an exception object is logged by every ``logger.exception`` on
the call path, so embedding upstream body text here would ship raw gateway
payloads off-box (customer MSISDNs, WAF internals) to whatever log sink
happens to be configured. Diagnostics are opt-in, never ambient -- and the
body handed to the sink is not the raw payload either: it is control-
stripped, PII-scrubbed and capped at the 200-byte snippet limit
(``_diagnostic_body``), because that sink is a log sink too.

Raise/catch::

    if resp.status_code >= 300:
        raise MpesaError.from_response(resp.status_code, resp.content,
                                       resp.headers.get("content-type", ""))
    try:
        push()
    except MpesaError as exc:
        log.warning("%s", exc)   # mpesa: HTTP 500 msg [code] requestId=...

    # Opt-in diagnostics (the only place upstream bytes surface):
    MpesaError.from_response(500, body, ctype, my_sink)
"""

from __future__ import annotations

import json
import math
import unicodedata
from collections.abc import Callable
from typing import Any, TypeAlias

from ._redaction import scrub_text

__all__ = ["MpesaError", "InvalidTokenError", "RefreshRateLimitedError"]

_MAX_FIELD_CHARS = 512
_MAX_SNIPPET_CHARS = 200
#: Magnitude bound for the integral-float branch, mirroring
#: ``mpesa.coercion._MONEY_MAGNITUDE`` -- the SAME +/-2**53 rule
#: ``coerce_str``/``coerce_int`` apply (see the coercion module's
#: docstring). Kept as a local constant because ``mpesa.coercion`` imports
#: this module: importing it back would be an import cycle.
_MONEY_MAGNITUDE = 2 ** 53
#: Caller-facing text for a non-envelope body (go/errors.go verbatim).
_UNPARSEABLE_MESSAGE = "unexpected error response from gateway"
#: Opt-in diagnostic sink: (status_code, content_type, SANITIZED body). The
#: body handed over is control-stripped, PII-scrubbed and capped at
#: ``_MAX_SNIPPET_CHARS`` bytes by ``_diagnostic_body`` -- a log sink must
#: never be handed newlines, ANSI escapes or customer data even when the
#: caller explicitly opted into diagnostics.
ErrorLogger: TypeAlias = Callable[[int, str, bytes], None]


def _sanitize(value: str, limit: int = _MAX_FIELD_CHARS) -> str:
    """Strip ``Cc``/``Cf`` control runes and ``Zl``/``Zp`` separators, then cap.

    U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR are rendered as real
    line breaks by many log viewers, so leaving them in would defeat the
    log-injection guarantee this sanitizer exists to provide.
    """
    cleaned = "".join(
        c for c in value
        if unicodedata.category(c) not in ("Cc", "Cf", "Zl", "Zp")
    )
    return cleaned[:limit]


def _scrub_optional(value: str | None) -> str | None:
    """Scrub an optional member for RENDERING (never mutate the attribute).

    The retry probe keys on ``error_code`` and operators keep ``request_id``
    as a trace handle, so the public attributes stay verbatim. Only the text
    copies that land in ``args``/``__str__`` are masked.
    """
    return scrub_text(value) if value is not None else None


def _ascii_snippet(text: str, limit: int = _MAX_SNIPPET_CHARS) -> str:
    """Return up to *limit* printable-ASCII characters of *text*, for diagnostics.

    Lives here for OPT-IN error loggers only: an ``error_logger`` handed a
    raw upstream body may render it through this helper before persisting
    anything. The SDK itself never interpolates the result into an
    exception, because exception text travels off-box by default.
    """
    out: list[str] = []
    for ch in text:
        if len(out) < limit and " " <= ch <= "~":
            out.append(ch)
    return "".join(out)


def _diagnostic_body(body: bytes) -> bytes:
    """Sanitize an upstream body for the OPT-IN ``error_logger`` sink.

    The sink is developer-facing, but it is still a LOG sink: a gateway
    WAF page can carry newlines, ANSI escapes or a customer MSISDN, and
    handing it the raw bytes would write exactly the content the envelope
    members are protected against into whatever log the caller
    configured -- the envelope rules, applied at this boundary too.

    Three steps, in this order:

    * ``_sanitize`` strips Unicode ``Cc``/``Cf`` control and ``Zl``/``Zp``
      separator runes. It runs over the WHOLE body first: a rune removed
      from the middle of a digit run can join two halves into a
      matchable MSISDN, so the scrub below is only complete on
      already-stripped text.
    * ``_redaction.scrub_text`` masks every MSISDN- or receipt-shaped
      token, so a gateway echo of the payer cannot put customer PII into
      a developer's diagnostics log.
    * the result is capped at the diagnostics snippet limit
      (:data:`_MAX_SNIPPET_CHARS`) counted in BYTES ON A RUNE BOUNDARY --
      the cap rule Go's ``sanitizeWireString`` applies, so the sink can
      never be handed an unbounded payload or a half-rune tail.

    Scrubbing runs BEFORE the cap: an identifier straddling the limit is
    masked whole rather than half-exposed, which cap-then-scrub would
    leave in the log.

    Returns the sanitized snippet as bytes -- the ``error_logger``
    contract is ``(status_code, content_type, body: bytes)``.
    """
    text = _sanitize(body.decode("utf-8", errors="replace"),
                     limit=len(body))
    text = scrub_text(text)
    kept: list[str] = []
    used = 0
    for ch in text:
        size = len(ch.encode("utf-8"))
        if used + size > _MAX_SNIPPET_CHARS:
            break
        kept.append(ch)
        used += size
    return "".join(kept).encode("utf-8")


def _envelope_value(raw: Any) -> str:
    """Coerce one error-envelope member to its wire string form.

    Go ``FlexString`` (go/coercion.go:23-47) accepts strings, numbers,
    booleans and null; arrays and objects are a hard error there, which
    drops the whole envelope onto the generic-message path. This mirrors
    the member-level half of that: strings pass through, numbers and
    booleans are rendered as their JSON text, and null/arrays/objects
    count as absent.

    Floats follow ``coercion.coerce_str``'s policy EXACTLY: an integral
    float within +/-2**53 is de-junked to its integer text, and one
    beyond that bound is rendered with ``repr`` instead -- ``str(int(1e30))``
    would print ~19 spurious binary digits. A NON-FINITE float counts as
    ABSENT: Python's ``json`` decoder accepts the bare ``NaN``/``Infinity``
    literals, so the member must be refused here rather than reach the
    caller as the text "nan"/"inf" (the same defence in depth
    ``mpesa.results`` applies to balance floats).

    Kept local rather than reusing ``coercion.coerce_str`` because
    ``mpesa.coercion`` imports from this module -- a shared helper here
    would be an import cycle.
    """
    if isinstance(raw, str):
        return raw
    if isinstance(raw, bool):
        # bool BEFORE int: in Python a bool IS an int subclass, so the
        # int branch would render True as "1".
        return "true" if raw else "false"
    if isinstance(raw, int):
        return str(raw)
    if isinstance(raw, float):
        # Defence in depth: a non-finite member is ABSENCE, never text.
        if not math.isfinite(raw):
            return ""
        # Mirrors coerce_str's integral-float branch: str(int(1e30)) prints
        # ~19 spurious binary digits ("1000000000000000019884624838656"),
        # so an integral float beyond the magnitude cap falls back to
        # repr() -- the honest "this magnitude is not an exact integer"
        # rendering.
        if raw.is_integer() and abs(raw) <= _MONEY_MAGNITUDE:
            return str(int(raw))
        return repr(raw)
    return ""


class MpesaError(Exception):
    """The typed surface for non-2xx Daraja responses.

    Attributes:
        status_code: HTTP status of the failed response (always set).
        request_id: Daraja ``requestId`` trace handle, or None.
        error_code: dotted gateway code such as ``500.001.1001``, or None.
        error_message: gateway text, an unparseable-body diagnostic, or None.

    Example::

        try:
            client.stk_push(STKPushRequest(
                transaction_type="CustomerPayBillOnline", amount=100,
                party_a="2547XXXXXXXX", phone_number="2547XXXXXXXX",
                call_back_url="https://example.com/callback",
                account_reference="Order42", transaction_desc="pay"))
        except MpesaError as exc:
            if exc.error_code == "401.003.01":
                refresh_token()
            else:
                raise
    """

    def __init__(self, status_code: int, request_id: str | None = None,
                 error_code: str | None = None,
                 error_message: str | None = None) -> None:
        """Store the four attributes verbatim; scrub only their RENDERED copies.

        A gateway often echoes the caller's MSISDN/receipt inside
        ``errorMessage`` -- but it can also put one in ``requestId`` or
        ``errorCode``. This object is rendered by every ``logger.exception``
        on the call path (``str(exc)``) and by traceback printers (``args``),
        so ALL interpolated copies must be masked. The public attributes
        stay raw: the 401 retry probe keys on ``error_code`` and operators
        keep ``request_id`` as a trace handle. Redaction is idempotent.
        """
        self.status_code = status_code
        self.request_id = request_id
        self.error_code = error_code
        self.error_message = (scrub_text(error_message)
                              if error_message is not None else None)
        super().__init__(
            status_code,
            _scrub_optional(request_id),
            _scrub_optional(error_code),
            self.error_message,
        )

    def __str__(self) -> str:
        """Render Go-style: ``mpesa: HTTP 500 <msg> [<code>] requestId=<id>``."""
        parts = [f"HTTP {self.status_code}"]
        if self.error_message:
            scrubbed = scrub_text(self.error_message)
            if scrubbed:
                parts.append(scrubbed)
        # Public attributes stay raw for callers; only these text copies are
        # masked, so a PII-shaped code/id cannot reach a log via str(exc).
        code = _scrub_optional(self.error_code)
        if code:
            parts.append(f"[{code}]")
        request_id = _scrub_optional(self.request_id)
        if request_id:
            parts.append(f"requestId={request_id}")
        return "mpesa: " + " ".join(parts)

    @classmethod
    def from_response(cls, status_code: int, body: bytes,
                      content_type: str = "",
                      error_logger: ErrorLogger | None = None) -> MpesaError:
        """Build an :class:`MpesaError` from raw non-2xx *body* bytes.

        Never raises: malformed JSON, wrong shapes and binary garbage all fall
        through to an instance whose ``error_message`` is the generic
        :data:`_UNPARSEABLE_MESSAGE`. Diagnostics go to the OPT-IN
        *error_logger* only -- ``(status_code, content_type, body)``, with
        ``body`` sanitized, PII-scrubbed and capped at the 200-byte snippet
        limit by ``_diagnostic_body`` -- and are discarded when it is omitted,
        so a hostile upstream body can never travel off-box inside the
        exception text OR through a diagnostics sink that was only handed a
        snippet. A member that arrives as a STRING or a SCALAR (number,
        boolean) is coerced to its wire string form; a member that arrives
        as null, an array or an object counts as absent.

        Args:
            status_code: HTTP status of the failed response.
            body: Raw response bytes (never interpolated into the error).
            content_type: Response ``Content-Type`` (diagnostics only).
            error_logger: Optional sink for upstream diagnostics. It receives
                the SANITIZED body -- control runes stripped, MSISDNs and
                receipt tokens masked, capped at the snippet limit -- because
                it is a log sink too; a logger that itself raises is
                swallowed and never masks this error.
        """
        raw = {"requestId": "", "errorCode": "", "errorMessage": ""}
        try:
            parsed = json.loads(body.decode("utf-8", errors="replace"))
        except Exception:  # deliberate: a hostile body must still yield typed error
            parsed = None
        if isinstance(parsed, dict):
            for key in raw:
                raw[key] = _envelope_value(parsed.get(key))
        err = cls(
            status_code=status_code,
            request_id=_sanitize(raw["requestId"]) or None,
            error_code=_sanitize(raw["errorCode"]) or None,
            error_message=_sanitize(raw["errorMessage"]) or None,
        )
        if not any(raw.values()):
            err.error_message = _UNPARSEABLE_MESSAGE
            if error_logger is not None:
                try:
                    error_logger(status_code,
                                 _sanitize(content_type or "", _MAX_SNIPPET_CHARS),
                                 _diagnostic_body(body))
                except Exception:  # a broken sink must never mask the error
                    pass
        return err


class InvalidTokenError(ValueError):
    """The OAuth ``access_token`` arrived as a NON-STRING JSON value.

    The old coercion was ``str`` -- so a gateway hiccup sending
    ``{"access_token": null, ...}`` produced the literal string ``"None"``,
    which is truthy, passed the ``if not token_response.access_token``
    gate, and poisoned the process token cache: every subsequent call 401s,
    the retry re-fires, and the failure counter trips the refresh rate
    limiter. Numeric/dict/list tokens are equally meaningless as bearers.

    Subclasses :class:`ValueError` (not a bare ``RuntimeError``/``Exception``)
    so the documented decoder contract -- ``from_json`` raises ``ValueError``
    for a malformed payload -- stays truthful while still being catchable as
    its own type. It is NEVER swallowed into a cached token.
    """


class RefreshRateLimitedError(RuntimeError):
    """OAuth refresh was throttled after too many consecutive failures.

    Raised by :meth:`mpesa.auth.TokenManager` after
    ``_REFRESH_FAILURE_THRESHOLD`` failed refreshes inside
    ``_REFRESH_RATE_LIMIT_SECONDS`` (parity with go/client.go
    ``refreshRateLimit``): a crash-looping gateway must not turn the OAuth
    endpoint into a hammer. Subclasses :class:`RuntimeError` so existing
    ``except RuntimeError`` handlers keep working unchanged.
    """
