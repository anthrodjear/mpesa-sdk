"""Sync-side request models (STK, C2B, QR, Bill Manager) mirroring go/requests.go.

Construct via future ``Client`` methods or :meth:`validate` before
sending -- ``to_payload`` refuses unvalidated models (RuntimeError);
post-validate mutation re-opens the gate (caller discipline). Wire keys
are EXACT (QR keeps ``RefNo``); only None/empty-STRING optionals are
omitted -- numeric zero stays (Go omitempty-on-string parity). Async
credential models live in :mod:`mpesa.requests_async`.

TRANSPORT NOTE: "sync" and "async" name the two FILES (this one carries
the synchronous STK/C2B/QR endpoints, the other the credential-bearing
async-result ones), not two HTTP transports. There is ONE transport --
:class:`mpesa.client.MpesaClient`, which is blocking. Its OAuth refresh
runs a leader/waiter protocol with the network call OUTSIDE the lock, so
waiters are never serialised behind one thread's round-trip; an async
transport is still out of scope. Every validation rule lives
in the shared helpers below so the two files cannot drift: ``_url``
(inet_aton numeric-host normalization + blocklist), ``_phone``,
``_shortcode``, ``_amount_int``, ``_check_transaction_limit``.

LIMITS: amount ceilings live in :mod:`mpesa.limits` (per-merchant, in
``Config``), NOT in this file. ``_amount_int`` guards against absurd
magnitudes only; the tier ceiling is applied by
:func:`_check_transaction_limit` inside each amount-bearing ``validate()``.
"""

from __future__ import annotations

import dataclasses
import enum
import ipaddress
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import Any

from ._redaction import safe_repr
from .enums import CommandID, QRTrxCode, ResponseType, TransactionType
from .helpers import normalize_phone
from .limits import (
    ServiceLimits,
    TransactionLimits,
    _resolve_transaction_limits,
    _resolved_max,
)

__all__ = ["STKPushRequest", "STKQueryRequest", "C2BRegisterRequest",
           "C2BSimulateRequest", "QRCodeRequest", "BillRegisterRequest",
           "BillQueryRequest", "BillUpdateRequest", "BillDeleteRequest"]
# Case-insensitive scheme per RFC 3986 (scheme is case-insensitive):
# "HTTP://…" is a valid http URL, not a shape rejection.
_URL_RE = re.compile(r"https?://[^\s\x00-\x1f]+", re.IGNORECASE)


def _strip_format_chars(text: str) -> str:
    """Drop Unicode ``Cf`` (format) characters -- invisible, not whitespace.

    ``str.strip()`` leaves U+200B/ZERO WIDTH SPACE, U+2060/WORD JOINER,
    U+FEFF/BOM and U+00AD/SOFT HYPHEN in place, and ``\\s`` does not match
    them either, so they sailed through the shape gate. A trailing one then
    made ``ipaddress.ip_address`` fail, a numeric host fell back to the DNS
    branch, and ``getaddrinfo`` resolved a BLOCKED literal. Callers reject any
    URL where this helper changes the text (before the shape gate), and
    :func:`_ip_literals` normalizes defensively for its direct callers too.
    """
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


#: DNS labels after IDNA encoding are LDH (letters, digits, hyphen) only;
#: a leading/trailing hyphen is rejected separately by _is_valid_dns_name.
_DNS_LABEL_RE = re.compile(r"[A-Za-z0-9-]+", re.ASCII)

#: Absolute URL length ceiling, counted in UTF-8 BYTES (parity with Go's
#: len([]byte) and TypeScript's Buffer.byteLength). A multi-megabyte URL
#: must be refused BEFORE the regex/urlsplit work, and the error reports the
#: LENGTH only: the value is caller-supplied and may embed a signed callback
#: token, so it must not travel into logs. 8192 bytes is well above any real
#: Daraja callback URL.
_MAX_URL_BYTES = 8192

# Blocked host literals, spelled out range-by-range to stay in step with
# go/requests.go requireURL and typescript/src/client.ts isBlockedIPv4 /
# isBlockedIP. Enumerated deliberately instead of leaning on
# ``ipaddress.is_private``: the predicate bundles ranges (198.18/15) that
# are still allowed in siblings, and an opaque predicate would make the
# cross-language blocklist impossible to audit range by range.
# Phase 6.4 widened the shared set with NAT64 (64:ff9b::/96 and
# 64:ff9b:1::/48), legacy site-local (fec0::/10), CGNAT (100.64/10) and
# the class-E/reserved block (240/4, including the broadcast address).
# The IPv4-translated block (0:0:0:0:ffff:0::/96 -- the ``::ffff:0:a.b.c.d``
# spelling, Go ``isIPv4Translated``) is refused UNCONDITIONALLY, embedded
# address included: ``ipaddress`` does not unwrap it via ``ipv4_mapped``
# (that property covers only the disjoint mapped ``::ffff:a.b.c.d`` range,
# whose embedded v4 is judged on its own in :func:`_ip_literals` and stays
# allowed when public). Note the Python literal ``::ffff:0:0/96`` would be
# the MAPPED range, not this one -- hence the explicit hextet spelling.
# (network, reason) -- reason is descriptive, not wire-visible.
_BLOCKED_NETWORKS: tuple[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str], ...] = (
    (ipaddress.ip_network("0.0.0.0/8"), "reserved"),
    (ipaddress.ip_network("10.0.0.0/8"), "private"),
    (ipaddress.ip_network("100.64.0.0/10"), "cgnat"),
    (ipaddress.ip_network("127.0.0.0/8"), "loopback"),
    (ipaddress.ip_network("169.254.0.0/16"), "link-local"),  # cloud metadata
    (ipaddress.ip_network("172.16.0.0/12"), "private"),
    (ipaddress.ip_network("192.168.0.0/16"), "private"),
    (ipaddress.ip_network("224.0.0.0/4"), "multicast"),
    (ipaddress.ip_network("240.0.0.0/4"), "reserved"),
    (ipaddress.ip_network("64:ff9b::/96"), "nat64"),
    (ipaddress.ip_network("64:ff9b:1::/48"), "nat64"),
    (ipaddress.ip_network("0:0:0:0:ffff:0::/96"), "ipv4-translated"),
    (ipaddress.ip_network("fec0::/10"), "site-local"),
    (ipaddress.ip_network("fe80::/10"), "link-local"),
    (ipaddress.ip_network("fc00::/7"), "unique-local"),
    (ipaddress.ip_network("ff00::/8"), "multicast"),
)
# "Unspecified" is an exact address, not a range, in Go and TypeScript too.
_BLOCKED_EXACT: dict[ipaddress.IPv4Address | ipaddress.IPv6Address, str] = {
    ipaddress.ip_address("0.0.0.0"): "unspecified",  # nosec B104  # blocklist: denied, not bound
    ipaddress.ip_address("::"): "unspecified",
    ipaddress.ip_address("::1"): "loopback",
}
#: MAGNITUDE guard -- an anti-absurd-value check with no business meaning.
#: A Python int is unbounded, so ``10**5000`` used to serialize straight
#: into the request body and blow up (or silently corrupt) the gateway.
#: This value is set FAR above any real payment (KES 1e12) so it can never
#: be mistaken for a merchant tier: the business ceiling comes from
#: :data:`mpesa.limits.DEFAULT_TRANSACTION_LIMITS` (or ``Config.limits``),
#: and belongs to the merchant's tier, not to this file.
_MAGNITUDE_GUARD = 10 ** 12
#: Shared shortcode shape (5-10 ASCII digits) -- identical in BOTH request
#: files, so sync C2B/STK and async B2C can never drift on what a shortcode
#: is. Mirrors Config.shortcode's regex.
_SHORTCODE_RE = re.compile(r"[0-9]{5,10}", re.ASCII)
#: QR wire fields are short digit strings: CPI is 5-12 digits
#: (docs/apis/dynamic-qr.md) and Size is a pixel dimension ("300"). One
#: shared ceiling keeps a multi-MB digit run out of the payload.
_QR_FIELD_MAX_CHARS = 12
#: Body of one inet_aton hex octet (ASCII only -- "1e30" is hex, "١٢" is not).
_HEX_PART_RE = re.compile(r"[0-9a-fA-F]+", re.ASCII)


class _NotNumericHost(Exception):
    """Internal: the host is a DNS name, not a numeric literal."""


class _BadNumericHost(ValueError):
    """Internal: numeric-shaped host that no inet_aton rule can parse."""


def _inet_aton_part(part: str) -> int:
    """Value of ONE inet_aton octet: decimal, octal or ``0x``-hex.

    ``ipaddress.ip_address`` understands NONE of the short forms -- it
    raises on ``2852039166``, ``0x7f000001``, ``017700000001`` and
    ``127.1`` -- so the old literal check waved them through as DNS names.
    That is the SSRF bypass: ``http://2852039166/`` reaches 169.254.169.254
    (cloud metadata) behind a validator that only knows dotted quads.

    Raises:
        _NotNumericHost: the part is a plain DNS label (``"example"``) --
            the caller treats the whole host as a name.
        _BadNumericHost: the part is numeric-SHAPED (leading ``0x``, a
            leading ``0`` followed by non-octal digits, or empty) but
            unparseable, so the caller FAILS CLOSED.
    """
    if not part:
        raise _BadNumericHost("empty octet")
    if part[:2] in ("0x", "0X"):
        digits = part[2:]
        if not digits or not _HEX_PART_RE.fullmatch(digits):
            # Never echo the octet: these internal messages used to be
            # interpolated into the caller-facing error verbatim, and a
            # hostile host is caller-supplied (Phase 6.4: host LENGTH only).
            raise _BadNumericHost("malformed hex octet")
        return int(digits, 16)
    if part[0] == "0" and len(part) > 1:
        # inet_aton rule: a leading zero means octal, so "09" is INVALID
        # (C inet_aton rejects it) rather than decimal 9.
        if any(ch not in "01234567" for ch in part[1:]):
            raise _BadNumericHost("malformed octal octet")
        return int(part, 8)
    if part.isascii() and part.isdigit():
        return int(part)
    raise _NotNumericHost(part)


def _normalize_numeric_host(host: str) -> ipaddress.IPv4Address:
    """inet_aton normalization of a numeric host (Go/TS parity table).

    1-4 dot-separated parts, each decimal, octal (leading ``0``) or
    ``0x``-hex, with the low-order bytes filled from the right, so
    ``127.1`` -> 127.0.0.1 and ``2852039166`` -> 169.254.169.254.

    Raises:
        _NotNumericHost: some part is a DNS label -- a name, nothing to judge.
        _BadNumericHost: the host is numeric-shaped but unparseable (wrong
            octet count, octet out of range, malformed hex/octal). The
            caller REJECTS: a host whose every label is a number and that
            still does not parse is indistinguishable from an attack
            payload trying to dodge the blocklist.
    """
    parts = host.split(".")
    values: list[int] = []
    for part in parts:
        # _NotNumericHost propagates immediately: one DNS label makes the
        # whole host a name.
        values.append(_inet_aton_part(part))
    if not 1 <= len(values) <= 4:
        # Counts of octets describe the SHAPE, not the caller's value; the
        # caller-facing error uses the host's character length instead.
        raise _BadNumericHost("expected 1-4 octets")
    if any(value > 0xFF for value in values[:-1]):
        raise _BadNumericHost("leading octet above 255")
    low_bits = 32 - 8 * (len(values) - 1)  # last part: 32/24/16/8 bits
    if values[-1] >= 1 << low_bits:
        raise _BadNumericHost("final octet out of range")
    packed = 0
    for value in values[:-1]:
        packed = (packed << 8) | value
    return ipaddress.IPv4Address((packed << low_bits) | values[-1])


def _enum_value(value: Any) -> Any:
    return value.value if isinstance(value, enum.Enum) else value


def _require_str(field_name: str, value: Any) -> str:
    """Require a ``str`` field, raising a field-named ValueError.

    A non-str value (None, int, bytes, ...) used to blow up later as
    AttributeError/TypeError inside ``.strip()``/``len()``/``isprintable``
    instead of the documented validation contract (ValueError). The
    message names the field and the offending TYPE only -- never the value.
    """
    if not isinstance(value, str):
        raise ValueError(
            f"mpesa: {field_name} must be a string, "
            f"got {type(value).__name__}")
    return value


#: Bound for a caller-supplied value preview in validation errors (see
#: :func:`_value_detail`): callers echo these errors into logs.
_PREVIEW_CHARS = 32


def _bound_preview(value: str) -> str:
    """Bounded, single-line preview of an invalid string input.

    Keeps only printable (non-control, non-format, non-line-separator)
    characters, at most ``_PREVIEW_CHARS`` of them, so an arbitrary-length
    or ANSI/newline payload cannot flood or forge a log line. Mirrors
    ``mpesa.enums._safe_preview``.
    """
    kept = []
    for ch in value:
        if len(kept) >= _PREVIEW_CHARS:
            break
        if ch.isprintable():
            kept.append(ch)
    return "".join(kept)


def _value_detail(value: Any) -> str:
    """Value-safe detail for an invalid enum/choice input.

    A ``str`` renders as a bounded printable preview (quoted); anything
    else renders its TYPE NAME only. ``repr()`` of an arbitrary object is
    never called: a hostile ``__repr__`` can raise, run attacker code, or
    return unbounded text straight into a caller-logged error message.
    """
    if isinstance(value, str):
        return repr(_bound_preview(value))
    return f"expected a string, got {type(value).__name__}"


def _require(field_name: str, value: str) -> None:
    _require_str(field_name, value)
    if not value.strip():
        raise ValueError(f"mpesa: {field_name} is required")


def _check_length(field_name: str, value: str, limit: int,
                  unit: str) -> None:
    """Reject *value* whose measured length exceeds *limit*.

    ``unit`` selects the MEASUREMENT: ``"characters"`` counts Unicode code
    points (``len(value)``, for free text), while ``"bytes"`` counts UTF-8
    bytes (``len(value.encode("utf-8"))``, for URLs -- cross-language parity
    with Go's ``len([]byte)`` and TypeScript's ``Buffer.byteLength``).
    Caller-facing wording uses ONE unit -- "characters" -- for every field
    cap (Phase 6.4), even where the guard measures bytes; for ASCII inputs
    the two counts coincide, and the stricter byte measurement is kept as
    the actual gate. The error reports only the measured length, never
    *value*: it may carry a signed callback token or other caller data.
    """
    _require_str(field_name, value)
    measured = (len(value.encode("utf-8")) if unit == "bytes"
                else len(value))
    if measured > limit:
        raise ValueError(
            f"mpesa: {field_name} exceeds {limit} characters (got {measured})")


def _printable(field_name: str, value: str, cap: int) -> None:
    """Reject non-printable content and over-length free-text identifiers."""
    _require_str(field_name, value)
    if not all(ch.isprintable() for ch in value):
        raise ValueError(f"mpesa: {field_name} contains non-printable characters")
    if len(value) > cap:
        raise ValueError(
            f"mpesa: {field_name} exceeds {cap} characters (got {len(value)})")


def _free_text(field_name: str, value: str, cap: int,
               minimum: int = 1) -> str:
    """Trim, forbid control runes, and length-bound a free-text field.

    ONE rule for every free-text field in BOTH request files (remarks,
    AccountReference, TransactionDesc) so the sync and async models cannot
    drift on what a free-text field is -- the historical async models
    trimmed and bounded theirs while the sync models only length-checked.
    Returns the trimmed value so callers normalise in place, as the async
    models already did.
    """
    _require_str(field_name, value)
    text = value.strip()
    if not all(ch.isprintable() for ch in text):
        raise ValueError(f"mpesa: {field_name} contains non-printable characters")
    _check_length(field_name, text, cap, "characters")
    if len(text) < minimum:
        raise ValueError(f"mpesa: {field_name} must be at least {minimum} "
                         f"characters, got {len(text)}")
    return text


def _shortcode(field_name: str, value: str) -> str:
    """Canonical 5-10 digit shortcode (Config.shortcode regex parity).

    Keeps the historical ``{field} is required`` message for the empty
    case (several callers match on it) and adds the shape check that
    ``Config`` already applies to its own shortcode field.
    """
    _require_str(field_name, value)
    text = value.strip()
    if not text:
        raise ValueError(f"mpesa: {field_name} is required")
    if not _SHORTCODE_RE.fullmatch(text):
        # Length, never the value: an overlong input must not become a
        # multi-megabyte error string that lands in the caller's log.
        raise ValueError(f"mpesa: {field_name} must be 5-10 ASCII digits "
                         f"(got {len(text)} characters)")
    return text


def _ip_literals(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Every address *host* should be judged as, or ``[]`` if it is a name.

    An IPv6 zone id ("fe80::1%eth0", percent-encoded as ``%25eth0``) is
    stripped first -- :mod:`ipaddress` cannot parse the scoped form. A
    trailing dot (FQDN root form: ``localhost.`` / ``127.0.0.1.``) is
    stripped too, so a host is judged by its VALUE, never by its DNS
    spelling. An IPv4-mapped literal ("::ffff:127.0.0.1") is unwrapped and
    returned AHEAD of its parent so the embedded v4 address is judged on
    its own and reports the accurate reason; Go reaches the same verdict
    through ``IP.To4()`` and TypeScript through its explicit IPv4-tail
    check.

    Numeric hosts are normalized by :func:`_normalize_numeric_host` BEFORE
    any verdict, because ``ipaddress`` rejects every short spelling and the
    old code then treated them as DNS names. A numeric-shaped host that
    cannot be normalized raises -- fail closed, never silently accepted.
    Unicode ``Cf`` runes are removed first (:func:`_strip_format_chars`):
    they are invisible to ``strip()``/``\\s`` but make ``ipaddress`` reject
    an otherwise-blocked literal, which would otherwise fall through as a
    DNS name.
    """
    text = _strip_format_chars(host).strip()
    # Zone-id strip is IPv6-only (hosts containing ':'): an IPv4-looking
    # host such as "8.8.8.8%09" must NOT be silently normalized to
    # "8.8.8.8" -- the "%" form is not an IPv6 scoped literal.
    if ":" in text:
        zone = text.find("%")
        if zone != -1:
            text = text[:zone]
    text = text.rstrip(".")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        try:
            return [_normalize_numeric_host(text)]
        except _NotNumericHost:
            return []  # not an IP literal -- a DNS name
        # _BadNumericHost propagates to _url(), which rejects with the
        # field name in the message.
    mapped = getattr(ip, "ipv4_mapped", None)
    return [mapped, ip] if mapped is not None else [ip]


def _non_routable_reason(host: str) -> str | None:
    """Why *host* is an internal address literal, else ``None``.

    Consults :data:`_BLOCKED_EXACT` then :data:`_BLOCKED_NETWORKS` after
    :func:`_ip_literals` normalization. DNS names return ``None``: this
    guards the literal host, it is not a DNS-rebinding filter (a name that
    resolves to 127.0.0.1 still passes, exactly as in Go and TypeScript).

    Raises:
        ValueError: *host* is numeric-shaped but unparseable (fail closed).
    """
    for ip in _ip_literals(host):
        reason = _BLOCKED_EXACT.get(ip)
        if reason is not None:
            return reason
        for network, why in _BLOCKED_NETWORKS:
            if ip in network:  # cross-family membership is False, not an error
                return why
    return None


def _is_valid_dns_name(host: str) -> bool:
    """Fail-closed check for the DNS-name branch of :func:`_url`.

    A host that is neither a valid IP literal nor a valid IDNA DNS name must
    never reach a resolver. Previously anything ``ipaddress`` declined was
    assumed to be a name -- so a decorated/invalid spelling of a blocked
    literal (e.g. ``169.254.169.254`` with a trailing invisible ``Cf`` rune)
    was accepted as "DNS" and handed to ``getaddrinfo``. IDNA-encode each
    label, then require strict LDH shape; no value is echoed by the caller.

    C12 hardening on top of the LDH gate:

    * a label carrying a non-ASCII ``Nd`` digit (Arabic-Indic, fullwidth,
      mathematical, ...) is refused outright -- sibling resolvers fold
      some of those spellings to ASCII digits, which would resurrect a
      numeric host this validator judged as a name;
    * a label whose IDNA-FOLDED form is numeric (all ASCII digits, or a
      ``0x`` hex octet) while the original label is not ASCII is refused:
      superscript/circled digits (category ``No``) survive the ``Nd``
      check but fold to digits under IDNA/NFKC. A plain ASCII digit label
      (``123.example.com``) is untouched.
    """
    name = host.rstrip(".")
    if not name or len(name) > 253:
        return False
    for label in name.split("."):
        if not label:
            return False
        if any(not ch.isascii()
               and unicodedata.category(ch) == "Nd" for ch in label):
            return False
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except UnicodeError:  # malformed punycode / unmappable Unicode
            return False
        if (not ascii_label or len(ascii_label) > 63
                or not _DNS_LABEL_RE.fullmatch(ascii_label)
                or ascii_label.startswith("-") or ascii_label.endswith("-")):
            return False
        if not label.isascii():
            folded = ascii_label.lower()
            if folded.isdigit():
                return False
            if (folded.startswith("0x") and len(folded) > 2
                    and all(c in "0123456789abcdef" for c in folded[2:])):
                return False
    return True


def _url(field_name: str, value: str, *, require_https: bool = False) -> None:
    """Absolute, publicly routable http(s) URL.

    Closes the SSRF gap where this validator accepted only a shape check:
    an embedded ``user:pass@`` authority, a bare ``localhost`` and any
    loopback/private/link-local/multicast/other reserved IP literal now fail
    -- including the numeric-IP bypass (``2852039166``, ``0x7f000001``,
    ``017700000001``, ``127.1``), which inet_aton normalization resolves to
    its dotted quad before the blocklist runs. The shape gate runs first so
    a non-http(s) scheme keeps its existing message; ``.port`` is touched
    inside the try so a malformed port is reported as an invalid URL rather
    than exploding at send time. Overlong values are rejected first, by
    length only, so neither the regex nor the error message ever sees the
    raw URL.

    ``require_https`` is the PRODUCTION callback policy: plain HTTP is
    still accepted in sandbox (the historical default), but a client bound
    to :attr:`~mpesa.enums.Environment.PRODUCTION` passes ``True`` through
    every model's ``validate()``. This is a policy on CALLBACK fields only;
    the platform base-URL allowlist is untouched.

    Leading/trailing whitespace is refused explicitly (the regex already
    rejects it, but the dedicated gate gives a precise diagnostic and pins
    the contract for callers who used to rely on implicit trimming). Unicode
    ``Cf`` format characters are refused BEFORE the shape gate: they are
    neither stripped by ``strip()`` nor matched by ``\\s``, and a trailing one
    made a blocked literal look like a DNS name. Finally, a host that is
    neither an IP literal nor a valid IDNA DNS name fails closed here instead
    of reaching a resolver.
    """
    _require_str(field_name, value)
    _check_length(field_name, value, _MAX_URL_BYTES, "bytes")
    if _strip_format_chars(value) != value:
        # Value-free diagnostic: a callback URL can carry a signed token.
        raise ValueError(f"mpesa: {field_name} must not contain Unicode "
                         "format characters")
    if value != value.strip():
        raise ValueError(f"mpesa: {field_name} must not have leading or "
                         "trailing whitespace")
    if not _URL_RE.fullmatch(value):
        raise ValueError(f"mpesa: {field_name} must be an absolute http(s) URL "
                         "without whitespace/control characters")
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port  # ValueError on a non-numeric port
    except ValueError:
        raise ValueError(f"mpesa: {field_name} is not a valid URL") from None
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"mpesa: {field_name} must use the http or https "
                         f"scheme, got {parsed.scheme!r}")
    if require_https and parsed.scheme.lower() != "https":
        # Length-free and value-free: the scheme is already known to be
        # http, so naming it is not a disclosure and gives an actionable fix.
        raise ValueError(f"mpesa: {field_name} must use https in production")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            f"mpesa: {field_name} must not contain embedded credentials")
    if not parsed.netloc:
        raise ValueError(f"mpesa: {field_name} must have a non-empty host")
    host = (parsed.hostname or "").strip()
    if not host or not (port is None or 0 < port <= 65535):
        raise ValueError(f"mpesa: {field_name} must have a valid host")
    # C12: bare ``localhost`` AND every ``*.localhost`` subdomain are
    # refused, judged on the IDNA-folded host as well as the raw one, so a
    # fullwidth spelling that folds to "localhost" cannot slip through as
    # a DNS name. Lookalikes ("localhost.example.com", "not-localhost.com")
    # stay accepted: only a terminal ``localhost`` label is blocked.
    bare_host = host.rstrip(".").lower()
    folded_host = bare_host
    try:
        folded_host = ".".join(
            label.encode("idna").decode("ascii")
            for label in bare_host.split(".")).lower()
    except (UnicodeError, ValueError):
        folded_host = bare_host
    if (bare_host == "localhost" or bare_host.endswith(".localhost")
            or folded_host == "localhost"
            or folded_host.endswith(".localhost")):
        raise ValueError(f"mpesa: {field_name} must not point to localhost")
    try:
        reason = _non_routable_reason(host)
    except ValueError:  # numeric-shaped, unparseable: fail closed
        # Phase 6.4: report the HOST LENGTH only, never its value. A numeric
        # host is an attack payload or a misconfiguration, and either way
        # echoing it into an exception ships it into the caller's logs.
        # "characters" is the single caller-facing cap unit.
        raise ValueError(
            f"mpesa: {field_name} host is numeric but not a valid IP literal "
            f"(got {len(host)} characters)") from None
    if reason is not None:
        raise ValueError(
            f"mpesa: {field_name} must not point to an internal or private "
            f"IP address ({reason})")
    # Fail closed on the DNS branch: every host must be EITHER an IP literal
    # (judged above, and public here) OR a valid IDNA DNS name. A decorated
    # or malformed host that ipaddress declined used to fall through to the
    # resolver as a "name"; this closes that last path.
    # A '%' suffix is a legacy spelling (IPv6 zone ids are stripped inside
    # _ip_literals). Keep "8.8.8.8%09" accepted as a name, but judge the part
    # BEFORE '%' too so a blocked literal cannot hide behind the same trick.
    probe = host.split("%", 1)[0] if ":" not in host else host
    probe_is_ip = False
    if probe != host:
        try:
            probe_reason = _non_routable_reason(probe)
        except ValueError:  # numeric-shaped, unparseable: fail closed
            probe_reason = "invalid numeric host"
        if probe_reason is not None:
            raise ValueError(
                f"mpesa: {field_name} must not point to an internal or private "
                f"IP address ({probe_reason})")
        try:
            probe_is_ip = bool(_ip_literals(probe))
        except ValueError:  # defensive: the blocklist call above judged it
            probe_is_ip = False
    try:
        is_ip_literal = bool(_ip_literals(host))
    except ValueError:  # already rejected above; defensive only
        is_ip_literal = False
    if not is_ip_literal:
        # Only the legacy public-IP spelling may carry a '%' suffix; any
        # other decorated host must be a valid IDNA name to reach a resolver.
        if not probe_is_ip and not _is_valid_dns_name(host):
            raise ValueError(f"mpesa: {field_name} must have a valid host")


def _phone(field_name: str, raw: str) -> str:
    """Normalize a required MSISDN, naming the field on failure.

    The failure reports the LENGTH, never the value: the number is
    caller-supplied PII and the caller will log whatever exception this
    raises, so a malformed number must not travel inside the message
    (``_shortcode``'s documented rule, same reasoning).
    """
    _require_str(field_name, raw)
    try:
        return normalize_phone(raw)
    except ValueError:
        raise ValueError(
            f"mpesa: {field_name} is not a valid Kenyan MSISDN "
            f"(got {len(raw)} characters)"
        ) from None


def _service_limits(service: str, limits: "TransactionLimits | None"
                    ) -> "ServiceLimits":
    """Resolved per-service bounds: caller overrides merged on defaults.

    Service names are the :class:`~mpesa.limits.TransactionLimits` field
    names; anything else (including a mis-spelled one) resolves to
    ``default`` rather than to unlimited, so a new endpoint inherits the
    documented baseline the moment it opts into limiting.

    Always goes through
    :func:`mpesa.limits._resolve_transaction_limits`, so a PARTIAL config
    keeps the Safaricom default for every field the caller left UNSET --
    overriding one service therefore cannot silently disable another's
    ceiling. The function is idempotent, which is what lets the client
    resolve once and pass the result back in.
    """
    resolved = _resolve_transaction_limits(limits)
    bounds = getattr(resolved, service, None)
    if isinstance(bounds, ServiceLimits):
        return bounds
    # Unknown service name: ``default``, already merged against the
    # baseline, rather than unlimited.
    return resolved.default


def _require_ceiling(field_name: str, service: str, amount: int,
                     ceiling: int | None) -> None:
    """Reject *amount* above *ceiling*, naming service and override path.

    The message carries the SERVICE, the configured ceiling and how to
    raise it, because the overwhelmingly likely cause is a merchant tier
    the SDK defaults do not know about -- an error that says only
    "too much money" makes the operator hunt the wrong bug. The value is
    never stringified verbatim from a hostile input: magnitudes are
    bounded before this runs.
    """
    if ceiling is None or amount <= ceiling:
        return
    raise ValueError(
        f"mpesa: {field_name} {amount} exceeds the {ceiling} KES "
        f"per-transaction ceiling configured for the {service} service; "
        f"override it with Config(limits=TransactionLimits({service}="
        f"ServiceLimits(max_per_transaction=<KES>))) -- leave a field "
        f"unset (None) to keep the Safaricom default for it, or set it to "
        f"0 to disable that ceiling entirely")


def _check_transaction_limit(field_name: str, service: str, amount: int,
                             limits: "TransactionLimits | None" = None) -> None:
    """Per-transaction ceiling for *service* (mirrors the daily twin).

    Called from every amount-bearing ``validate()`` BEFORE the model can
    reach a transport, so an over-tier payment fails in-process instead of
    costing an OAuth token and a round-trip. ``limits=None`` means the
    documented defaults, never "unchecked".
    """
    _require_ceiling(field_name, service, amount,
                     _resolved_max(
                         _service_limits(service, limits)
                         .max_per_transaction))


def _amount_int(field_name: str, amount: Any) -> int:
    """Strict positive integer amount, bounded by the MAGNITUDE guard.

    Bools are refused up front (``bool`` is an ``int`` subclass, and
    ``True`` used to serialize as ``1``), floats are refused (money on
    these endpoints is whole-number KES), and the magnitude is capped at
    :data:`_MAGNITUDE_GUARD` -- a Python int is unbounded, so ``10**5000``
    otherwise serialized straight into the request body.

    The BUSINESS ceiling is NOT here: it is per-merchant and arrives from
    :data:`~mpesa.limits.DEFAULT_TRANSACTION_LIMITS` (or ``Config.limits``)
    via :func:`_check_transaction_limit`. Conflating the two is what
    previously capped a freshly-upgraded B2C merchant at the figure
    documented for a brand-new one.
    """
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise ValueError(f"mpesa: {field_name} must be a whole number")
    if amount <= 0:
        raise ValueError(
            f"mpesa: {field_name} must be a positive whole number, got {amount}")
    if amount > _MAGNITUDE_GUARD:
        # Approximate digit count, NEVER str(amount): converting a 5000-digit
        # int trips CPython's 4300-digit guard and would turn this clean
        # rejection into an unreadable crash.
        digits = abs(amount).bit_length() * 30103 // 100000
        raise ValueError(f"mpesa: {field_name} exceeds the magnitude ceiling "
                         f"of {_MAGNITUDE_GUARD} KES (got ~{digits} digits) -- "
                         f"not a merchant tier; the configured tier ceiling "
                         f"is enforced separately")
    return amount


def _clean(payload: dict[str, Any]) -> dict[str, Any]:
    """omitempty parity: drop None and empty strings ONLY -- ints stay."""
    return {k: v for k, v in payload.items()
            if not (v is None or (isinstance(v, str) and not v))}


def _sentinel() -> Any:
    return dataclasses.field(default=False, init=False, repr=False, compare=False)


def _safe(model: Any, *shown: str) -> str:
    """Shared credential-safe renderer used by every sync model's repr.

    Mirrors ``mpesa.requests_async._safe``: shows only the whitelisted
    fields and marks everything else REDACTED, so a repr never leaks
    callback URLs (which can embed signed tokens) into logs or tracebacks.
    Each shown value is additionally scrubbed for PII-shaped tokens: a
    whitelisted field can still carry a hostile MSISDN/receipt, and the
    renderer is the last boundary before a log sink.
    """
    body = ", ".join(f"{name}={safe_repr(getattr(model, name))}"
                     for name in shown)
    return f"<{type(model).__name__}({body}, credentials=REDACTED)>"


def _ensure_validated(model: Any) -> None:
    if not model._validated:
        raise RuntimeError("mpesa: call validate() before to_payload()")


@dataclass
class STKPushRequest:
    """Lipa na M-Pesa Online prompt (docs/apis/stk-push.md); normalizes
    MSISDNs in place. No Password/Timestamp fields -- the client injects
    both from ONE EAT instant (two-clock bug). Usage::

        req = STKPushRequest(business_short_code="174379",
                             transaction_type=TransactionType.CUSTOMER_PAY_BILL_ONLINE,
                             amount=1, party_a="0722000000", party_b="174379",
                             phone_number="0722000000", call_back_url=CB_URL,
                             account_reference="Order001", transaction_desc="pay")
        req.validate(); payload = req.to_payload()
    """

    business_short_code: str = ""
    transaction_type: TransactionType | str | None = None
    amount: int = 0
    party_a: str = ""
    party_b: str = ""
    phone_number: str = ""
    call_back_url: str = ""
    account_reference: str = ""
    transaction_desc: str = ""
    _validated: bool = _sentinel()

    def __repr__(self) -> str:
        return _safe(self, "business_short_code", "amount",
                     "account_reference")

    def validate(self, limits: "TransactionLimits | None" = None,
                 *, require_https: bool = False) -> None:
        """Every documented constraint; TransactionType has NO default.

        ``limits`` is the per-merchant tier (``None`` keeps
        :data:`~mpesa.limits.DEFAULT_TRANSACTION_LIMITS`); the
        per-transaction ceiling is applied here so an over-tier payment
        fails in-process, before any transport call.
        """
        self.business_short_code = _shortcode(
            "BusinessShortCode", self.business_short_code)
        tt = _enum_value(self.transaction_type)
        if tt is None or tt == "":
            raise ValueError("mpesa: TransactionType is required "
                             "(CustomerPayBillOnline | CustomerBuyGoodsOnline)")
        allowed = (TransactionType.CUSTOMER_PAY_BILL_ONLINE.value,
                   TransactionType.CUSTOMER_BUY_GOODS_ONLINE.value)
        if tt not in allowed:
            raise ValueError(
                f"mpesa: TransactionType {_value_detail(tt)} not in "
                "{CustomerPayBillOnline, CustomerBuyGoodsOnline}")
        # _amount_int enforces positivity, whole-numberness and the
        # MAGNITUDE guard; the tier ceiling comes from limits via
        # _check_transaction_limit, which names service and override path.
        _amount_int("Amount", self.amount)
        _check_transaction_limit("Amount", "stk", self.amount, limits)
        self.party_a = _phone("PartyA", self.party_a)
        self.phone_number = _phone("PhoneNumber", self.phone_number)
        _url("CallBackURL", self.call_back_url, require_https=require_https)
        # PartyB is not shape-validated here (documented divergence: the
        # gateway owns its shortcode rule in Python), but it must at least
        # be a string when supplied -- "" means "use BusinessShortCode".
        _require_str("PartyB", self.party_b)
        _require("AccountReference", self.account_reference)
        self.account_reference = _free_text(
            "AccountReference", self.account_reference, 12)
        _require("TransactionDesc", self.transaction_desc)
        self.transaction_desc = _free_text(
            "TransactionDesc", self.transaction_desc, 13)
        self._validated = True

    def to_payload(self) -> dict[str, Any]:
        """Wire-exact body; Password/Timestamp deliberately absent."""
        _ensure_validated(self)
        return _clean({
            "BusinessShortCode": self.business_short_code,
            "TransactionType": _enum_value(self.transaction_type),
            "Amount": self.amount, "PartyA": self.party_a, "PartyB": self.party_b,
            "PhoneNumber": self.phone_number, "CallBackURL": self.call_back_url,
            "AccountReference": self.account_reference,
            "TransactionDesc": self.transaction_desc,
        })


@dataclass
class STKQueryRequest:
    """STK Push outcome query (docs/apis/stk-query.md); Password/Timestamp
    are client-injected and bind to ``business_short_code`` when overridden.

    Example::

        req = STKQueryRequest(business_short_code="174379",
                              checkout_request_id="ws_CO_191220191020363925")
        req.validate(); payload = req.to_payload()
    """

    business_short_code: str = ""
    checkout_request_id: str = ""
    _validated: bool = _sentinel()

    def __repr__(self) -> str:
        # CheckoutRequestID can carry a hostile identifier -- never show it.
        return _safe(self, "business_short_code")

    def validate(self, limits: "TransactionLimits | None" = None,
                 *, require_https: bool = False) -> None:
        # No amount to bound: the parameter exists so the client can call
        # validate(limits=...) uniformly across every model (see the
        # PARITY CONTRACT in requests_async.py).
        self.business_short_code = _shortcode(
            "BusinessShortCode", self.business_short_code)
        _require("CheckoutRequestID", self.checkout_request_id)
        _printable("CheckoutRequestID", self.checkout_request_id, 64)
        self._validated = True

    def to_payload(self) -> dict[str, Any]:
        _ensure_validated(self)
        return _clean({"BusinessShortCode": self.business_short_code,
                       "CheckoutRequestID": self.checkout_request_id})


@dataclass
class C2BRegisterRequest:
    """Register validation/confirmation callbacks, v2 (docs/apis/c2b.md).

    Example::

        req = C2BRegisterRequest(short_code="600992",
                                 response_type=ResponseType.COMPLETED,
                                 confirmation_url="https://a.com/confirm",
                                 validation_url="https://a.com/validate")
        req.validate()
    """

    short_code: str = ""
    response_type: ResponseType | str | None = None
    confirmation_url: str = ""
    validation_url: str = ""
    _validated: bool = _sentinel()

    def __repr__(self) -> str:
        return _safe(self, "short_code")

    def validate(self, limits: "TransactionLimits | None" = None,
                 *, require_https: bool = False) -> None:
        # URL registration carries no amount; ``limits`` is accepted for a
        # uniform client-side call only (see requests_async PARITY CONTRACT).
        rt = _enum_value(self.response_type)
        if rt not in (ResponseType.COMPLETED.value,
                      ResponseType.CANCELLED.value):
            raise ValueError(
                f"mpesa: ResponseType {_value_detail(rt)} must be "
                "Completed or Cancelled")
        self.short_code = _shortcode("ShortCode", self.short_code)
        _url("ConfirmationURL", self.confirmation_url,
             require_https=require_https)
        _url("ValidationURL", self.validation_url,
             require_https=require_https)
        self._validated = True

    def to_payload(self) -> dict[str, Any]:
        _ensure_validated(self)
        return _clean({"ShortCode": self.short_code,
                       "ResponseType": _enum_value(self.response_type),
                       "ConfirmationURL": self.confirmation_url,
                       "ValidationURL": self.validation_url})


@dataclass
class C2BSimulateRequest:
    """Fake inbound payment -- SANDBOX ONLY (docs/apis/c2b.md);
    BillRefNumber mandatory iff the paybill command is chosen.

    Example::

        req = C2BSimulateRequest(short_code="600992",
                                 command_id=CommandID.C2B_PAYBILL_ONLINE,
                                 amount=10, msisdn="0712345678",
                                 bill_ref_number="acct-1")
        req.validate()
    """

    short_code: str = ""
    command_id: CommandID | str | None = None
    amount: int = 0
    msisdn: str = ""
    bill_ref_number: str = ""
    _validated: bool = _sentinel()

    def __repr__(self) -> str:
        # Msisdn is caller PII and BillRefNumber may carry a receipt-like
        # token: the whitelist shows neither.
        return _safe(self, "short_code", "amount")

    def validate(self, limits: "TransactionLimits | None" = None,
                 *, require_https: bool = False) -> None:
        cmd = _enum_value(self.command_id)
        allowed = (TransactionType.CUSTOMER_PAY_BILL_ONLINE.value,
                   TransactionType.CUSTOMER_BUY_GOODS_ONLINE.value)
        if cmd not in allowed:
            raise ValueError(
                f"mpesa: simulate CommandID {_value_detail(cmd)} not in "
                "{CustomerPayBillOnline, CustomerBuyGoodsOnline}")
        self.short_code = _shortcode("ShortCode", self.short_code)
        _amount_int("simulate Amount", self.amount)
        _check_transaction_limit("simulate Amount", "c2b", self.amount, limits)
        self.msisdn = _phone("Msisdn", self.msisdn)
        # minimum=0: BillRefNumber is mandatory IFF the paybill command is
        # chosen (docs/apis/c2b.md), so the free-text LENGTH rule must not
        # make it mandatory for Buy Goods as well. The explicit _require
        # below carries the command-dependent part.
        self.bill_ref_number = _free_text(
            "BillRefNumber", self.bill_ref_number, 32, minimum=0)
        if cmd == TransactionType.CUSTOMER_PAY_BILL_ONLINE.value:
            _require("BillRefNumber", self.bill_ref_number)
        self._validated = True

    def to_payload(self) -> dict[str, Any]:
        _ensure_validated(self)
        return _clean({"ShortCode": self.short_code,
                       "CommandID": _enum_value(self.command_id),
                       "Amount": self.amount, "Msisdn": self.msisdn,
                       "BillRefNumber": self.bill_ref_number})


@dataclass
class QRCodeRequest:
    """Dynamic M-PESA QR generation (docs/apis/dynamic-qr.md); ``RefNo``
    stays un-aliased and Size accepts ASCII digits only.

    Example::

        req = QRCodeRequest(merchant_name="TEST SUPERMARKET",
                            ref_no="Invoice Test", amount=1,
                            trx_code=QRTrxCode.BUY_GOODS, cpi="174379", size="300")
        req.validate()
    """

    merchant_name: str = ""
    ref_no: str = ""
    amount: int = 0
    trx_code: QRTrxCode | str | None = None
    cpi: str = ""
    size: str = ""
    _validated: bool = _sentinel()

    def __repr__(self) -> str:
        # MerchantName/RefNo are free text and can echo payer identifiers.
        return _safe(self, "amount")

    def validate(self, limits: "TransactionLimits | None" = None,
                 *, require_https: bool = False) -> None:
        _require("MerchantName", self.merchant_name)
        _require("RefNo", self.ref_no)
        # Printable gate + length caps (Go/TS aligned): control runes are
        # refused and the values stay bounded. The wire values are NOT
        # trimmed here (MerchantName/RefNo pass through verbatim).
        _printable("MerchantName", self.merchant_name, 100)
        _printable("RefNo", self.ref_no, 64)
        _amount_int("QR Amount", self.amount)
        # QR spends its OWN tier bucket (mpesa.limits) for BOTH bounds --
        # the per-transaction check and the daily accrual -- so one
        # service never resolves to two different ceilings inside one
        # engine. Resolving it to ``default`` instead made a raised QR
        # tier honoured on one bound and ignored on the other.
        _check_transaction_limit("QR Amount", "qr", self.amount, limits)
        # Value-free on arrival: never hand an arbitrary object to the enum
        # constructor (its error path reprs the value: a hostile __repr__
        # can raise or leak unbounded text into a logged message). Only a
        # real str is coerced; anything else reports its type only.
        raw_trx = _enum_value(self.trx_code)
        if isinstance(raw_trx, str):
            try:
                self.trx_code = QRTrxCode(raw_trx)
            except ValueError:
                raise ValueError(
                    f"mpesa: TrxCode {_value_detail(raw_trx)} not in "
                    "{BG, WA, PB, SM, SB}") from None
        else:
            raise ValueError(
                f"mpesa: TrxCode {_value_detail(raw_trx)} not in "
                "{BG, WA, PB, SM, SB}")
        _require_str("CPI", self.cpi)
        cpi = self.cpi.strip()
        # Length, never the value: an overlong input must not become a
        # multi-megabyte error string that lands in the caller's log.
        if not (5 <= len(cpi) <= _QR_FIELD_MAX_CHARS) or not cpi.isdigit() \
                or not cpi.isascii():
            raise ValueError(f"mpesa: CPI must be 5-12 ASCII digits "
                             f"(got {len(cpi)} characters)")
        _require_str("Size", self.size)
        size = self.size.strip()
        # Length-capped exactly like the CPI bound above: without a cap a
        # multi-MB digit string passed every existing gate and serialized
        # verbatim into the payload (Size is a pixel dimension, "300").
        if (not (size.isascii() and size.isdigit())
                or len(size) > _QR_FIELD_MAX_CHARS or int(size) <= 0):
            raise ValueError(f"mpesa: Size must be a positive integer of at "
                             f"most {_QR_FIELD_MAX_CHARS} digits (got "
                             f"{len(size)} characters)")
        self.cpi, self.size = cpi, size
        self._validated = True

    def to_payload(self) -> dict[str, Any]:
        _ensure_validated(self)
        return {"MerchantName": self.merchant_name, "RefNo": self.ref_no,
                "Amount": self.amount, "TrxCode": _enum_value(self.trx_code),
                "CPI": self.cpi, "Size": self.size}


# ---------------------------------------------------------------------
# Bill Manager (docs/apis/bill-manager.md) -- no SecurityCredential
# ---------------------------------------------------------------------

def _payer_number_if_set(field_name: str, value: str) -> str:
    """Optional MSISDN normalisation: empty means "not supplied".

    ``_clean`` already drops the empty string from the payload, so the
    unset case costs nothing here; only a SUPPLIED value is normalized
    (mirroring ``TransactionStatusRequest``'s optional ``IdentifierType``
    branch). Never call ``_phone`` unconditionally: an optional field must
    not make an empty value a validation error (lesson D4). A non-str
    value (None/int/bytes) is rejected by type BEFORE any ``.strip()`` --
    ``(value or "").strip()`` used to raise AttributeError for those.
    """
    _require_str(field_name, value)
    if not value.strip():
        return ""
    return _phone(field_name, value)


def _optional_free_text(field_name: str, value: str, cap: int) -> str:
    """Optional free text: empty passes through untouched (D4 lesson).

    Non-str values are rejected by type first (see
    :func:`_payer_number_if_set`); ``""``/whitespace-only means unset.
    """
    _require_str(field_name, value)
    if not value.strip():
        return ""
    return _free_text(field_name, value, cap)


def _bill_ref_number(field_name: str, value: str) -> str:
    """BillRefNumber: REQUIRED, trimmed, printable-bounded, free text.

    Same 32-char cap ``C2BSimulateRequest`` applies to BillRefNumber, so
    the two models cannot disagree on what a bill reference is.
    """
    _require(field_name, value)
    return _free_text(field_name, value, 32)


@dataclass
class BillRegisterRequest:
    """Register a bill on Bill Manager (docs/apis/bill-manager.md):
    ``POST /mpesa/billmanager/v1/register``. No credential -- the
    shortcode owns the bill.

    ``PayerNumber``/``PayerName`` are OPTIONAL and both are PII: they are
    kept out of the repr (``_safe`` whitelist) while ``BillRefNumber``
    stays visible -- it is the identifier a caller joins on, not a
    secret. CallBackURL is redacted per the C2B pattern (it can embed a
    signed token).

    Usage::

        req = BillRegisterRequest(bill_ref_number="INV-001", bill_name="Invoice 001",
                                  amount=1000, expiry_date="2024-12-31",
                                  call_back_url=CB)
        req.validate(); payload = req.to_payload()
    """

    short_code: str = ""
    bill_ref_number: str = ""
    bill_name: str = ""
    amount: int = 0
    expiry_date: str = ""
    call_back_url: str = ""
    payer_number: str = ""
    payer_name: str = ""
    _validated: bool = _sentinel()

    def __repr__(self) -> str:
        # Payer identity (name, phone) is PII and is NOT whitelisted;
        # BillRefNumber is a join key and stays visible.
        return _safe(self, "short_code", "bill_ref_number", "amount")

    def validate(self, limits: "TransactionLimits | None" = None,
                 *, require_https: bool = False) -> None:
        self.short_code = _shortcode("ShortCode", self.short_code)
        self.bill_ref_number = _bill_ref_number("BillRefNumber", self.bill_ref_number)
        _require("BillName", self.bill_name)
        self.bill_name = _free_text("BillName", self.bill_name, 64)
        _amount_int("Bill Amount", self.amount)
        _check_transaction_limit("Bill Amount", "bill", self.amount, limits)
        _require("ExpiryDate", self.expiry_date)
        # Shape only (printable, length-capped): a strict YYYY-MM-DD
        # parse is deliberately NOT here -- see docs follow-up.
        _printable("ExpiryDate", self.expiry_date, 10)
        _url("CallBackURL", self.call_back_url, require_https=require_https)
        self.payer_number = _payer_number_if_set("PayerNumber", self.payer_number)
        self.payer_name = _optional_free_text("PayerName", self.payer_name, 64)
        self._validated = True

    def to_payload(self) -> dict[str, Any]:
        _ensure_validated(self)
        return _clean({
            "ShortCode": self.short_code,
            "BillRefNumber": self.bill_ref_number,
            "BillName": self.bill_name, "Amount": self.amount,
            "ExpiryDate": self.expiry_date,
            "CallBackURL": self.call_back_url,
            "PayerNumber": self.payer_number, "PayerName": self.payer_name,
        })


@dataclass
class BillQueryRequest:
    """Look up one bill (docs/apis/bill-manager.md):
    ``POST /mpesa/billmanager/v1/query``. Two keys, no amount, no URL.

    Usage::

        req = BillQueryRequest(bill_ref_number="INV-001"); req.validate()
    """

    short_code: str = ""
    bill_ref_number: str = ""
    _validated: bool = _sentinel()

    def __repr__(self) -> str:
        return _safe(self, "short_code", "bill_ref_number")

    def validate(self, limits: "TransactionLimits | None" = None,
                 *, require_https: bool = False) -> None:
        # No amount (a query reports one, it never sends one): ``limits``
        # is accepted only for the uniform client-side call.
        self.short_code = _shortcode("ShortCode", self.short_code)
        self.bill_ref_number = _bill_ref_number("BillRefNumber", self.bill_ref_number)
        self._validated = True

    def to_payload(self) -> dict[str, Any]:
        _ensure_validated(self)
        return _clean({"ShortCode": self.short_code,
                       "BillRefNumber": self.bill_ref_number})


@dataclass
class BillUpdateRequest:
    """Amend one bill (docs/apis/bill-manager.md):
    ``POST /mpesa/billmanager/v1/update``.

    EVERY field beyond ``ShortCode``/``BillRefNumber`` is OPTIONAL and an
    omitted one is OMITTED from the payload, not sent as zero/empty --
    partial updates are the point of the endpoint, and Safaricom would
    otherwise read ``"Amount": 0`` as "set the amount to nothing".
    ``Amount`` therefore normalizes its unset state to ``None`` (ints
    survive ``_clean`` by design, see :func:`_clean`), while the optional
    string fields keep the empty-string convention.

    Usage::

        req = BillUpdateRequest(bill_ref_number="INV-001", amount=1500)
        req.validate(); payload = req.to_payload()
    """

    short_code: str = ""
    bill_ref_number: str = ""
    # None/0 is the "not supplied" sentinel validate() normalizes to None,
    # which _clean then drops from the payload; 0 also keeps the historical
    # call sites working, so the reachable values are None | int.
    amount: int | None = 0
    expiry_date: str = ""
    call_back_url: str = ""
    payer_number: str = ""
    payer_name: str = ""
    _validated: bool = _sentinel()

    def __repr__(self) -> str:
        return _safe(self, "short_code", "bill_ref_number", "amount")

    def validate(self, limits: "TransactionLimits | None" = None,
                 *, require_https: bool = False) -> None:
        self.short_code = _shortcode("ShortCode", self.short_code)
        self.bill_ref_number = _bill_ref_number("BillRefNumber", self.bill_ref_number)
        if self.amount:
            _amount_int("Bill Amount", self.amount)
            _check_transaction_limit("Bill Amount", "bill", self.amount, limits)
        else:
            # Unset means "leave the amount alone": _clean drops None but
            # would keep int 0, which would overwrite the bill's amount.
            self.amount = None
        # Blank-and-omit, not blank-and-send-spaces (Go/TS parity): a
        # whitespace-only value is "not supplied", so normalize it to "" and
        # let _clean drop the key. A supplied value is still shape-checked.
        self.expiry_date = _optional_free_text(
            "ExpiryDate", self.expiry_date, 10)
        _require_str("CallBackURL", self.call_back_url)
        if self.call_back_url.strip():
            _url("CallBackURL", self.call_back_url, require_https=require_https)
        else:
            self.call_back_url = ""
        self.payer_number = _payer_number_if_set("PayerNumber", self.payer_number)
        self.payer_name = _optional_free_text("PayerName", self.payer_name, 64)
        self._validated = True

    def to_payload(self) -> dict[str, Any]:
        _ensure_validated(self)
        return _clean({
            "ShortCode": self.short_code,
            "BillRefNumber": self.bill_ref_number, "Amount": self.amount,
            "ExpiryDate": self.expiry_date,
            "CallBackURL": self.call_back_url,
            "PayerNumber": self.payer_number, "PayerName": self.payer_name,
        })


@dataclass
class BillDeleteRequest:
    """Retire one bill (docs/apis/bill-manager.md):
    ``POST /mpesa/billmanager/v1/delete``. Two keys, nothing optional.

    Usage::

        req = BillDeleteRequest(bill_ref_number="INV-001"); req.validate()
    """

    short_code: str = ""
    bill_ref_number: str = ""
    _validated: bool = _sentinel()

    def __repr__(self) -> str:
        return _safe(self, "short_code", "bill_ref_number")

    def validate(self, limits: "TransactionLimits | None" = None,
                 *, require_https: bool = False) -> None:
        self.short_code = _shortcode("ShortCode", self.short_code)
        self.bill_ref_number = _bill_ref_number("BillRefNumber", self.bill_ref_number)
        self._validated = True

    def to_payload(self) -> dict[str, Any]:
        _ensure_validated(self)
        return _clean({"ShortCode": self.short_code,
                       "BillRefNumber": self.bill_ref_number})
