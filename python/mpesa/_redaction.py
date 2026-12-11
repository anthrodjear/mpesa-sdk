"""Single source for PII-safe rendering across every Python surface.

``repr``, ``__str__``, ``log_safe()`` and SDK error text all end up in logs,
APM traces and crash dumps. A Kenyan MSISDN (``2547`` + eight digits) and an
M-PESA receipt/transaction token are caller data, not diagnostics, so no safe
renderer may emit them verbatim -- even when they were placed in a field the
renderer otherwise considers safe (whitelists are a first line of defence,
not the last).

This module is deliberately dependency-free: ``exceptions``, ``coercion`` and
the model modules can all import it without an import cycle.

Boundary (same as :mod:`mpesa.config`): these helpers sanitise TEXT, not
objects. ``dataclasses.asdict``/pickle of a model still carry the raw values;
callers must render through these helpers (or a model's ``log_safe()``) at the
logging boundary.
"""

from __future__ import annotations

import re
import unicodedata

__all__ = ["scrub_text", "safe_repr", "PII_FIELDS"]

#: Wire/Python field names that carry a payer MSISDN or equivalent personal
#: identifier. MSISDN-bearing fields are excluded from every renderer's
#: whitelist; on B2B/Tax/B2C, ``PartyA``/``PartyB`` carry a SHORTCODE and stay
#: visible (existing published reprs), but value-level scrubbing still runs
#: on them. Aliases cover both wire (PascalCase) and Python (snake_case)
#: spellings across all three request families.
PII_FIELDS = frozenset({
    "PartyA", "party_a", "PartyB", "party_b",
    "PhoneNumber", "phone_number", "Msisdn", "msisdn",
    "PayerNumber", "payer_number", "PayerName", "payer_name",
    "ReceiverPartyPublicName", "CustomerMessage",
})

#: Kenyan MSISDNs in normalized gateway form. ``2541`` (paybill-side) is
#: covered as well as ``2547``; no word guard -- a number embedded in a
#: longer caller string is still PII and must be masked there too.
#: The gap between digits tolerates the separators a malformed/log-formatted
#: gateway echo can insert (space, hyphen, en/em dash, soft hyphen, ZWSP,
#: word joiner, BOM, U+FFFD replacement). ZERO OR MORE separators may sit
#: between ANY two digits, including inside the ``254``/``0`` prefixes and
#: after a leading ``+`` (C11 grammar, shared with the Go/TypeScript
#: engines). The separator class is NOT part of the digits: the compacted
#: token still has to be exactly TEN digits with a ``254[17]``/``0[17]``
#: prefix, so "254 379", dotted codes ("401.003.01" -- '.' is not a
#: separator), shortcodes and timestamps are never masked.
_SEPARATORS = r"[\s\u00ad\ufffd\u200b\u200c\u200d\u2010\u2011\u2013\u2014\u2060\ufeff-]"
_MSISDN_RE = re.compile(
    rf"(?<![0-9])0{_SEPARATORS}*[17](?:{_SEPARATORS}*[0-9]){{8}}"
    rf"|(?<![0-9])2{_SEPARATORS}*5{_SEPARATORS}*4{_SEPARATORS}*[17]"
    rf"(?:{_SEPARATORS}*[0-9]){{8}}"
    rf"|\+{_SEPARATORS}*2{_SEPARATORS}*5{_SEPARATORS}*4{_SEPARATORS}*[17]"
    rf"(?:{_SEPARATORS}*[0-9]){{8}}",
)

#: Receipt-like tokens: an UPPERCASE alphanumeric run of 6-20 characters
#: carrying at least TWO letters AND one digit (the shape of Safaricom
#: receipts/transaction IDs such as ``NLJ7RT61SV``). Deliberately excludes:
#: * all-digit runs (shortcodes, amounts) -- no letter;
#: * quarter-style wire values ("2024Q3") -- only one letter, and callers
#:   rely on those staying visible in reprs;
#: * mixed/lower-case identifiers ("Order42", environment names) -- not
#:   receipt-shaped, and existing safe-renderer tests pin them verbatim;
#: * the digit-only / lower-case segments of opaque keys
#:   ("AG_20191219_000043f...") -- a segment must itself be receipt-shaped.
#: The boundary classes are strictly ALPHANUMERIC: an underscore is a
#: separator, not a token character, so the shape matches anywhere inside a
#: longer identifier (``ws_CO_NLJ7RT61SV``, ``NLJ7RT61SV_1``,
#: ``AG_20191219_NLJ7RT61SV``). A contiguous alphanumeric run longer than
#: 20 characters is not a receipt token and is left alone; the opaque key
#: above is already redacted by the request renderers, so this helper only
#: masks its own matches.
_RECEIPT_RE = re.compile(
    rf"(?<![A-Za-z0-9])"
    rf"[A-Z0-9](?:{_SEPARATORS}*[A-Z0-9]){{5,19}}"
    rf"(?![A-Za-z0-9])"
)


def _mask_receipt(match: re.Match[str]) -> str:
    """Mask a receipt-shaped run even when a separator splits it.

    The separator-tolerant match above is deliberately wide; this callback
    compactes the run and applies the ORIGINAL "receipt shape" rules, so
    quarter-style values ("2024Q3"), short service names and lowercase opaque
    keys keep their existing safe-repr behaviour.
    """
    token = match.group(0)
    compact = _SEP_RE.sub("", token)
    if not 6 <= len(compact) <= 20:
        return token
    # Hyphen-joined short runs ("INV-001") are identifiers, not receipts.
    # The en/em-dash and hyphen variants in the separator class get the
    # same exemption; a dash-split RECEIPT is 8+ compacted chars and still
    # masks ("NLJ7-RT61SV" -> 10).
    if len(compact) < 8 and any(d in token for d in "-\u2010\u2011\u2013\u2014"):
        return token
    if sum(c.isascii() and c.isalpha() for c in compact) < 2:
        return token
    if not any(c.isdigit() for c in compact):
        return token
    return _REDACTED


_SEP_RE = re.compile(_SEPARATORS)
_REDACTED = "[REDACTED]"
#: Unicode general categories stripped at every render/log_safe boundary
#: (C9): ``Cc`` controls (newlines, ANSI escapes), ``Cf`` format runes
#: (zero-width/BOM), and ``Zl``/``Zp`` line/paragraph separators, which log
#: viewers render as real line breaks. Stripping runs BEFORE the PII pass,
#: so a token split by a control rune joins up and still masks.
_CONTROL_CATS = frozenset({"Cc", "Cf", "Zl", "Zp"})


def _strip_controls(text: str) -> str:
    return "".join(
        ch for ch in text if unicodedata.category(ch) not in _CONTROL_CATS)


def _scrub_string(text: str) -> str:
    """Control-strip, then mask every PII-shaped token in *text*."""
    cleaned = _strip_controls(text)
    cleaned = _MSISDN_RE.sub(_REDACTED, cleaned)
    return _RECEIPT_RE.sub(_mask_receipt, cleaned)


def _scrub_value(value: object, depth: int = 0,
                 _seen: set[int] | None = None) -> object:
    """A copy of *value* with every contained string scrubbed RAW.

    Strings are scrubbed before any ``repr`` sees them: ``repr`` escapes
    invisible separators (U+200B becomes the six characters ``\\u200b``),
    which would otherwise hide a separator-split MSISDN/receipt from the
    scrubber. Containers are rebuilt element-wise.

    FAIL-CLOSED limits (fix round R1 F7/R2 F3): past the depth cap, and
    on revisiting a container already on the current path (a cycle), the
    result is the ``[REDACTED]`` marker -- never the untouched value,
    whose raw strings ``repr`` would escape back into leakable text
    (including sibling tokens of a cyclic container). ``_seen`` tracks
    only the current PATH: a shared-but-acyclic sub-container (a DAG) is
    scrubbed afresh at every occurrence. Scalars at shallow depth pass
    through unchanged.
    """
    if depth > 32:
        return _REDACTED
    if isinstance(value, str):
        return _scrub_string(value)
    if isinstance(value, (list, tuple, dict, set, frozenset)):
        if _seen is None:
            _seen = set()
        marker = id(value)
        if marker in _seen:
            return _REDACTED
        _seen.add(marker)
        try:
            if isinstance(value, list):
                return [_scrub_value(item, depth + 1, _seen)
                        for item in value]
            if isinstance(value, tuple):
                return tuple(_scrub_value(item, depth + 1, _seen)
                             for item in value)
            if isinstance(value, dict):
                return {_scrub_value(k, depth + 1, _seen):
                        _scrub_value(v, depth + 1, _seen)
                        for k, v in value.items()}
            return type(value)(_scrub_value(item, depth + 1, _seen)
                               for item in value)
        finally:
            _seen.discard(marker)
    return value


def scrub_text(value: object) -> str:
    """Render *value* as text with every PII-shaped token masked.

    Non-string values are rendered with ``repr`` (so ``None``/ints/bools keep
    their familiar diagnostic shape); contained strings are scrubbed RAW
    first (see :func:`_scrub_value`). Control classes (``Cc``/``Cf``/
    ``Zl``/``Zp``) are stripped at this render boundary, so every
    ``log_safe()`` built on this helper is single-line safe. The
    substitution is idempotent: ``[REDACTED]`` contains lowercase
    characters and no digits, so a second pass leaves it untouched.
    """
    if isinstance(value, str):
        return _scrub_string(value)
    try:
        text = repr(_scrub_value(value))
    except Exception:  # hostile __repr__ must never break a safe renderer
        return "<unrenderable>"
    return _scrub_string(text)


def safe_repr(value: object) -> str:
    """``repr(value)`` with PII masked -- for use inside model reprs.

    The value is scrubbed RAW first (strings and strings inside
    containers), and only then rendered with ``repr`` so strings keep
    their quotes and existing diagnostic shapes stay stable. Scrubbing
    after ``repr`` alone would miss separator-split tokens, because
    ``repr`` escapes the very invisibles that split them.
    """
    try:
        text = repr(_scrub_value(value))
    except Exception:  # hostile __repr__ must never break a safe renderer
        return "<unrenderable>"
    return _scrub_string(text)
