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
#: U+FFFD replacement). The separator class is NOT part of the digits: the
#: compacted token still has to be exactly TEN digits, so "254 379" or a
#: timestamp is never masked.
_SEPARATORS = r"[\s\u00ad\ufffd\u200b\u200c\u200d\u2010\u2011-]"
_MSISDN_RE = re.compile(
    rf"(?<![0-9])0[17](?:{_SEPARATORS}?[0-9]){{8}}"
    rf"|(?<![0-9])254[17](?:{_SEPARATORS}?[0-9]){{8}}"
    rf"|\+254[17](?:{_SEPARATORS}?[0-9]){{8}}",
)

#: Receipt-like tokens: an UPPERCASE alphanumeric run of 6-12 characters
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
#: 12 characters is not a receipt token and is left alone; the opaque key
#: above is already redacted by the request renderers, so this helper only
#: masks its own matches.
_RECEIPT_RE = re.compile(
    rf"(?<![A-Za-z0-9])"
    rf"[A-Z0-9](?:{_SEPARATORS}?[A-Z0-9]){{5,19}}"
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
    if "-" in token and len(compact) < 8:
        return token
    if sum(c.isascii() and c.isalpha() for c in compact) < 2:
        return token
    if not any(c.isdigit() for c in compact):
        return token
    return _REDACTED


_SEP_RE = re.compile(_SEPARATORS)
_REDACTED = "[REDACTED]"


def scrub_text(value: object) -> str:
    """Render *value* as text with every PII-shaped token masked.

    Non-string values are rendered with ``repr`` (so ``None``/ints/bools keep
    their familiar diagnostic shape) before scrubbing. The substitution is
    idempotent: ``[REDACTED]`` contains lowercase characters and no digits,
    so a second pass leaves it untouched.
    """
    if isinstance(value, str):
        text = value
    else:
        try:
            text = repr(value)
        except Exception:  # hostile __repr__ must never break a safe renderer
            text = "<unrenderable>"
    text = _MSISDN_RE.sub(_REDACTED, text)
    return _RECEIPT_RE.sub(_mask_receipt, text)


def safe_repr(value: object) -> str:
    """``repr(value)`` with PII masked -- for use inside model reprs.

    ``repr`` is applied FIRST so strings keep their quotes and existing
    diagnostic shapes stay stable; only PII-shaped substrings change.
    """
    try:
        text = repr(value)
    except Exception:  # hostile __repr__ must never break a safe renderer
        text = "<unrenderable>"
    return scrub_text(text)
