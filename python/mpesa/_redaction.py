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
_MSISDN_RE = re.compile(r"254[17]\d{8}", re.ASCII)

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
    r"(?<![A-Za-z0-9])"
    r"(?=[A-Z0-9]{6,12})"
    r"(?=(?:[A-Z0-9]*[A-Z]){2})"
    r"(?=[A-Z0-9]*[0-9])"
    r"[A-Z0-9]{6,12}"
    r"(?![A-Za-z0-9])"
)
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
    return _RECEIPT_RE.sub(_REDACTED, text)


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
