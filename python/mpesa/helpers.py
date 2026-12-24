"""Runtime verification helpers (mirrors go/helpers.go, hardening included).

* :func:`generate_password` -- STK Push/Query Password + Timestamp from
  a SINGLE instant; split clocks trigger intermittent ``500.001.1001``
  (two-clock bug, docs/apis/stk-push.md). EAT per getting-started.md.
* :func:`normalize_phone` -- Kenyan MSISDN shorthand to gateway form.
* :func:`security_credential` -- RSA PKCS#1 v1.5 of the initiator
  password with the M-Pesa cert (docs/apis/getting-started.md); validity
  dates NEVER checked (official certs ship long-expired by design).
* :func:`new_originator_id` -- idempotency key for async APIs (<20 chars).
"""

from __future__ import annotations

import base64
import re
import secrets
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509 import load_der_x509_certificate, load_pem_x509_certificate

__all__ = ["EAT", "generate_password", "normalize_phone", "security_credential",
           "new_originator_id"]

EAT = timezone(timedelta(hours=3))  # UTC+3 fixed offset -- no tzdata dep

#: Minimum RSA key size (bits) for the M-Pesa certificate.
#:
#: That public key encrypts the initiator password on the wire, so a key
#: below 2048 bits protects the credential less than the gateway
#: credential is meant to be protected. The official M-Pesa certificates
#: ship 2048-bit keys (``assets/certs/*``), so the floor refuses only a
#: misconfigured or tampered certificate -- never a legitimate one. Go
#: and TypeScript enforce the same floor.
_MIN_RSA_KEY_BITS = 2048

_PHONE_RE = re.compile(r"^254[17]\d{8}$", re.ASCII)  # ASCII: \d must not
# match Unicode Nd digits ("٣") -- Go RE2 rejects them; so must we.
_MAX_MSISDN_INPUT = 32


def generate_password(shortcode: str, passkey: str, at: datetime) -> tuple[str, str]:
    """Return ``(password, timestamp)`` derived from one instant.

    Timestamp renders in EAT as ``YYYYMMDDHHmmss`` (microseconds truncated)
    and MUST travel verbatim beside the password -- split clocks cause
    intermittent ``500.001.1001`` (two-clock bug). Naive datetimes are
    rejected: unzoned clocks silently shift by three hours. So is the
    calendar-minimum instant, which Go refuses as a zero ``time.Time``.

    Golden example (2021-06-28T09:24:08Z -> EAT "20210628122408")::

        generate_password("174379", "<passkey>",
                          datetime(2021, 6, 28, 9, 24, 8, tzinfo=timezone.utc))
        # -> ("MTc0Mzc5...MTIyNDA4", "20210628122408")

    Raises:
        TypeError: if *shortcode* or *passkey* is not a ``str``, or *at*
            is not a ``datetime`` -- named by field, value never echoed.
        ValueError: if *at* is naive, at or below the calendar minimum
            (year 1), or if *passkey* is empty/whitespace.
            An empty passkey would silently produce a credential derived
            from shortcode+timestamp alone -- the gateway would reject it
            with an opaque ``500.001.1001``, and the real cause (missing
            config) would be invisible. Go/TS parity: both reject empty
            passkey before derivation.
    """
    if not isinstance(shortcode, str):
        raise TypeError(
            f"mpesa: shortcode must be str, got {type(shortcode).__name__}")
    if not isinstance(passkey, str):
        raise TypeError(
            f"mpesa: passkey must be str, got {type(passkey).__name__}")
    if not isinstance(at, datetime):
        raise TypeError(
            f"mpesa: at must be a datetime, got {type(at).__name__}")
    if at.tzinfo is None:
        raise ValueError("mpesa: timestamp must be timezone-aware")
    # Go parity: it refuses a zero time.Time (go/helpers.go) so the calendar
    # minimum never renders as well-formed "00010101030000". Python's
    # datetime has no zero value -- datetime.MINYEAR (year 1) is as low as
    # it goes -- so an instant at or below year 1 stands in for "unset
    # clock". The check reads the input's OWN year; `at.year <= 1` is
    # STRICTER than checking the rendered EAT year, and the rendered EAT
    # (UTC+3) year is NOT guaranteed to be > 1; conversion can move the
    # year either way, not only UP.
    if at.year <= 1:
        raise ValueError("mpesa: zero time cannot produce an EAT timestamp")
    # Go's TrimSpace / TS's .trim() parity: a whitespace-only passkey is a
    # misconfigured one, and all three engines now refuse it identically.
    if not (passkey or "").strip():
        raise ValueError("mpesa: passkey must not be empty")
    # ... and the PASSED value is trimmed identically in all three
    # engines: a " pk " would otherwise be concatenated into the base64
    # plaintext, embedding padding nobody can see in the derived Password.
    passkey = passkey.strip()
    timestamp = at.astimezone(EAT).strftime("%Y%m%d%H%M%S")
    password = base64.b64encode((shortcode + passkey + timestamp).encode()).decode()
    return password, timestamp


def normalize_phone(raw: str) -> str:
    """Convert Kenyan MSISDN shorthand to gateway form ``2547XXXXXXXX``.

    Accepts ``07XXXXXXXX``, ``+2547...``, ``2547...``/``2541...``. Edge
    whitespace trimmed; spaces/dashes/parentheses stripped MID-STRING too
    ("0723 456 789" normalizes). Inputs over 32 chars fail fast first.

    Example::

        normalize_phone("+254 712-345-678")  # -> "254712345678"
        normalize_phone("0723 456 789")      # -> "254723456789"

    Raises:
        ValueError: overlong input or non-matching final shape (incl.
            non-ASCII digit look-alikes, rejected like Go RE2). The message
            reports the LENGTH only, never the number: an MSISDN is caller
            PII and whatever raises here will be logged verbatim (same rule
            as ``requests_sync._phone``).
    """
    # Count UTF-8 BYTES, matching Go's len(s); len(str) counts code points
    # and let 32 CJK characters (96 bytes) through the fail-fast gate in
    # Python only. TypeScript instead measures UTF-16 code units (.length)
    # — a documented unit divergence with the same outcome for non-ASCII
    # input, since the final shape regex rejects it in all three engines.
    if len(raw.encode("utf-8")) > _MAX_MSISDN_INPUT:
        raise ValueError("mpesa: input too long for a Kenyan MSISDN")
    stripped = raw.strip()
    for junk in (" ", "-", "(", ")"):
        stripped = stripped.replace(junk, "")
    if stripped.startswith("+254"):
        stripped = stripped[1:]
    elif stripped.startswith("0"):
        stripped = "254" + stripped[1:]
    if not _PHONE_RE.fullmatch(stripped):
        raise ValueError(
            f"mpesa: not a valid Kenyan MSISDN (got {len(raw)} characters, "
            "want 07XX/+2547XX/2547XX)"
        )
    return stripped


def security_credential(cert_pem_or_der: bytes, initiator_password: str) -> str:
    """RSA-encrypt *initiator_password* with the M-Pesa cert; base64 out.

    PEM or raw DER accepted; validity dates deliberately NOT verified
    (official certs ship long-expired). PEM parsing scans past
    non-CERTIFICATE blocks -- private-key-block-first input is accepted
    here where Go's first-block ``pem.Decode`` would reject it:
    intentional divergence, only the certificate reaches key handling.
    Errors never include password/cert material.

    Padding is PKCS#1 v1.5 because Daraja mandates it -- per the
    pyca/cryptography docs OAEP is the recommended padding for RSA
    encryption generally and PKCS1v15 is legacy (kept for compatibility,
    not recommended for new applications), but Safaricom's gateway only
    accepts v1.5 here, so OAEP must NOT be substituted. Passwords are
    limited to 245 bytes (UTF-8): a 2048-bit key carries 256 bytes minus
    11 bytes of v1.5 overhead; longer input cannot fit one block and the
    encrypt call raises.

    Example::

        payload["SecurityCredential"] = security_credential(cert_bytes, pw)

    Raises:
        TypeError: cert_pem_or_der not bytes/bytearray, or
            initiator_password not a ``str``.
        ValueError: empty password (checked before parsing), unparseable
            cert, non-RSA key, an RSA key below 2048 bits, or a
            >245-byte password (PKCS#1 block limit).
    """
    if not isinstance(cert_pem_or_der, (bytes, bytearray)):
        raise TypeError("mpesa: cert_pem_or_der must be bytes (PEM or DER)")
    if not isinstance(initiator_password, str):
        raise TypeError(
            "mpesa: initiator_password must be str, got "
            f"{type(initiator_password).__name__}")
    if not initiator_password.strip():
        raise ValueError("mpesa: initiator_password is required")
    if isinstance(cert_pem_or_der, bytearray):
        # pyca/cryptography rejects bytearray with TypeError (it demands
        # bytes-like bytes); normalise before handing it over.
        cert_pem_or_der = bytes(cert_pem_or_der)
    try:
        try:
            cert = load_pem_x509_certificate(cert_pem_or_der)
        except ValueError:
            cert = load_der_x509_certificate(cert_pem_or_der)
    except ValueError as exc:
        raise ValueError(f"mpesa: parse M-Pesa certificate ({type(exc).__name__})") from None
    public_key = cert.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("mpesa: M-Pesa certificate carries non-RSA public key")
    # The key-size floor is checked BEFORE any encryption runs: a 1024-bit
    # key would happily encrypt the password, and the weak ciphertext
    # would only be discovered to be weak later.
    if public_key.key_size < _MIN_RSA_KEY_BITS:
        raise ValueError(
            f"mpesa: M-Pesa certificate RSA key is {public_key.key_size} bits, "
            f"want at least {_MIN_RSA_KEY_BITS}"
        )
    try:
        ciphertext = public_key.encrypt(initiator_password.encode(), padding.PKCS1v15())
    except ValueError as exc:
        raise ValueError(f"mpesa: encrypt security credential ({type(exc).__name__})") from None
    return base64.b64encode(ciphertext).decode()


def new_originator_id() -> str:
    """Mint a 16-hex-char idempotency key (Daraja limit <20 chars).

    Uses ``secrets`` OS entropy with NO predictable fallback.

    Example::

        payload["OriginatorConversationID"] = new_originator_id()
    """
    return secrets.token_hex(8)
