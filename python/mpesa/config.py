"""Client configuration with credential-safe rendering (mirrors go/config.go).

``Config`` carries live Daraja credentials, so its text form can never
leak them: ``__repr__`` and ``__str__`` route through one redacted
renderer -- mirroring Go's ``Format`` hook that captures every fmt verb::

    from mpesa.config import Config

    cfg = Config(consumer_key="k", consumer_secret="s",
                 shortcode="174379", passkey="pk")
    cfg.validate_credentials()          # actionable error if incomplete
    print(f"{cfg}")                     # ... secrets=REDACTED
    client.log(json.dumps(cfg.log_safe()))   # structured-safe dict

BOUNDARY (stdlib design, documented): text redaction is not object
sanitization -- ``dataclasses.asdict``/``astuple``/``vars()`` return raw
secrets, and pickle/json of a Config embed credentials verbatim. Use
:meth:`Config.log_safe` for logging surfaces.

Environment-variable wiring belongs to the Client layer -- see the
client docs when they land; this module stays single-responsibility.
"""

from __future__ import annotations

import math
import re
import threading
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, TypeAlias

import requests

from ._redaction import scrub_text
from .enums import Environment
from .limits import TransactionLimits

__all__ = [
    "Config",
    "SecurityEvent",
    "amount_bucket",
    "configure_security_event_sink",
    "emit_security_event",
]

#: Fallback for :func:`_current_sdk_version`, used only if the package
#: version cannot be resolved. Kept local to avoid a package-import cycle
#: (``mpesa/__init__.py`` imports Config before defining ``__version__``).
_SDK_VERSION = "1.1.0"


def _current_sdk_version() -> str:
    """Package version at emit time; lazy import breaks the init cycle."""
    try:
        from . import __version__
        return str(__version__)
    except Exception:
        return _SDK_VERSION


@dataclass(frozen=True)
class SecurityEvent:
    """A strictly non-secret security-telemetry record.

    The field set is CLOSED: no request body, raw URL, bearer/OAuth token,
    consumer key, password, passkey, MSISDN, receipt or exact amount can be
    represented here. ``amount_bucket`` carries only a power-of-ten band
    (``10^3`` means the 1000-9999 KES range). Callers construct these only
    through :func:`emit_security_event`, which fills the clock/sequence/sdk
    fields; the defaults exist so a sink test can build a value directly.
    """

    event: str
    sdk: str = "python"
    sdk_version: str = _SDK_VERSION
    timestamp_utc: str = ""
    sequence: int = 0
    service: str = ""
    outcome: str = ""
    status_code: int | None = None
    gateway_error_code: str | None = None
    generation: int | None = None
    amount_bucket: str | None = None


#: The sink contract for :data:`Config.security_event_sink`: one
#: strictly-non-secret :class:`SecurityEvent`, no return value. Declared as a
#: :data:`typing.TypeAlias` (PEP 613) so it reads as a type alias to a type
#: checker rather than as an assignment; the arrow itself is
#: :class:`collections.abc.Callable`, the collections.abc spelling that
#: ``typing.Callable`` has been a deprecated alias of since Python 3.9.
SecurityEventSink: TypeAlias = Callable[[SecurityEvent], None]


def amount_bucket(amount: object) -> str | None:
    """Coarse power-of-ten band for *amount*, e.g. ``10^3`` == 1000-9999.

    Returns ``None`` for absent, non-numeric, non-finite or non-positive
    values. The exact amount is NEVER rendered: a 5000-digit int (which
    would trip CPython's int-to-str guard) and an overflowing float both
    degrade safely to ``None`` rather than leaking a magnitude via text.
    """
    if amount is None or isinstance(amount, bool):
        return None
    try:
        value = float(amount)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(value) or value <= 0:
        return None
    return f"10^{math.floor(math.log10(value))}"


class _SecurityEventEmitter:
    """Process-wide opt-in sink with an atomic, monotonic sequence.

    ``configure(None)`` is the default state: :meth:`emit` returns BEFORE
    building a timestamp or taking the counter lock, so an SDK with no sink
    configured pays no telemetry cost. The sink is invoked OUTSIDE the lock
    and OUTSIDE every SDK lock, so a slow observer cannot block a request;
    any ``Exception`` it raises is swallowed because telemetry must never
    change the caller's control flow.
    """

    __slots__ = ("_lock", "_sequence", "_sink")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sequence = 0
        self._sink: SecurityEventSink | None = None

    def configure(self, sink: SecurityEventSink | None) -> None:
        with self._lock:
            self._sink = sink

    def emit(
        self,
        event: str,
        *,
        service: str = "",
        outcome: str = "",
        status_code: int | None = None,
        gateway_error_code: str | None = None,
        generation: int | None = None,
        amount_bucket: str | None = None,
    ) -> None:
        if self._sink is None:  # fast path: opt-in means zero work when off
            return
        with self._lock:
            self._sequence += 1
            sequence = self._sequence
            sink = self._sink
        if sink is None:  # configure(None) raced with the sequence bump
            return
        record = SecurityEvent(
            event=event,
            sdk="python",
            sdk_version=_current_sdk_version(),
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            sequence=sequence,
            service=service,
            outcome=outcome,
            status_code=status_code,
            gateway_error_code=gateway_error_code,
            generation=generation,
            amount_bucket=amount_bucket,
        )
        try:
            sink(record)
        except Exception:
            # A broken observer must never surface on a payment path.
            pass


_EMITTER = _SecurityEventEmitter()


def configure_security_event_sink(
        sink: SecurityEventSink | None) -> None:
    """Register the process-wide observer, or pass ``None`` to unregister.

    Registration is process-wide so that pure helpers with no Config in scope
    (``callback_token_equal``, ``AsyncResult.from_json``) can emit from their
    real detection sites. :class:`~mpesa.client.MpesaClient` registers the
    sink from ``Config.security_event_sink`` at construction. Constructing a
    client WITHOUT a sink does not clear another client's registration.
    """
    _EMITTER.configure(sink)


def emit_security_event(
    event: str,
    *,
    service: str = "",
    outcome: str = "",
    status_code: int | None = None,
    gateway_error_code: str | None = None,
    generation: int | None = None,
    amount_bucket: str | None = None,
) -> None:
    """Emit one fixed-shape :class:`SecurityEvent` to the configured sink."""
    _EMITTER.emit(
        event, service=service, outcome=outcome, status_code=status_code,
        gateway_error_code=gateway_error_code, generation=generation,
        amount_bucket=amount_bucket)


def _mask_credential(value: str) -> str:
    """Mask a credential to first-4/last-4 (Go/TS ``maskCredential`` parity).

    Go (``go/config.go``) renders ``first4…last4`` with U+2026 for values
    of 9+ runes, a fixed ``"****"`` for 1-8 runes, and ``""`` for empty
    (empty itself is the diagnostic). The fixed ``"****"`` matters: the
    first-4/last-4 split of an EXACTLY 8-rune value IS the whole credential
    (4 + 4 == 8), so keeping the anchors there would hand back the secret
    the mask exists to hide. TypeScript
    (``typescript/src/config.ts``) collapses 1-8 chars to fixed ``"****"``
    and uses ASCII ``"..."`` for long values. This follows Go exactly
    except for 1-7 runes, where it keeps a same-length ``"*"`` run (a
    deliberate Python-only shape) instead of the fixed ``"****"``.
    """
    if not value:
        return ""
    if len(value) < 8:
        return "*" * len(value)
    if len(value) == 8:
        return "****"
    return f"{value[:4]}\u2026{value[-4:]}"


@dataclass(frozen=True)
class Config:
    """Immutable settings for a Daraja :class:`~mpesa.client.MpesaClient`.

    Attributes mirror go/config.go: ``now`` injects a clock for tests
    (clients fall back to ``datetime.now(timezone.utc)`` when None);
    ``http_client`` injects a custom ``requests.Session`` (proxies,
    adapter-based tracing) -- it is cloned, never mutated, and drops caller
    ``hooks``/``params`` on the clone; it always inherits the
    SDK's no-redirects policy; ``limits`` overrides the documented
    per-service amount ceilings (``None`` keeps
    :data:`~mpesa.limits.DEFAULT_TRANSACTION_LIMITS`) and ``track_daily``
    turns on the opt-in per-process daily accumulator.

    WARNING: a Client clones injected sessions and FORCES ``verify=True``
    before use; disabling TLS verification on the injected object only
    triggers a loud warning here, never insecure requests downstream.
    """

    consumer_key: str = ""
    consumer_secret: str = ""
    shortcode: str = ""
    passkey: str = ""
    environment: Environment = Environment.SANDBOX
    timeout_seconds: float = 30.0
    now: Callable[[], datetime] | None = None
    http_client: requests.Session | None = None
    #: PARTIAL per-service amount bounds. ``None`` means the documented
    #: :data:`~mpesa.limits.DEFAULT_TRANSACTION_LIMITS` baseline; a supplied
    #: :class:`~mpesa.limits.TransactionLimits` is merged per field onto
    #: that baseline, so only the services you name change.
    limits: TransactionLimits | None = None
    #: Opt-in per-process daily accumulation (``max_per_day``). Off by default
    #: because one process cannot observe the other replicas sharing this
    #: shortcode, so a local counter under-counts and must never be treated
    #: as a platform-wide gate.
    track_daily: bool = False
    #: Retry-once on HTTP 401 carrying the invalid-token code ``401.003.01``.
    #: On by default because a token can expire mid-flight: without the
    #: retry a single call fails with a stale bearer token that the very
    #: next attempt would have replaced. Set ``False`` to surface the FIRST
    #: 401 as a typed :class:`~mpesa.exceptions.MpesaError` instead -- no
    #: forced token refresh, no second request. Mirrors Go's
    #: ``Config.DisableRetryOnUnauthorized`` (go/config.go, the INVERTED
    #: spelling: Go disables what Python enables) and TypeScript's
    #: ``MpesaClientOptions.retryOnUnauthorized``
    #: (typescript/src/client.ts, where the option lives on the CLIENT
    #: options object, not on ``Config``).
    retry_on_unauthorized: bool = True
    #: OPT-IN observer for fixed-shape, secret-free :class:`SecurityEvent`
    #: records. ``None`` (the default) means no telemetry and zero overhead.
    #: A client registers this sink process-wide at construction; the sink
    #: must accept one argument and SHOULD be non-blocking -- the SDK calls
    #: it synchronously (outside all internal locks) and swallows any
    #: ``Exception`` it raises. The sink never receives credentials, PII or
    #: raw request/response data.
    security_event_sink: SecurityEventSink | None = None

    def __post_init__(self) -> None:
        # Fail fast on credential SHAPE (Go config.go Validate() parity):
        # a ':' in consumer_key would split the "key:secret" Basic-auth
        # pair ambiguously at the gateway or a forward proxy, and non-ASCII
        # bytes cannot round-trip the latin-1 Basic-auth encoding -- both
        # are rejected here at construction instead of surfacing late as an
        # OAuth 400. Empty credentials stay legal here (validate_credentials
        # gates them before any endpoint call) so zero-config construction
        # for offline model tests keeps working.
        if ":" in self.consumer_key:
            raise ValueError(
                "mpesa: Config.consumer_key must not contain ':' "
                "(Basic-auth separator)")
        if not (self.consumer_key + self.consumer_secret).isascii():
            raise ValueError(
                "mpesa: Config.consumer_key and Config.consumer_secret "
                "must be ASCII")
        # A duck-typed environment is a production-HTTPS bypass: the client
        # gates callbacks on `environment is Environment.PRODUCTION`, which a
        # look-alike with `.name`/`.base_url` never satisfies. Only genuine
        # members may enter Config; use Environment.from_config(raw) for env
        # vars/strings (its None/sandbox/production/prod semantics are intact).
        if not isinstance(self.environment, Environment):
            raise TypeError(
                "mpesa: Config.environment must be an Environment member "
                "(use Environment.from_config(raw) for env vars/strings)")
        if self.now is not None and not callable(self.now):
            raise TypeError("mpesa: Config.now must be callable or None")
        if self.limits is not None and not isinstance(self.limits,
                                                     TransactionLimits):
            raise TypeError("mpesa: Config.limits must be a TransactionLimits "
                            "or None (see mpesa.limits)")
        # Explicit bool check, not isdigit-style truthiness: ``1`` passed a
        # truthiness test once and silently enabled the daily accumulator.
        if not isinstance(self.track_daily, bool):
            raise TypeError("mpesa: Config.track_daily must be a bool")
        # Same explicit bool check for the 401-retry opt-out. Here truthiness
        # would be doubly wrong: it fails closed on ``0`` yet fails OPEN on
        # any truthy non-bool (``"yes"``, ``1``), and an opt-out that silently
        # disables the token refresh is indistinguishable from a gateway that
        # stopped accepting our tokens.
        if not isinstance(self.retry_on_unauthorized, bool):
            raise TypeError("mpesa: Config.retry_on_unauthorized must be a bool")
        if (self.security_event_sink is not None
                and not callable(self.security_event_sink)):
            raise TypeError(
                "mpesa: Config.security_event_sink must be callable or None")
        if getattr(self.http_client, "verify", True) is not True:
            warnings.warn(
                "TokenManager refuses OAuth over insecure sessions and "
                "MpesaClient forces a verifying clone for business traffic",
                UserWarning,
                stacklevel=2,
            )
        # ASCII-only digit class, mirroring helpers.py's re.ASCII discipline:
        # bare \d also matches Unicode Nd digits ("١٢٣٤٥" are Nd), and a
        # shortcode is a shortcode on the wire, never an exotic-script one.
        if self.shortcode:
            if not isinstance(self.shortcode, str):
                # Type only: never echo a non-string value (or its repr).
                raise ValueError(
                    "mpesa: Config.shortcode must be 5-10 digits, got "
                    f"{type(self.shortcode).__name__}"
                )
            if not re.fullmatch(r"[0-9]{5,10}", self.shortcode):
                # Length-only: never echo the value (it may carry caller data).
                raise ValueError(
                    f"mpesa: Config.shortcode must be 5-10 digits, "
                    f"got {len(self.shortcode)} characters"
                )

    @property
    def base_url(self) -> str:
        """Platform root for the configured environment."""
        return self.environment.base_url

    def log_safe(self) -> dict[str, Any]:
        """Secret-free, PII-scrubbed dict for structured logging."""
        return {
            "shortcode": scrub_text(self.shortcode),
            "environment": self.environment.name,
            "timeout_seconds": self.timeout_seconds,
        }

    def _redacted(self) -> str:
        """Single renderer for repr/str -- the only safe text form.

        ``consumer_key`` renders MASKED (first-4/last-4 via
        :func:`_mask_credential`); ``consumer_secret`` and ``passkey``
        never render at all. SECURITY.md treats the key like a password:
        it authenticates every OAuth token request, so cleartext in logs,
        APM traces or crash dumps outlives the process.
        """
        # Final scrub covers every interpolated value, including the masked
        # key anchors and a hostile shortcode: PII hygiene is the LAST step
        # before text leaves the SDK.
        return scrub_text(
            f"mpesa.Config(consumer_key={_mask_credential(self.consumer_key)!r}, "
            f"shortcode={self.shortcode!r}, "
            f"environment=Environment.{self.environment.name}, "
            f"timeout_seconds={self.timeout_seconds!r}, secrets=REDACTED)"
        )

    def __repr__(self) -> str:
        return self._redacted()

    def __str__(self) -> str:
        return self._redacted()

    def validate_credentials(self) -> None:
        """Raise an actionable error unless both OAuth credentials are set."""
        # Whitespace-only counts as blank: " " cannot authenticate and used
        # to pass this gate (and the client constructor).
        if (not self.consumer_key.strip()
                or not self.consumer_secret.strip()):
            raise ValueError(
                "mpesa: Config.consumer_key and Config.consumer_secret "
                "are required before calling any endpoint"
            )
