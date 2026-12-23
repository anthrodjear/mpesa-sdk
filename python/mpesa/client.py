"""Concurrency-safe Daraja transport (mirrors go/client.go).

Create one :class:`MpesaClient` per environment and share it -- the
OAuth cache inside :class:`mpesa.auth.TokenManager` is synchronized and
generation-aware; share the Session per requests norms and do not
mutate config or session after first use.

Environment wiring from process env vars fulfils config.py's deferred
pointer::

    import os
    from mpesa.config import Config
    from mpesa.enums import Environment

    cfg = Config(
        consumer_key=os.environ["MPESA_CONSUMER_KEY"],
        consumer_secret=os.environ["MPESA_CONSUMER_SECRET"],
        shortcode=os.environ["MPESA_SHORTCODE"],
        passkey=os.environ["MPESA_PASSKEY"],
        environment=Environment.from_config(os.environ.get("MPESA_ENVIRONMENT")),
    )
    client = MpesaClient(cfg)

Requests are treated as VALUES: endpoint methods apply injected
defaults (shortcode/password/originator/identifiers) to an internal
``dataclasses.replace`` copy -- the caller's object is never mutated.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import math
import os
import threading
import time
from datetime import datetime, timezone
from types import TracebackType
from typing import Any, TypeVar

import requests
from requests.adapters import DEFAULT_POOLSIZE, HTTPAdapter
from requests.cookies import RequestsCookieJar
from requests.structures import CaseInsensitiveDict
from urllib3.util.retry import Retry

# Back-compat re-export from mpesa._limits (the single source of truth),
# pinned by tests/test_hardening_regressions.py::
#   test_limits_single_source_and_back_compat_reexports
# The cap is enforced by read_capped below, not by reading this alias, so the
# F401 suppression on the next line is scoped to it deliberately.
from ._limits import MAX_BODY_BYTES as _MAX_RESPONSE_BYTES  # noqa: F401
from ._limits import read_capped
from .auth import (
    TokenManager,
    _as_dispatched_error,
    _mark_not_dispatched,
    _not_dispatched,
    _strip_request_response,
)
from .coercion import safe_json_int
from .config import (
    Config,
)
from .config import (
    amount_bucket as _amount_bucket,
)
from .config import (
    configure_security_event_sink as _configure_security_event_sink,
)
from .config import (
    emit_security_event as _emit_security_event,
)
from .enums import CommandID, Environment
from .exceptions import MpesaError
from .helpers import EAT, generate_password, new_originator_id
from .limits import (
    ServiceLimits,
    TransactionLimits,
    _resolve_transaction_limits,
    _resolved_max,
)
from .requests_async import (
    AccountBalanceRequest,
    B2BRequest,
    B2CPayoutRequest,
    ReversalRequest,
    TaxRemittanceRequest,
    TransactionStatusRequest,
)
from .requests_sync import (
    BillDeleteRequest,
    BillQueryRequest,
    BillRegisterRequest,
    BillUpdateRequest,
    C2BRegisterRequest,
    C2BSimulateRequest,
    QRCodeRequest,
    STKPushRequest,
    STKQueryRequest,
)
from .responses import (
    B2CResponse,
    BillAckResponse,
    C2BAckResponse,
    ConversationResponse,
    QRCodeResponse,
    STKPushResponse,
    STKQueryResponse,
    _reject_json_constant,
)

__all__ = ["ClientClosedError", "MpesaClient"]

STK_PUSH_PATH = "/mpesa/stkpush/v1/processrequest"
STK_QUERY_PATH = "/mpesa/stkpushquery/v1/query"
B2C_PATH = "/mpesa/b2c/v3/paymentrequest"
C2B_REGISTER_PATH = "/mpesa/c2b/v2/registerurl"
C2B_SIMULATE_PATH = "/mpesa/c2b/v2/simulate"
TX_STATUS_PATH = "/mpesa/transactionstatus/v1/query"
REVERSAL_PATH = "/mpesa/reversal/v1/request"
ACCOUNT_BALANCE_PATH = "/mpesa/accountbalance/v1/query"
QR_CODE_PATH = "/mpesa/qrcode/v1/generate"
B2B_PAYMENT_PATH = "/mpesa/b2b/v3/paymentrequest"
TAX_REMITTANCE_PATH = "/mpesa/b2b/v1/remittax"
BILL_REGISTER_PATH = "/mpesa/billmanager/v1/register"
BILL_QUERY_PATH = "/mpesa/billmanager/v1/query"
BILL_UPDATE_PATH = "/mpesa/billmanager/v1/update"
BILL_DELETE_PATH = "/mpesa/billmanager/v1/delete"

_ERR_INVALID_TOKEN = "401.003.01"  # nosec B105  # M-Pesa error code, not a token

_ModelT = TypeVar("_ModelT")


class ClientClosedError(RuntimeError):
    """Raised by endpoints invoked on a closed :class:`MpesaClient`.

    Go's ``ErrClientClosed`` (``mpesa: client is closed``) parity. It subclasses
    ``RuntimeError`` so existing ``except RuntimeError`` handlers keep working.
    A closed client issues NO requests and mints/caches NO bearer: :meth:`close`
    drops the cached token and every endpoint re-checks the flag at entry.
    """


def _ack_body_with_originator(body: bytes, originator: str) -> Any:
    """Return a decodable ACK body carrying the EFFECTIVE request key.

    Daraja may accept a request and omit ``OriginatorConversationID`` from
    the instant ACK. The key was generated on a ``dataclasses.replace`` copy
    of the request, so without restoring it the caller has nothing to
    persist and a timeout retry mints a NEW key for money that may already
    have moved. Python's response decoder rejects missing wire keys, so the
    key is restored into the body BEFORE decoding: response shapes and the
    wire payload sent to Daraja stay exactly as they were. A gateway value
    that is already present is never overwritten.
    """
    if not originator:
        return body
    try:
        raw = (body.decode("utf-8", errors="replace")
               if isinstance(body, (bytes, bytearray)) else body)
        data = json.loads(raw, parse_int=safe_json_int,
                          parse_constant=_reject_json_constant)
    except (TypeError, ValueError, RecursionError):
        return body  # let the model decoder report the malformed body
    if isinstance(data, dict) and not data.get("OriginatorConversationID"):
        return {**data, "OriginatorConversationID": originator}
    return body


def _utc_now() -> datetime:
    """Module-level UTC clock fallback (hoisted out of the hot path)."""
    return datetime.now(timezone.utc)


_SENSITIVE_HEADER_NAMES = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token",
})
_SENSITIVE_HEADER_FRAGMENTS = ("token", "secret", "password", "api-key",
                               "apikey")


def _is_sensitive_header(name: object) -> bool:
    """True for credential-bearing headers that must not ride to Daraja."""
    if not isinstance(name, str):
        return True
    lower = name.strip().lower()
    if lower in _SENSITIVE_HEADER_NAMES:
        return True
    return any(fragment in lower for fragment in _SENSITIVE_HEADER_FRAGMENTS)


def _clone_adapter(adapter: Any) -> Any:
    """Pool-isolated twin of one mounted adapter (see :func:`_clone_adapters`).

    Only a STANDARD ``HTTPAdapter`` is rebuilt with its own connection
    pool. A subclass or exotic adapter is passed through BY REFERENCE: the
    caller mounted it deliberately, and silently downgrading it to a plain
    ``HTTPAdapter`` would drop its behaviour (telemetry, custom retry,
    auth) -- a far worse surprise than sharing its pool, which is exactly
    what mounting it on a session means anyway. That pass-through is a
    documented trust transfer: an exotic adapter's own retry policy rides
    along untouched (refusing it would break tracing middleware).

    RETRIES ARE ZEROED on the standard clone (C10): a caller-mounted
    ``Retry(total=3)`` would silently re-POST a money-moving request
    after a transport blip -- a duplicate payment the SDK's own
    retry-once-on-401.003.01 policy never opted into. The clone therefore
    forces ``Retry(total=0, redirect=0)``; pool tuning is still copied.
    """
    if type(adapter) is not HTTPAdapter:
        return adapter
    # requests keeps pool tuning in PRIVATE fields with no public getter
    # (``_pool_connections``/``_pool_maxsize``/``_pool_block``), so read
    # them defensively and fall back to the library defaults for any
    # adapter that does not expose them.
    return HTTPAdapter(
        pool_connections=getattr(adapter, "_pool_connections",
                                 DEFAULT_POOLSIZE),
        pool_maxsize=getattr(adapter, "_pool_maxsize", DEFAULT_POOLSIZE),
        pool_block=getattr(adapter, "_pool_block", False),
        max_retries=Retry(total=0, redirect=0))


def _clone_adapters(source: Any) -> "dict[str, Any]":
    """Fresh adapter mapping with FRESH pool objects for one session.

    ``copy.copy(session)`` shared the caller's ``adapters`` OrderedDict BY
    REFERENCE, so mounting on the clone mutated the caller's session, and
    the ``HTTPAdapter`` objects were shared too -- so ``Session.close()``
    tore down the caller's connection pools while they were still in use.
    Both break the isolation the docstring promises: the clone gets its own
    mapping AND its own pool-backed adapters that copy the caller's pool
    tuning (sizes, blocking) with retries forced to zero (see
    :func:`_clone_adapter`), and nothing the caller does afterwards
    can reach our traffic (or vice versa).
    """
    return {
        prefix: _clone_adapter(adapter)
        for prefix, adapter in dict(
            getattr(source, "adapters", {}) or {}).items()
    }


class _OAuthOnlySession:
    """Thin read-only view over the client session that injects
    ``allow_redirects=False`` into TokenManager's OAuth GETs."""

    def __init__(self, session: Any) -> None:
        self._session = session

    @property
    def verify(self) -> bool:
        # H-3: expose the underlying session's LIVE verify state so the
        # TokenManager's pre-GET fail-closed check sees the real value.
        # MpesaClient forces verify=True on its own clone before wrapping
        # it here, so this is True on the normal path.
        return bool(getattr(self._session, "verify", False))

    def get(self, url: str, **kwargs: Any) -> Any:
        kwargs["allow_redirects"] = False
        return self._session.get(url, **kwargs)


def _daily_boundary(now: datetime) -> str:
    """Africa/Nairobi day key (fixed UTC+3, no DST -> no tzdata dependency).

    Kenya has no daylight saving, so the Nairobi day is a plain fixed-offset
    conversion of the EAT instant -- exactly what ``datetime.astimezone(EAT)``
    computes, with no ``zoneinfo`` lookup that could raise on a stripped
    container (and no Windows-only tzdata hazard). The key is a date string,
    so two instants in the same Nairobi day share it regardless of how many
    times the clock jumps.

    Raises:
        ValueError: if *now* is naive (same guard style as
            :func:`mpesa.helpers.generate_password`): an unzoned clock
            would silently shift the Nairobi day by three hours.
    """
    if now.tzinfo is None:
        raise ValueError("mpesa: timestamp must be timezone-aware")
    return now.astimezone(EAT).date().isoformat()


class MpesaClient:
    """Daraja API engine bound to one :class:`~mpesa.config.Config`.

    TRUST BOUNDARY: an injected ``http_client`` is shallow-cloned and then
    HARDENED -- headers are snapshot-copied (credential-bearing defaults
    stripped), adapters remounted, cookies NOT forwarded (the clone starts
    with a fresh empty jar: ``requests.Session.prepare_request`` merges
    live session cookies into every request, so caller cookies would leak
    to Daraja and Daraja cookies back), ``auth`` reset to ``None`` (no ambient credential
    pickup from the caller's session), ``proxies`` snapshotted into a new
    dict, response ``hooks`` and default ``params`` dropped (fresh empty
    containers -- no caller hook may observe SDK traffic or retry a
    payment, no caller query param may ride along), and ``trust_env``
    forced to ``False`` (per the requests docs this stops netrc/env
    credential and proxy pickup -- the clone only ever talks where the
    SDK points it). Later mutations of the caller's
    objects stay invisible here; do not mutate them after first use
    either. The clone is forced ``verify=True`` per the config.py
    contract. Concurrency: TokenManager is fully synchronized; share one
    Session per requests norms.

    LIMITS: ``config.limits`` (or
    :data:`~mpesa.limits.DEFAULT_TRANSACTION_LIMITS`) bounds every amount
    per service, enforced per-transaction by the request models. When
    ``config.track_daily`` is on, this client also accumulates
    ``max_per_day`` per service, reset at each Africa/Nairobi midnight --
    under :attr:`_daily_lock` so concurrent callers cannot both pass a
    check on the same quota. See :mod:`mpesa.limits` for why the daily
    accumulator is opt-in (one process cannot see its peers' traffic).
    """

    @classmethod
    def from_env(cls, env: str | None = None) -> "MpesaClient":
        """Build a client from the environment.

        Only ``MPESA_CONSUMER_KEY`` and ``MPESA_CONSUMER_SECRET`` are hard
        requirements; a missing or whitespace-only value raises ``ValueError``
        naming the variable, so a typo fails at construction instead of at
        the first API call. ``MPESA_SHORTCODE`` and ``MPESA_PASSKEY`` are
        optional: values are trimmed, and empty-after-trim leaves the field
        at its empty default. The shortcode is then lazily required -- with
        a field-specific error -- only by endpoints that need one; the
        passkey is lazily required only by STK Push / STK Query. ``env``
        overrides ``MPESA_ENVIRONMENT`` and accepts the same spellings as
        :meth:`Environment.from_config` (sandbox / production / prod); an
        empty-after-strip ``MPESA_ENVIRONMENT`` is treated as unset.
        """
        required = (
            ("MPESA_CONSUMER_KEY", "consumer_key"),
            ("MPESA_CONSUMER_SECRET", "consumer_secret"),
        )
        optional = (
            ("MPESA_SHORTCODE", "shortcode"),
            ("MPESA_PASSKEY", "passkey"),
        )
        values: dict[str, str] = {}
        missing: list[str] = []
        for variable, field in required:
            value = (os.environ.get(variable) or "").strip()
            if not value:
                missing.append(variable)
            values[field] = value
        for variable, field in optional:
            # Optional: trim like the required vars, but an empty-after-trim
            # value simply leaves the field empty (lazily required later by
            # the endpoints that need it) instead of failing construction.
            values[field] = (os.environ.get(variable) or "").strip()
        if missing:
            raise ValueError(
                "mpesa: missing required env var(s): " + ", ".join(missing))

        # Environment.from_config accepts None / sandbox / production / prod,
        # but NOT "". It already strips/lowercases real spellings, so only
        # normalize an empty-after-strip value to None here: a blank variable
        # means "unset" (SANDBOX), not an unknown-environment ValueError.
        raw = env if env is not None else (
            (os.environ.get("MPESA_ENVIRONMENT") or "").strip() or None)
        return cls(Config(
            consumer_key=values["consumer_key"],
            consumer_secret=values["consumer_secret"],
            shortcode=values["shortcode"],
            passkey=values["passkey"],
            environment=Environment.from_config(raw),
        ))

    def __init__(self, config: Config) -> None:
        # Fail-fast credential validation (Go NewClient() cfg.Validate() parity):
        # reject empty consumer_key/consumer_secret at construction time so
        # misconfiguration surfaces immediately, not at first API call.
        # Whitespace-only values are blank credentials too (strip-check parity
        # with from_env), not a valid Basic-auth pair.
        if (not config.consumer_key.strip()
                or not config.consumer_secret.strip()):
            raise ValueError(
                "mpesa: Config.consumer_key and Config.consumer_secret "
                "are required")
        # Opt-in telemetry: registering here (and only when configured)
        # lets pure helpers with no Config in scope emit from their own
        # detection sites. A client with no sink does not clear another
        # client's registration.
        if config.security_event_sink is not None:
            _configure_security_event_sink(config.security_event_sink)
        self._cfg = config
        self._base_url = config.environment.base_url.rstrip("/")
        self._clock = config.now or _utc_now   # hoisted: no lambda per call
        # Lifecycle state (Go Client.closed parity): Close is idempotent and
        # WINS over every later endpoint call. The lock makes the flag safe
        # to read while another thread is closing the client.
        self._state_lock = threading.Lock()
        self._closed = False
        source = config.http_client
        if source is not None:
            self._session = copy.copy(source)
            # Snapshot headers, stripping credential-bearing defaults
            # (Authorization/Cookie/API keys/tokens). A caller's session may
            # carry credentials for OTHER services; cloning them onto the
            # Daraja-bound session would leak them to Safaricom. Custom
            # non-sensitive headers (e.g. X-Caller) still snapshot-copy and
            # stay isolated from later caller mutations. The snapshot is a
            # CaseInsensitiveDict (Session.headers' declared type), not a
            # plain dict: a dict assignment is rejected by strict stubs
            # (pyright 1.1.414 in CI: dict[Any, Any] is not assignable to
            # CaseInsensitiveDict[str]).
            self._session.headers = CaseInsensitiveDict({
                name: value
                for name, value in dict(getattr(source, "headers", {}) or {}).items()
                if not _is_sensitive_header(name)
            })
            # ISOLATION: copy.copy(source) shared the caller's ``adapters``
            # mapping AND its adapter objects, so mounting on the clone
            # mutated the caller's session and close() tore down the
            # caller's connection pools. The clone now owns a separate
            # mapping of pool-isolated adapters (see _clone_adapters); only
            # the adapters we actually cloned are closed by close().
            source_adapters = dict(getattr(source, "adapters", {}) or {})
            self._session.adapters = _clone_adapters(source)
            self._owned_adapters = [
                adapter for prefix, adapter in self._session.adapters.items()
                if adapter is not source_adapters.get(prefix)
            ]
            self._has_unowned_adapters = (
                len(self._owned_adapters) < len(self._session.adapters)
            )
            # Do NOT forward the caller's cookie jar: prepare_request merges
            # live session cookies into every request, so caller cookies
            # (auth/session cookies for other hosts) would ride along to
            # Daraja. Start with a fresh empty jar owned by this clone.
            if hasattr(source, "cookies"):
                self._session.cookies = RequestsCookieJar()
            # Drop ambient auth (Basic/Digest tuple or callable) so the
            # caller's credential is never sent to Daraja hosts; the SDK
            # injects its own per-request Authorization header instead.
            if hasattr(self._session, "auth"):
                self._session.auth = None
            # Snapshot proxies: later caller edits must not reroute the
            # clone's traffic (or vice versa).
            proxies = getattr(source, "proxies", None)
            if proxies is not None:
                try:
                    self._session.proxies = dict(proxies)
                except (TypeError, ValueError):
                    self._session.proxies = {}
            # Drop caller response hooks and default query params entirely.
            # prepare_request() merges BOTH into every request: a caller
            # hook would see the injected bearer and the full gateway body
            # (and could retry a money-moving B2C/B2B POST), while caller
            # params would append to every Daraja call. Fresh empty
            # containers keep even the references isolated.
            self._session.hooks = {}
            self._session.params = {}
        else:
            # Default session: keep requests' own default headers
            # (User-Agent, Accept-Encoding, Accept, Connection); replacing
            # them with {} disabled gzip negotiation and standard headers.
            self._session = requests.Session()
            self._owned_adapters = list(
                getattr(self._session, "adapters", {}).values())
            self._has_unowned_adapters = False
        # Refuse netrc/env pickup on OUR clone only (caller object untouched
        # except where noted above); TLS stays forced on below.
        self._session.trust_env = False
        self._session.verify = True  # forced on OUR clone only
        # Timeout validation: non-numeric values (e.g. "fast") raise
        # ValueError naming the field and the TYPE only (never a repr: a
        # huge int such as 10**400 or a hostile __repr__ must not flood or
        # raise inside this message), not the bare TypeError that `> 0`
        # would produce on a str/None. OverflowError from float(10**400)
        # is caught here too, so no raw OverflowError escapes construction.
        # Non-positive and non-finite values are rejected below.
        try:
            timeout = float(config.timeout_seconds)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(
                "mpesa: Config.timeout_seconds must be a finite positive "
                "number of seconds, got "
                f"{type(config.timeout_seconds).__name__}") from exc
        # A non-finite timeout (inf, 1e309) would be handed to urllib3 and
        # fail deep inside socket.settimeout; NaN would be silently masked
        # as the default. Fail fast at configuration time instead. The
        # converted float's repr is short and safe to include.
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError(
                "mpesa: Config.timeout_seconds must be a finite positive "
                f"number of seconds, got {timeout!r}")
        self._timeout = timeout
        self._tokens = TokenManager(
            _OAuthOnlySession(self._session),  # type: ignore[arg-type]
            base_url=self._base_url,
            consumer_key=config.consumer_key,
            consumer_secret=config.consumer_secret,
            now=config.now, timeout=self._timeout)
        #: Per-merchant tier ceilings for the amount-bearing endpoints,
        #: resolved ONCE here: per-service overrides merged onto the
        #: Safaricom defaults, so an unset field can never read as
        #: "no ceiling" and nothing re-merges per call.
        self._limits: TransactionLimits = _resolve_transaction_limits(
            config.limits)
        #: Opt-in daily accumulator state (see :mod:`mpesa.limits` for why
        #: it is off by default). Guards ``_daily_used``/``_daily_day``.
        self._daily_lock = threading.Lock()
        self._daily_used: dict[str, int] = {}
        self._daily_day: str | None = None

    def __repr__(self) -> str:
        """Credential-safe rendering (never secrets/token)."""
        return (f"MpesaClient(environment={self._cfg.environment.name}, "
                f"timeout_seconds={self._timeout!r})")

    def close(self) -> None:
        """Release the session AND drop the cached bearer.

        Go ``Client.Close`` parity: the client is marked closed and its token
        cache emptied, so no later endpoint can mint/cache a bearer or put
        the long-lived Basic-auth credential on the wire again. A refresh
        already in flight cannot be recalled, but the cache is emptied here
        and every endpoint re-checks the flag before dispatch. Idempotent.

        ADAPTER OWNERSHIP: when an injected session carried a pass-through
        adapter (a subclass or exotic adapter we did NOT clone -- see
        ``_clone_adapter``), that adapter is shared with the caller and
        must survive our close. In that case only the adapters WE cloned
        are closed and ``session.close()`` is NOT called (which would tear
        down the caller's shared adapter). Otherwise the whole session is
        closed as before.

        ORDERING GUARANTEE (flag -> ``tokens.mark_closed()`` -> ``clear()`` ->
        session close): once this method returns the client is closed AND its
        ``TokenManager`` is flagged closed, so no NEW mint can start and an
        in-flight refresh cannot publish a bearer afterwards -- it raises
        ``TokenManagerClosedError`` from the manager's commit re-check. The
        manager is flagged closed BEFORE the cache is cleared so a mint that
        races close is refused outright rather than served a stale bearer.

        TWO-LOCK ORDERING: this method holds only ``_state_lock`` briefly (to
        flip ``self._closed``), releases it, then takes the manager's own
        ``_lock`` through ``mark_closed()``/``clear()`` -- never both at once,
        and always in the order ``_state_lock`` then manager ``_lock``. The
        manager's own critical sections never reach back for ``_state_lock``,
        so the two locks are strictly ordered and cannot deadlock; holding
        ``_state_lock`` across the manager work would instead serialise every
        ``_check_open()`` against the token cache for no benefit.
        """
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
        self._tokens.mark_closed()
        self._tokens.clear()
        if self._has_unowned_adapters:
            # Some mounted adapters are shared with the caller (pass-through
            # clone). Close ONLY the adapters we cloned so the caller's
            # shared adapter and its connection pools stay usable.
            for adapter in self._owned_adapters:
                adapter_close = getattr(adapter, "close", None)
                if callable(adapter_close):
                    try:
                        adapter_close()
                    except Exception:
                        pass
        else:
            closer = getattr(self._session, "close", None)
            if callable(closer):
                closer()

    def _check_open(self) -> None:
        """Fail fast at endpoint entry if :meth:`close` already ran."""
        with self._state_lock:
            closed = self._closed
        if closed:
            raise ClientClosedError("mpesa: client is closed")

    def _validate_request(self, req: Any, service: str) -> None:
        """Run the model's real validation and report ONLY its ceiling verdict.

        The per-transaction ceiling is enforced by the request model
        (``requests_sync._require_ceiling``), not here. Wrapping that existing
        call lets telemetry observe the rejection without duplicating the
        check, changing the exception, or mislabelling unrelated validation
        errors: the exact phrase is emitted only by that ceiling helper.
        """
        try:
            # PRODUCTION callbacks must be TLS; sandbox keeps the historical
            # http(s) policy. The flag is keyword-only on every model, so
            # direct/offline validate() calls stay sandbox-compatible.
            req.validate(
                self._limits,
                require_https=self._cfg.environment is Environment.PRODUCTION,
            )
        except ValueError as exc:
            if "per-transaction ceiling" in str(exc):
                _emit_security_event(
                    "transaction_limit_rejected", service=service,
                    outcome="rejected",
                    amount_bucket=_amount_bucket(getattr(req, "amount", None)))
            raise

    def __enter__(self) -> "MpesaClient":
        return self

    def __exit__(self, exc_type: type[BaseException] | None,
                 exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()

    # ---- transport --------------------------------------------------------

    # ---- transaction limits ---------------------------------------------------

    def _accrue_daily(self, service: str, amount: int) -> "str | None":
        """Check then consume *amount* against the service's daily ceiling.

        Returns the Africa/Nairobi day the amount was charged on, or
        ``None`` when nothing was charged (tracking off, an unlimited
        ceiling, or a non-positive amount). The caller hands that day
        back to :meth:`_rollback_daily`: a refund may only credit the
        bucket it was charged against.

        No-op unless ``Config.track_daily`` is on. The whole
        read-check-increment sequence runs under one lock so two threads
        cannot both observe the pre-check total and each pass: the
        accumulator stays exact under concurrency, and the Nairobi-day key
        is re-evaluated inside the same lock, so a rollover observed by one
        thread resets for everyone.

        ACCOUNTING (consumed-on-attempt): the quota is consumed BEFORE
        dispatch (every ``stk_push``/``b2c_payout``/``c2b_simulate``/
        ``reversal``/``generate_qr_code`` accrues, then calls
        :meth:`_post_model`). A failed send AFTER accrue does NOT roll
        back -- gateway rejections, 401-retry failures and body-read errors
        after a response arrived all keep their reservation: the gateway
        answered, so only a FIRST-attempt failure before any answer -- a
        transport failure on the initial OAuth GET or the first business
        POST, or a marked ``verify`` assertion on that first attempt, all
        tagged by :func:`mpesa.auth._mark_not_dispatched` -- rolls back via
        :meth:`_rollback_daily` (the endpoint branches catch ANY
        ``Exception`` and refund only when the marker is present; an
        unmarked exception propagates unchanged with its reservation kept).
        A truncated 2xx stream (body-read transport failure or timeout) is
        therefore NOT a refund -- "sent" is proved by the response object,
        not by a clean body. Pre-business-dispatch token-leg failures
        (closed client, rate-limited refresh, OAuth non-2xx/decode errors)
        ARE tagged inside :meth:`_post_model` so they refund; once the
        first POST has answered 401, forced-refresh and retry-leg failures
        are deliberately unmarked and keep the reservation. Only a
        pre-dispatch rejection (validation or daily-ceiling ``ValueError``)
        costs nothing, because it never accrues.

        BUCKETS: ``reversal``, ``generate_qr_code``, ``b2b_payment``,
        ``tax_remittance`` and ``bill_register``/``bill_update`` each get
        their own daily bucket (``"reversal"``, ``"qr"``, ``"b2b"``,
        ``"tax"`` and ``"bill"`` respectively; see :mod:`mpesa.limits`);
        every other amount-bearing endpoint has its own bucket. The bill
        manager QUERY/DELETE operations carry no amount, so they never
        accrue.

        Raises:
            ValueError: the running total for this Nairobi day would pass
                ``max_per_day``. The caller never dispatches in that case,
                so a rejected payment costs no OAuth token and no request.
        """
        if not self._cfg.track_daily:
            return None
        ceiling = self._daily_ceiling(service)
        if ceiling is None or amount <= 0:
            return None
        with self._daily_lock:
            day = _daily_boundary(self._now())
            if self._daily_day is None or day > self._daily_day:
                # New Nairobi day: a fresh quota for every service.
                # Forward-only compare (ISO strings sort lexicographically):
                # a backward clock jump (NTP correction) reuses today's
                # budget instead of resetting early and letting a
                # double-spend through a fresh quota.
                self._daily_day, self._daily_used = day, {}
            used = self._daily_used.get(service, 0)
            if used + amount > ceiling:
                # Build the error under the lock (the read/compare is
                # atomic) but EMIT and raise after releasing it, so a slow
                # sink cannot park another caller's accrual. The day named
                # is the LEDGER's day (``self._daily_day``): on a backward
                # clock jump the bucket still belongs to that day, not to
                # the rewound wall-clock day.
                rejected = ValueError(
                    f"mpesa: {service} amount {amount} would take the running "
                    f"total to {used + amount} KES, over the {ceiling} KES "
                    f"per-day ceiling configured for this service "
                    f"({used} KES already moved on {self._daily_day} Nairobi time); "
                    f"override it with Config(limits=TransactionLimits("
                    f"{service}=ServiceLimits(max_per_day=<KES>))) -- leave "
                    f"the field unset (None) to keep the Safaricom default, "
                    f"or set it to 0 to disable the daily ceiling")
            else:
                self._daily_used[service] = used + amount
                # Return the LEDGER's day, not the wall-clock ``day`` (Go
                # consume() parity): on a backward clock jump the amount
                # was charged against ``self._daily_day``'s bucket above,
                # so the refund must be handed that same day or
                # _rollback_daily would refuse a legitimate reservation.
                return self._daily_day
        # Outside _daily_lock: exact amounts stay in the exception text only;
        # the event carries just the coarse band.
        _emit_security_event(
            "daily_limit_rejected", service=service, outcome="rejected",
            amount_bucket=_amount_bucket(amount))
        raise rejected

    def _rollback_daily(self, service: str, amount: int,
                        accrual_day: "str | None") -> None:
        """Return *amount* to *service*'s daily quota after a transport error.

        Called by the endpoint methods only for an exception that
        :func:`mpesa.auth._not_dispatched` marks as a pre-response failure
        (Go ``ErrNotDispatched`` parity): the payment never reached a
        gateway answer, so the reservation must not persist. Gateway
        rejections, validation errors, token-leg errors of a 401 retry
        (first attempt already answered) and body-read errors AFTER a
        response arrived keep their reservation -- the request WAS answered
        and the gateway's verdict (or the partial body) is authoritative.
        Clamped at zero: concurrent accruals and clock skew can make the
        running total smaller than *amount*; we never drive it negative.

        *accrual_day* is the Nairobi day the reservation was charged on.
        A refund that lands on a DIFFERENT day is skipped: the amount was
        never counted against that day's bucket, so crediting it there
        would hand back quota the payment never consumed (Go
        ``limits.go`` rollback and the TypeScript rollback thunk both
        no-op the refund once the day key has moved on). *accrual_day* of
        ``None`` means nothing was reserved, so there is nothing to give
        back.

        The authoritative day is the LEDGER's, not the wall clock's:
        ``_daily_day`` records the day whose bucket ``_daily_used`` holds.
        After a rollover that bucket belongs to the NEW day, so refunding
        an OLD day's reservation into it would hand back quota never
        consumed -- even if an NTP correction has since moved the wall
        clock back to the old date. Both checks run under ``_daily_lock``
        alongside the clamped decrement, so a concurrent accrual cannot
        slip a rollover between them:

        * the ledger key must still equal *accrual_day* (Go parity), and
        * the wall day must not have crossed FORWARD past *accrual_day*
          (the D9 rule: a failure landing after Nairobi midnight keeps
          its reservation). A BACKWARD wall day does not refuse the
          refund -- the bucket still belongs to the ledger day, which is
          the day :meth:`_accrue_daily` now returns on a rewound clock.
        """
        if not self._cfg.track_daily:
            return
        if accrual_day is None:
            return
        with self._daily_lock:
            if self._daily_day != accrual_day:
                return
            if _daily_boundary(self._now()) > accrual_day:
                return
            if amount <= 0:
                # Guard: a non-positive refund would *increase* the bucket.
                # Callers pass `_amount_int`-validated ints, so this is a
                # fail-safe no-op for any future caller.
                return
            current = self._daily_used.get(service, 0)
            self._daily_used[service] = max(0, current - amount)

    def _daily_ceiling(self, service: str) -> int | None:
        """Resolved ``max_per_day`` for *service* (None = unlimited).

        Reads the ALREADY-MERGED limits resolved in ``__init__``, so an
        unset ``max_per_day`` has inherited its Safaricom default here and
        an explicit ``0`` is the only thing that means unlimited.
        """
        bounds = getattr(self._limits, service, None)
        if not isinstance(bounds, ServiceLimits):
            bounds = self._limits.default
        return _resolved_max(bounds.max_per_day)

    @property
    def daily_spend(self) -> dict[str, int]:
        """Amount already charged today, per service (this PROCESS only).

        Deliberately NOT a platform figure: other replicas sharing this
        shortcode also move money, which is exactly why daily tracking is
        opt-in. Useful for tests and for logging.
        """
        with self._daily_lock:
            return dict(self._daily_used)

    def _now(self) -> datetime:
        return self._clock()

    def _send(self, token: str, method: str, path: str,
              json_body: Any, params: Any, *,
              pre_dispatch: bool = False) -> tuple[int, str, bytes]:
        """Authenticated round-trip returning ``(status_code,
        content_type, body)``.

        True streaming cap via the shared mpesa._limits.read_capped
        (Go LimitReader parity): reads at most _MAX_RESPONSE_BYTES+1 via
        iter_content, aborting mid-stream on oversize bodies. Plain values
        are returned instead of the Response because ``Response.content``
        is a getter-only property -- writing it raises AttributeError on
        every real request (duck-typed fakes allowed attribute writes
        and masked the crash historically). The connection is released
        inside read_capped's ``finally``, so aborts mid-read never leak
        sockets. A monotonic TOTAL deadline (``now + timeout``) is handed
        to read_capped as well, so a slowloris stream that stays under the
        byte cap but trickles past the budget raises ``TimeoutError``
        rather than hanging; that typed error is deliberately NOT wrapped
        into the 413 oversize ``MpesaError`` below.

        CLOSE RACE: after token acquisition and immediately before the
        verify check / ``session.request`` the closed flag is re-checked
        under ``_state_lock``. A concurrent ``close()`` wins: no business
        POST is dispatched. *pre_dispatch* is True only for the FIRST
        attempt of an endpoint call (nothing has reached the gateway yet,
        so pre-dispatch failures -- closed re-check, verify assertion,
        transport failure before any response -- are tagged
        not-dispatched and their daily reservation refunds). On the 401
        retry leg it is False (the first POST already answered, so NOTHING
        is tagged and the reservation stays, Go/TS parity). Body-read
        failures are never tagged on either leg: a response arrived.
        """
        with self._state_lock:
            closed = self._closed
        if closed:
            closed_error = ClientClosedError("mpesa: client is closed")
            if pre_dispatch:
                _mark_not_dispatched(closed_error)
            raise closed_error
        # C10: assert the LIVE verify state immediately before dispatch,
        # mirroring the OAuth leg's fail-closed re-check in
        # TokenManager._refresh. Construction forces verify=True on the
        # clone, but the session could be flipped afterwards; a falsy OR
        # ABSENT verify fails closed here too, so no bearer rides an
        # unverified business leg.
        if not getattr(self._session, "verify", False):
            # First attempt only (fix round R1 F3): nothing was sent, so
            # tag it not-dispatched and the endpoint refund branch gives
            # the reservation back. On the 401 retry leg the first POST
            # already answered, so the same failure stays UNMARKED and
            # the reservation is kept.
            verify_error = ValueError(
                "mpesa: MpesaClient requires a verifying session for "
                "business traffic (session.verify is falsy or absent at "
                "request time)")
            if pre_dispatch:
                _mark_not_dispatched(verify_error)
            raise verify_error
        # Total read budget, captured BEFORE the request so time spent in
        # connect/headers counts against it too (slowloris defence). The
        # socket timeout above bounds one chunk; this bounds the whole body.
        deadline = time.monotonic() + self._timeout
        try:
            response = self._session.request(
                method, self._base_url + path, json=json_body, params=params,
                timeout=self._timeout, allow_redirects=False, stream=True,
                headers={"Authorization": f"Bearer {token}",
                         "Content-Type": "application/json"})
        except requests.exceptions.RequestException as exc:
            # No response obtained. On the FIRST attempt that proves the
            # request never reached a gateway answer, so tag it for the
            # daily refund (Go ErrNotDispatched parity). On the 401 retry
            # leg the first POST already answered: do NOT tag, the
            # reservation stays. Strip the Bearer-bearing
            # request/response before re-raise on either leg.
            if pre_dispatch:
                _mark_not_dispatched(exc)
            _strip_request_response(exc)
            raise
        try:
            body = read_capped(response, f"{path} response",
                               deadline=deadline)
        except requests.exceptions.RequestException as exc:
            # A streaming body-read transport failure (ChunkedEncodingError
            # etc.) carries the PreparedRequest with the Bearer credential
            # and the Response. Strip both before re-raise. Deliberately
            # NOT marked not-dispatched: the gateway answered (a response
            # object exists), so the consumed-on-attempt reservation stays.
            _strip_request_response(exc)
            raise
        except ValueError as exc:
            # Oversize body: the response arrived but exceeds the
            # accumulation bound. Typed MpesaError(413) matches Go/TS
            # parity -- the SDK surfaces HTTP-level failures as
            # MpesaError, not as a bare ValueError that callers cannot
            # distinguish from a validation failure.
            _emit_security_event(
                "oversize_rejected", service="transport", outcome="rejected")
            raise MpesaError(
                413, error_message=f"mpesa: {path} response {exc}") from exc
        content_type = response.headers.get("content-type", "")
        return response.status_code, content_type, body

    def _post_model(self, path: str, payload: dict[str, Any],
                    model: type[_ModelT], *, originator: str = "") -> _ModelT:
        """Authenticated POST -> parsed sync-response model, consuming the
        ``(status_code, content_type, body)`` tuple from :meth:`_send`,
        with the documented retry-once on 401.003.01 (see
        :attr:`~mpesa.config.Config.retry_on_unauthorized`). Every size cap
        is enforced inside :meth:`_send` (the tuple body can never exceed
        the accumulation bound), so the 401 probe and final parse are
        size-capped by construction.

        OPT-OUT: with ``retry_on_unauthorized=False`` the 401 branch below
        is skipped ENTIRELY -- the first ``401.003.01`` falls straight
        through to the generic non-2xx raise, so the caller sees the
        gateway's verdict with NO forced token refresh and NO second
        request (Go ``DisableRetryOnUnauthorized`` parity). The probe is
        built only when the retry is enabled: on the opt-out path the
        error text must come from the envelope the gateway actually sent,
        never from a probe whose construction could itself fail on a body
        the retry would never have examined.

        ACCOUNTING: callers accrue the daily quota BEFORE this dispatch
        (see :meth:`_accrue_daily`); failures raised here -- gateway
        non-2xx, body-read errors -- do NOT roll the reservation back
        (consumed-on-attempt). Only FIRST-attempt pre-response failures
        tagged by :func:`mpesa.auth._mark_not_dispatched` (initial
        token-leg failures, and first-attempt transport/verify failures
        via ``_send(pre_dispatch=True)``) are refunded, by the
        endpoint-level ``except`` branch calling :meth:`_rollback_daily`.
        Once the first POST has answered 401.003.01, the forced-refresh
        and retry legs are post-answer: failures there are re-raised
        through :func:`mpesa.auth._as_dispatched_error` (forced refresh)
        or left unmarked (``_send(pre_dispatch=False)``), so the
        reservation is kept on every retry-side failure.

        ``originator`` is the effective async idempotency key actually sent
        on the request. Pass it only for endpoints whose ACK model has that
        field so an omitted gateway echo still comes back to the caller.
        """
        # Every token-leg failure happens BEFORE the business POST: a close
        # race on the entry re-check (ClientClosedError), a token manager
        # closed race (TokenManagerClosedError), a refresh rate-limit
        # refusal, a non-2xx OAuth response (MpesaError), an OAuth 200
        # decode failure (ValueError/InvalidTokenError). Tag them all
        # not-dispatched so the endpoint refund branch returns the daily
        # reservation instead of stranding it. (Post-dispatch business
        # failures raised below are never tagged, so their reservations
        # stay consumed.)
        try:
            self._check_open()
            token, gen = self._tokens.get_token_with_gen()
        except Exception as exc:
            _mark_not_dispatched(exc)
            raise
        status_code, content_type, body = self._send(
            token, "POST", path, payload, None, pre_dispatch=True)
        if status_code == 401 and self._cfg.retry_on_unauthorized:
            probe = MpesaError.from_response(401, body, content_type)
            if probe.error_code == _ERR_INVALID_TOKEN:
                _emit_security_event(
                    "unauthorized_retry", service="transport",
                    outcome="retry", status_code=401,
                    gateway_error_code=_ERR_INVALID_TOKEN, generation=gen)
                try:
                    fresh = self._tokens.refresh_after_invalid_token(gen)
                except Exception as exc:
                    # Retry boundary: the first POST already answered, so
                    # a forced-refresh failure (which TokenManager tagged
                    # not-dispatched for the initial leg) must KEEP the
                    # reservation. Re-raise a fresh copy with the marker
                    # cleared -- never mutate the shared round error.
                    raise _as_dispatched_error(exc) from exc
                status_code, content_type, body = self._send(
                    fresh, "POST", path, payload, None, pre_dispatch=False)
        if not 200 <= status_code <= 299:
            raise MpesaError.from_response(status_code, body, content_type)
        decoder: Any = model
        return decoder.from_json(_ack_body_with_originator(body, originator))

    # ---- endpoints --------------------------------------------------------

    def stk_push(self, req: STKPushRequest) -> STKPushResponse:
        """Send a payment prompt (docs/apis/stk-push.md); Password and
        Timestamp derive from ONE shared EAT instant bound to the
        shortcode ACTUALLY sent.

        Example::

            resp = client.stk_push(STKPushRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.business_short_code:
            req.business_short_code = self._cfg.shortcode
        if not req.party_b:
            req.party_b = req.business_short_code
        self._validate_request(req, "stk")
        # Derive password FIRST: generate_password can reject a blank passkey
        # or a naive injected clock. Accruing before that fallible step spent
        # the daily quota even though no request was ever dispatched.
        password, timestamp = generate_password(
            req.business_short_code, self._cfg.passkey, self._now())
        accrual_day = self._accrue_daily("stk", req.amount)
        payload = {**req.to_payload(), "Password": password,
                   "Timestamp": timestamp}
        try:
            return self._post_model(STK_PUSH_PATH, payload, STKPushResponse)
        except Exception as exc:
            if _not_dispatched(exc):
                self._rollback_daily("stk", req.amount, accrual_day)
            raise

    def stk_query(self, req: STKQueryRequest) -> STKQueryResponse:
        """Check a push outcome when callbacks are late
        (docs/apis/stk-query.md); Password binds to the EFFECTIVE
        shortcode either way.

        The config shortcode fills an empty request shortcode BEFORE
        validation, so ``validate()`` always sees the normalized value
        that is actually sent (garbage fails here with ``ValueError``,
        never as a gateway 500).

        Example::

            resp = client.stk_query(STKQueryRequest(
                checkout_request_id="ws_CO_191220191020363925"))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.business_short_code:
            req.business_short_code = self._cfg.shortcode
        self._validate_request(req, "stk")
        effective = req.business_short_code
        # Hand-built flat payload mirrors go/client.go stkQueryPayload:
        # BusinessShortCode participates in password derivation.
        password, timestamp = generate_password(
            effective, self._cfg.passkey, self._now())
        payload = {"BusinessShortCode": effective, "Password": password,
                   "Timestamp": timestamp,
                   "CheckoutRequestID": req.checkout_request_id}
        return self._post_model(STK_QUERY_PATH, payload, STKQueryResponse)

    def b2c_payout(self, req: B2CPayoutRequest) -> B2CResponse:
        """Async payout (docs/apis/b2c.md); OriginatorConversationID <-
        new_originator_id() and PartyA <- cfg.shortcode when empty.
        The ACK always carries the effective OriginatorConversationID:
        persist it and reuse it on every retry.

        Example::

            ack = client.b2c_payout(B2CPayoutRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.originator_conversation_id:
            req.originator_conversation_id = new_originator_id()
        if not req.party_a:
            req.party_a = self._cfg.shortcode
        self._validate_request(req, "b2c")
        accrual_day = self._accrue_daily("b2c", req.amount)
        try:
            return self._post_model(B2C_PATH, req.to_payload(), B2CResponse,
                                    originator=req.originator_conversation_id)
        except Exception as exc:
            if _not_dispatched(exc):
                self._rollback_daily("b2c", req.amount, accrual_day)
            raise

    def transaction_status(
            self, req: TransactionStatusRequest) -> ConversationResponse:
        """Query by receipt XOR conversation ID
        (docs/apis/transaction-status.md); CommandID <- TX_STATUS_QUERY,
        IdentifierType <- "4" when unset.

        Example::

            ack = client.transaction_status(TransactionStatusRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.command_id:
            req.command_id = CommandID.TX_STATUS_QUERY
        if not req.identifier_type:
            req.identifier_type = "4"
        self._validate_request(req, "default")
        return self._post_model(TX_STATUS_PATH, req.to_payload(),
                                ConversationResponse)

    def reversal(self, req: ReversalRequest) -> ConversationResponse:
        """Reverse a recent C2B transaction -- C2B ONLY
        (docs/apis/reversal.md); CommandID <- REVERSAL when unset.

        Daily quota accrues against the dedicated ``"reversal"`` bucket
        (see :meth:`_accrue_daily`), consumed-on-attempt with transport-
        error rollback only.

        Example::

            ack = client.reversal(ReversalRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.command_id:
            req.command_id = CommandID.REVERSAL
        self._validate_request(req, "reversal")
        accrual_day = self._accrue_daily("reversal", req.amount)
        try:
            return self._post_model(REVERSAL_PATH, req.to_payload(),
                                    ConversationResponse)
        except Exception as exc:
            if _not_dispatched(exc):
                self._rollback_daily("reversal", req.amount, accrual_day)
            raise

    def account_balance(
            self, req: AccountBalanceRequest) -> ConversationResponse:
        """Query organization balances (docs/apis/account-balance.md);
        CommandID <- ACCOUNT_BALANCE, IdentifierType <- "4" when unset.

        Example::

            ack = client.account_balance(AccountBalanceRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.command_id:
            req.command_id = CommandID.ACCOUNT_BALANCE
        if not req.identifier_type:
            req.identifier_type = "4"
        self._validate_request(req, "default")
        return self._post_model(ACCOUNT_BALANCE_PATH, req.to_payload(),
                                ConversationResponse)

    def c2b_register_url(self, req: C2BRegisterRequest) -> C2BAckResponse:
        """Register validation/confirmation URLs, v2 -- effectively
        one-shot in production (docs/apis/c2b.md); ShortCode <- cfg.

        Example::

            ack = client.c2b_register_url(C2BRegisterRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.short_code:
            req.short_code = self._cfg.shortcode
        self._validate_request(req, "default")
        return self._post_model(C2B_REGISTER_PATH, req.to_payload(),
                                C2BAckResponse)

    def c2b_simulate(self, req: C2BSimulateRequest) -> C2BAckResponse:
        """Fake an inbound payment -- SANDBOX ONLY (docs/apis/c2b.md);
        ShortCode <- cfg.shortcode when empty.

        Example::

            ack = client.c2b_simulate(C2BSimulateRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.short_code:
            req.short_code = self._cfg.shortcode
        self._validate_request(req, "c2b")
        accrual_day = self._accrue_daily("c2b", req.amount)
        try:
            return self._post_model(C2B_SIMULATE_PATH, req.to_payload(),
                                    C2BAckResponse)
        except Exception as exc:
            if _not_dispatched(exc):
                self._rollback_daily("c2b", req.amount, accrual_day)
            raise

    def generate_qr_code(self, req: QRCodeRequest) -> QRCodeResponse:
        """Create a dynamic QR payload, fully synchronous
        (docs/apis/dynamic-qr.md).

        The caller's request is treated as a VALUE: it is copied via
        ``dataclasses.replace`` before ``validate()`` (which normalizes
        trx_code/cpi/size in place), so the caller's object is never
        mutated -- parity with the other 8 endpoints.

        Daily quota accrues against the dedicated ``"qr"`` bucket
        (see :meth:`_accrue_daily`), consumed-on-attempt with transport-
        error rollback only.

        Example::

            qr = client.generate_qr_code(QRCodeRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        self._validate_request(req, "qr")
        accrual_day = self._accrue_daily("qr", req.amount)
        try:
            return self._post_model(QR_CODE_PATH, req.to_payload(),
                                    QRCodeResponse)
        except Exception as exc:
            if _not_dispatched(exc):
                self._rollback_daily("qr", req.amount, accrual_day)
            raise

    def b2b_payment(self, req: B2BRequest) -> ConversationResponse:
        """B2B Express Checkout business payment (docs/apis/b2b.md);
        OriginatorConversationID <- new_originator_id() and both
        identifier types <- "4" when unset. The ACK always carries the
        effective key: persist it and reuse it on every retry.

        Daily quota accrues against the dedicated ``"b2b"`` bucket
        (see :meth:`_accrue_daily`), consumed-on-attempt with
        transport-error rollback only.

        Example::

            ack = client.b2b_payment(B2BRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.originator_conversation_id:
            req.originator_conversation_id = new_originator_id()
        if not req.sender_identifier_type:
            req.sender_identifier_type = "4"
        if not req.receiver_identifier_type:
            req.receiver_identifier_type = "4"
        self._validate_request(req, "b2b")
        accrual_day = self._accrue_daily("b2b", req.amount)
        try:
            return self._post_model(B2B_PAYMENT_PATH, req.to_payload(),
                                    ConversationResponse,
                                    originator=req.originator_conversation_id)
        except Exception as exc:
            if _not_dispatched(exc):
                self._rollback_daily("b2b", req.amount, accrual_day)
            raise

    def tax_remittance(self, req: TaxRemittanceRequest) -> ConversationResponse:
        """Tax remittance to the KRA (docs/apis/tax-remittance.md);
        OriginatorConversationID <- new_originator_id() and both identifier
        types <- "4" when unset. The ACK always carries the effective key:
        persist it and reuse it on every retry.

        CommandID is NOT defaulted: ``TaxRemittanceRequest.validate``
        rejects anything but ``TAX_REMITTANCE``, so silently rewriting the
        caller's value would mask the mistake instead of refusing it (Go
        and TypeScript reject it too).

        Daily quota accrues against the dedicated ``"tax"`` bucket
        (see :meth:`_accrue_daily`), consumed-on-attempt with
        transport-error rollback only.

        Example::

            ack = client.tax_remittance(TaxRemittanceRequest(
                command_id=CommandID.TAX_REMITTANCE, ...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.originator_conversation_id:
            req.originator_conversation_id = new_originator_id()
        if not req.sender_identifier_type:
            req.sender_identifier_type = "4"
        if not req.receiver_identifier_type:
            req.receiver_identifier_type = "4"
        self._validate_request(req, "tax")
        accrual_day = self._accrue_daily("tax", req.amount)
        try:
            return self._post_model(TAX_REMITTANCE_PATH, req.to_payload(),
                                    ConversationResponse,
                                    originator=req.originator_conversation_id)
        except Exception as exc:
            if _not_dispatched(exc):
                self._rollback_daily("tax", req.amount, accrual_day)
            raise

    def bill_register(self, req: BillRegisterRequest) -> BillAckResponse:
        """Register a bill (docs/apis/bill-manager.md); ShortCode <-
        cfg.shortcode when empty.

        Daily quota accrues against the dedicated ``"bill"`` bucket
        (see :meth:`_accrue_daily`), consumed-on-attempt with
        transport-error rollback only.

        Example::

            ack = client.bill_register(BillRegisterRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.short_code:
            req.short_code = self._cfg.shortcode
        self._validate_request(req, "bill")
        accrual_day = self._accrue_daily("bill", req.amount)
        try:
            return self._post_model(BILL_REGISTER_PATH, req.to_payload(),
                                    BillAckResponse)
        except Exception as exc:
            if _not_dispatched(exc):
                self._rollback_daily("bill", req.amount, accrual_day)
            raise

    def bill_query(self, req: BillQueryRequest) -> BillAckResponse:
        """Look up one bill (docs/apis/bill-manager.md); ShortCode <-
        cfg.shortcode when empty. Carries no amount, so it never accrues.
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.short_code:
            req.short_code = self._cfg.shortcode
        self._validate_request(req, "default")
        return self._post_model(BILL_QUERY_PATH, req.to_payload(),
                                BillAckResponse)

    def bill_update(self, req: BillUpdateRequest) -> BillAckResponse:
        """Amend one bill (docs/apis/bill-manager.md); ShortCode <-
        cfg.shortcode when empty.

        Accrues the ``"bill"`` daily quota ONLY when the request actually
        carries an amount: an omitted amount normalizes to ``None`` (see
        :meth:`BillUpdateRequest.validate`) and a partial update moves no
        money.

        Example::

            ack = client.bill_update(BillUpdateRequest(...))
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.short_code:
            req.short_code = self._cfg.shortcode
        self._validate_request(req, "bill")
        amount = req.amount
        accrual_day = (self._accrue_daily("bill", amount)
                       if amount else None)
        try:
            return self._post_model(BILL_UPDATE_PATH, req.to_payload(),
                                    BillAckResponse)
        except Exception as exc:
            if amount and _not_dispatched(exc):
                self._rollback_daily("bill", amount, accrual_day)
            raise

    def bill_delete(self, req: BillDeleteRequest) -> BillAckResponse:
        """Retire one bill (docs/apis/bill-manager.md); ShortCode <-
        cfg.shortcode when empty. Carries no amount, so it never accrues.
        """
        self._check_open()
        req = dataclasses.replace(req)
        if not req.short_code:
            req.short_code = self._cfg.shortcode
        self._validate_request(req, "default")
        return self._post_model(BILL_DELETE_PATH, req.to_payload(),
                                BillAckResponse)
