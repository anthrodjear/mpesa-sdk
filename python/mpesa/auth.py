"""OAuth token caching with generation-guarded refresh
(mirrors go/client.go token-cache semantics; rules in docs/apis/oauth.md).

Daraja invalidates ALL outstanding tokens whenever any app mints a new
one (TTL ~3600s). This manager caches one bearer per process, refreshes
eagerly before expiry, and resolves 401.003.01 through a generation
counter so concurrent callers never stampede the OAuth endpoint across
replicas. The documented pairing primitive for 401 recovery is
:meth:`TokenManager.get_token_with_gen`.

Example::

    tm = TokenManager(session, base_url=cfg.base_url,
                      consumer_key=cfg.consumer_key,
                      consumer_secret=cfg.consumer_secret)
    token, gen = tm.get_token_with_gen()          # paired snapshot
    ...
    token = tm.refresh_after_invalid_token(gen)   # on 401.003.01
"""

from __future__ import annotations

import base64
import copy
import json
import math
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

import requests

from ._limits import MAX_BODY_BYTES as _MAX_BODY_BYTES
from ._limits import read_capped
from .config import emit_security_event as _emit_security_event
from .exceptions import MpesaError, RefreshRateLimitedError
from .responses import OAuthToken

__all__ = ["TokenManager", "TokenManagerClosedError"]

_OAUTH_PATH = "/oauth/v1/generate?grant_type=client_credentials"
_CREDENTIALS_MSG = ("mpesa: Config.consumer_key and Config.consumer_secret "
                    "are required before calling any endpoint")
# Back-compat alias: the historic name for the ingestion cap. New code uses
# _MAX_BODY_BYTES (imported from mpesa._limits, the single source of truth).
_MAX_BODY_CHARS = _MAX_BODY_BYTES
#: OAuth refresh rate-limit parity with the guard inside go/client.go
#: ``refresh`` (``refreshRateLimit`` + ``refreshFailures``, re-stamped by
#: ``recordRefreshFailure``): after this many consecutive failures, non-forced
#: refreshes are throttled for ``_REFRESH_RATE_LIMIT_SECONDS``. The window is
#: measured on ``time.monotonic()``; an NTP wall-clock step must not throttle.
_REFRESH_FAILURE_THRESHOLD = 3
_REFRESH_RATE_LIMIT_SECONDS = 5.0
#: Daraja hosts this manager is willing to mint tokens against. The
#: base_url MUST arrive from trusted config (Config.environment.base_url)
#: -- never from user input -- so an attacker host can neither harvest the
#: Basic-auth credential nor receive it via redirect (redirects are refused
#: on every OAuth GET anyway). Trailing slashes are stripped before the
#: membership test.
_TRUSTED_BASE_URLS = frozenset({
    "https://sandbox.safaricom.co.ke",
    "https://api.safaricom.co.ke",
})
#: How long a waiter parks on the refresh condition before it re-checks
#: the cache. The wait is BOUNDED so that a lost notification -- or a
#: leader that never returns -- cannot park a caller forever: the waiter
#: simply re-evaluates and becomes the next leader if the cache is still
#: stale. The leader's own completion wakes every waiter immediately, so
#: this slice is a safety net, not the normal latency.
_REFRESH_WAIT_SECONDS = 5.0
#: Exception attribute set on a transport failure that happened BEFORE any
#: gateway response was obtained. The client's daily-refund classifier
#: refunds ONLY marked errors (Go ``ErrNotDispatched`` parity): a body-read
#: failure after a response arrived proves the gateway answered and is
#: deliberately left unmarked, so the reservation is kept.
_NOT_DISPATCHED_ATTR = "_mpesa_not_dispatched"


def _mark_not_dispatched(exc: BaseException) -> None:
    """Tag a pre-response transport failure for the daily-refund classifier."""
    setattr(exc, _NOT_DISPATCHED_ATTR, True)


def _not_dispatched(exc: BaseException) -> bool:
    """True when *exc* was tagged as a failure before any gateway answer."""
    return bool(getattr(exc, _NOT_DISPATCHED_ATTR, False))


def _strip_request_response(exc: BaseException) -> None:
    """Detach the bearing request/response a transport error carries.

    ``requests`` exceptions retain the ``PreparedRequest`` (Authorization
    header included -- the OAuth Basic credential / business Bearer) and
    the ``Response``. Re-raising them to SDK callers hands that material
    to every ``logger.exception`` on the path, so both transport sites
    strip the pair before re-raise, and :func:`_fresh_error` strips its
    waiter copies too (its ``__dict__`` copy would otherwise resurrect
    them). The type, message and not-dispatched marker are untouched.
    """
    for attr in ("request", "response"):
        try:
            setattr(exc, attr, None)
        except Exception:  # exotic exception type: best-effort only
            pass


def _fresh_error(exc: BaseException) -> BaseException:
    """A FRESH exception instance carrying the same type and message.

    WHY: the leader's exception was raised verbatim by every waiter, so N
    threads raised ONE instance and each raise overwrote its
    ``__traceback__`` -- a caller logging the traceback could see another
    thread's stack. A copy keeps the two things callers branch on (the type
    and the message) while giving every waiter its own object.

    ``MpesaError`` survives the copy: its ``args`` are exactly the four
    envelope members its constructor takes, so ``status_code``,
    ``request_id``, ``error_code`` and ``error_message`` are all preserved.
    The instance attributes are carried over as well, because
    ``MpesaError.from_response`` substitutes the generic message AFTER
    construction (an unparseable body): a copy built from ``args`` alone
    would report a DIFFERENT message than the leader raised.
    """
    try:
        fresh = type(exc)(*exc.args)
    except Exception:  # an exotic exception type: keep the original
        return exc
    fresh.__dict__.update(exc.__dict__)
    # The __dict__ copy would resurrect the bearing .request/.response the
    # transport sites stripped; waiter copies must stay stripped (the
    # not-dispatched marker rides along untouched in the same dict).
    _strip_request_response(fresh)
    return fresh


def _as_dispatched_error(exc: BaseException) -> BaseException:
    """A copy of *exc* with the not-dispatched marker CLEARED.

    The 401.003.01 retry boundary: TokenManager tags OAuth-leg failures
    "not dispatched" because no BUSINESS request had been sent yet. Once
    the first business POST has answered 401, a forced-refresh failure is
    a post-answer failure and must keep the daily reservation (Go/TS
    parity), so the client re-raises through this helper. The copy is
    essential: the leader's exception instance is shared as the round
    error for every waiter, so clearing the marker on the original would
    rewrite other callers' errors. Type, args and attributes carry over
    via :func:`_fresh_error`; only the marker flips to False.
    """
    fresh = _fresh_error(exc)
    if fresh is exc:
        # Exotic exception type that could not be reconstructed: shallow
        # copy so the shared round error itself is never mutated.
        try:
            fresh = copy.copy(exc)
        except Exception:
            return exc
    try:
        setattr(fresh, _NOT_DISPATCHED_ATTR, False)
    except Exception:  # exotic exception type: best-effort only
        pass
    _strip_request_response(fresh)
    return fresh


class _RefreshRound:
    """The outcome of ONE refresh attempt, shared with its waiters.

    WHY: when the leader's OAuth round-trip fails, every waiter must be
    woken with THAT error. Without it each waiter would wake up, find
    the cache still stale and start its OWN OAuth round-trip -- turning
    one failure into N requests against an already-sick endpoint, and
    handing the caller N different error objects to triage. The leader
    publishes the error here; the waiters re-raise it.

    ``forced`` records the MODE the round ran in: a FORCED round (a
    401-triggered refresh, which bypasses the rate-limit gate) or a
    NON-FORCED one (an ordinary staleness refresh, which the gate CAN
    refuse). The two modes have different failure semantics: a forced
    refresher must not inherit a NON-forced round's refusal -- the
    rate-limit refusal is the very denial a forced refresh exists to
    bypass -- while a FORCED round's own failure IS shared with its own
    waiters (the anti-stampede property).
    """

    __slots__ = ("clear_epoch", "error", "forced")

    def __init__(self, forced: bool = False, clear_epoch: int = 0) -> None:
        self.error: BaseException | None = None
        self.forced = forced
        # ``clear()`` epoch captured UNDER THE CLAIM LOCK in
        # ``_single_flight``, before the round is published. Capturing it
        # later (inside ``_refresh``) would miss a ``clear()`` that lands
        # between claim and refresh start and wrongly publish its token.
        self.clear_epoch = clear_epoch


class TokenManagerClosedError(RuntimeError):
    """Raised when a closed :class:`TokenManager` is asked to mint a bearer.

    ``MpesaClient.close`` marks the client's manager closed BEFORE it clears
    the cache, so a caller that reaches the (publicly exported)
    ``TokenManager`` directly after close -- or a refresh that was already in
    flight when close ran -- can neither start an OAuth GET nor publish the
    bearer it fetched. Subclasses :class:`RuntimeError`, matching
    :class:`mpesa.client.ClientClosedError` and the SDK's other lifecycle
    errors, so existing ``except RuntimeError`` handlers keep working.

    Distinct from ``ClientClosedError``: that is the CLIENT-level error raised
    by every endpoint; this is the TOKEN-level error raised by the manager's
    mint paths. There is no Python ``MpesaClient.token()``: a closed
    :class:`mpesa.client.MpesaClient` endpoint raises
    :class:`mpesa.client.ClientClosedError`, and a closed :class:`TokenManager`
    raises :class:`TokenManagerClosedError`. It lives here rather than in
    :mod:`mpesa.client` because importing it from there would be an import
    cycle (the client already imports this module).
    """


class TokenManager:
    """Concurrency-safe bearer cache for one Daraja environment.

    The caller owns ``session`` (the Client passes its hardened
    session); ``timeout`` feeds every OAuth GET; ``now`` injects a UTC
    clock for tests.

    TRUSTED-CONFIG BOUNDARY: ``base_url`` must come from trusted config
    (``Config.environment.base_url`` -- sandbox or production) and is
    validated against an allowlist at construction, because the OAuth leg
    ships the Basic-auth credential (``consumer_key:consumer_secret``) to
    it. A non-allowlisted host raises ``ValueError`` immediately -- before
    any network use -- so a confused-deputy base URL can never harvest
    credentials. Fakes in tests never hit the network, so they use the
    sandbox host too.

    TLS NOTE (fail closed): this manager NEVER sends OAuth Basic-auth
    credentials over an unverified session. A falsy ``session.verify``
    raises ``ValueError`` at construction, and the EFFECTIVE verify state
    is re-checked immediately before every OAuth GET: the caller owns the
    session and could flip ``verify`` to False after construction (or hand
    over a wrapper with no ``verify`` attribute), so a falsy OR ABSENT
    ``verify`` fails closed at request time too -- there is no
    warn-and-proceed path. Callers needing TLS disabled for their own
    traffic must hand the manager a SEPARATE verifying session;
    :class:`mpesa.client.MpesaClient` already passes it its own hardened
    clone (``verify=True``, ``trust_env=False``) via an OAuth wrapper that
    exposes that verified state as its ``verify`` property. Real
    ``requests.Session`` objects expose ``verify=True`` by default.

    Example::

        tm = TokenManager(verifying_session, base_url, key, secret)
        tok, gen = tm.get_token_with_gen()
    """

    def __init__(self, session: requests.Session, base_url: str,
                 consumer_key: str, consumer_secret: str,
                 now: Callable[[], datetime] | None = None,
                 timeout: float = 30.0,
                 monotonic: Callable[[], float] | None = None) -> None:
        if ":" in consumer_key:
            raise ValueError("mpesa: consumer_key must not contain ':'")
        if not (consumer_key + consumer_secret).isascii():
            raise ValueError("mpesa: credentials must be ASCII")
        normalized = base_url.rstrip("/")
        if normalized not in _TRUSTED_BASE_URLS:
            # The rejected URL is never copied into the event: it may carry
            # a query string or a confused-deputy host.
            _emit_security_event(
                "url_rejected", service="oauth", outcome="rejected")
            raise ValueError(
                f"mpesa: refusing untrusted OAuth base_url {base_url!r} "
                "(want https://sandbox.safaricom.co.ke or "
                "https://api.safaricom.co.ke from Config.environment)")
        if not getattr(session, "verify", False):
            raise ValueError(
                "mpesa: TokenManager requires a verifying session for OAuth "
                "Basic-auth traffic (session.verify is falsy); pass a "
                "separate verifying session -- MpesaClient hands its own "
                "clone with verify=True and trust_env=False")
        self._session = session
        self._base_url = normalized
        self._consumer_key = consumer_key
        self._consumer_secret = consumer_secret
        # Validate the OAuth timeout up front: NaN/inf/<=0 would otherwise
        # reach urllib3's socket timeout (or be silently masked), turning a
        # misconfiguration into a hang or an immediate failure deep inside
        # requests instead of a clear construction error. Only int/float
        # (never bool, which float() would silently read as 1.0/0.0, and
        # never str, which float() would silently parse) are accepted;
        # a huge int such as 10**400 overflows float() and must surface
        # as this ValueError, never a raw OverflowError. The offending
        # type is named, never its repr (a huge int repr is a log flood).
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError(
                "mpesa: TokenManager timeout must be a finite positive "
                f"number of seconds, got {type(timeout).__name__}")
        try:
            timeout_value = float(timeout)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(
                "mpesa: TokenManager timeout must be a finite positive "
                f"number of seconds, got {type(timeout).__name__} "
                "(out of range)") from exc
        if not math.isfinite(timeout_value) or timeout_value <= 0:
            raise ValueError(
                "mpesa: TokenManager timeout must be a finite positive "
                f"number of seconds, got {timeout_value!r}")
        self._timeout = timeout_value
        self._now: Callable[[], datetime] = now or (
            lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        # The condition is built ON the mutex: waiters park on it (which
        # RELEASES the mutex while they wait) while the elected leader
        # refreshes with NO lock held. Holding the mutex across the OAuth
        # round-trip -- the old behaviour -- froze every thread that
        # needed a token, and every other user of that mutex, for up to
        # the full 30s timeout.
        self._cond = threading.Condition(self._lock)
        # LIFECYCLE: mark_closed() sets this and wakes every waiter, so a
        # refresh that lands after close refuses to publish (and no NEW mint
        # starts). The manager itself carries no session to tear down -- the
        # client owns that -- so this flag is the manager's whole close story.
        self._closed = False
        self._clear_epoch = 0
        self._refreshing = False
        self._round: _RefreshRound | None = None
        self._token: str | None = None
        self._expires_at: datetime | None = None
        self._gen = 0
        self._failures = 0
        self._last_attempt: datetime | None = None
        # MONOTONIC TWIN of ``_last_attempt``: the 3-in-5s gate reads THIS,
        # never the wall clock. An NTP correction that moves the wall clock
        # backwards must not make a healthy manager look like it is hammering
        # the OAuth endpoint (a negative wall-clock delta is `< 5s`). Wall
        # time still drives token EXPIRY and stays observable via
        # ``_last_attempt`` for back-compat/introspection. The default
        # resolves ``time.monotonic`` at CALL time so a test can patch it.
        self._monotonic: Callable[[], float] = monotonic or (
            lambda: time.monotonic())
        self._last_attempt_mono: float | None = None

    def get_token(self) -> str:
        """Valid cached bearer, refreshing single-flight when stale."""
        return self.get_token_with_gen()[0]

    def clear(self) -> None:
        """Drop the cached bearer without changing refresh bookkeeping.

        Go ``zeroTokenLocked``/``Close`` parity: ``clear()`` itself only
        drops the cached bearer and expiry and does NOT reset ``_closed``.
        On an OPEN manager, once this returns the cache holds no token and
        no expiry, so a subsequent :meth:`get_token` mints a fresh bearer
        rather than replaying a revoked one. Once :meth:`mark_closed` has
        been called, :meth:`get_token` raises
        :class:`TokenManagerClosedError`.
        :meth:`mpesa.client.MpesaClient.close` calls ``mark_closed()``
        first, then this, then closes its session; the client's ``_closed``
        flag then refuses every endpoint, so no new token can be minted or
        cached through the public API.

        The generation and failure counters are deliberately left alone:
        clearing is not a refresh, so it must not invalidate a concurrent
        401 generation guard or re-arm the rate-limit gate.
        """
        with self._lock:
            self._token = None
            self._expires_at = None
            # Epoch bump: an OAuth refresh already in flight captured the
            # previous epoch, so its commit sees the mismatch and refuses to
            # publish a bearer that was minted before this clear(). The next
            # get_token() mints fresh instead of replaying the pre-clear
            # result. The generation/failure counters stay untouched.
            self._clear_epoch += 1

    def mark_closed(self) -> None:
        """Flag the manager closed so it mints and publishes no bearer.

        :meth:`mpesa.client.MpesaClient.close` calls this BEFORE
        :meth:`clear`. Setting the flag under ``self._lock`` and waking every
        waiter makes the closed state visible to a mint in flight: a refresh
        already running either publishes before this call (then :meth:`clear`
        drops it) or reaches the commit re-check afterwards and refuses; a
        waiter woken here re-enters the single-flight loop and hits the
        pre-flight gate rather than serving a stale bearer.

        Idempotent: closing an already-closed manager is a no-op.
        """
        with self._lock:
            self._closed = True
            self._cond.notify_all()

    def get_token_with_gen(self) -> tuple[str, int]:
        """Return ``(token, gen)`` from ONE coherent snapshot.

        Single-flight WITHOUT holding the lock across the network: the
        first caller that finds the cache stale becomes the LEADER and
        performs the OAuth round-trip with NO lock held; every other
        caller parks on the condition and re-checks once the leader
        publishes its result (Go ``leadRefresh`` parity).

        WHY the split: the refresh used to run the whole OAuth GET
        inside ``self._lock``, so a slow or hung OAuth endpoint froze
        every thread that needed a token -- and every other user of that
        mutex -- for up to the full 30s timeout, roughly once an hour.

        Example::

            token, gen = tm.get_token_with_gen()
        """
        def recheck() -> tuple[str, int] | None:
            # Fast path. INVARIANT: refresh_after_invalid_token nulls
            # _token under this same lock BEFORE it claims its round, so
            # the token the gateway just rejected can never be served
            # here while the forced refresh is in flight.
            now = self._now()
            if self._token and self._expires_at and now < self._expires_at:
                return self._token, self._gen
            return None

        return self._single_flight(forced=False, recheck=recheck)

    def refresh_after_invalid_token(self, my_gen: int) -> str:
        """Resolve a 401.003.01 under the generation guard.

        If OUR view was current when it failed (``_gen`` unchanged), we
        clear the token and lead the hard refresh -- a Daraja-invalidated
        but clock-fresh token must never stay servable. Otherwise a peer
        already refreshed and we adopt its token, but ONLY while it is
        still wall-clock fresh (parity with go/client.go
        ``refreshAfterInvalidToken``: Go freshness-gates the peer token
        via ``tokenFresh()`` and force-refreshes when it is stale -- an
        expired adopt would hand back a dead bearer).

        The forced refresh runs OUTSIDE the lock, on the same
        leader/waiter scheme as :meth:`get_token_with_gen`: the leader
        performs the OAuth round-trip with no lock held, and a caller
        that arrives while it is in flight parks on the condition instead
        of issuing a second round-trip.

        FAILURE-SHARING RULE (the two modes are NOT symmetric): a
        FORCED round's failure is shared with its own waiters (one wire
        call, one error -- the anti-stampede property), but a NON-forced
        round's failure is NEVER inherited here. The rate-limit gate
        refuses non-forced refreshes only, so a forced refresher that
        inherited such a refusal would never reach the wire at all: the
        exact denial a forced refresh exists to bypass. When that
        happens the forced caller falls through and leads its OWN forced
        attempt (``force=True`` skips the gate).

        Example::

            token = tm.refresh_after_invalid_token(gen)
        """
        def recheck() -> tuple[str, int] | None:
            if self._gen != my_gen:
                now = self._now()
                if self._token and self._expires_at and now < self._expires_at:
                    return self._token, self._gen
            else:
                # OUR view is current, so the cached token is the one
                # the gateway rejected: it must not stay servable.
                self._token = None
            return None

        token, _gen = self._single_flight(forced=True, recheck=recheck)
        return token

    def _single_flight(
            self, forced: bool,
            recheck: Callable[[], tuple[str, int] | None]) -> tuple[str, int]:
        """The ONE leader/waiter protocol both refresh entry points share.

        Returns ``(token, gen)``. The caller supplies *recheck*, the
        per-mode fast path: it is called UNDER THE LOCK before every
        attempt and returns the ``(token, gen)`` to hand back, or None to
        continue with the protocol. It may mutate the cache -- the forced
        path drops the rejected token there, BEFORE any round is claimed,
        which is what keeps the rejected-but-fresh token unservable.

        The protocol (identical for both modes):

        1. *recheck* -- adopt a usable token if there is one.
        2. A refresh is in flight: park on the condition (which RELEASES
           the lock while waiting) instead of queueing behind the mutex
           for the whole round-trip. The wait is BOUNDED, so a lost
           notification or a leader that never returns parks nobody
           forever: the waiter re-checks and becomes the next leader.
        3. Otherwise claim the round and leave the lock. The OAuth
           round-trip runs with NO lock held.

        FAILURE-SHARING RULE (the two modes are NOT symmetric): a round's
        failure is shared with the waiters of THAT round -- one wire call,
        one error, no stampede. A FORCED round's failure is therefore
        inherited by a forced waiter, but a NON-forced round's failure is
        NOT: the rate-limit gate refuses non-forced refreshes only, so a
        forced refresher that inherited such a refusal would never reach
        the wire at all -- the exact denial a forced refresh exists to
        bypass. A forced waiter that observed a failed non-forced round
        falls through and leads its OWN forced attempt (``force=True``
        skips the gate).
        """
        # Telemetry state is captured under the lock but emitted AFTER it:
        # a slow sink must never park another thread on this mutex.
        emit_forced = False
        gen_at_claim: int | None = None
        while True:
            with self._lock:
                # Closed-gate (pre-flight): a closed manager neither starts a
                # NEW OAuth GET nor serves a stale bearer -- the SAME
                # fail-before-OAuth stance Go takes with ErrClientClosed.
                # Checked under the lock at the top of EVERY iteration, so it
                # also covers a waiter woken by mark_closed() and runs BEFORE
                # the rate gate inside _refresh.
                if self._closed:
                    raise TokenManagerClosedError(
                        "mpesa: token manager is closed")
                adopted = recheck()
                if adopted is not None:
                    return adopted
                if self._refreshing:
                    # A leader is already refreshing: park on the
                    # condition (which releases the lock while waiting)
                    # instead of queueing behind the mutex for the whole
                    # round-trip.
                    refresh_round = self._round
                    self._cond.wait(timeout=_REFRESH_WAIT_SECONDS)
                    # A notified waiter may reacquire the lock only AFTER a
                    # newer round has finished. Raising R1's error then would
                    # discard R2's good token: only inherit the error of the
                    # round still installed as current; otherwise loop and
                    # let recheck() adopt the superseding result.
                    if (refresh_round is self._round
                            and refresh_round is not None
                            and refresh_round.error is not None):
                        if refresh_round.forced or not forced:
                            # The leader failed: every waiter sees the
                            # SAME error instead of stampeding the OAuth
                            # endpoint. A forced waiter inherits ONLY a
                            # forced round's failure (see the rule above).
                            raise _fresh_error(refresh_round.error)
                    continue
                # Leader: claim the round, then leave the lock. The round
                # records the mode it runs in, because the failure-sharing
                # rule above is mode-dependent.
                self._refreshing = True
                # Capture the clear epoch HERE, under the claim lock: a
                # clear() racing between claim and _refresh() must be seen
                # at commit time (see _RefreshRound.clear_epoch).
                refresh_round = _RefreshRound(
                    forced=forced, clear_epoch=self._clear_epoch)
                self._round = refresh_round
                emit_forced = forced
                gen_at_claim = self._gen
            break

        try:
            if emit_forced:
                # A forced round is exactly the 401.003.01 recovery path; a
                # peer token adopted in recheck() claims no round and emits
                # nothing. Inside the try so a BaseException from the sink
                # (KeyboardInterrupt/SystemExit) still releases the claimed
                # round instead of wedging _refreshing forever.
                _emit_security_event(
                    "refresh_forced", service="oauth", outcome="forced",
                    generation=gen_at_claim)
            token = self._refresh(force=forced)
        except BaseException as exc:
            with self._lock:
                refresh_round.error = exc
                self._refreshing = False
                self._cond.notify_all()
            raise
        with self._lock:
            self._refreshing = False
            gen = self._gen
            self._cond.notify_all()
        return token, gen

    @staticmethod
    def _cadence(expires_in_seconds: int | None) -> float:
        """Eager window: TTL minus 60s safety, clamped to [60s, 3000s];
        unknown/zero TTL falls back to the legacy 3000s cadence.

        Parity with TypeScript ``refreshCadence`` and Go ``refreshCadence``:
        a 60s floor applies when the TTL can support it. For TTLs at or below
        the 60s safety margin the floor is dropped in favour of half the TTL
        (1s minimum), because clamping to 60s there would SERVE THE BEARER
        AFTER ITS REAL EXPIRY.
        """
        seconds = expires_in_seconds or 0
        if seconds <= 0:
            return 3000.0
        if seconds <= 60:
            return max(1.0, seconds / 2.0)
        return max(60.0, min(seconds - 60, 3000))

    def _refresh(self, force: bool = False,
                 clear_epoch: int | None = None) -> str:
        """Hard OAuth round-trip against
        ``{base}/oauth/v1/generate?grant_type=client_credentials``
        (docs/apis/oauth.md).

        ``clear_epoch`` is the ``clear()`` epoch captured at round CLAIM
        (stored on the :class:`_RefreshRound`); the commit block compares
        against it so a ``clear()`` landing between claim and this call
        cannot publish a pre-clear bearer. When omitted (direct calls,
        subclass overrides that call ``super()._refresh(force)``), the
        claimed round's epoch is used while a round is in flight,
        otherwise the epoch at gate entry. Subclasses overriding
        ``_refresh(force)`` keep working unchanged.

        NO lock is held across the network call. The caller (the leader
        elected by :meth:`get_token_with_gen` or
        :meth:`refresh_after_invalid_token`) runs the whole HTTP leg
        here, and every state mutation below is guarded by its own SHORT
        critical section. Holding the mutex across the round-trip --
        the old behaviour -- froze every thread that needed a token for
        up to the full 30s timeout.

        Rate-limit parity with the guard inside ``go/client.go refresh``:
        non-forced refreshes are throttled after ``_REFRESH_FAILURE_THRESHOLD``
        consecutive failures inside ``_REFRESH_RATE_LIMIT_SECONDS``;
        401-triggered refreshes (``force=True``) bypass the GUARD entirely
        but still advance the attempt clock, so a crash loop of forced
        failures cannot leave ``_last_attempt`` stale and let a later
        non-forced refresh escape the 3-in-5s gate.
        The throttle raises :class:`~mpesa.exceptions.RefreshRateLimitedError`
        -- a typed SDK exception (RuntimeError subclass) instead of a bare
        ``RuntimeError``, so callers can distinguish "Daraja/we are
        throttling YOU" from a programming error without string matching.

        On failure the attempt clock is RE-STAMPED to the current instant
        (Go ``recordRefreshFailure`` parity): the gate above stamps at
        attempt start, but a long OAuth round-trip (timeout, DNS stall)
        means the stamp taken on entry can be seconds old by the time the
        exception arrives. Re-stamping in the ``except`` block keeps the
        3-in-5s window honest.

        Only the RATE-LIMIT WINDOW is monotonic; token expiry below still
        uses :attr:`_now` (the wall/injected clock). A backward wall-clock
        jump therefore cannot manufacture a spurious throttle.
        """
        if not self._consumer_key or not self._consumer_secret:
            raise ValueError(_CREDENTIALS_MSG)
        # Rate limit: only the GUARD is gated on non-forced refreshes
        # (Go `if !force` verbatim); the CLOCK advances on EVERY attempt
        # including forced. A refused (rate-limited) call is not an
        # attempt and leaves the clock untouched. The gate check and the
        # stamp share one short critical section so the decision and the
        # stamp cannot be split by another thread.
        #
        # MONOTONIC GATE: ``now_gate`` comes from ``self._monotonic()``
        # (``time.monotonic`` by default), NOT the wall clock. An NTP step
        # backwards must not turn a healthy manager into a throttled one:
        # the old wall-clock formula produced a NEGATIVE delta, which is
        # always `< 5s` and refused a perfectly legitimate refresh. Token
        # expiry below still uses the wall/injected clock -- only this
        # rate-limit window is monotonic.
        rate_limited_error: RefreshRateLimitedError | None = None
        gen_at_gate: int | None = None
        with self._lock:
            # Epoch resolution (see the ``clear_epoch`` parameter): an
            # explicit argument wins; otherwise the CLAIMED round's epoch
            # while a round is in flight (the leader path, including
            # subclass overrides); otherwise the current epoch. Crucially
            # this never re-reads the live epoch on the leader path, so a
            # clear() between claim and here is still detected at commit.
            if clear_epoch is not None:
                clear_epoch_at_start = clear_epoch
            elif self._refreshing and self._round is not None:
                clear_epoch_at_start = self._round.clear_epoch
            else:
                clear_epoch_at_start = self._clear_epoch
            now_gate = self._monotonic()
            if not force:
                if (self._failures >= _REFRESH_FAILURE_THRESHOLD
                        and self._last_attempt_mono is not None
                        and now_gate - self._last_attempt_mono
                        < _REFRESH_RATE_LIMIT_SECONDS):
                    elapsed = now_gate - self._last_attempt_mono
                    gen_at_gate = self._gen
                    rate_limited_error = RefreshRateLimitedError(
                        f"mpesa: refresh rate limited after {self._failures} "
                        f"consecutive failures (last attempt {elapsed:.3f}s "
                        f"ago, need {_REFRESH_RATE_LIMIT_SECONDS:.1f}s)")
            if rate_limited_error is None:
                self._last_attempt_mono = now_gate
                # Wall-clock mirror: preserved for token-expiry parity and
                # for existing callers/tests that read ``_last_attempt``.
                self._last_attempt = self._now()
        if rate_limited_error is not None:
            # Same gate, same exception; the emit happens OUTSIDE the lock.
            _emit_security_event(
                "refresh_rate_limited", service="oauth",
                outcome="rate_limited", generation=gen_at_gate)
            raise rate_limited_error
        try:
            auth = base64.b64encode(
                f"{self._consumer_key}:{self._consumer_secret}".encode("latin-1"))
            # H-3: re-check the EFFECTIVE verify state immediately before the
            # OAuth GET. The caller owns the session and may have flipped
            # `verify` to False after construction, or handed us a wrapper
            # with no `verify` attribute at all; fail closed on both, so no
            # Basic-auth credential is ever sent over an unverified leg.
            if not getattr(self._session, "verify", False):
                # Marked not-dispatched (fix round R1 F3): the OAuth GET
                # never happened, so a business caller waiting on this
                # token refunds its daily reservation exactly as for a
                # transport failure -- an unmarked ValueError would strand
                # it (the endpoint refund branches key on the marker).
                verify_error = ValueError(
                    "mpesa: TokenManager requires a verifying session for "
                    "OAuth Basic-auth traffic (session.verify is falsy or "
                    "absent at request time)")
                _mark_not_dispatched(verify_error)
                raise verify_error
            # The OAuth leg runs with NO lock held: a hung endpoint must
            # not freeze the token cache for every other thread. Capture
            # the TOTAL read budget before the GET so header/connect time
            # counts against it too (slowloris defence).
            deadline = time.monotonic() + self._timeout
            try:
                response = self._session.get(
                    f"{self._base_url}{_OAUTH_PATH}", timeout=self._timeout,
                    headers={"Authorization": f"Basic {auth.decode('ascii')}"},
                    allow_redirects=False, stream=True)
            except requests.exceptions.RequestException as exc:
                # No gateway answer yet: mark it so a business request
                # waiting on this token refunds its daily reservation (Go
                # notDispatchedError parity). A body-read error below is
                # deliberately NOT marked -- there the gateway answered.
                # Strip the Basic-bearing request/response before it can
                # reach a caller's log via this exception.
                _mark_not_dispatched(exc)
                _strip_request_response(exc)
                raise
            # Bounded streaming read via the shared mpesa._limits.read_capped
            # (Go LimitReader parity): caps the DECOMPRESSED byte count during
            # transfer via iter_content(MAX+1) so a gzip bomb aborts mid-stream
            # instead of being fully materialised by a pre-read .content. The
            # socket is released in ``finally`` inside read_capped so abort
            # paths never leak it. The monotonic deadline above bounds the
            # TOTAL read: a trickling slowloris body under the byte cap still
            # raises a typed TimeoutError, bounded by the per-read socket
            # timeout (see read_capped's docstring for the mechanism).
            try:
                body = read_capped(response, "oauth/v1/generate response",
                                   deadline=deadline)
            except ValueError:
                # read_capped's only ValueError is the byte-cap breach;
                # TimeoutError is deliberately NOT reported as oversize.
                _emit_security_event(
                    "oversize_rejected", service="oauth", outcome="rejected")
                raise
            except TimeoutError as exc:
                # Slowloris deadline on the OAuth body read: no usable
                # gateway answer was obtained and the BUSINESS leg never
                # dispatched, so mark it not-dispatched exactly like the
                # other pre-dispatch OAuth failures (a direct TokenManager
                # caller gets the same classifier answer as a client).
                _mark_not_dispatched(exc)
                _strip_request_response(exc)
                raise
            except requests.exceptions.RequestException as exc:
                # A streaming body-read failure (ChunkedEncodingError etc.)
                # carries the PreparedRequest with the OAuth Basic credential.
                # Strip it before re-raise; the business leg never dispatched,
                # so the pre-dispatch marker is preserved for daily refunds.
                _mark_not_dispatched(exc)
                _strip_request_response(exc)
                raise
            if not 200 <= response.status_code <= 299:
                content_type = response.headers.get("content-type", "")
                raise MpesaError.from_response(
                    response.status_code, body, content_type)
            try:
                payload = json.loads(body)
            except Exception as exc:  # deliberate: wrap any decoder blow-up
                raise ValueError(f"mpesa: decode oauth response: {exc}") from exc
            token_response = OAuthToken.from_json(payload)
            if not token_response.access_token:
                raise ValueError("mpesa: oauth response missing access_token")
        except Exception:
            with self._lock:
                self._failures += 1
                # Re-stamp on failure so the 3-in-5s gate measures from the
                # moment the failed attempt LANDED, not from when it started.
                # Mirrors Go recordRefreshFailure. Both clocks are re-stamped:
                # the monotonic one drives the gate, the wall one drives
                # expiry and introspection.
                self._last_attempt = self._now()
                self._last_attempt_mono = self._monotonic()
            raise
        with self._lock:
            if self._closed:
                # Commit re-check: a refresh that claimed its round just
                # BEFORE close() ran has already sent its OAuth GET (it
                # cannot be recalled) and got here. A closed manager MUST
                # not publish a bearer, so drop the just-fetched token rather
                # than caching it for a client that is on its way out.
                self._token = None
                self._expires_at = None
                raise TokenManagerClosedError(
                    "mpesa: token manager is closed")
            if self._clear_epoch != clear_epoch_at_start:
                # clear() ran while this OAuth round was in flight: do not
                # publish the pre-clear result into the cache. Hand the
                # freshly minted bearer back to THIS in-flight caller (the
                # request already asked for it) without touching the cache
                # or generation; the next get_token() sees an empty cache
                # and mints again. The mint DID succeed, so the failure
                # counter resets like any success (the rate-limit gate
                # counts consecutive failures, and this was not one).
                self._failures = 0
                return token_response.access_token
            now = self._now()
            self._token = token_response.access_token
            self._expires_at = now + timedelta(
                seconds=self._cadence(token_response.expires_in_seconds))
            self._gen += 1
            self._failures = 0
            return self._token

    @property
    def generation(self) -> int:
        """Current generation counter (test/introspection seam)."""
        return self._gen

    def __repr__(self) -> str:
        """Credential-safe: never renders the bearer value."""
        return (f"TokenManager(gen={self._gen}, "
                f"cached={self._token is not None})")
