"""Task 3.2 regressions: client lifecycle parity and the monotonic gate.

Two findings are pinned here:

* ``MpesaClient.close()`` used to close only the transport, leaving a usable
  client that could still mint and cache a Bearer. It now marks the client
  closed at endpoint entry and calls ``TokenManager.clear()`` (Go
  ``zeroTokenLocked``/``Close`` parity).
* The OAuth refresh rate-limit gate used the wall clock, so an NTP step
  backwards manufactured a negative delta and spuriously throttled a
  healthy manager. The gate now reads ``time.monotonic()``; token expiry
  still uses the wall/injected clock.
"""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa.auth import TokenManager, TokenManagerClosedError
from mpesa.client import ClientClosedError, MpesaClient
from mpesa.config import Config
from mpesa.exceptions import MpesaError, RefreshRateLimitedError
from mpesa.requests_sync import STKPushRequest, STKQueryRequest

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919"
OAUTH_OK = b'{"access_token":"tok-1","expires_in":"3599"}'


class FakeResponse:
    def __init__(self, status_code=200, body=b"{}"):
        self.status_code = status_code
        self.content = body
        self.headers = {"content-type": "application/json"}

    def iter_content(self, chunk_size):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]

    def close(self):
        pass


class FakeSession:
    """Duck-typed, shallow-copyable session that records every call."""

    def __init__(self, queue):
        self.headers = {}
        self.adapters = {}
        self.verify = True   # TokenManager refuses OAuth on an unverified session
        self.calls = []
        self.queue = list(queue)

    def request(self, method, url, **kwargs):
        self.calls.append({"kind": method, "url": url, **kwargs})
        return self.queue.pop(0)

    def get(self, url, **kwargs):
        self.calls.append({"kind": "GET", "url": url, **kwargs})
        return self.queue.pop(0)


def _client(queue, **over):
    session = FakeSession(queue)
    cfg = Config(consumer_key="key", consumer_secret="secret",
                 shortcode="174379", passkey=PASSKEY, now=lambda: T0,
                 http_client=session, **over)
    return MpesaClient(cfg), session


def _manager(session, now):
    return TokenManager(session, "https://sandbox.safaricom.co.ke",
                        "k", "s", now=now,
                        monotonic=getattr(now, "monotonic", None))


def _stk():
    return STKPushRequest(
        transaction_type="CustomerPayBillOnline", amount=1,
        party_a="0722000000", phone_number="0722000000",
        call_back_url="https://x.com/cb", account_reference="Order001",
        transaction_desc="pay")


# ---- lifecycle --------------------------------------------------------------


def test_closed_client_rejects_endpoints_without_calls_or_refresh():
    """After close(): no business POST, no OAuth GET, no cached bearer."""
    client, session = _client([FakeResponse(body=OAUTH_OK)])
    # Prime the cache so a regression that kept serving/caching it is visible.
    assert client._tokens.get_token() == "tok-1"
    assert len(session.calls) == 1
    assert client._tokens._token == "tok-1"

    client.close()
    assert client._closed is True
    assert client._tokens._token is None
    assert client._tokens._expires_at is None

    calls_after_close = list(session.calls)
    with pytest.raises(ClientClosedError, match="closed"):
        client.stk_push(_stk())
    with pytest.raises(ClientClosedError, match="closed"):
        client.stk_query(STKQueryRequest(checkout_request_id="ws_CO_1"))
    assert isinstance(ClientClosedError(), RuntimeError)

    # Idempotent close must not touch the wire either.
    client.close()
    assert session.calls == calls_after_close
    assert client._tokens._token is None


def test_clear_erases_the_cached_token_and_forces_a_fresh_mint():
    """TokenManager.clear() nulls token/expiry but is not a refresh."""
    session = FakeSession([
        FakeResponse(body=OAUTH_OK),
        FakeResponse(body=b'{"access_token":"tok-2","expires_in":"3599"}'),
    ])
    tm = _manager(session, lambda: T0)
    assert tm.get_token() == "tok-1"
    gen = tm.generation

    tm.clear()
    assert tm._token is None
    assert tm._expires_at is None
    assert tm.generation == gen
    assert "cached=False" in repr(tm)

    assert tm.get_token() == "tok-2"
    assert tm.generation == gen + 1
    assert len(session.calls) == 2


def test_closed_client_cannot_mint_a_bearer():
    """After close() the client's manager refuses EVERY mint (pre-flight gate).

    close() marks the manager closed BEFORE clearing it, so neither the
    snapshot path nor the forced 401 path can start an OAuth GET and put the
    long-lived Basic-auth credential back on the wire (Go refuses every
    refresh after Close with ErrClientClosed).
    """
    client, session = _client([FakeResponse(body=OAUTH_OK)])
    client.close()
    with pytest.raises(TokenManagerClosedError):
        client._tokens.get_token_with_gen()
    with pytest.raises(TokenManagerClosedError):
        client._tokens.refresh_after_invalid_token(1)
    assert session.calls == []          # no OAuth request on the wire


# ---- monotonic rate-limit gate ----------------------------------------------


class SplitClock:
    """Wall and monotonic time are independent: only one can be stepped."""

    def __init__(self, wall=T0, mono=1000.0):
        self.wall = wall
        self.mono = mono

    def __call__(self):
        return self.wall

    def monotonic(self):
        return self.mono

    def advance_mono(self, seconds):
        self.mono += seconds

    def jump_wall_back(self, seconds):
        self.wall -= timedelta(seconds=seconds)


def _failures(count=5):
    return FakeSession([FakeResponse(status_code=500, body=b"{}")
                        for _ in range(count)])


def test_backward_wall_clock_jump_does_not_throttle():
    """An NTP step backwards must not manufacture a rate-limit refusal."""
    clock = SplitClock()
    session = _failures()
    tm = _manager(session, clock)
    for _ in range(3):
        with pytest.raises(MpesaError):
            tm.get_token()
        clock.advance_mono(1)
    assert tm._failures == 3

    # Real (monotonic) time has moved past the 5s window...
    clock.advance_mono(6)
    # ...while an NTP correction has moved the WALL clock an hour backwards.
    clock.jump_wall_back(3600)
    assert clock.wall < T0

    # The gate reads monotonic time only: the attempt reaches the wire and
    # fails with the gateway's error, NOT RefreshRateLimitedError.
    with pytest.raises(MpesaError):
        tm.get_token()
    assert len(session.calls) == 4
    assert not isinstance(tm._last_attempt_mono, datetime)


def test_monotonic_gate_keeps_three_in_five_seconds_and_forced_bypass():
    """Switching clocks must not change 3-failures/5s or the forced bypass."""
    clock = SplitClock()
    session = _failures()
    tm = _manager(session, clock)
    for _ in range(3):
        with pytest.raises(MpesaError):
            tm.get_token()
        clock.advance_mono(1)

    # Last failure landed at mono=2.0; now is 3.0 -> still inside the window.
    with pytest.raises(RefreshRateLimitedError):
        tm.get_token()
    assert len(session.calls) == 3
    # A refusal is not an attempt: neither clock was advanced.
    assert tm._failures == 3
    assert tm._last_attempt_mono == 1002.0

    # 401-triggered refreshes bypass the gate entirely (Go `if !force`).
    with pytest.raises(MpesaError):
        tm.refresh_after_invalid_token(tm.generation)
    assert len(session.calls) == 4
