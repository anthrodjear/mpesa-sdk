"""U-PY fix-round pins (fresh-reviewer findings R1/R2/R3 on the U-PY unit).

1. C12 translated form ``::ffff:0:a.b.c.d`` blocked unconditionally, while
   mapped ``::ffff:a.b.c.d`` public stays accepted (Go/TS parity).
2. The business-leg (and OAuth-leg) ``verify`` assertion must not strand a
   daily reservation: the error is marked not-dispatched and the endpoint
   refund branches honour marked ``ValueError``s, while unmarked ones
   still propagate without a refund.
3. ``coerce_token`` rejects Cc/Cf/Zl/Zp anywhere in the bearer.
4. ``_scrub_value`` fails CLOSED past depth 32 and on container cycles
   (marker instead of the untouched value), incl. dict-key scrubbing.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa._redaction import safe_repr
from mpesa.auth import TokenManager, _not_dispatched
from mpesa.client import MpesaClient
from mpesa.coercion import coerce_token
from mpesa.config import Config
from mpesa.enums import CommandID
from mpesa.exceptions import InvalidTokenError
from mpesa.limits import ServiceLimits, TransactionLimits
from mpesa.requests_async import B2CPayoutRequest
from mpesa.requests_sync import _url
from mpesa.responses import OAuthToken

PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919"
TOKEN = "2547\u200b05912645"


# ---------------------------------------------------------------------------
# 1. C12: IPv4-translated ::ffff:0:a.b.c.d blocked unconditionally
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://[::ffff:0:127.0.0.1]/cb",
    "https://[::ffff:0:8.8.8.8]/cb",      # public embedded: still blocked
    "https://[::ffff:0:7f00:1]/cb",       # hex-hextet spelling
])
def test_translated_ipv4_form_is_blocked_unconditionally(url):
    with pytest.raises(ValueError, match="ipv4-translated"):
        _url("CallBackURL", url)


def test_mapped_ipv4_form_keeps_existing_verdicts():
    _url("CallBackURL", "https://[::ffff:8.8.8.8]/cb")  # public mapped: ok
    with pytest.raises(ValueError, match="loopback"):
        _url("CallBackURL", "http://[::ffff:127.0.0.1]/cb")


# ---------------------------------------------------------------------------
# 2. verify-assertion stranding: marked ValueError refunds, unmarked doesn't
# ---------------------------------------------------------------------------

class _FakeResp:
    def __init__(self, body: bytes) -> None:
        self.status_code = 200
        self.headers = {"content-type": "application/json"}
        self._body = body

    def iter_content(self, chunk_size):
        yield self._body

    def close(self):
        pass


OAUTH_BODY = b'{"access_token":"tok-1","expires_in":"3599"}'
B2C_BODY = (
    b'{"OriginatorConversationID":"o-1","ConversationID":"AG_1",'
    b'"ResponseCode":"0","ResponseDescription":"Accept"}')


class _MidFlightFlipSession:
    """OAuth GET succeeds but flips ``verify`` off mid-flight (the caller-
    mutated-session scenario); the business POST must never dispatch."""

    def __init__(self) -> None:
        self.headers: dict = {}
        self.adapters = {
            "https://": requests.adapters.HTTPAdapter(),
            "http://": requests.adapters.HTTPAdapter(),
        }
        self.verify = True
        self.business_calls: list = []

    def get(self, url, **kwargs):
        self.verify = False  # flipped AFTER the OAuth leg has passed
        return _FakeResp(OAUTH_BODY)

    def request(self, method, url, **kwargs):
        self.business_calls.append((method, url))
        return _FakeResp(B2C_BODY)


class _UnmarkedValueErrorSession:
    """Transport raises an UNMARKED ValueError: no refund may run."""

    def __init__(self) -> None:
        self.headers: dict = {}
        self.adapters = {
            "https://": requests.adapters.HTTPAdapter(),
            "http://": requests.adapters.HTTPAdapter(),
        }
        self.verify = True

    def get(self, url, **kwargs):
        return _FakeResp(OAUTH_BODY)

    def request(self, method, url, **kwargs):
        raise ValueError("transport boom (unmarked)")


def _b2c_client(session) -> MpesaClient:
    return MpesaClient(Config(
        consumer_key="k", consumer_secret="s", shortcode="174379",
        passkey=PASSKEY, http_client=session, track_daily=True,
        limits=TransactionLimits(b2c=ServiceLimits(1_000_000, 100_000))))


def _b2c(amount: int = 5_000) -> B2CPayoutRequest:
    return B2CPayoutRequest(
        initiator_name="init", security_credential="cred",
        command_id=CommandID.BUSINESS_PAYMENT, amount=amount,
        originator_conversation_id="oc-1", party_a="600992",
        party_b="254705912645", remarks="payout",
        queue_time_out_url="https://example.com/queue",
        result_url="https://example.com/result")


def test_business_verify_flip_after_oauth_refunds_reservation():
    session = _MidFlightFlipSession()
    client = _b2c_client(session)
    try:
        with pytest.raises(ValueError, match="verifying session"):
            client.b2c_payout(_b2c())
        # The (clone of the) session's business leg never dispatched...
        assert client._session.business_calls == []
        # ...and the daily reservation was refunded, not stranded.
        assert client.daily_spend.get("b2c", 0) == 0
    finally:
        client.close()


def test_unmarked_transport_value_error_propagates_without_refund():
    client = _b2c_client(_UnmarkedValueErrorSession())
    try:
        with pytest.raises(ValueError, match="transport boom"):
            client.b2c_payout(_b2c())
        assert client.daily_spend == {"b2c": 5_000}  # reservation kept
    finally:
        client.close()


def test_send_verify_error_is_marked_not_dispatched():
    client = MpesaClient(Config(consumer_key="k", consumer_secret="s",
                                shortcode="174379", passkey=PASSKEY))
    try:
        class _Stub:
            verify = False

            def request(self, method, url, **kwargs):
                raise AssertionError("must not dispatch unverified")

        client._session = _Stub()  # type: ignore[assignment]
        with pytest.raises(ValueError, match="verifying session") as excinfo:
            # pre_dispatch=True: a bare direct _send is a first attempt;
            # the default (False) is the 401-retry spelling, unmarked.
            client._send("tok", "POST", "/x", {}, None, pre_dispatch=True)
        assert _not_dispatched(excinfo.value) is True
    finally:
        client.close()


def test_oauth_verify_error_is_marked_not_dispatched():
    class _Stub:
        verify = True

        def __init__(self) -> None:
            self.calls: list = []

        def get(self, url, **kwargs):
            self.calls.append(url)
            raise AssertionError("must not GET unverified")

    stub = _Stub()
    tm = TokenManager(stub, "https://sandbox.safaricom.co.ke", "k", "s")  # type: ignore[arg-type]
    stub.verify = False  # flipped after construction
    with pytest.raises(ValueError, match="verifying session") as excinfo:
        tm.get_token()
    assert _not_dispatched(excinfo.value) is True
    assert stub.calls == []


# ---------------------------------------------------------------------------
# 3. coerce_token: Cc/Cf/Zl/Zp anywhere in the bearer is rejected
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("token,sentinel", [
    ("tok\x01INJECTED", "INJECTED"),        # Cc
    ("tok\nforged", "forged"),              # Cc (newline)
    ("tok\u200bINJECTED", "INJECTED"),      # Cf zero-width space
    ("tok\u2028INJECTED", "INJECTED"),      # Zl line separator
])
def test_coerce_token_rejects_control_classes_anywhere(token, sentinel):
    with pytest.raises(InvalidTokenError) as excinfo:
        OAuthToken.from_json({"access_token": token, "expires_in": "3599"})
    message = str(excinfo.value)
    assert token not in message
    assert sentinel not in message  # value-free: never echo the token


def test_coerce_token_accepts_normal_and_edge_trimmed_tokens():
    assert coerce_token("tok-123_ABC") == "tok-123_ABC"
    assert coerce_token(" tok ") == "tok"  # surrounding whitespace still trimmed
    parsed = OAuthToken.from_json(
        {"access_token": "tok-123", "expires_in": "3599"})
    assert parsed.access_token == "tok-123"


# ---------------------------------------------------------------------------
# 4. _scrub_value: depth cap and cycles fail CLOSED
# ---------------------------------------------------------------------------

def test_deep_nesting_beyond_depth_cap_is_masked():
    nested: object = TOKEN
    for _ in range(40):
        nested = [nested]
    rendered = safe_repr(nested)
    assert "2547" not in rendered
    assert "05912645" not in rendered
    assert "\\u200b" not in rendered
    assert "[REDACTED]" in rendered


def test_cyclic_list_sibling_token_is_masked():
    cyclic: list = []
    cyclic.append(cyclic)
    cyclic.append(TOKEN)
    rendered = safe_repr(cyclic)
    assert "2547" not in rendered
    assert "05912645" not in rendered
    assert "\\u200b" not in rendered
    assert "[REDACTED]" in rendered


def test_cyclic_dict_sibling_token_is_masked():
    cyclic: dict = {"tok": TOKEN}
    cyclic["self"] = cyclic
    rendered = safe_repr(cyclic)
    assert "2547" not in rendered
    assert "05912645" not in rendered
    assert "[REDACTED]" in rendered


def test_dict_key_is_scrubbed():
    assert safe_repr({TOKEN: 1}) == "{'[REDACTED]': 1}"


def test_shared_sublist_is_scrubbed_at_every_occurrence():
    # A DAG (shared but acyclic) sibling must not be mistaken for a cycle.
    shared = [TOKEN]
    rendered = safe_repr([shared, shared])
    assert "2547" not in rendered
    assert rendered.count("[REDACTED]") == 2
