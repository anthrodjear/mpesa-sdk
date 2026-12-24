"""Tests for the opt-in, dependency-free security event sink (Phase 5/T5.1).

Every event emitted by the Python engine has the SAME closed, secret-free
field set. These tests drive the REAL detection sites with fakes (no network,
no credentials on the wire) and assert both the event name/shape and that a
broken observer can never change the caller's behaviour.
"""

import dataclasses
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import mpesa
from mpesa._limits import MAX_BODY_BYTES
from mpesa.auth import TokenManager
from mpesa.callback_token import callback_token_equal
from mpesa.client import MpesaClient
from mpesa.config import (
    Config,
    SecurityEvent,
    amount_bucket,
    configure_security_event_sink,
)
from mpesa.enums import CommandID
from mpesa.exceptions import MpesaError, RefreshRateLimitedError
from mpesa.limits import ServiceLimits, TransactionLimits
from mpesa.requests_async import TaxRemittanceRequest
from mpesa.requests_sync import STKPushRequest
from mpesa.results import AsyncResult

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919"
TRUSTED = "https://sandbox.safaricom.co.ke"
OAUTH_OK = b'{"access_token":"tok-1","expires_in":"3599"}'
OAUTH_OK_2 = b'{"access_token":"tok-2","expires_in":"3599"}'
STK_OK = (b'{"MerchantRequestID":"m","CheckoutRequestID":"ws_CO_1",'
          b'"ResponseCode":"0","ResponseDescription":"ok",'
          b'"CustomerMessage":"Success"}')

#: The exact field set of SecurityEvent -- no additions, no omissions.
EXPECTED_FIELDS = {
    "event", "sdk", "sdk_version", "timestamp_utc", "sequence", "service",
    "outcome", "status_code", "gateway_error_code", "generation",
    "amount_bucket",
}

#: Events wired in the Python engine; tls_pin_failed has no Python site
#: (see the Phase 5 report) and is deliberately absent.
WIRED_EVENTS = {
    "callback_parse_rejected", "callback_token_mismatch", "refresh_forced",
    "refresh_rate_limited", "unauthorized_retry", "daily_limit_rejected",
    "transaction_limit_rejected", "oversize_rejected", "url_rejected",
}


class Collector:
    """Sink that records events without ever throwing."""

    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    def __call__(self, event: SecurityEvent) -> None:
        self.events.append(event)

    @property
    def names(self) -> list[str]:
        return [e.event for e in self.events]


@pytest.fixture(autouse=True)
def _clean_sink():
    configure_security_event_sink(None)
    yield
    configure_security_event_sink(None)


class FakeResponse:
    def __init__(self, status_code=200, body=b"{}") -> None:
        self.status_code = status_code
        self.content = body if isinstance(body, bytes) else body.encode()
        self.headers = {"content-type": "application/json"}
        self.closed_calls = 0

    def iter_content(self, chunk_size):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]

    def close(self) -> None:
        self.closed_calls += 1


class FakeSession:
    """Duck-typed, copyable, programmable session -- never touches network."""

    verify = True

    def __init__(self, queue=()) -> None:
        self.headers: dict = {}
        self.adapters: dict = {}
        self.queue = list(queue)
        self.calls: list[dict] = []

    def request(self, method, url, json=None, params=None, timeout=None,
                allow_redirects=True, headers=None, stream=False):
        self.calls.append({"kind": method, "url": url, "json": json})
        return self.queue.pop(0)

    def get(self, url, **kwargs):
        self.calls.append({"kind": "GET", "url": url, **kwargs})
        return self.queue.pop(0)


def make_client(sink, queue=(), **over):
    session = FakeSession([FakeResponse(body=OAUTH_OK), *queue])
    cfg = Config(
        consumer_key="key", consumer_secret="secret", shortcode="174379",
        passkey=PASSKEY, now=lambda: T0, http_client=session,
        security_event_sink=sink, **over)
    return MpesaClient(cfg), session


def valid_stk(amount=1, **over):
    fields = dict(
        transaction_type="CustomerPayBillOnline", amount=amount,
        party_a="0722000000", phone_number="0722000000",
        call_back_url="https://x.com/cb", account_reference="Order001",
        transaction_desc="pay")
    fields.update(over)
    return STKPushRequest(**fields)


def assert_event_shape(event, name):
    """Every emitted event has EXACTLY the fixed, non-secret field set."""
    assert isinstance(event, SecurityEvent)
    assert {f.name for f in dataclasses.fields(event)} == EXPECTED_FIELDS
    blob = dataclasses.asdict(event)
    assert set(blob) == EXPECTED_FIELDS
    assert blob["event"] == name
    assert blob["sdk"] == "python"
    assert blob["sdk_version"] == mpesa.__version__
    assert isinstance(blob["sequence"], int) and blob["sequence"] > 0
    parsed = datetime.fromisoformat(blob["timestamp_utc"])
    assert parsed.tzinfo is not None
    assert parsed.utcoffset() == timedelta(0)  # UTC, never local time
    assert isinstance(blob["service"], str) and blob["service"]
    assert isinstance(blob["outcome"], str) and blob["outcome"]
    for key in ("status_code", "generation"):
        assert blob[key] is None or isinstance(blob[key], int)
    for key in ("gateway_error_code", "amount_bucket"):
        assert blob[key] is None or isinstance(blob[key], str)
    assert blob["event"] in WIRED_EVENTS
    return blob


# ---- 1. shape / reflection guards ----------------------------------------

def test_security_event_field_set_is_closed_and_frozen():
    assert SecurityEvent.__dataclass_params__.frozen is True
    fields = dataclasses.fields(SecurityEvent)
    assert [f.name for f in fields] == [
        "event", "sdk", "sdk_version", "timestamp_utc", "sequence",
        "service", "outcome", "status_code", "gateway_error_code",
        "generation", "amount_bucket"]
    assert {f.name for f in fields} == EXPECTED_FIELDS


def test_no_field_can_carry_a_secret_or_pii():
    forbidden = ("token", "secret", "password", "passkey", "key", "body",
                 "url", "msisdn", "phone", "receipt", "raw", "email",
                 "exact", "credential", "cookie")
    for name in EXPECTED_FIELDS:
        assert name == "amount_bucket" or not any(
            word in name for word in forbidden), name
    # amount_bucket is a power-of-ten band, never a value.
    assert amount_bucket(12345) == "10^4"
    assert "12345" not in amount_bucket(12345)


def test_amount_bucket_is_coarse_and_fail_safe():
    assert amount_bucket(None) is None
    assert amount_bucket(0) is None
    assert amount_bucket(True) is None
    assert amount_bucket(-5) is None
    assert amount_bucket(1) == "10^0"
    assert amount_bucket(999) == "10^2"
    assert amount_bucket(10 ** 400) is None  # float overflow -> None
    assert amount_bucket(float("nan")) is None
    assert amount_bucket(float("inf")) is None
    assert amount_bucket("not money") is None


def test_config_sink_field_defaults_and_validates():
    cfg = Config(consumer_key="k", consumer_secret="s")
    assert cfg.security_event_sink is None
    with pytest.raises(TypeError, match="security_event_sink"):
        Config(consumer_key="k", consumer_secret="s", security_event_sink=123)


# ---- 2. real detection sites -> event names ------------------------------

@pytest.mark.parametrize("bad_body", [
    "{not json",                      # unparseable JSON
    [],                               # not a dict
    {},                               # missing Result
    {"Result": {}},                   # missing wire keys
])
def test_callback_parse_rejected(bad_body):
    col = Collector()
    configure_security_event_sink(col)
    with pytest.raises(ValueError):
        AsyncResult.from_json(bad_body)
    assert col.names == ["callback_parse_rejected"]
    assert_event_shape(col.events[0], "callback_parse_rejected")


def test_callback_token_mismatch_and_no_event_on_match():
    col = Collector()
    configure_security_event_sink(col)
    assert callback_token_equal("expected-token-value", "wrong-token-value") is False
    assert col.names == ["callback_token_mismatch"]
    blob = assert_event_shape(col.events[0], "callback_token_mismatch")
    assert "expected-token-value" not in str(blob)
    assert "wrong-token-value" not in str(blob)
    assert callback_token_equal("same", "same") is True
    assert col.names == ["callback_token_mismatch"]  # match emits nothing


def test_refresh_forced_emits_generation():
    col = Collector()
    configure_security_event_sink(col)
    session = FakeSession([
        FakeResponse(body=OAUTH_OK), FakeResponse(body=OAUTH_OK_2)])
    tm = TokenManager(session, TRUSTED, "key", "secret", now=lambda: T0)
    assert tm.get_token() == "tok-1"
    assert tm.refresh_after_invalid_token(tm.generation) == "tok-2"
    assert col.names == ["refresh_forced"]
    blob = assert_event_shape(col.events[0], "refresh_forced")
    assert blob["generation"] == 1
    assert blob["service"] == "oauth"


def test_refresh_rate_limited_emits_without_breaking_gate():
    col = Collector()
    configure_security_event_sink(col)
    failures = [FakeResponse(status_code=500,
                             body=b'{"errorCode":"500.001.1001",'
                                  b'"errorMessage":"bad"}')
                for _ in range(3)]
    session = FakeSession(failures)
    tm = TokenManager(session, TRUSTED, "key", "secret", now=lambda: T0,
                      monotonic=lambda: 100.0)
    for _ in range(3):
        with pytest.raises(MpesaError):
            tm.get_token()
    with pytest.raises(RefreshRateLimitedError):
        tm.get_token()
    assert col.names == ["refresh_rate_limited"]
    blob = assert_event_shape(col.events[0], "refresh_rate_limited")
    assert blob["service"] == "oauth"
    assert blob["outcome"] == "rate_limited"


def test_unauthorized_retry_emits_gateway_error_code():
    col = Collector()
    configure_security_event_sink(col)
    unauth = FakeResponse(
        status_code=401,
        body=b'{"errorCode":"401.003.01","errorMessage":"invalid token"}')
    client, _ = make_client(col, [unauth, FakeResponse(body=OAUTH_OK_2),
                                  FakeResponse(body=STK_OK)])
    assert client.stk_push(valid_stk()).is_accepted is True
    # The forced refresh that follows is a second, distinct detection site.
    assert set(col.names) == {"unauthorized_retry", "refresh_forced"}
    retry = [e for e in col.events if e.event == "unauthorized_retry"][0]
    blob = assert_event_shape(retry, "unauthorized_retry")
    assert blob["status_code"] == 401
    assert blob["gateway_error_code"] == "401.003.01"
    assert blob["generation"] == 1


def test_daily_limit_rejected_emits_coarse_bucket():
    col = Collector()
    configure_security_event_sink(col)
    limits = TransactionLimits(
        stk=ServiceLimits(max_per_transaction=0, max_per_day=10))
    client, _ = make_client(col, [], limits=limits, track_daily=True)
    with pytest.raises(ValueError, match="per-day ceiling"):
        client.stk_push(valid_stk(amount=12345))
    assert col.names == ["daily_limit_rejected"]
    blob = assert_event_shape(col.events[0], "daily_limit_rejected")
    assert blob["service"] == "stk"
    assert blob["amount_bucket"] == "10^4"
    # The exact amount must not leak into any amount-bearing field.
    # timestamp_utc/sequence/sdk_version are excluded from the stringified
    # blob: a wall-clock timestamp (e.g. ...T00:03:15.123459+00:00)
    # contains "12345" as a substring by coincidence, which made the
    # whole-blob check flaky regardless of what the SDK emitted.
    amount_bearing = {
        k: v for k, v in blob.items()
        if k not in ("timestamp_utc", "sequence", "sdk_version")
    }
    assert "12345" not in str(amount_bearing)


def test_transaction_limit_rejected_emits_coarse_bucket():
    col = Collector()
    configure_security_event_sink(col)
    limits = TransactionLimits(stk=ServiceLimits(max_per_transaction=10))
    client, _ = make_client(col, [], limits=limits)
    with pytest.raises(ValueError, match="per-transaction ceiling"):
        client.stk_push(valid_stk(amount=12345))
    assert col.names == ["transaction_limit_rejected"]
    blob = assert_event_shape(col.events[0], "transaction_limit_rejected")
    assert blob["service"] == "stk"
    assert blob["amount_bucket"] == "10^4"
    # The exact amount must not leak into any amount-bearing field.
    # timestamp_utc/sequence/sdk_version are excluded from the stringified
    # blob: a wall-clock timestamp (e.g. ...T00:03:15.123459+00:00)
    # contains "12345" as a substring by coincidence, which made the
    # whole-blob check flaky regardless of what the SDK emitted.
    amount_bearing = {
        k: v for k, v in blob.items()
        if k not in ("timestamp_utc", "sequence", "sdk_version")
    }
    assert "12345" not in str(amount_bearing)


def test_non_ceiling_validation_errors_emit_nothing():
    col = Collector()
    configure_security_event_sink(col)
    client, _ = make_client(col, [])
    with pytest.raises(ValueError, match="positive whole number"):
        client.stk_push(valid_stk(amount=0))
    assert col.events == []


def test_second_amount_bearing_endpoint_uses_its_own_service_label():
    col = Collector()
    configure_security_event_sink(col)
    limits = TransactionLimits(
        tax=ServiceLimits(max_per_transaction=10))
    client, _ = make_client(col, [], limits=limits)
    req = TaxRemittanceRequest(
        initiator="testapi", security_credential="cred",
        command_id=CommandID.TAX_REMITTANCE, amount=999,
        party_a="174379", party_b="572700", receiver_identifier_type="4",
        remarks="tax", account_reference="ACC", tax_period="2024Q3",
        tax_obligation="VAT", tax_payer_pin="A001234567X",
        queue_time_out_url="https://x.com/t", result_url="https://x.com/r")
    with pytest.raises(ValueError, match="per-transaction ceiling"):
        client.tax_remittance(req)
    assert col.names == ["transaction_limit_rejected"]
    blob = assert_event_shape(col.events[0], "transaction_limit_rejected")
    assert blob["service"] == "tax"
    assert blob["amount_bucket"] == "10^2"


def test_oversize_business_response_emits_413():
    col = Collector()
    configure_security_event_sink(col)
    huge = FakeResponse(body=b"x" * (MAX_BODY_BYTES + 1))
    client, _ = make_client(col, [huge])
    with pytest.raises(MpesaError) as excinfo:
        client.stk_push(valid_stk())
    assert excinfo.value.status_code == 413
    assert col.names == ["oversize_rejected"]
    assert_event_shape(col.events[0], "oversize_rejected")


def test_oversize_result_body_emits():
    col = Collector()
    configure_security_event_sink(col)
    with pytest.raises(ValueError, match="exceeds"):
        AsyncResult.from_json(b"x" * (MAX_BODY_BYTES + 1))
    assert col.names == ["oversize_rejected"]
    assert_event_shape(col.events[0], "oversize_rejected")


def test_oversize_oauth_response_emits():
    col = Collector()
    configure_security_event_sink(col)
    huge = FakeResponse(body=b"x" * (MAX_BODY_BYTES + 1))
    tm = TokenManager(FakeSession([huge]), TRUSTED, "key", "secret",
                      now=lambda: T0, monotonic=lambda: 0.0)
    with pytest.raises(ValueError):
        tm.get_token()
    assert col.names == ["oversize_rejected"]
    assert col.events[0].service == "oauth"
    assert_event_shape(col.events[0], "oversize_rejected")


def test_url_rejected_never_copies_the_url():
    col = Collector()
    configure_security_event_sink(col)
    hostile = "https://evil.example/oauth?token=s3cr3t&key=abc"
    with pytest.raises(ValueError, match="untrusted OAuth base_url"):
        TokenManager(FakeSession([]), hostile, "key", "secret")
    assert col.names == ["url_rejected"]
    blob = assert_event_shape(col.events[0], "url_rejected")
    assert "evil.example" not in str(blob)
    assert "s3cr3t" not in str(blob)
    assert "key=abc" not in str(blob)


# ---- 3. sequence, exception safety, opt-out ------------------------------

def test_sequence_is_atomic_and_monotonic_under_concurrency():
    col = Collector()
    configure_security_event_sink(col)
    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        for _ in range(20):
            callback_token_equal("expected", "different")

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(col.events) == 160
    for event in col.events:
        assert_event_shape(event, "callback_token_mismatch")
    seqs = [event.sequence for event in col.events]
    assert len(set(seqs)) == len(seqs)  # no duplicates => lock worked
    assert sorted(seqs) == list(range(min(seqs), min(seqs) + len(seqs)))


def test_sink_exception_cannot_break_the_caller():
    def boom(event):
        raise RuntimeError("observer is down")

    configure_security_event_sink(boom)
    assert callback_token_equal("a", "b") is False  # no exception leaked
    with pytest.raises(ValueError, match="unparseable"):
        AsyncResult.from_json("{not json")  # original error still raised
    client, _ = make_client(boom, [])
    with pytest.raises(ValueError, match="positive whole number"):
        client.stk_push(valid_stk(amount=0))


def test_no_event_when_no_sink_is_configured():
    col = Collector()  # deliberately NOT registered
    assert callback_token_equal("a", "b") is False
    with pytest.raises(ValueError):
        AsyncResult.from_json({})
    limits = TransactionLimits(stk=ServiceLimits(max_per_day=1))
    client, _ = make_client(None, [], limits=limits, track_daily=True)
    with pytest.raises(ValueError, match="per-day ceiling"):
        client.stk_push(valid_stk(amount=12345))
    with pytest.raises(ValueError, match="untrusted OAuth base_url"):
        TokenManager(FakeSession([]), "https://evil.example", "key", "secret")
    assert col.events == []


def test_security_event_fallback_version_matches_package_version():
    """The import-failure fallback must report the current SDK release."""
    from mpesa.config import _SDK_VERSION

    assert _SDK_VERSION == mpesa.__version__
