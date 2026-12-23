"""Regression tests for the 1.0.0-hardening review round (findings A1-A17).

Each test names the defect it pins:

* daily quota stranded on token-leg failures (closed race, rate limit,
  OAuth non-2xx / decode) vs. reservation kept after a business failure;
* close race between token acquisition and the business POST;
* body-read RequestException stripped of its Authorization-bearing request;
* adapter ownership on close (shared subclassed adapter survives);
* injected session defaults filtering (credential headers, cookies);
* whitespace-only credentials rejected at Config and client construction;
* value-free error messages for hostile inputs (from_env, shortcode, enums);
* MpesaError attributes scrubbed at construction;
* root exports;
* limits dataclass type validation;
* TokenManager timeout, clear-epoch race, BaseException sink, OAuth chunked
  read strip;
* security_credential bytearray;
* QRCodeRequest printable/length caps;
* examples READMEs / scripts;
* coercion Decimal context pinning; truth table pins.
"""

import importlib
import sys
import threading
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import pytest
import requests
from requests.adapters import HTTPAdapter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa import (
    B2CPayoutRequest,
    ClientClosedError,
    CommandID,
    Config,
    Environment,
    MpesaClient,
    MpesaError,
    QRTrxCode,
    ServiceLimits,
    TokenManager,
    TokenManagerClosedError,
    TransactionLimits,
    configure_security_event_sink,
)
from mpesa.auth import _not_dispatched
from mpesa.callbacks import StkCallbackResult
from mpesa.coercion import coerce_amount
from mpesa.exceptions import RefreshRateLimitedError
from mpesa.requests_async import TransactionStatusRequest
from mpesa.requests_sync import QRCodeRequest, STKPushRequest
from mpesa.results import AsyncResult

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919"
OAUTH_OK = '{"access_token":"tok-1","expires_in":"3599"}'
STK_OK = ('{"MerchantRequestID":"m","CheckoutRequestID":"ws_CO_1",'
          '"ResponseCode":"0","ResponseDescription":"ok",'
          '"CustomerMessage":"Success"}')
B2C_OK = ('{"OriginatorConversationID":"o-1","ConversationID":"AG_1",'
          '"ResponseCode":"0","ResponseDescription":"Accept"}')


class FakeResponse:
    def __init__(self, status_code=200, text="{}"):
        self.status_code = status_code
        self.content = text.encode()
        self.headers = {"content-type": "application/json"}
        self.closed_calls = 0

    def iter_content(self, chunk_size):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]

    def close(self):
        self.closed_calls += 1


class FakeSession:
    def __init__(self, queue, verify=True):
        self.headers = {}
        self.adapters = {}
        self.verify = verify
        self.calls = []
        self.queue = list(queue)

    def request(self, method, url, json=None, params=None, timeout=None,
                allow_redirects=True, headers=None, stream=False):
        self.calls.append({"kind": method, "url": url, "json": json,
                           "headers": headers})
        return self.queue.pop(0)

    def get(self, url, **kwargs):
        self.calls.append({"kind": "GET", "url": url, **kwargs})
        return self.queue.pop(0)


def _client(queue, **over):
    session = FakeSession(queue)
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 **over)
    return MpesaClient(cfg), session


def _b2c(**over):
    fields = dict(originator_conversation_id="ocid-123",
                  initiator_name="testapi", security_credential="cred",
                  command_id=CommandID.BUSINESS_PAYMENT, amount=5_000,
                  party_a="600992", party_b="254705912645", remarks="ok",
                  queue_time_out_url="https://mydomain.com/t",
                  result_url="https://mydomain.com/r")
    fields.update(over)
    return B2CPayoutRequest(**fields)


def _stk(**over):
    fields = dict(transaction_type="CustomerPayBillOnline", amount=1,
                  party_a="0722000000", phone_number="0722000000",
                  call_back_url="https://x.com/cb",
                  account_reference="Order001", transaction_desc="pay")
    fields.update(over)
    return STKPushRequest(**fields)


# ---------------------------------------------------------------------------
# A1. daily quota on pre-business-dispatch (token-leg) failures
# ---------------------------------------------------------------------------

LIMITS = TransactionLimits(b2c=ServiceLimits(1_000_000, 10_000))


def test_daily_quota_refunds_when_client_closes_after_accrual():
    """A close race or closed-check failure before the business POST must
    not strand the daily reservation."""
    client, session = _client([FakeResponse(text=OAUTH_OK)],
                              limits=LIMITS, track_daily=True)
    # Close between accrual and token acquisition is not injectable directly
    # without hooks; the token-leg closed check is covered below via a
    # TokenManagerClosedError. Here: close the client right before dispatch
    # by monkeypatching _post_model's token fetch through the tokens object.
    original = client._tokens.get_token_with_gen

    def close_then_get():
        client.close()
        return original()

    client._tokens.get_token_with_gen = close_then_get  # type: ignore[method-assign]
    with pytest.raises(TokenManagerClosedError):
        client.b2c_payout(_b2c())
    assert client.daily_spend == {"b2c": 0}
    assert not any(c["kind"] == "POST" for c in session.calls)


def test_daily_quota_refunds_on_refresh_rate_limit():
    """A refresh rate-limit refusal is pre-dispatch: refund it."""
    session = FakeSession([FakeResponse(status_code=500, text="{}")] * 3)
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True)
    client = MpesaClient(cfg)
    for _ in range(3):
        with pytest.raises(MpesaError):
            client.b2c_payout(_b2c(amount=1000))
    assert client.daily_spend == {"b2c": 0}   # each failed attempt refunded
    # Rate limited before any OAuth call: reservation refunded.
    with pytest.raises(RefreshRateLimitedError):
        client.b2c_payout(_b2c(amount=5000))
    assert client.daily_spend == {"b2c": 0}


def test_daily_quota_refunds_on_oauth_500():
    session = FakeSession([
        FakeResponse(status_code=500, text='{"requestId":"r",'
                     '"errorCode":"500.001.1001","errorMessage":"down"}')])
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True)
    client = MpesaClient(cfg)
    with pytest.raises(MpesaError):
        client.b2c_payout(_b2c())
    assert client.daily_spend == {"b2c": 0}


def test_daily_quota_refunds_on_oauth_200_decode_failure():
    session = FakeSession([FakeResponse(text="{not-json")])
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True)
    client = MpesaClient(cfg)
    with pytest.raises(ValueError):
        client.b2c_payout(_b2c())
    assert client.daily_spend == {"b2c": 0}

    # OAuth 200 carrying a null access_token -> InvalidTokenError (a
    # ValueError subclass) is pre-dispatch too: refund.
    session2 = FakeSession([
        FakeResponse(text='{"access_token": null, "expires_in":"3599"}')])
    cfg2 = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                  passkey=PASSKEY, now=lambda: T0, http_client=session2,
                  limits=LIMITS, track_daily=True)
    client2 = MpesaClient(cfg2)
    with pytest.raises(ValueError):
        client2.b2c_payout(_b2c())
    assert client2.daily_spend == {"b2c": 0}


def test_daily_quota_kept_after_business_500_and_truncated_2xx():
    """Post-dispatch business failures keep the reservation."""
    session = FakeSession([FakeResponse(text=OAUTH_OK),
                           FakeResponse(status_code=500, text="{}")])
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True)
    client = MpesaClient(cfg)
    with pytest.raises(MpesaError):
        client.b2c_payout(_b2c())
    assert client.daily_spend == {"b2c": 5_000}

    class Truncated(FakeResponse):
        def iter_content(self, chunk_size):
            yield self.content[:4]
            raise requests.exceptions.ChunkedEncodingError("truncated")

    session2 = FakeSession([FakeResponse(text=OAUTH_OK),
                            Truncated(text=B2C_OK)])
    cfg2 = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                  passkey=PASSKEY, now=lambda: T0, http_client=session2,
                  limits=LIMITS, track_daily=True)
    client2 = MpesaClient(cfg2)
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        client2.b2c_payout(_b2c())
    assert client2.daily_spend == {"b2c": 5_000}


# ---------------------------------------------------------------------------
# A2. close race between token acquisition and business POST
# ---------------------------------------------------------------------------


def test_close_race_on_401_retry_leg_does_not_refund_first_reservation():
    """First attempt reached the gateway (401 answered); closing during the
    forced refresh must NOT dispatch the retry and must keep the quota."""
    session = FakeSession([
        FakeResponse(text=OAUTH_OK),
        FakeResponse(status_code=401,
                     text='{"requestId":"r","errorCode":"401.003.01",'
                          '"errorMessage":"invalid token"}')])
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True)
    client = MpesaClient(cfg)

    def close_during_refresh(gen):
        client.close()
        raise ClientClosedError("mpesa: client is closed")

    client._tokens.refresh_after_invalid_token = close_during_refresh  # type: ignore[method-assign]
    with pytest.raises(ClientClosedError):
        client.b2c_payout(_b2c())
    posts = [c for c in session.calls if c["kind"] == "POST"]
    assert len(posts) == 1                # the retry leg never dispatched
    assert client.daily_spend == {"b2c": 5_000}   # reservation kept


def test_close_race_between_token_and_request_does_not_dispatch_or_strand():
    class ClosingSession(FakeSession):
        def __init__(self, queue, client_ref):
            super().__init__(queue)
            self._client_ref = client_ref

        def request(self, *args, **kwargs):
            self.calls.append({"kind": "POST"})
            raise AssertionError("business POST must not dispatch after close")

    holder = {}
    session = ClosingSession([FakeResponse(text=OAUTH_OK)], holder)
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True)
    client = MpesaClient(cfg)
    holder["client"] = client
    # Once the token cache is read, close the client before _send.
    original = client._tokens.get_token_with_gen

    def get_and_close():
        tok = original()
        client.close()
        return tok

    client._tokens.get_token_with_gen = get_and_close  # type: ignore[method-assign]
    with pytest.raises(ClientClosedError):
        client.b2c_payout(_b2c())
    assert not any(c["kind"] == "POST" for c in session.calls)
    assert client.daily_spend == {"b2c": 0}


def test_retry_leg_send_closed_recheck_keeps_reservation_without_dispatch():
    """Directly exercise _send(pre_dispatch=False): the 401 retry leg's
    post-token closed re-check must refuse to dispatch and must NOT tag the
    error not-dispatched (first attempt already reached the gateway)."""
    session = FakeSession([
        FakeResponse(text=OAUTH_OK),
        FakeResponse(status_code=401,
                     text='{"requestId":"r","errorCode":"401.003.01",'
                          '"errorMessage":"invalid token"}'),
        FakeResponse(text=OAUTH_OK),
    ])
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True)
    client = MpesaClient(cfg)
    original_refresh = client._tokens.refresh_after_invalid_token

    def refresh_then_close(gen):
        token = original_refresh(gen)
        client.close()          # close AFTER refresh, BEFORE retry _send
        return token

    client._tokens.refresh_after_invalid_token = refresh_then_close  # type: ignore[method-assign]
    with pytest.raises(ClientClosedError) as excinfo:
        client.b2c_payout(_b2c())
    assert not _not_dispatched(excinfo.value)   # retry leg: NOT a refund
    posts = [c for c in session.calls if c["kind"] == "POST"]
    assert len(posts) == 1                      # retry POST never dispatched
    assert client.daily_spend == {"b2c": 5_000}  # reservation kept


# ---------------------------------------------------------------------------
# A3. response-read transport exception stripped of request/response
# ---------------------------------------------------------------------------


def _chunked_raising_response(with_context=False):
    class Truncated(FakeResponse):
        def iter_content(self, chunk_size):
            yield self.content[:4]
            exc = requests.exceptions.ChunkedEncodingError("truncated")
            if with_context:
                exc.request = object()   # type: ignore[assignment]
                exc.response = object()  # type: ignore[assignment]
            raise exc

    return Truncated(text="{}")


def test_oauth_body_read_exception_is_stripped_and_marked_not_dispatched():
    session = FakeSession([_chunked_raising_response(with_context=True)])
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session)
    client = MpesaClient(cfg)
    with pytest.raises(requests.exceptions.ChunkedEncodingError) as excinfo:
        client._tokens.get_token()
    exc = excinfo.value
    assert exc.request is None and exc.response is None
    # Business leg never dispatched -> a client call refunds the quota.
    # (Direct manager call leaves marker on the exception.)
    assert _not_dispatched(exc)


def test_oauth_body_read_exception_refunds_daily_quota():
    session = FakeSession([_chunked_raising_response(with_context=True)])
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True)
    client = MpesaClient(cfg)
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        client.b2c_payout(_b2c())
    assert client.daily_spend == {"b2c": 0}
    assert not any(c["kind"] == "POST" for c in session.calls)


def test_business_body_read_exception_is_stripped_but_not_marked():
    session = FakeSession([FakeResponse(text=OAUTH_OK),
                           _chunked_raising_response(with_context=True)])
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True)
    client = MpesaClient(cfg)
    with pytest.raises(requests.exceptions.ChunkedEncodingError) as excinfo:
        client.b2c_payout(_b2c())
    exc = excinfo.value
    assert exc.request is None and exc.response is None
    assert not _not_dispatched(exc)
    assert client.daily_spend == {"b2c": 5_000}   # reservation kept


# ---------------------------------------------------------------------------
# A4. adapter ownership
# ---------------------------------------------------------------------------


class _SubclassedAdapter(HTTPAdapter):
    def __init__(self):
        super().__init__()
        self.closed_calls = 0

    def close(self):
        self.closed_calls += 1
        super().close()


def test_close_closes_owned_clones_but_not_shared_subclassed_adapter():
    source = requests.Session()
    shared = _SubclassedAdapter()
    source.mount("https://example.com", shared)
    standard_owned = HTTPAdapter()
    source.mount("https://other.example.com", standard_owned)
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=source)
    client = MpesaClient(cfg)
    owned = client._session.get_adapter("https://other.example.com")
    assert owned is not standard_owned      # standard adapter WAS cloned
    assert owned.poolmanager is not standard_owned.poolmanager
    assert client._session.get_adapter(
        "https://example.com") is shared    # subclassed adapter passed through
    closed_owned = []
    owned.close = lambda: closed_owned.append(True)
    shared_standard_after = source.get_adapter("https://other.example.com")
    client.close()
    assert shared.closed_calls == 0          # caller's shared adapter alive
    assert shared.poolmanager is not None
    assert closed_owned == [True]            # cloned adapter closed
    assert shared_standard_after is standard_owned
    assert standard_owned.poolmanager is not None


def test_default_client_close_still_closes_session():
    client = MpesaClient(Config(consumer_key="k", consumer_secret="s",
                                shortcode="174379", passkey=PASSKEY))
    assert client._session.get_adapter("https://example.com") is not None
    closed = []
    original_close = client._session.close

    def record_close():
        closed.append(True)
        original_close()

    client._session.close = record_close  # type: ignore[method-assign]
    client.close()
    assert closed == [True]
    # Idempotent, no error on second close.
    client.close()
    assert closed == [True]


# ---------------------------------------------------------------------------
# A5. injected session defaults filtering
# ---------------------------------------------------------------------------


def test_injected_session_headers_strip_credentials_and_keep_custom():
    source = requests.Session()
    source.headers.update({
        "Authorization": "Bearer caller-token",
        "Cookie": "a=b",
        "X-Api-Key": "secret-key",
        "X-My-Secret": "s3cr3t",
        "X-Auth-Token": "tok",
        "X-Caller": "kept",
    })
    client = MpesaClient(Config(
        consumer_key="k", consumer_secret="s", shortcode="174379",
        passkey=PASSKEY, http_client=source))
    headers = client._session.headers
    for name in ("Authorization", "Cookie", "X-Api-Key", "X-My-Secret",
                 "X-Auth-Token"):
        assert name not in headers, name
    assert headers.get("X-Caller") == "kept"
    source.headers["X-Caller"] = "mutated"
    assert client._session.headers.get("X-Caller") == "kept"


def test_default_session_keeps_requests_default_headers():
    client = MpesaClient(Config(consumer_key="k", consumer_secret="s",
                                shortcode="174379", passkey=PASSKEY))
    headers = client._session.headers
    assert "User-Agent" in headers
    assert "Accept-Encoding" in headers
    client.close()


def test_injected_cookie_jar_is_not_forwarded():
    source = requests.Session()
    source.cookies.set("session", "caller")
    client = MpesaClient(Config(
        consumer_key="k", consumer_secret="s", shortcode="174379",
        passkey=PASSKEY, http_client=source))
    assert len(client._session.cookies) == 0
    assert source.cookies.get("session") == "caller"


# ---------------------------------------------------------------------------
# A6. whitespace-only credentials
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key,secret", [
    (" ", "s"), ("\t", "s"), ("\n", "s"), ("k", " "), ("k", "\t")])
def test_whitespace_credentials_rejected_by_config_and_client(key, secret):
    cfg = Config(consumer_key=key, consumer_secret=secret)
    with pytest.raises(ValueError, match="required"):
        cfg.validate_credentials()
    with pytest.raises(ValueError, match="required"):
        MpesaClient(cfg)


def test_config_empty_credentials_still_allowed_for_offline_models():
    cfg = Config(consumer_key="", consumer_secret="")
    assert cfg.consumer_key == ""
    with pytest.raises(ValueError, match="required"):
        cfg.validate_credentials()
    with pytest.raises(ValueError, match="required"):
        MpesaClient(cfg)


# ---------------------------------------------------------------------------
# A7. value-free error messages
# ---------------------------------------------------------------------------


def test_from_env_non_string_leaks_nothing(monkeypatch):
    monkeypatch.setenv("MPESA_CONSUMER_KEY", "key")
    monkeypatch.setenv("MPESA_CONSUMER_SECRET", "secret")
    monkeypatch.delenv("MPESA_ENVIRONMENT", raising=False)
    with pytest.raises(ValueError) as excinfo:
        MpesaClient.from_env({"MPESA_CONSUMER_SECRET": "leak"})  # type: ignore[arg-type]
    assert "leak" not in str(excinfo.value)
    assert "unknown environment" in str(excinfo.value)


def test_environment_from_config_non_string_is_type_only():
    with pytest.raises(ValueError) as excinfo:
        Environment.from_config({"MPESA_CONSUMER_SECRET": "leak"})
    assert "leak" not in str(excinfo.value)
    assert "unknown environment" in str(excinfo.value)


def test_environment_from_config_invalid_string_is_bounded_preview():
    with pytest.raises(ValueError) as excinfo:
        Environment.from_config("x" * 10_000)
    assert len(str(excinfo.value)) < 200


def test_config_shortcode_error_does_not_echo_value():
    with pytest.raises(ValueError) as excinfo:
        Config(shortcode="TAINTED-VALUE-123")
    assert "TAINTED" not in str(excinfo.value)
    assert "must be 5-10 digits" in str(excinfo.value)


def test_wire_enum_coerce_invalid_non_string_and_str_bounded():
    with pytest.raises(ValueError) as excinfo:
        CommandID.coerce({"secret": "leak"})
    assert "leak" not in str(excinfo.value)
    with pytest.raises(ValueError) as excinfo2:
        CommandID.coerce("x" * 10_000)
    assert len(str(excinfo2.value)) < 200


# ---------------------------------------------------------------------------
# A8. MpesaError attributes scrubbed at construction
# ---------------------------------------------------------------------------


def test_from_response_scrubs_attributes_for_pii_shaped_envelope():
    body = (b'{"requestId":"254712345678",'
            b'"errorCode":"NLJ7RT61SV","errorMessage":"bad"}')
    err = MpesaError.from_response(400, body, "application/json")
    assert "254712345678" not in (err.request_id or "")
    assert "NLJ7RT61SV" not in (err.error_code or "")
    assert err.status_code == 400


def test_retry_probe_allows_401_003_01_unchanged():
    err = MpesaError(401, "r-1", "401.003.01", "invalid token")
    assert err.error_code == "401.003.01"
    assert err.request_id == "r-1"


def test_direct_construction_scrubs_pii_request_id_and_error_code():
    """Attributes are scrubbed at CONSTRUCTION, not only in str(exc)."""
    err = MpesaError(
        401, request_id="trace-254712345678",
        error_code="401.NLJ7RT61SV", error_message="bad",
    )
    assert "254712345678" not in (err.request_id or "")
    assert "NLJ7RT61SV" not in (err.error_code or "")
    assert err.request_id == "trace-[REDACTED]"
    assert err.error_code == "401.[REDACTED]"
    assert "254712345678" not in str(err)
    assert "NLJ7RT61SV" not in str(err)


# ---------------------------------------------------------------------------
# A9. root exports
# ---------------------------------------------------------------------------


def test_root_exports_new_public_symbols():
    import mpesa

    for name in ("ClientClosedError", "TokenManagerClosedError",
                 "SecurityEvent", "SecurityEventSink",
                 "configure_security_event_sink", "Parameter",
                 "ReferenceItem"):
        assert name in mpesa.__all__, name
        assert getattr(mpesa, name) is not None
    assert mpesa.__all__ == sorted(mpesa.__all__)
    assert mpesa.ClientClosedError is importlib.import_module(
        "mpesa.client").ClientClosedError
    assert mpesa.TokenManagerClosedError is importlib.import_module(
        "mpesa.auth").TokenManagerClosedError
    assert mpesa.Parameter is importlib.import_module(
        "mpesa.results").Parameter
    assert mpesa.ReferenceItem is importlib.import_module(
        "mpesa.results").ReferenceItem
    assert mpesa.SecurityEvent is importlib.import_module(
        "mpesa.config").SecurityEvent
    assert mpesa.SecurityEventSink is importlib.import_module(
        "mpesa.config").SecurityEventSink
    assert (mpesa.configure_security_event_sink
            is importlib.import_module("mpesa.config")
            .configure_security_event_sink)


# ---------------------------------------------------------------------------
# A10. limits dataclass validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [True, False, 1.0, float("nan"),
                                 float("inf"), "100", [1]])
def test_service_limits_rejects_non_int_values(bad):
    with pytest.raises(ValueError, match="max_per_transaction"):
        ServiceLimits(max_per_transaction=bad)
    with pytest.raises(ValueError, match="max_per_day"):
        ServiceLimits(max_per_day=bad)


def test_service_limits_accepts_none_positive_zero_negative():
    assert ServiceLimits().max_per_transaction is None
    assert ServiceLimits(0, -1).max_per_transaction == 0
    assert ServiceLimits(0, -1).max_per_day == -1


@pytest.mark.parametrize("field", ["stk", "c2b", "b2c", "default", "reversal",
                                   "qr", "b2b", "tax", "bill"])
def test_transaction_limits_rejects_non_service_limits(field):
    with pytest.raises(ValueError, match=field):
        TransactionLimits(**{field: None})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=field):
        TransactionLimits(**{field: 100})  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# A11. TokenManager hardening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [float("nan"), float("inf"),
                                 float("-inf"), 0, -1])
def test_token_manager_timeout_must_be_finite_positive(bad):
    session = FakeSession([FakeResponse(text=OAUTH_OK)])
    with pytest.raises(ValueError, match="finite positive"):
        TokenManager(session, "https://sandbox.safaricom.co.ke",
                     "k", "s", timeout=bad)


def test_token_manager_clear_epoch_race():
    """clear() while an OAuth round is in flight: in-flight caller gets
    its token, but the cache is NOT populated; the next get_token mints."""
    entered = threading.Event()
    release = threading.Event()

    class BlockingSession(FakeSession):
        def get(self, url, **kwargs):
            self.calls.append({"kind": "GET", "url": url})
            response = self.queue.pop(0)
            entered.set()
            release.wait(timeout=10.0)
            return response

    session = BlockingSession([FakeResponse(text=OAUTH_OK),
                               FakeResponse(
                                   text='{"access_token":"tok-2",'
                                        '"expires_in":"3599"}')])
    tm = TokenManager(session, "https://sandbox.safaricom.co.ke",
                      "k", "s", now=lambda: T0)
    result = {}

    def inflight():
        result["token"] = tm.get_token()

    t = threading.Thread(target=inflight)
    t.start()
    assert entered.wait(timeout=5.0)
    tm.clear()
    release.set()
    t.join(timeout=10.0)
    assert not t.is_alive()
    assert result["token"] == "tok-1"    # in-flight caller gets fetched token
    assert tm._token is None             # not published to cache
    assert tm.get_token() == "tok-2"     # next caller mints fresh
    assert len(session.calls) == 2


def test_base_exception_from_forced_sink_does_not_wedge_refreshing():
    class InterruptingSink:
        def __call__(self, event):
            raise KeyboardInterrupt

    try:
        configure_security_event_sink(InterruptingSink())
        session = FakeSession([FakeResponse(text=OAUTH_OK),
                               FakeResponse(text=OAUTH_OK)])
        tm = TokenManager(session, "https://sandbox.safaricom.co.ke",
                          "k", "s", now=lambda: T0)
        # Prime the cache and force a 401-triggered refresh that emits the
        # forced event -> sink KeyboardInterrupt must not wedge _refreshing.
        gen = tm.generation
        try:
            tm.refresh_after_invalid_token(gen)
        except KeyboardInterrupt:
            pass
        assert tm._refreshing is False
    finally:
        configure_security_event_sink(None)


def test_token_manager_empty_credentials_allowed_at_construction():
    session = FakeSession([])
    tm = TokenManager(session, "https://sandbox.safaricom.co.ke", "", "s")
    with pytest.raises(ValueError, match="required before calling any endpoint"):
        tm.get_token()


# ---------------------------------------------------------------------------
# A12. security_credential bytearray
# ---------------------------------------------------------------------------


def test_security_credential_accepts_bytearray():
    import base64

    from mpesa.helpers import security_credential

    cert = (Path(__file__).parent / "fixtures" /
            "SandboxCertificate.cer").read_bytes()
    cred = security_credential(bytearray(cert), "pw")
    assert len(cred) == 344
    # PKCS#1 v1.5 ciphertext is randomized; verify bytearray routes to the
    # same certificate by checking the ciphertext length/shape only.
    assert len(base64.b64decode(cred)) == 256


# ---------------------------------------------------------------------------
# A13. QRCodeRequest printable/length caps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field,bad", [
    ("merchant_name", "bad\nname"),
    ("merchant_name", "x" * 101),
    ("ref_no", "bad\x00ref"),
    ("ref_no", "x" * 65),
])
def test_qr_request_printable_and_length_caps(field, bad):
    fields = dict(merchant_name="Good Merchant", ref_no="Invoice 1",
                  amount=1, trx_code=QRTrxCode.BUY_GOODS, cpi="174379",
                  size="300")
    fields[field] = bad
    req = QRCodeRequest(**fields)
    with pytest.raises(ValueError, match=field.split("_")[0].capitalize()):
        req.validate()


def test_qr_request_valid_spaces_accepted():
    req = QRCodeRequest(merchant_name="Good Merchant Name",
                        ref_no="Invoice 1", amount=1,
                        trx_code=QRTrxCode.BUY_GOODS, cpi="174379",
                        size="300")
    req.validate()
    assert req.merchant_name == "Good Merchant Name"
    assert req.ref_no == "Invoice 1"


# ---------------------------------------------------------------------------
# A15. pinned truth-table / coercion pins
# ---------------------------------------------------------------------------


def test_padded_quoted_zero_classification_pins():
    """Documented Python/Go divergence: contract/known-divergences.md
    ("ResultCode \" 0 \" classification")."""
    from mpesa.classification import ResultClass, classify_result_code

    assert classify_result_code('" 0 "') is ResultClass.SUCCESS
    assert classify_result_code(' " 0 " ') is ResultClass.SUCCESS


def test_coerce_amount_pinned_under_hostile_decimal_context():
    import decimal

    hostile = decimal.Context(prec=1, Emax=2, Emin=-2, traps=[])
    with decimal.localcontext(hostile):
        assert coerce_amount("100.00") == Decimal("100.00")
        assert coerce_amount(250_000) == Decimal("250000.00")
        assert coerce_amount("1.005") is None
        assert coerce_amount("1e30") is None
        assert coerce_amount(float("inf")) is None
        assert coerce_amount("254712345678") == Decimal("254712345678.00")


def test_tuple_and_generator_container_scrub():
    from mpesa._redaction import safe_repr, scrub_text

    assert "254712345678" not in scrub_text(("254712345678", "x"))
    assert "254712345678" not in safe_repr(("254712345678", "x"))
    # A generator has no safe element-wise repro; the object repr never
    # includes elements, and the renderer must stay single-line/control-free.
    gen = (x for x in ["254712345678"])
    assert "254712345678" not in scrub_text(gen)
    assert "254712345678" not in safe_repr(gen)
    assert "\n" not in scrub_text((x for x in ["a\nb"]))


# ---------------------------------------------------------------------------
# A17. malformed callback/result shapes and accessor-copy isolation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("item_json", [
    b"5", b"true", b'"x"', b'{"Name":"A","Value":1}'])
def test_stk_callback_malformed_item_shape_raises_value_error(item_json):
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
           b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok",'
           b'"CallbackMetadata":{"Item":' + item_json + b'}}}}')
    with pytest.raises(ValueError):
        StkCallbackResult.from_json(raw)


@pytest.mark.parametrize("meta_json", [b"5", b"[]", b'"x"'])
def test_stk_callback_malformed_metadata_shape_raises_value_error(meta_json):
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
           b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok",'
           b'"CallbackMetadata":' + meta_json + b'}}}')
    with pytest.raises(ValueError):
        StkCallbackResult.from_json(raw)


def _result_with(fragment):
    return (b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"d",'
            b'"OriginatorConversationID":"o","ConversationID":"c",'
            b'"TransactionID":"t",' + fragment + b'}}')


@pytest.mark.parametrize("fragment", [
    b'"ResultParameters":{"ResultParameter":7}',
    b'"ResultParameters":{"ResultParameter":{"Key":"a","Value":"1"}}',
    b'"ResultParameters":7',
    b'"ReferenceData":{"ReferenceItem":7}',
    b'"ReferenceData":{"ReferenceItem":true}',
    b'"ReferenceData":7',
])
def test_async_result_malformed_shapes_raise_value_error(fragment):
    with pytest.raises(ValueError):
        AsyncResult.from_json(_result_with(fragment))


def test_metadata_and_parameters_return_copies():
    callback = StkCallbackResult.from_json(
        b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
        b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok",'
        b'"CallbackMetadata":{"Item":[{"Name":"Amount","Value":100}]}}}}')
    md = callback.metadata()
    md["Amount"] = 999
    assert callback.metadata()["Amount"] == 100
    assert callback.amount() == Decimal("100.00")
    assert callback.verify_amount(100) is True

    result = AsyncResult.from_json(_result_with(
        b'"ResultParameters":{"ResultParameter":['
        b'{"Key":"TransactionAmount","Value":100},'
        b'{"Key":"TransactionReceipt","Value":"R1"}]}'))
    params = result.parameters()
    params["TransactionAmount"] = 999
    assert result.parameters()["TransactionAmount"] == 100
    assert result.transaction_receipt() == "R1"


def test_config_shortcode_non_string_rejected():
    class Hostile:
        def __repr__(self):
            return "SHORTCODE-LEAK"

    with pytest.raises(ValueError, match="must be 5-10 digits") as excinfo:
        Config(shortcode=12345)  # type: ignore[arg-type]
    assert "12345" not in str(excinfo.value)
    with pytest.raises(ValueError, match="must be 5-10 digits") as excinfo2:
        Config(shortcode=Hostile())  # type: ignore[arg-type]
    assert "SHORTCODE-LEAK" not in str(excinfo2.value)


def test_tuple_generator_and_hostile_repr_scrub():
    from mpesa._redaction import safe_repr, scrub_text

    class Hostile:
        def __repr__(self):
            raise RuntimeError("boom")

    assert scrub_text(Hostile()) == "<unrenderable>"
    assert safe_repr(Hostile()) == "<unrenderable>"
    assert "254712345678" not in scrub_text(("254712345678",))
    assert "254712345678" not in safe_repr(("254712345678",))


def test_examples_normalize_blank_environment_and_close_client():
    examples = Path(__file__).parent.parent / "examples"
    for path in examples.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "Environment.from_config(os.environ.get(" not in text, path
        assert 'or ""' in text and "strip()" in text, path
    stk = (examples / "stk_push.py").read_text(encoding="utf-8")
    assert "finally:" in stk and "client.close()" in stk


def test_transaction_status_payload_includes_remarks_and_single_s_occasion():
    """Wire contract: Remarks is REQUIRED (Go/TS send it) and Occasion is
    single-s on this endpoint; double-s Occassion belongs to B2C only."""
    import json

    req = TransactionStatusRequest(
        initiator="testapi", security_credential="cred",
        command_id=CommandID.TX_STATUS_QUERY, transaction_id="NLJ7RT61SV",
        party_a="600992", result_url="https://mydomain.com/r",
        queue_time_out_url="https://mydomain.com/t", remarks="reconcile",
        occasion="note",
    )
    req.validate()
    encoded = json.dumps(req.to_payload())
    assert '"Remarks": "reconcile"' in encoded
    assert '"Occasion": "note"' in encoded
    assert '"Occassion"' not in encoded


@pytest.mark.parametrize("field_name,bad", [
    ("Initiator", None), ("SecurityCredential", 123),
    ("PartyA", None), ("ResultURL", None),
])
def test_validators_reject_non_strings_with_field_named_value_error(
        field_name, bad):
    """Non-str fields raise a field-named ValueError, never AttributeError /
    raw TypeError from .strip()/.encode()."""
    base = dict(
        initiator="testapi", security_credential="cred",
        command_id=CommandID.TX_STATUS_QUERY, transaction_id="NLJ7RT61SV",
        party_a="600992", result_url="https://mydomain.com/r",
        queue_time_out_url="https://mydomain.com/t", remarks="reconcile",
    )
    attr = {
        "Initiator": "initiator", "SecurityCredential": "security_credential",
        "PartyA": "party_a", "ResultURL": "result_url",
    }[field_name]
    base[attr] = bad
    req = TransactionStatusRequest(**base)
    with pytest.raises(ValueError) as excinfo:
        req.validate()
    assert field_name in str(excinfo.value)
    assert type(excinfo.value) is ValueError


def test_validators_reject_non_string_required_fields_requests_sync():
    with pytest.raises(ValueError, match="MerchantName"):
        QRCodeRequest(merchant_name=None, ref_no="r", amount=1,  # type: ignore[arg-type]
                      trx_code=QRTrxCode.BUY_GOODS, cpi="174379",
                      size="300").validate()
    with pytest.raises(ValueError, match="BillRefNumber"):
        from mpesa.requests_sync import C2BSimulateRequest
        C2BSimulateRequest(command_id="CustomerPayBillOnline", amount=1,
                           msisdn="0722000000", short_code="174379",
                           bill_ref_number=None).validate()  # type: ignore[arg-type]
