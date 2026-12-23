"""Regression tests for the independent Python code-quality review (round 2).

Issues pinned here:

1. 401-retry failures must keep the daily reservation: the
   not-dispatched marker set by TokenManager for OAuth failures must not
   leak across the retry boundary (forced-refresh failure, retry transport
   failure, retry verify failure).
2. ``clear()`` epoch must be captured at round claim, so a clear between
   claim and refresh start cannot publish the cache; a successful
   epoch-mismatch mint resets ``_failures``.
3. Non-string validator sweep across request models (field-named
   ValueError, never AttributeError) plus value-free QR TrxCode errors.
4. TokenManager timeout rejects bool/str/huge int without leaking
   OverflowError.
5. ``coerce_amount`` under a hostile ambient Decimal context with traps
   ENABLED returns deterministic results and never leaks decimal errors.
6. OAuth body-read TimeoutError is marked not-dispatched for direct
   TokenManager users; tolerant non-dict list-element filtering is pinned.
"""

import sys
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa import (
    CommandID,
    Config,
    MpesaClient,
    QRTrxCode,
    ServiceLimits,
    TokenManager,
    TransactionLimits,
)
from mpesa.auth import _not_dispatched
from mpesa.callbacks import StkCallbackResult
from mpesa.coercion import coerce_amount
from mpesa.requests_async import (
    AccountBalanceRequest,
    B2BRequest,
    B2CPayoutRequest,
    TaxRemittanceRequest,
    TransactionStatusRequest,
)
from mpesa.requests_sync import (
    BillRegisterRequest,
    BillUpdateRequest,
    C2BRegisterRequest,
    C2BSimulateRequest,
    QRCodeRequest,
    STKPushRequest,
)
from mpesa.results import AsyncResult

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919"
CB = "https://mydomain.com/path"
OAUTH_OK = '{"access_token":"tok-1","expires_in":"3599"}'
ERR_401 = ('{"requestId":"r","errorCode":"401.003.01",'
           '"errorMessage":"Invalid Access Token"}')
B2C_OK = ('{"OriginatorConversationID":"o-1","ConversationID":"AG_1",'
          '"ResponseCode":"0","ResponseDescription":"Accept"}')
LIMITS = TransactionLimits(b2c=ServiceLimits(1_000_000, 10_000))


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


class ScriptedSession:
    """Session with programmable GET/request callbacks (records call kinds)."""

    def __init__(self, get_fn, request_fn):
        self.headers = {}
        self.adapters = {}
        self.verify = True
        self.calls = []
        self._get_fn = get_fn
        self._request_fn = request_fn

    def get(self, url, **kwargs):
        self.calls.append(("GET", url))
        return self._get_fn()

    def request(self, method, url, **kwargs):
        self.calls.append((method, url))
        return self._request_fn()


def _b2c(**over):
    fields = dict(originator_conversation_id="ocid-123",
                  initiator_name="testapi", security_credential="cred",
                  command_id=CommandID.BUSINESS_PAYMENT, amount=5_000,
                  party_a="600992", party_b="254705912645", remarks="ok",
                  queue_time_out_url=CB, result_url=CB)
    fields.update(over)
    return B2CPayoutRequest(**fields)


def _client(session, **over):
    cfg = Config(consumer_key="k", consumer_secret="s", shortcode="174379",
                 passkey=PASSKEY, now=lambda: T0, http_client=session,
                 limits=LIMITS, track_daily=True, **over)
    return MpesaClient(cfg)


# ---------------------------------------------------------------------------
# 1. 401-retry failures keep the daily reservation
# ---------------------------------------------------------------------------


def _bearing_connection_error(message="retry blip"):
    exc = requests.exceptions.ConnectionError(message)
    exc.request = object()   # type: ignore[assignment]
    exc.response = object()  # type: ignore[assignment]
    return exc


def test_retry_forced_refresh_connection_error_keeps_reservation():
    """Initial POST answered 401.003.01; the forced OAuth refresh fails with
    a marked ConnectionError. The retry boundary must clear the marker so
    the reservation stays and the shared round error is NOT mutated."""
    state = {"gets": 0}

    def get_fn():
        state["gets"] += 1
        if state["gets"] == 1:
            return FakeResponse(text=OAUTH_OK)
        exc = _bearing_connection_error("oauth refresh blip")
        raise exc

    def request_fn():
        return FakeResponse(status_code=401, text=ERR_401)

    session = ScriptedSession(get_fn, request_fn)
    client = _client(session)
    with pytest.raises(requests.exceptions.ConnectionError) as excinfo:
        client.b2c_payout(_b2c())
    exc = excinfo.value
    assert "oauth refresh blip" in str(exc)
    assert not _not_dispatched(exc)
    assert exc.request is None and exc.response is None
    # The shared round error keeps its TokenManager marker (not mutated).
    round_error = client._tokens._round.error
    assert round_error is not None and round_error is not exc
    assert _not_dispatched(round_error) is True
    kinds = [kind for kind, _ in session.calls]
    assert kinds == ["GET", "GET", "POST"] or kinds.count("GET") == 2
    assert kinds.count("GET") == 2 and kinds.count("POST") == 1
    assert client.daily_spend == {"b2c": 5_000}


def test_retry_attempt_request_transport_error_keeps_reservation():
    """Second (retry) POST raises ConnectionError: pre_dispatch=False must
    NOT mark it not-dispatched, and the reservation stays."""
    state = {"posts": 0}

    def get_fn():
        return FakeResponse(text=OAUTH_OK)

    def request_fn():
        state["posts"] += 1
        if state["posts"] == 1:
            return FakeResponse(status_code=401, text=ERR_401)
        raise _bearing_connection_error("retry request blip")

    session = ScriptedSession(get_fn, request_fn)
    client = _client(session)
    with pytest.raises(requests.exceptions.ConnectionError) as excinfo:
        client.b2c_payout(_b2c())
    exc = excinfo.value
    assert "retry request blip" in str(exc)
    assert not _not_dispatched(exc)
    assert exc.request is None and exc.response is None
    kinds = [kind for kind, _ in session.calls]
    assert kinds.count("GET") == 2 and kinds.count("POST") == 2
    assert client.daily_spend == {"b2c": 5_000}


def test_retry_verify_failure_keeps_reservation():
    """Retry leg flips verify off: the verify ValueError is NOT marked (the
    first POST already reached the gateway) so the reservation stays."""
    state = {"gets": 0, "posts": 0}

    class RetryVerifyFlipSession(ScriptedSession):
        def get(self, url, **kwargs):
            state["gets"] += 1
            self.calls.append(("GET", url))
            if state["gets"] == 2:
                self.verify = False      # flipped for the retry leg only
            return FakeResponse(text=OAUTH_OK)

        def request(self, method, url, **kwargs):
            state["posts"] += 1
            self.calls.append((method, url))
            return FakeResponse(status_code=401, text=ERR_401)

    session = RetryVerifyFlipSession(lambda: None, lambda: None)
    client = _client(session)
    with pytest.raises(ValueError, match="verifying session") as excinfo:
        client.b2c_payout(_b2c())
    assert not _not_dispatched(excinfo.value)
    assert state["posts"] == 1
    assert state["gets"] == 2
    assert client.daily_spend == {"b2c": 5_000}


# ---------------------------------------------------------------------------
# 2. clear() epoch: claim vs snapshot race
# ---------------------------------------------------------------------------


def test_clear_between_claim_and_refresh_does_not_publish_cache():
    """clear() after the round is claimed (before _refresh runs) must still
    prevent publication: the epoch is captured at claim, not in _refresh."""
    class ClearAfterClaimManager(TokenManager):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._cleared_once = False

        def _refresh(self, force: bool = False) -> str:
            if not self._cleared_once:
                self._cleared_once = True
                self.clear()       # clear AFTER claim, BEFORE snapshot/GET
            return super()._refresh(force=force)

    responses = [
        FakeResponse(text=OAUTH_OK),
        FakeResponse(text='{"access_token":"tok-2","expires_in":"3599"}'),
    ]

    class QueueSession:
        verify = True

        def __init__(self):
            self.calls = 0

        def get(self, url, **kwargs):
            self.calls += 1
            return responses.pop(0)

    session = QueueSession()
    tm = ClearAfterClaimManager(session, "https://sandbox.safaricom.co.ke",
                                "k", "s", now=lambda: T0)
    tm._failures = 2          # previous failures before this successful mint
    tm._last_attempt_mono = 0.0
    assert tm.get_token() == "tok-1"   # in-flight caller gets fetched token
    assert tm._token is None           # cache NOT published
    assert tm._failures == 0           # success resets the failure gate
    assert tm.generation == 0
    assert tm.get_token() == "tok-2"   # next caller mints fresh and caches
    assert tm._token == "tok-2"
    assert session.calls == 2


# ---------------------------------------------------------------------------
# 3. non-string validator sweep
# ---------------------------------------------------------------------------


def _stk(**over):
    fields = dict(business_short_code="174379",
                  transaction_type="CustomerPayBillOnline", amount=1,
                  party_a="0722000000", phone_number="0722000000",
                  call_back_url=CB, account_reference="Order001",
                  transaction_desc="pay")
    fields.update(over)
    return STKPushRequest(**fields)


def _txs(**over):
    fields = dict(initiator="testapi", security_credential="cred",
                  command_id=CommandID.TX_STATUS_QUERY,
                  transaction_id="NLJ7RT61SV", party_a="600992",
                  result_url=CB, queue_time_out_url=CB, remarks="r")
    fields.update(over)
    return TransactionStatusRequest(**fields)


def _bal(**over):
    fields = dict(initiator="testapi", security_credential="cred",
                  command_id=CommandID.ACCOUNT_BALANCE, party_a="600992",
                  remarks="balance check", queue_time_out_url=CB,
                  result_url=CB)
    fields.update(over)
    return AccountBalanceRequest(**fields)


def _b2b(**over):
    fields = dict(originator_conversation_id="oc-1234", initiator="testapi",
                  security_credential="cred",
                  command_id=CommandID.BUSINESS_PAY_BILL, amount=1000,
                  sender_identifier_type="4", receiver_identifier_type="4",
                  party_a="600000", party_b="600123",
                  account_reference="INV-001", remarks="services",
                  queue_time_out_url=CB, result_url=CB)
    fields.update(over)
    return B2BRequest(**fields)


def _tax(**over):
    fields = dict(originator_conversation_id="oc-5678", initiator="testapi",
                  security_credential="cred",
                  command_id=CommandID.TAX_REMITTANCE, amount=5000,
                  sender_identifier_type="4", receiver_identifier_type="4",
                  party_a="600000", party_b="572700",
                  account_reference="TAX-2024-Q3", remarks="VAT Q3",
                  tax_period="2024Q3", tax_obligation="VAT",
                  tax_payer_pin="A001234567X",
                  queue_time_out_url=CB, result_url=CB)
    fields.update(over)
    return TaxRemittanceRequest(**fields)


def _c2b_register(**over):
    fields = dict(short_code="174379", response_type="Completed",
                  confirmation_url=CB, validation_url=CB)
    fields.update(over)
    return C2BRegisterRequest(**fields)


def _c2b_simulate(**over):
    fields = dict(short_code="174379",
                  command_id="CustomerPayBillOnline", amount=5,
                  msisdn="0712345678", bill_ref_number="acct")
    fields.update(over)
    return C2BSimulateRequest(**fields)


def _bill_register(**over):
    fields = dict(short_code="600992", bill_ref_number="INV-001",
                  bill_name="Invoice 001", amount=1000,
                  expiry_date="2024-12-31", call_back_url=CB,
                  payer_number="254712345678", payer_name="John Doe")
    fields.update(over)
    return BillRegisterRequest(**fields)


def _bill_update(**over):
    fields = dict(short_code="600992", bill_ref_number="INV-001")
    fields.update(over)
    return BillUpdateRequest(**fields)


@pytest.mark.parametrize("bad", [None, 123, b"bytes"])
def test_qr_non_string_cpi_and_size_raise_field_named_value_error(bad):
    with pytest.raises(ValueError, match="CPI"):
        QRCodeRequest(merchant_name="M", ref_no="R", amount=1,
                      trx_code=QRTrxCode.BUY_GOODS, cpi=bad,
                      size="300").validate()
    with pytest.raises(ValueError, match="Size"):
        QRCodeRequest(merchant_name="M", ref_no="R", amount=1,
                      trx_code=QRTrxCode.BUY_GOODS, cpi="174379",
                      size=bad).validate()


@pytest.mark.parametrize("bad", [None, 123, b"bytes"])
def test_qr_non_string_merchant_and_ref_raise_value_error(bad):
    with pytest.raises(ValueError, match="MerchantName"):
        QRCodeRequest(merchant_name=bad, ref_no="R", amount=1,
                      trx_code=QRTrxCode.BUY_GOODS, cpi="174379",
                      size="300").validate()
    with pytest.raises(ValueError, match="RefNo"):
        QRCodeRequest(merchant_name="M", ref_no=bad, amount=1,
                      trx_code=QRTrxCode.BUY_GOODS, cpi="174379",
                      size="300").validate()


@pytest.mark.parametrize("field,field_name", [
    ("account_reference", "AccountReference"),
    ("transaction_desc", "TransactionDesc"),
])
@pytest.mark.parametrize("bad", [None, 123, b"bytes"])
def test_stk_non_string_text_fields_raise_field_named_value_error(
        field, field_name, bad):
    with pytest.raises(ValueError, match=field_name):
        _stk(**{field: bad}).validate()


@pytest.mark.parametrize("bad", [None, 123, b"bytes"])
def test_b2c_non_string_originator_conversation_id_rejected(bad):
    with pytest.raises(ValueError, match="OriginatorConversationID"):
        _b2c(originator_conversation_id=bad).validate()


@pytest.mark.parametrize("field", ["sender_identifier_type",
                                   "receiver_identifier_type"])
@pytest.mark.parametrize("bad", [None, 123, b"bytes"])
@pytest.mark.parametrize("build", [_b2b, _tax])
def test_b2b_tax_non_string_identifier_types_rejected(build, field, bad):
    with pytest.raises(ValueError, match="IdentifierType"):
        build(**{field: bad}).validate()


@pytest.mark.parametrize("bad", [None, 123, b"bytes"])
def test_transaction_status_non_string_identifier_type_rejected(bad):
    with pytest.raises(ValueError, match="IdentifierType"):
        _txs(identifier_type=bad).validate()


@pytest.mark.parametrize("bad", [None, 123, b"bytes"])
def test_account_balance_non_string_identifier_type_rejected(bad):
    with pytest.raises(ValueError, match="IdentifierType"):
        _bal(identifier_type=bad).validate()


@pytest.mark.parametrize("bad", [None, 123, b"bytes"])
def test_bill_register_non_string_optional_fields_rejected(bad):
    with pytest.raises(ValueError, match="PayerNumber"):
        _bill_register(payer_number=bad).validate()
    with pytest.raises(ValueError, match="PayerName"):
        _bill_register(payer_name=bad).validate()


@pytest.mark.parametrize("bad", [None, 123, b"bytes"])
def test_bill_update_non_string_optional_fields_rejected(bad):
    with pytest.raises(ValueError, match="ExpiryDate"):
        _bill_update(expiry_date=bad).validate()
    with pytest.raises(ValueError, match="CallBackURL"):
        _bill_update(call_back_url=bad).validate()
    with pytest.raises(ValueError, match="PayerNumber"):
        _bill_update(payer_number=bad).validate()
    with pytest.raises(ValueError, match="PayerName"):
        _bill_update(payer_name=bad).validate()


class _RaisingRepr:
    def __repr__(self):
        raise AssertionError("repr must not be called")


class _LeakyRepr:
    def __repr__(self):
        return "LEAK-" + "A" * 10_000


def test_qr_trx_code_error_never_invokes_hostile_repr():
    with pytest.raises(ValueError, match="TrxCode") as excinfo:
        QRCodeRequest(merchant_name="M", ref_no="R", amount=1,
                      trx_code=_RaisingRepr(), cpi="174379",
                      size="300").validate()
    assert type(excinfo.value) is ValueError


def test_qr_trx_code_error_bounded_and_value_free_for_strings_and_objects():
    with pytest.raises(ValueError, match="TrxCode") as excinfo:
        QRCodeRequest(merchant_name="M", ref_no="R", amount=1,
                      trx_code=_LeakyRepr(), cpi="174379",
                      size="300").validate()
    assert "LEAK" not in str(excinfo.value)
    assert len(str(excinfo.value)) < 200

    with pytest.raises(ValueError, match="TrxCode") as excinfo2:
        QRCodeRequest(merchant_name="M", ref_no="R", amount=1,
                      trx_code="Z" * 10_000, cpi="174379",
                      size="300").validate()
    assert len(str(excinfo2.value)) < 200


@pytest.mark.parametrize("build", [
    lambda bad: _stk(transaction_type=bad),
    lambda bad: _c2b_register(response_type=bad),
    lambda bad: _c2b_simulate(command_id=bad),
    lambda bad: _b2c(command_id=bad),
    lambda bad: _b2b(command_id=bad),
    lambda bad: _tax(command_id=bad),
])
def test_enum_choice_errors_never_render_hostile_repr(build):
    with pytest.raises(ValueError) as excinfo:
        build(_LeakyRepr()).validate()
    assert "LEAK" not in str(excinfo.value)
    assert len(str(excinfo.value)) < 400


# ---------------------------------------------------------------------------
# 4. TokenManager timeout validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [10 ** 400, True, False, "30", "fast",
                                 None, [1], object()])
def test_token_manager_timeout_rejects_bool_str_and_huge_int(bad):
    class Stub:
        verify = True

    with pytest.raises(ValueError, match="timeout") as excinfo:
        TokenManager(Stub(), "https://sandbox.safaricom.co.ke",
                     "k", "s", timeout=bad)
    assert type(excinfo.value) is ValueError
    if isinstance(bad, (int, bool)) and not isinstance(bad, bool):
        # huge int must not be stringified into the message
        assert len(str(excinfo.value)) < 200


def test_token_manager_accepts_int_and_float_timeouts():
    class Stub:
        verify = True

    tm = TokenManager(Stub(), "https://sandbox.safaricom.co.ke",
                      "k", "s", timeout=30)
    assert tm._timeout == 30.0
    tm2 = TokenManager(Stub(), "https://sandbox.safaricom.co.ke",
                       "k", "s", timeout=12.5)
    assert tm2._timeout == 12.5


# ---------------------------------------------------------------------------
# 5. coerce_amount under hostile Decimal context WITH traps enabled
# ---------------------------------------------------------------------------


def test_coerce_amount_hostile_context_all_traps_enabled():
    import decimal

    hostile = decimal.Context(
        prec=1, Emax=2, Emin=-2,
        traps=[decimal.Overflow, decimal.InvalidOperation, decimal.Inexact,
               decimal.Rounded, decimal.Underflow, decimal.DivisionByZero,
               decimal.FloatOperation])
    with decimal.localcontext(hostile):
        assert coerce_amount("100.00") == Decimal("100.00")
        assert coerce_amount(250_000) == Decimal("250000.00")
        assert coerce_amount("254712345678") == Decimal("254712345678.00")
        assert coerce_amount(10 ** 12) == Decimal("1000000000000.00")
        assert coerce_amount("10.50") is None
        assert coerce_amount("1.005") is None
        assert coerce_amount("1e30") is None
        assert coerce_amount(10 ** 400) is None
        # NaN / sNaN / Infinity in every supported input encoding.
        for bad in ("NaN", "sNaN", "Infinity", "-Infinity", "nan",
                    float("nan"), float("inf"), float("-inf"),
                    Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity"),
                    Decimal("-Infinity")):
            assert coerce_amount(bad) is None, bad
        # The hostile ambient context is still the active one (localcontext
        # restored cleanly) and nothing leaked a decimal exception.
        assert decimal.getcontext().prec == 1
        assert decimal.getcontext().Emax == 2


# ---------------------------------------------------------------------------
# 6. OAuth TimeoutError marker + tolerant list-element filtering
# ---------------------------------------------------------------------------


def test_oauth_body_read_timeout_marked_not_dispatched():
    class SlowResponse(FakeResponse):
        def iter_content(self, chunk_size):
            time.sleep(0.05)
            yield self.content

    session = ScriptedSession(lambda: SlowResponse(text=OAUTH_OK), lambda: None)
    tm = TokenManager(session, "https://sandbox.safaricom.co.ke",
                      "k", "s", now=lambda: T0, timeout=0.01)
    with pytest.raises(TimeoutError) as excinfo:
        tm.get_token()
    assert _not_dispatched(excinfo.value) is True


def _result_with(fragment):
    return (b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"d",'
            b'"OriginatorConversationID":"o","ConversationID":"c",'
            b'"TransactionID":"t",' + fragment + b'}}')


def test_result_list_non_dict_elements_are_tolerantly_filtered():
    """Valid LIST elements that are not objects are skipped (pinned
    behavior, matching CallbackMetadata.Item list filtering); the top-level
    section shape itself must still be a list/object."""
    raw = _result_with(
        b'"ResultParameters":{"ResultParameter":[42,true,"x",null,'
        b'{"Key":"TransactionAmount","Value":100},["nested"],'
        b'{"Key":"TransactionReceipt","Value":"R1"}]}'
        b',"ReferenceData":{"ReferenceItem":[7,false,"y",null,'
        b'{"Key":"QueueTimeoutURL","Value":"https://x"},'
        b'["nested"]]}')
    res = AsyncResult.from_json(raw)
    assert res.parameters() == {"TransactionAmount": 100,
                                "TransactionReceipt": "R1"}
    assert [r.key for r in res.reference_items()] == ["QueueTimeoutURL"]
    assert res.amount() == Decimal("100.00")


def test_callback_list_non_dict_elements_are_tolerantly_filtered():
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
           b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok",'
           b'"CallbackMetadata":{"Item":[null,true,5,"x",["n"],'
           b'{"Name":"Amount","Value":100}]}}}}')
    res = StkCallbackResult.from_json(raw)
    assert list(res.metadata()) == ["Amount"]
    assert res.amount() == Decimal("100.00")
