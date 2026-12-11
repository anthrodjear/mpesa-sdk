"""Idempotency-key regression tests for the async ACK.

A gateway that accepts a request but omits ``OriginatorConversationID`` from
its instant ACK used to leave the caller with no key to persist: the key was
generated on the client's value copy and discarded. These tests pin that the
EFFECTIVE key (SDK-minted or caller-supplied) now comes back on the ACK for
every endpoint that actually carries one, and that C2B (which carries none)
never invents one.
"""

import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa.client import MpesaClient
from mpesa.config import Config
from mpesa.enums import CommandID, ResponseType
from mpesa.requests_async import B2BRequest, B2CPayoutRequest, TaxRemittanceRequest
from mpesa.requests_sync import C2BRegisterRequest, C2BSimulateRequest
from mpesa.responses import B2CResponse

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919"
OAUTH_OK = '{"access_token":"tok-1","expires_in":"3599"}'
# The gateway accepted the request but omitted the idempotency key entirely.
CONV_OK_NO_OCID = ('{"ConversationID":"AG_1","ResponseCode":"0",'
                   '"ResponseDescription":"Accept"}')
CONV_OK_GATEWAY_OCID = ('{"OriginatorConversationID":"gateway-echo",'
                        '"ConversationID":"AG_1","ResponseCode":"0",'
                        '"ResponseDescription":"Accept"}')
C2B_OK_NO_OCID = ('{"OriginatorCoversationID":"","ResponseCode":"0",'
                  '"ResponseDescription":"Accept"}')


class FakeResponse:
    def __init__(self, text):
        self.status_code = 200
        self.content = text.encode()
        self.headers = {"content-type": "application/json"}
        self.closed_calls = 0

    def iter_content(self, chunk_size):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]

    def close(self):
        self.closed_calls += 1


class FakeSession:
    def __init__(self, replies):
        self.headers = {}
        self.adapters = {}
        self.verify = False
        self.calls = []
        self.replies = list(replies)

    def request(self, method, url, json=None, params=None, timeout=None,
                allow_redirects=True, headers=None, stream=False):
        self.calls.append({"kind": method, "url": url, "json": json})
        return self.replies.pop(0)

    def get(self, url, **kwargs):
        self.calls.append({"kind": "GET", "url": url})
        return self.replies.pop(0)


def make(replies):
    session = FakeSession([FakeResponse(OAUTH_OK)] + list(replies))
    cfg = Config(consumer_key="key", consumer_secret="secret",
                 shortcode="174379", passkey=PASSKEY,
                 now=lambda: T0, http_client=session)
    return MpesaClient(cfg), session


def posts(session):
    return [c for c in session.calls if c["kind"] == "POST"]


def b2c(ocid=""):
    return B2CPayoutRequest(
        originator_conversation_id=ocid, initiator_name="testapi",
        security_credential="cred", command_id=CommandID.BUSINESS_PAYMENT,
        amount=100, party_a="600992", party_b="254705912645",
        remarks="refund order 42", queue_time_out_url="https://x.com/t",
        result_url="https://x.com/r")


def b2b(ocid=""):
    return B2BRequest(
        originator_conversation_id=ocid, initiator="testapi",
        security_credential="cred", command_id=CommandID.BUSINESS_PAY_BILL,
        amount=1000, party_a="600000", party_b="600123",
        account_reference="INV-001", remarks="Payment for services",
        queue_time_out_url="https://x.com/t", result_url="https://x.com/r")


def tax(ocid=""):
    return TaxRemittanceRequest(
        originator_conversation_id=ocid, initiator="testapi",
        security_credential="cred", command_id=CommandID.TAX_REMITTANCE,
        amount=5000, party_a="600000", party_b="572700",
        account_reference="TAX-2024-Q3", remarks="VAT Q3 2024",
        tax_period="2024Q3", tax_obligation="VAT", tax_payer_pin="A001234567X",
        queue_time_out_url="https://x.com/t", result_url="https://x.com/r")


ENDPOINTS = [
    ("b2c_payout", b2c),
    ("b2b_payment", b2b),
    ("tax_remittance", tax),
]


@pytest.mark.parametrize("name,build", ENDPOINTS)
def test_ack_restores_generated_originator_id(name, build):
    client, session = make([FakeResponse(CONV_OK_NO_OCID)])
    ack = getattr(client, name)(build())
    assert ack.originator_conversation_id
    wire = posts(session)[0]["json"]["OriginatorConversationID"]
    assert wire == ack.originator_conversation_id
    assert len(wire) == 16                      # SDK-minted lowercase hex


@pytest.mark.parametrize("name,build", ENDPOINTS)
def test_ack_echoes_caller_key_and_retry_reuses_it(name, build):
    key = "my-own-idempotency"                  # 18 chars, within <20
    client, session = make([FakeResponse(CONV_OK_NO_OCID),
                            FakeResponse(CONV_OK_NO_OCID)])
    for _ in range(2):
        ack = getattr(client, name)(build(key))
        assert ack.originator_conversation_id == key
    sent = [c["json"]["OriginatorConversationID"] for c in posts(session)]
    assert sent == [key, key]                   # no new mint on retry


def test_generated_key_can_be_persisted_and_reused():
    client, session = make([FakeResponse(CONV_OK_NO_OCID),
                            FakeResponse(CONV_OK_NO_OCID)])
    first = client.b2c_payout(b2c())
    persisted = first.originator_conversation_id
    assert persisted
    client.b2c_payout(b2c(persisted))
    sent = [c["json"]["OriginatorConversationID"] for c in posts(session)]
    assert sent == [persisted, persisted]


def test_gateway_echo_is_never_overwritten():
    client, session = make([FakeResponse(CONV_OK_GATEWAY_OCID)])
    ack = client.b2c_payout(b2c())
    assert ack.originator_conversation_id == "gateway-echo"
    assert posts(session)[0]["json"]["OriginatorConversationID"] != "gateway-echo"


def test_c2b_ack_does_not_invent_originator_id():
    client, session = make([FakeResponse(C2B_OK_NO_OCID),
                            FakeResponse(C2B_OK_NO_OCID)])
    reg = client.c2b_register_url(C2BRegisterRequest(
        response_type=ResponseType.COMPLETED,
        validation_url="https://x.com/validate",
        confirmation_url="https://x.com/confirm"))
    assert reg.originator_conversation_id == ""
    sim = client.c2b_simulate(C2BSimulateRequest(
        command_id=CommandID.C2B_PAYBILL_ONLINE, amount=10,
        msisdn="0712345678", bill_ref_number="acct-1"))
    assert sim.originator_conversation_id == ""
    for call in posts(session):
        assert "OriginatorConversationID" not in call["json"]


# The originator-restore probe decodes the same body BEFORE the model does.
# It must use the model's fail-closed hooks, not a plain json.loads: otherwise
# a NaN ACK silently becomes response_code == "nan" and a hostile deep body
# escapes as a raw RecursionError instead of the model's typed ValueError.
CONV_OK_NAN = ('{"ConversationID":"AG_1","ResponseCode":NaN,'
               '"ResponseDescription":"Accept"}')
CONV_TOO_DEEP = "[" * 3000 + "]" * 3000


def test_ack_nan_literal_raises_typed_value_error():
    client, session = make([FakeResponse(CONV_OK_NAN)])
    with pytest.raises(
            ValueError, match="non-standard JSON literal 'NaN' in response"):
        client.b2c_payout(b2c())


def test_ack_deeply_nested_body_raises_typed_value_error_not_recursion():
    # Version split: on <=3.11 the JSON decoder hits RecursionError first
    # (wrapped into the typed ValueError); on 3.12+ the C scanner accepts
    # the nesting and the shape gate raises instead. Either way the caller
    # sees a typed ValueError, never a bare RecursionError/RuntimeError.
    client, session = make([FakeResponse(CONV_TOO_DEEP)])
    with pytest.raises(
            ValueError,
            match="RecursionError|unexpected ConversationResponse response shape"):
        client.b2c_payout(b2c())


# json.loads(bytes) sniffs UTF-16/UTF-32/UTF-8-BOM and accepts bodies the real
# decoder rejects (it always decodes as utf-8). The probe must mirror that
# decode: otherwise a rejected wire body is "rescued" by injecting the
# originator id into a dict that the model would never have been able to read.
def test_utf16_ack_body_is_rejected_like_direct_model_decode():
    raw = CONV_OK_NO_OCID.encode("utf-16")
    with pytest.raises(ValueError) as direct:
        B2CResponse.from_json(raw)
    reply = FakeResponse("")
    reply.content = raw
    client, session = make([reply])
    with pytest.raises(ValueError) as via_client:
        client.b2c_payout(b2c())
    assert str(via_client.value) == str(direct.value)


def test_utf8_bom_ack_body_is_rejected_like_direct_model_decode():
    raw = b"\xef\xbb\xbf" + CONV_OK_NO_OCID.encode("utf-8")
    with pytest.raises(ValueError) as direct:
        B2CResponse.from_json(raw)
    reply = FakeResponse("")
    reply.content = raw
    client, session = make([reply])
    with pytest.raises(ValueError) as via_client:
        client.b2c_payout(b2c())
    assert str(via_client.value) == str(direct.value)
