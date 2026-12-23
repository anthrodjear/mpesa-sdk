"""Phase 5.2 -- PII hygiene on every Python text surface.

MSISDNs and receipts are caller data. A safe renderer must stay safe even
when a hostile value is placed in a field it normally shows (whitelists are
a first line of defence, not the last), and a gateway that echoes a payer's
number inside ``errorMessage`` must not turn that echo into SDK error text.

Every check asserts the ABSENCE of the concrete hostile tokens: regex-only
assertions ("looks masked") can pass while the value is still present.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa._redaction import PII_FIELDS, safe_repr, scrub_text
from mpesa.callbacks import MetadataItem, StkCallbackResult
from mpesa.config import Config
from mpesa.enums import CommandID, ResponseType, TransactionType
from mpesa.exceptions import MpesaError
from mpesa.requests_async import (
    AccountBalanceRequest,
    B2BRequest,
    B2CPayoutRequest,
    ReversalRequest,
    TaxRemittanceRequest,
    TransactionStatusRequest,
)
from mpesa.requests_sync import (
    C2BRegisterRequest,
    C2BSimulateRequest,
    STKPushRequest,
)
from mpesa.responses import OAuthToken, STKPushResponse
from mpesa.results import AsyncResult, Parameter, ReferenceItem

ROOT = Path(__file__).resolve().parents[1]
MSISDN = "254712345678"
RECEIPT = "NLJ7RT61SV"
CB = "https://example.com/cb"


def assert_no_pii(text: object) -> None:
    """The hostile tokens must be gone from ANY documented safe form."""
    rendered = str(text)
    assert MSISDN not in rendered, rendered
    assert RECEIPT not in rendered, rendered
    assert "2547" + "12345678" not in rendered, rendered


# ---------------------------------------------------------------------------
# Shared scrub helper
# ---------------------------------------------------------------------------

def test_scrub_text_masks_both_patterns_and_is_idempotent():
    dirty = f"payer={MSISDN} receipt={RECEIPT} ref=Order999 short=174379"
    once = scrub_text(dirty)
    assert_no_pii(once)
    assert scrub_text(once) == once
    # Safe diagnostics survive unchanged.
    assert "Order999" in once
    assert "174379" in once


def test_safe_repr_keeps_quoting_but_masks_pii():
    assert safe_repr("ref") == "'ref'"
    assert safe_repr(MSISDN) == "'[REDACTED]'"
    assert_no_pii(safe_repr(f"payer {MSISDN} {RECEIPT}"))


def test_pii_field_set_covers_every_documented_alias():
    assert {"PartyA", "party_a", "PartyB", "party_b", "PhoneNumber",
            "phone_number", "Msisdn", "msisdn"} <= PII_FIELDS


@pytest.mark.parametrize("text", [
    "ws_CO_NLJ7RT61SV",       # receipt after an underscore-separated prefix
    "NLJ7RT61SV_1",           # receipt before an underscore-separated suffix
    "AG_20191219_NLJ7RT61SV", # receipt after a digit-only segment
])
def test_receipt_shape_is_masked_inside_longer_identifiers(text):
    """An underscore is a separator, never a token boundary for scrubbing."""
    rendered = scrub_text(text)
    assert RECEIPT not in rendered, (text, rendered)
    assert "[REDACTED]" in rendered, (text, rendered)
    assert_no_pii(rendered)


@pytest.mark.parametrize("text", [
    "AG_20191219_000043fdf61864fe9ff5",  # digit-only / lower-case segments
    "2024Q3",                            # one letter: quarter, not a receipt
    "174379",                            # digits only: shortcode
    "Order999",                          # mixed case: not receipt-shaped
])
def test_receipt_shape_does_not_over_mask_safe_values(text):
    assert scrub_text(text) == text


# ---------------------------------------------------------------------------
# Requests: every text form, including whitelisted fields carrying PII
# ---------------------------------------------------------------------------

def _requests_with_hostile_pii():
    return [
        STKPushRequest(
            business_short_code="174379",
            transaction_type=TransactionType.CUSTOMER_PAY_BILL_ONLINE,
            amount=1, party_a=MSISDN, phone_number=MSISDN,
            call_back_url=CB, account_reference=RECEIPT,
            transaction_desc=f"payer {MSISDN}"),
        C2BSimulateRequest(
            short_code="174379", command_id=TransactionType.CUSTOMER_PAY_BILL_ONLINE,
            amount=5, msisdn=MSISDN, bill_ref_number=RECEIPT),
        C2BRegisterRequest(
            short_code="600992", response_type=ResponseType.COMPLETED,
            confirmation_url=CB, validation_url=CB),
        B2CPayoutRequest(
            initiator_name="init", security_credential="cred",
            command_id=CommandID.BUSINESS_PAYMENT, amount=10,
            originator_conversation_id="oc-1", party_a="600992",
            party_b=MSISDN, remarks=f"to {MSISDN}",
            queue_time_out_url=CB, result_url=CB),
        TransactionStatusRequest(
            initiator="init", security_credential="cred",
            command_id=CommandID.TX_STATUS_QUERY, transaction_id=RECEIPT,
            party_a="600992", remarks=f"payer {MSISDN}",
            result_url=CB, queue_time_out_url=CB),
        ReversalRequest(
            initiator="init", security_credential="cred",
            command_id=CommandID.REVERSAL, transaction_id=RECEIPT, amount=10,
            receiver_party="600992", remarks=f"payer {MSISDN}",
            result_url=CB, queue_time_out_url=CB),
        AccountBalanceRequest(
            initiator="init", security_credential="cred",
            command_id=CommandID.ACCOUNT_BALANCE, party_a="600992",
            remarks=f"payer {MSISDN}", queue_time_out_url=CB, result_url=CB),
        B2BRequest(
            originator_conversation_id="oc-1", initiator="init",
            security_credential="cred", command_id=CommandID.BUSINESS_PAY_BILL,
            amount=1000, sender_identifier_type="4",
            receiver_identifier_type="4", party_a="600000", party_b=MSISDN,
            account_reference=RECEIPT, remarks=f"payer {MSISDN}",
            queue_time_out_url=CB, result_url=CB),
        TaxRemittanceRequest(
            originator_conversation_id="oc-2", initiator="init",
            security_credential="cred", command_id=CommandID.TAX_REMITTANCE,
            amount=5000, sender_identifier_type="4",
            receiver_identifier_type="4", party_a="600000", party_b="572700",
            account_reference=RECEIPT, remarks=f"payer {MSISDN}",
            tax_period="2024Q3", tax_obligation="VAT",
            tax_payer_pin="A001234567X", queue_time_out_url=CB, result_url=CB),
    ]


@pytest.mark.parametrize("model", _requests_with_hostile_pii(),
                         ids=lambda m: type(m).__name__)
def test_request_text_forms_never_render_pii(model):
    for rendered in (repr(model), str(model), f"{model}"):
        assert_no_pii(rendered)
        assert "credentials=REDACTED" in rendered


@pytest.mark.parametrize("model", _requests_with_hostile_pii(),
                         ids=lambda m: type(m).__name__)
def test_request_repr_does_not_expose_pii_field_names(model):
    rendered = repr(model)
    # party_a/party_b are visible on some models where they carry a
    # SHORTCODE (B2B/Tax/B2C); those pins live in the existing repr tests.
    for name in ("phone_number", "msisdn", "payer_number", "payer_name",
                 "call_back_url", "result_url", "queue_time_out_url"):
        assert name not in rendered, (name, rendered)


def test_config_safe_forms_never_render_pii():
    cfg = Config(consumer_key="ABCD234567EFGH", consumer_secret="s3cr3t",
                 shortcode="174379", passkey="pk")
    for rendered in (repr(cfg), str(cfg), f"{cfg}",
                     json.dumps(cfg.log_safe())):
        assert_no_pii(rendered)
    assert "s3cr3t" not in repr(cfg)
    assert "pk" not in json.dumps(cfg.log_safe())


def test_config_repr_scrubs_a_hostile_mask_fragment():
    # The masked key keeps first-4/last-4 anchors; a hostile value whose
    # anchors are PII-shaped must still be scrubbed at the last boundary.
    cfg = Config(consumer_key="NLJ7RT61SV-key", consumer_secret="s",
                 shortcode="174379")
    assert_no_pii(repr(cfg))
    assert_no_pii(json.dumps(cfg.log_safe()))


# ---------------------------------------------------------------------------
# Parsed callbacks, results and responses
# ---------------------------------------------------------------------------

def test_stk_callback_safe_forms_never_render_pii():
    result = StkCallbackResult.from_json({
        "Body": {"stkCallback": {
            "MerchantRequestID": "m-1", "CheckoutRequestID": "c-1",
            "ResultCode": 0, "ResultDesc": f"paid by {MSISDN}",
            "CallbackMetadata": {"Item": [
                {"Name": "Amount", "Value": 100},
                {"Name": "PhoneNumber", "Value": int(MSISDN)},
                {"Name": "MpesaReceiptNumber", "Value": RECEIPT},
            ]},
        }},
    })
    for rendered in (repr(result), str(result), f"{result}",
                     json.dumps(result.log_safe()),
                     repr(result.items()),
                     *(repr(item) for item in result.items()),
                     *(json.dumps(item.log_safe()) for item in result.items())):
        assert_no_pii(rendered)
    # Accessors are UNCHANGED: scrubbing is a rendering boundary only.
    assert result.mpesa_receipt() == RECEIPT
    assert result.phone_number() == MSISDN


def test_async_result_safe_forms_never_render_pii():
    result = AsyncResult.from_json({
        "Result": {
            "ResultType": 0, "ResultCode": 0,
            "ResultDesc": f"paid by {MSISDN}",
            "OriginatorConversationID": "oc-1", "ConversationID": "c-1",
            "TransactionID": RECEIPT,
            "ResultParameters": {"ResultParameter": [
                {"Key": "TransactionReceipt", "Value": RECEIPT},
                {"Key": "ReceiverPartyPublicName", "Value": MSISDN},
            ]},
            "ReferenceData": {"ReferenceItem": {
                "Key": "Payer", "Value": MSISDN}},
        },
    })
    for rendered in (repr(result), str(result), f"{result}",
                     json.dumps(result.log_safe()),
                     # parameters() is a RAW accessor by contract, not a
                     # renderer; the rendered forms are the item reprs.
                     *(repr(item) for item in result._parameters),
                     *(repr(item) for item in result.reference_items()),
                     *(json.dumps(item.log_safe())
                       for item in result.reference_items())):
        assert_no_pii(rendered)
    assert result.transaction_receipt() == RECEIPT


def test_response_safe_forms_never_render_pii():
    resp = STKPushResponse.from_json({
        "MerchantRequestID": "m-1", "CheckoutRequestID": "c-1",
        "ResponseCode": "0",
        "ResponseDescription": f"payer {MSISDN}",
        "CustomerMessage": f"receipt {RECEIPT}",
    })
    for rendered in (repr(resp), str(resp), f"{resp}",
                     json.dumps(resp.log_safe())):
        assert_no_pii(rendered)
    assert resp.customer_message == f"receipt {RECEIPT}"  # raw accessor intact


def test_oauth_token_renderers_never_leak_the_credential():
    token = OAuthToken.from_json({"access_token": RECEIPT, "expires_in": "3599"})
    for rendered in (repr(token), str(token), json.dumps(token.log_safe())):
        assert RECEIPT not in rendered
        assert "<redacted 10ch>" in rendered
    assert token.access_token == RECEIPT  # raw accessor intact


def test_metadata_item_and_parameter_types_render_safely():
    assert_no_pii(repr(MetadataItem("PhoneNumber", MSISDN)))
    assert_no_pii(repr(Parameter("TransactionReceipt", RECEIPT)))
    assert_no_pii(repr(ReferenceItem("Payer", MSISDN)))
    assert_no_pii(json.dumps(MetadataItem("PhoneNumber", MSISDN).log_safe()))


# ---------------------------------------------------------------------------
# Error envelopes: PII is scrubbed BEFORE interpolation; codes/status stay
# ---------------------------------------------------------------------------

def test_error_message_is_scrubbed_before_interpolation():
    body = json.dumps({
        "requestId": "43169-3253970-1",
        "errorCode": "500.001.1001",
        "errorMessage": f"payer {MSISDN} receipt {RECEIPT} rejected",
    }).encode("utf-8")
    err = MpesaError.from_response(500, body, "application/json")
    assert err.status_code == 500
    assert err.error_code == "500.001.1001"          # unchanged
    assert err.request_id == "43169-3253970-1"        # unchanged
    assert_no_pii(err.error_message)
    assert_no_pii(str(err))
    assert_no_pii(str(err.args))


def test_hand_raised_error_and_late_mutation_are_scrubbed():
    err = MpesaError(400, "r-1", "400.001", f"payer {MSISDN}")
    assert_no_pii(err.error_message)
    assert_no_pii(str(err))
    err.error_message = f"receipt {RECEIPT}"          # public attribute
    assert_no_pii(str(err))


def test_error_code_and_request_id_are_scrubbed_on_the_attributes_too():
    """Public attributes are scrubbed AT CONSTRUCTION, not only in renders.

    SECURITY JUSTIFICATION (changed from "scrubbed only in rendered
    copies"): callers and structured loggers read ``exc.request_id`` and
    ``exc.error_code`` directly into APM spans and log records, so leaving
    the attributes raw leaked PII that ``str(exc)`` masked. Scrubbing
    before storage closes that path; dotted gateway codes like
    ``401.003.01`` are not PII-shaped and stay intact for the retry probe.
    """
    err = MpesaError(
        401, request_id=f"trace-{MSISDN}", error_code=f"401.{RECEIPT}",
        error_message="token rejected",
    )
    assert_no_pii(str(err))
    assert_no_pii(str(err.args))
    assert_no_pii(repr(err.args))
    for arg in err.args:
        assert_no_pii(arg)
    # ...and the public attributes are scrubbed too.
    assert err.status_code == 401
    assert_no_pii(err.request_id)
    assert_no_pii(err.error_code)
    assert err.error_message == "token rejected"
    assert err.error_code is not None and err.error_code.startswith("401.")
    assert "[REDACTED]" in err.request_id
    # The real retry probe code passes through untouched.
    probe = MpesaError(401, request_id="r-1", error_code="401.003.01")
    assert probe.error_code == "401.003.01"
    assert probe.request_id == "r-1"


def test_from_response_scrubs_pii_in_code_and_request_id():
    body = json.dumps({
        "requestId": MSISDN,
        "errorCode": RECEIPT,
        "errorMessage": "rejected",
    }).encode("utf-8")
    err = MpesaError.from_response(500, body, "application/json")
    assert_no_pii(str(err))
    assert_no_pii(str(err.args))
    # SECURITY JUSTIFICATION (updated): attributes are now scrubbed at
    # construction, so PII-shaped requestId/errorCode are masked there too.
    assert_no_pii(err.request_id)
    assert_no_pii(err.error_code)
    assert err.request_id == "[REDACTED]"
    assert err.error_code == "[REDACTED]"
    assert err.status_code == 500


def test_non_envelope_generic_message_is_unchanged():
    err = MpesaError.from_response(502, b"<html>WAF</html>")
    assert err.error_message == "unexpected error response from gateway"
    assert err.status_code == 502
    assert err.error_code is None


# ---------------------------------------------------------------------------
# Scalar caps (4096 where applicable) and example hygiene
# ---------------------------------------------------------------------------

def test_callback_scalar_values_are_capped_at_4096():
    huge = "A" * 5000
    result = StkCallbackResult.from_json({
        "Body": {"stkCallback": {
            "MerchantRequestID": "m", "CheckoutRequestID": "c",
            "ResultCode": 0, "ResultDesc": "ok",
            "CallbackMetadata": {"Item": [
                {"Name": "MpesaReceiptNumber", "Value": huge}]},
        }},
    })
    assert len(result.items()[0].value_raw) == 4096


def test_async_scalar_values_are_capped_at_4096():
    huge = "B" * 5000
    result = AsyncResult.from_json({
        "Result": {
            "ResultType": 0, "ResultCode": 0, "ResultDesc": "ok",
            "OriginatorConversationID": "o", "ConversationID": "c",
            "TransactionID": "t",
            "ResultParameters": {"ResultParameter": [
                {"Key": "TransactionReceipt", "Value": huge}]},
        },
    })
    assert len(result.parameters()["TransactionReceipt"]) == 4096


def test_error_envelope_keeps_its_own_512_char_cap():
    body = json.dumps({"errorMessage": "x" * 5000}).encode()
    assert len(MpesaError.from_response(400, body).error_message or "") == 512


def test_examples_contain_no_real_looking_pii():
    """Examples are copy-paste material: no hardcoded MSISDNs/receipts."""
    import re

    pattern = re.compile(r"2547\d{8}|NLJ7RT61SV")
    for path in sorted((ROOT / "examples").glob("*.py")):
        assert not pattern.search(path.read_text(encoding="utf-8")), path.name
