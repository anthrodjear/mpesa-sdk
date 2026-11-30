"""Tests for mpesa.callbacks -- mirrors go/callbacks_test.go."""

import sys
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa.callbacks import StkCallbackResult
from mpesa.classification import ResultClass
from mpesa.results import AsyncResult

SUCCESS_RAW = b"""{
    "Body": {"stkCallback": {
        "MerchantRequestID": "29115-34620561-1",
        "CheckoutRequestID": "ws_CO_191220191020363925",
        "ResultCode": 0,
        "ResultDesc": "The service request is processed successfully.",
        "CallbackMetadata": {"Item": [
            {"Name": "Amount", "Value": 1.0},
            {"Name": "MpesaReceiptNumber", "Value": "NLJ7RT61SV"},
            {"Name": "TransactionDate", "Value": 20191219102115},
            {"Name": "PhoneNumber", "Value": 254708374149}
        ]}
    }}}"""


def test_success_callback_full_metadata():
    res = StkCallbackResult.from_json(SUCCESS_RAW)
    assert res.merchant_request_id == "29115-34620561-1"
    assert res.checkout_request_id == "ws_CO_191220191020363925"
    assert res.result_code == "0"
    assert res.classify() is ResultClass.SUCCESS
    assert res.amount() == 1.0
    # Money is a 2dp Decimal, never a binary float: Decimal preserves the
    # exact canonical 100.00 form, which is handed straight to
    # settle(order, amount=...).
    assert isinstance(res.amount(), Decimal)
    assert str(res.amount()) == "1.00"
    assert res.mpesa_receipt() == "NLJ7RT61SV"
    # Integral magnitudes preserved exactly -- never float-corrupted.
    assert res.transaction_date() == 20191219102115
    phone = res.phone_number()
    assert phone == "254708374149" and phone.isascii()


def test_failure_callback_absent_metadata_tolerated():
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"x",'
           b'"CheckoutRequestID":"ws_CO_1","ResultCode":1037,'
           b'"ResultDesc":"DS timeout"}}}')
    res = StkCallbackResult.from_json(raw)
    assert res.metadata() == {}
    assert res.amount() is None
    assert res.mpesa_receipt() is None
    assert res.transaction_date() is None
    assert res.phone_number() is None
    assert res.classify() is ResultClass.INDETERMINATE


def test_duplicate_metadata_first_wins_and_counted():
    raw = (b'{"Body":{"stkCallback":{"CheckoutRequestID":"ws_CO_1",'
           b'"ResultCode":"0","MerchantRequestID":"m","ResultDesc":"ok",'
           b'"CallbackMetadata":{"Item":['
           b'{"Name":"MpesaReceiptNumber","Value":"AAA111"},'
           b'{"Name":"Amount","Value":10},'
           b'{"Name":"MpesaReceiptNumber","Value":"BBB222"}]}}}}')
    res = StkCallbackResult.from_json(raw)
    assert res.mpesa_receipt() == "AAA111"
    assert res.metadata()["Amount"] == 10
    assert res.duplicate_keys() == 1


def test_absent_or_null_values_surface_as_none():
    raw = (b'{"Body":{"stkCallback":{"CheckoutRequestID":"ws_CO_1",'
           b'"ResultCode":1,"MerchantRequestID":"m","ResultDesc":"fail",'
           b'"CallbackMetadata":{"Item":['
           b'{"Name":"Ghost"},'
           b'{"Name":"Nothing","Value":null}]}}}}')
    md = StkCallbackResult.from_json(raw).metadata()
    assert "Ghost" in md and md["Ghost"] is None
    assert md["Nothing"] is None


@pytest.mark.parametrize(
    "raw",
    [
        b"{}",
        b'{"Body":{}}',
        b'{"Body":[]}',
        b'{"Body":{"nope":1}}',
        b"{oops",
    ],
)
def test_hostile_shapes_raise_value_error_naming_path(raw):
    with pytest.raises(ValueError):
        StkCallbackResult.from_json(raw)


def test_missing_inner_scalar_names_key():
    raw = b'{"Body":{"stkCallback":{"MerchantRequestID":"x"}}}'
    with pytest.raises(ValueError, match="CheckoutRequestID"):
        StkCallbackResult.from_json(raw)


def test_missing_result_desc_is_rejected():
    """Python REQUIRES all four wire scalars, so a callback without
    ResultDesc raises -- while Go TOLERATES the very same body (its
    ResultDesc is a plain string field with no presence check) and
    TypeScript rejects it as well.

    A shared fixture cannot express "these engines legitimately differ" --
    one body, three outcomes -- so the divergence is pinned here, engine by
    engine, and tracked in contract/known-divergences.md.
    """
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
           b'"CheckoutRequestID":"ws_CO_1","ResultCode":"0"}}}')
    with pytest.raises(ValueError, match="ResultDesc"):
        StkCallbackResult.from_json(raw)


def test_classify_wiring_across_encodings():
    for code, want in (("0", ResultClass.SUCCESS), ("1032", ResultClass.FAILURE),
                       ("1037", ResultClass.INDETERMINATE)):
        res = StkCallbackResult.from_json(
            '{"Body":{"stkCallback":{"MerchantRequestID":"m",'
            '"CheckoutRequestID":"c","ResultCode":%s,"ResultDesc":"d"}}}' % code)
        assert res.classify() is want


def test_frozen_immutability_pin():
    res = StkCallbackResult.from_json(SUCCESS_RAW)
    with pytest.raises(AttributeError):
        res.result_desc = "mutate"  # type: ignore[misc]


def test_oversize_body_rejected():
    with pytest.raises(ValueError, match="exceeds 1048576"):
        StkCallbackResult.from_json('{"Body":"' + "A" * 1_048_577 + '"}')


# ---- hardening round ---------------------------------------------------------

def _meta_result(items_json):
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
           b'"CheckoutRequestID":"ws_CO_1","ResultCode":0,"ResultDesc":"ok",'
           b'"CallbackMetadata":{"Item":[' + items_json + b']}}}}')
    return StkCallbackResult.from_json(raw)


def test_amount_huge_int_returns_none_not_crash():
    res = _meta_result(b'{"Name":"Amount","Value":' + b"9" * 400 + b"}")
    assert res.amount() is None


def test_amount_accepts_string_encoded():
    # "1.0" -> Decimal("1.00"): the 2dp canonical wire form, value unchanged.
    assert _meta_result(b'{"Name":"Amount","Value":"1.0"}').amount() == Decimal("1.00")
    assert _meta_result(b'{"Name":"Amount","Value":true}').amount() is None


def test_phone_huge_int_and_non_digit_strings_rejected():
    res = _meta_result(b'{"Name":"PhoneNumber","Value":' + b"7" * 4301 + b"}")
    assert res.phone_number() is None
    res = _meta_result(b'{"Name":"PhoneNumber","Value":"not-a-phone"}')
    assert res.phone_number() is None
    res = _meta_result(b'{"Name":"PhoneNumber","Value":"254708374149"}')
    assert res.phone_number() == "254708374149"
    res = _meta_result(b'{"Name":"PhoneNumber","Value":true}')
    assert res.phone_number() is None


def test_item_name_hostile_int_never_raises():
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
           b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok",'
           b'"CallbackMetadata":{"Item":[{"Name":' + b"3" * 4301 +
           b',"Value":1}]}}}}')
    res = StkCallbackResult.from_json(raw)
    assert res.metadata().get("") == 1  # unnameable item kept under "" key


def test_transaction_date_string_encoded_accepted_bool_rejected():
    assert _meta_result(
        b'{"Name":"TransactionDate","Value":"20191219102115"}'
    ).transaction_date() == 20191219102115
    assert _meta_result(
        b'{"Name":"TransactionDate","Value":true}').transaction_date() is None


def test_deep_nesting_uniform_unparseable_message():
    blob = "[" * 2000
    with pytest.raises(ValueError, match="unparseable callback body"):
        StkCallbackResult.from_json(blob)


def test_invalid_utf8_bytes_value_error():
    with pytest.raises(ValueError):
        StkCallbackResult.from_json(b'{"Body":"\xff\xfe"}')


def test_oversize_bytes_body_rejected():
    with pytest.raises(ValueError, match="exceeds"):
        StkCallbackResult.from_json(b'{"x":"' + b"A" * 1_048_577 + b'"}')


def test_public_items_tuple_and_duplicate_amount_first_wins():
    res = _meta_result(
        b'{"Name":"Amount","Value":5},{"Name":"Amount","Value":9}')
    assert isinstance(res.items(), tuple) and len(res.items()) == 2
    assert res.amount() == 5.0
    assert res.duplicate_keys() == 1


def test_duplicate_keys_zero_baseline():
    assert _meta_result(b'{"Name":"Amount","Value":5}').duplicate_keys() == 0


def test_duplicate_keys_counts_every_shadowed_item():
    """The COUNT is "shadowed items", not "is there a collision".

    ``duplicate_keys`` used to accumulate a ``seen`` set inside the
    comprehension that filtered it (``item.name in seen or
    seen.add(item.name)``); the behaviour-neutral rewrite is
    ``len(names) - len(set(names))``. That arithmetic only stays correct
    if EVERY shadowed occurrence is counted, so three same-named items
    must report 2 -- matching Go's ``DuplicateKeys``, which counts
    shadowed entries rather than colliding names (go/callbacks.go).
    """
    res = _meta_result(b'{"Name":"Amount","Value":1},'
                       b'{"Name":"Amount","Value":2},'
                       b'{"Name":"Amount","Value":3}')
    assert res.duplicate_keys() == 2
    # The first-wins map is ambiguous, so the settlement gate still fails.
    assert res.amount() == 1.0
    assert res.verify_amount(1) is False


def test_duplicate_keys_mixed_repeats_and_absent_metadata():
    """5 items over 2 distinct names shadow 3; no metadata shadows none."""
    res = _meta_result(b'{"Name":"Amount","Value":1},'
                       b'{"Name":"Receipt","Value":"r"},'
                       b'{"Name":"Amount","Value":2},'
                       b'{"Name":"Receipt","Value":"r2"},'
                       b'{"Name":"Amount","Value":3}')
    assert len(res.items()) == 5
    assert res.duplicate_keys() == 3
    # Absent CallbackMetadata: an empty tuple, so the count is still an int.
    bare = StkCallbackResult.from_json(
        b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
        b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok"}}}')
    assert bare.items() == () and bare.duplicate_keys() == 0


def test_absent_result_code_error_names_key():
    with pytest.raises(ValueError, match="ResultCode"):
        StkCallbackResult.from_json(b'{"Body":{"stkCallback":{}}}')


def test_null_result_code_indeterminate():
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
           b'"CheckoutRequestID":"c","ResultCode":null,"ResultDesc":"?"}}}')
    assert StkCallbackResult.from_json(raw).classify() is ResultClass.INDETERMINATE


def test_non_object_body_malformed_phrasing():
    with pytest.raises(ValueError, match="missing or malformed Body"):
        StkCallbackResult.from_json(b'{"Body":[]}')


def test_scalar_and_nondict_items_dropped():
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
           b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok",'
           b'"CallbackMetadata":{"Item":["scalar",42,{"Name":"A","Value":1}]}}}}')
    res = StkCallbackResult.from_json(raw)
    assert list(res.metadata()) == ["A"]


# ---- verified settlement gate (M2/M6) ---------------------------------------

def _amount_callback(amount_json):
    return _meta_result(b'{"Name":"Amount","Value":' + amount_json + b'}')


def _amount_async_result(amount_json):
    raw = (b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok",'
           b'"OriginatorConversationID":"o","ConversationID":"c",'
           b'"TransactionID":"t","ResultParameters":{"ResultParameter":['
           b'{"Key":"TransactionAmount","Value":' + amount_json + b'}]}}}')
    return AsyncResult.from_json(raw)


def test_verify_amount_true_for_matching_stored_amount():
    res = _amount_callback(b"100")
    assert res.amount() == Decimal("100.00")
    assert res.verify_amount(100) is True
    assert res.verify_amount(Decimal("100.00")) is True


def test_verify_amount_false_for_mismatch():
    assert _amount_callback(b"100").verify_amount(101) is False


@pytest.mark.parametrize("amount_json", [
    b"null", b"true", b'"1.005"', b"0", b"-5", b'"-500000"',
    b'"1e30"', b'"1_000"', b"1e300",
])
def test_verify_amount_false_for_absent_hostile_or_non_positive(amount_json):
    assert _amount_callback(amount_json).verify_amount(100) is False


def test_verify_amount_false_when_metadata_keys_duplicated():
    res = _meta_result(
        b'{"Name":"Amount","Value":100},{"Name":"Amount","Value":100}')
    assert res.duplicate_keys() == 1
    assert res.amount() == Decimal("100.00")  # amount() deliberately unchanged
    assert res.verify_amount(100) is False


def test_verify_amount_false_when_any_metadata_key_duplicated():
    res = _meta_result(
        b'{"Name":"Amount","Value":100},'
        b'{"Name":"MpesaReceiptNumber","Value":"R1"},'
        b'{"Name":"MpesaReceiptNumber","Value":"R2"}')
    assert res.duplicate_keys() == 1
    assert res.verify_amount(100) is False


@pytest.mark.parametrize("expected", [
    0, -100, Decimal("1.005"), Decimal("10.50"), None, True, "abc",
    pytest.param(10 ** 5000, id="huge-int"),  # id avoids CPython's 4300-digit guard
])
def test_verify_amount_false_for_unusable_expected_value(expected):
    assert _amount_callback(b"100").verify_amount(expected) is False


def test_async_verify_amount_true_for_matching_stored_amount():
    assert _amount_async_result(b"100").verify_amount(100) is True
    assert _amount_async_result(b'"100.00"').verify_amount(
        Decimal("100.00")) is True


def test_async_verify_amount_false_for_mismatch_absent_non_positive():
    assert _amount_async_result(b"100").verify_amount(101) is False
    assert _amount_async_result(b"null").verify_amount(100) is False
    assert _amount_async_result(b"-5").verify_amount(100) is False
    assert _amount_async_result(b'"1.005"').verify_amount(100) is False


def test_async_verify_amount_false_when_parameter_keys_duplicated():
    raw = (b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok",'
           b'"OriginatorConversationID":"o","ConversationID":"c",'
           b'"TransactionID":"t","ResultParameters":{"ResultParameter":['
           b'{"Key":"TransactionAmount","Value":100},'
           b'{"Key":"TransactionAmount","Value":100}]}}}')
    res = AsyncResult.from_json(raw)
    assert res.amount() == Decimal("100.00")  # amount() deliberately unchanged
    assert res.verify_amount(100) is False
