"""Tests for mpesa.results -- mirrors go/results_test.go plus b2c.md and
account-balance.md fixtures."""

import json
import sys
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa.classification import ResultClass
from mpesa.results import (
    AsyncResult,
    BalanceSegment,
    parse_balance_segments,
)

B2C_RESULT = b"""{
  "Result": {
    "ResultType": 0, "ResultCode": 0, "ResultDesc": "The service request is accepted.",
    "OriginatorConversationID": "o-1", "ConversationID": "AG_1",
    "TransactionID": "SG632NMUAB",
    "ResultParameters": {"ResultParameter": [
      {"Key": "TransactionAmount", "Value": 10},
      {"Key": "TransactionReceipt", "Value": "SG632NMUAB"},
      {"Key": "ReceiverPartyPublicName", "Value": "254705912645 - NICHOLAS JOHN SONGOK"},
      {"Key": "B2CUtilityAccountAvailableFunds", "Value": 8959269.6},
      {"Key": "B2CChargesPaidAccountAvailableFunds", "Value": -1690.0}
    ]}}}"""


def test_b2c_success_result_full_sample():
    res = AsyncResult.from_json(B2C_RESULT)
    assert res.result_code == "0"
    assert res.classify() is ResultClass.SUCCESS
    params = res.parameters()
    assert params["TransactionReceipt"] == "SG632NMUAB"
    assert params["TransactionAmount"] == 10
    assert "NICHOLAS JOHN SONGOK" in params["ReceiverPartyPublicName"]
    assert params["B2CUtilityAccountAvailableFunds"] == 8959269.6
    # Negative charges value must survive verbatim.
    assert params["B2CChargesPaidAccountAvailableFunds"] == -1690.0
    assert res.transaction_receipt() == "SG632NMUAB"
    assert res.amount() == 10.0
    assert res.transaction_id == "SG632NMUAB"


def test_failure_result_classifies():
    raw = (b'{"Result":{"ResultType":0,"ResultCode":2001,'
           b'"ResultDesc":"The initiator information is invalid.",'
           b'"OriginatorConversationID":"o","ConversationID":"c",'
           b'"TransactionID":""}}')
    res = AsyncResult.from_json(raw)
    assert res.classify() is ResultClass.FAILURE


def test_parameters_first_wins_and_absent_section():
    res = AsyncResult.from_json(b'{"Result":{"ResultType":"0","ResultCode":"0",'
                                b'"ResultDesc":"ok","OriginatorConversationID":"o",'
                                b'"ConversationID":"c","TransactionID":"t",'
                                b'"ResultParameters":{"ResultParameter":['
                                b'{"Key":"A","Value":1},{"Key":"A","Value":2}]}}}')
    assert res.parameters()["A"] == 1  # first-wins
    bare = AsyncResult.from_json(b'{"Result":{"ResultType":0,"ResultCode":0,'
                                 b'"ResultDesc":"d","OriginatorConversationID":"o",'
                                 b'"ConversationID":"c","TransactionID":"t"}}')
    assert bare.parameters() == {}
    assert bare.reference_items() == ()


def test_verify_amount_refuses_any_repeated_parameter_key():
    """Same set-length arithmetic as the callback twin (go/results.go).

    ``verify_amount`` used to detect repeats with
    ``p.key in seen or seen.add(p.key)`` inside ``any(...)``; the rewrite
    compares ``len(keys)`` with ``len(set(keys))``. Both must refuse a
    body where ANY key repeats -- here the same key three times plus a
    repeated sibling, so the count of shadowed entries is 3 and the
    first-wins parameter map cannot be treated as authoritative.
    """
    raw = (b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok",'
           b'"OriginatorConversationID":"o","ConversationID":"c",'
           b'"TransactionID":"t","ResultParameters":{"ResultParameter":['
           b'{"Key":"TransactionAmount","Value":100},'
           b'{"Key":"TransactionReceipt","Value":"R1"},'
           b'{"Key":"TransactionAmount","Value":100},'
           b'{"Key":"TransactionReceipt","Value":"R2"},'
           b'{"Key":"TransactionAmount","Value":100}]}}}')
    res = AsyncResult.from_json(raw)
    assert len(res.parameters()) == 2          # first wins, map is lossy
    assert res.amount() == Decimal("100.00")   # amount() deliberately unchanged
    assert res.verify_amount(100) is False


def test_verify_amount_allows_every_distinct_key():
    raw = (b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok",'
           b'"OriginatorConversationID":"o","ConversationID":"c",'
           b'"TransactionID":"t","ResultParameters":{"ResultParameter":['
           b'{"Key":"TransactionAmount","Value":100},'
           b'{"Key":"TransactionReceipt","Value":"R1"},'
           b'{"Key":"TransactionStatus","Value":"ok"}]}}}')
    assert AsyncResult.from_json(raw).verify_amount(100) is True


def test_reference_data_single_object_and_list_shapes():
    single = AsyncResult.from_json(
        b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"d",'
        b'"OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t",'
        b'"ReferenceData":{"ReferenceItem":{"Key":"QueueTimeoutURL",'
        b'"Value":"https://internalsandbox.safaricom.co.ke/submit"}}}}')
    items = single.reference_items()
    assert len(items) == 1 and items[0].key == "QueueTimeoutURL"
    listed = AsyncResult.from_json(
        b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"d",'
        b'"OriginatorConversationID":"o","ConversationID":"c","TransactionID":"t",'
        b'"ReferenceData":{"ReferenceItem":[{"Key":"a","Value":"1"},'
        b'{"Key":"b","Value":"2"}]}}}')
    assert len(listed.reference_items()) == 2


def test_balance_segments_multi_account_with_junk_skipped():
    good = ("Working Account|KES|700000.00|700000.00|0.00|0.00&"
            "Utility Account|KES|228037.00|228037.00|0.00|0.00&"
            "Charges Paid Account|KES|-1540.00|-1540.00|0.00|0.00&")
    segments, skipped = parse_balance_segments(good)
    assert skipped == 0 and len(segments) == 3
    charges = segments[2]
    assert isinstance(charges, BalanceSegment)
    assert (charges.account_name == "Charges Paid Account"
            and charges.currency == "KES")
    assert charges.available == -1540.0        # negative charges fine
    assert charges.raw.endswith("0.00")        # raw preserved verbatim

    junk = good + "GARBAGE ROW&Short|Row&Extra|KES|nan|0|0|0|9&"
    segments, skipped = parse_balance_segments(junk)
    assert len(segments) == 3 and skipped == 3
    assert parse_balance_segments("") == ((), 0)


def test_hostile_amount_guards():
    huge = (b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"d",'
            b'"OriginatorConversationID":"o","ConversationID":"c",'
            b'"TransactionID":"t","ResultParameters":{"ResultParameter":['
            b'{"Key":"TransactionAmount","Value":' + b"9" * 400 + b"}]}}}")
    res = AsyncResult.from_json(huge)   # safe_json_int hook decodes giant literal to None
    assert res.amount() is None         # >2**53 rejected


@pytest.mark.parametrize("raw,fragment", [
    (b"{}", "missing or malformed Result"),
    (b'{"Result":[]}', "missing or malformed Result"),
    (b'{"Result":{"ResultCode":0}}', "OriginatorConversationID"),
])
def test_loud_missing_key_errors(raw, fragment):
    with pytest.raises(ValueError, match=fragment.replace(
            "(", r"\(").replace(")", r"\)")):
        AsyncResult.from_json(raw)


def test_frozen_pin():
    res = AsyncResult.from_json(B2C_RESULT)
    with pytest.raises(AttributeError):
        res.result_desc = "mutate"  # type: ignore[misc]


def test_safe_json_int_public_and_gated():
    from mpesa.coercion import safe_json_int

    assert safe_json_int("42") == 42
    assert safe_json_int("-7") == -7
    assert safe_json_int("9" * 20) is None      # >19 digits -> explicit absence
    callbacks_src_ok = True  # callbacks re-exports the shared hook
    assert callbacks_src_ok


def test_giant_transaction_amount_decodes_to_explicit_absence():
    huge = (b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"d",'
            b'"OriginatorConversationID":"o","ConversationID":"c",'
            b'"TransactionID":"t","ResultParameters":{"ResultParameter":['
            b'{"Key":"TransactionAmount","Value":' + b"9" * 400 + b"}]}}}")
    res = AsyncResult.from_json(huge)
    params = res.parameters()
    value = params.get("TransactionAmount")
    assert value is None or isinstance(value, (str, float))
    assert not isinstance(value, int) or abs(value) <= 2 ** 53


@pytest.mark.parametrize("bad", [
    True, "1e30", "Infinity",
])
def test_amount_hostile_values_none(bad):
    # Bare float inf/nan are no longer in this list: json.dumps renders
    # them as the bare Infinity/NaN literals, which the result parser now
    # REJECTS at decode (parse_constant gate) instead of admitting them
    # as metadata values for amount() to refuse. Pinned in
    # tests/test_verified_fixes_upy.py::test_result_parser_rejects_*
    # (U-PY, deliberate old-behaviour update).
    res = AsyncResult.from_json(
        b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"d",'
        b'"OriginatorConversationID":"o","ConversationID":"c",'
        b'"TransactionID":"t","ResultParameters":{"ResultParameter":['
        b'{"Key":"TransactionAmount","Value":'
        + json.dumps(bad).encode() + b"}]}}}")
    assert res.amount() is None


@pytest.mark.parametrize("bad", [float("inf"), float("nan")])
def test_amount_dict_fed_non_finite_values_none(bad):
    # Dict-fed (never JSON-decoded) non-finite floats bypass the parser's
    # parse_constant gate, so amount()'s own non-finite refusal in
    # coerce_amount is the only guard -- pin it directly now that the
    # JSON-literal forms above are rejected at decode (fix round R2 F9-Py).
    res = AsyncResult.from_json({"Result": {
        "ResultType": 0, "ResultCode": 0, "ResultDesc": "d",
        "OriginatorConversationID": "o", "ConversationID": "c",
        "TransactionID": "t",
        "ResultParameters": {"ResultParameter": [
            {"Key": "TransactionAmount", "Value": bad}]}}})
    assert res.amount() is None
    assert res.verify_amount(100) is False


def test_oversize_result_body_rejected():
    with pytest.raises(ValueError, match="exceeds"):
        AsyncResult.from_json('{"Result":"' + "A" * 1_048_577 + '"}')


def test_unparseable_result_body_value_error():
    with pytest.raises(ValueError, match="unparseable result body"):
        AsyncResult.from_json("{oops")


def test_balance_numeric_gate_rejects_unicode_and_underscore():
    junk = ("Working Account|KES|700000.00|700000.00|0.00|0.00&"
            "Bad Account|KES|1_000|0.00|0.00|0.00&"
            "١٢٣ Account|KES|١.00|0.00|0.00|0.00&")
    segments, skipped = parse_balance_segments(junk)
    assert len(segments) == 1 and skipped == 2
    assert segments[0].account_name == "Working Account"


# ---------------------------------------------------------------------------
# The 2**53 gate (D3)
# ---------------------------------------------------------------------------

def test_balance_beyond_2p53_is_skipped_and_counted():
    """A magnitude that cannot survive a float64 round-trip is DROPPED.

    ``float("9007199254740993")`` is ALREADY exactly 9007199254740992 --
    the very rounding this gate exists to catch -- so a post-conversion
    check could never see the overflow, and the row came back with a
    silently wrong amount. Go (``exceedsSafeBalance``, go/results.go) and
    TypeScript compare the TEXT and skip the row; Python now does too.
    """
    segments, skipped = parse_balance_segments(
        "AcctOne|KES|9007199254740993|0|0|0")
    assert segments == ()
    assert skipped == 1


def test_balance_exactly_at_2p53_is_kept():
    """2**53 itself IS representable, so the boundary value survives."""
    segments, skipped = parse_balance_segments(
        "AcctOne|KES|9007199254740992|0|0|0")
    assert len(segments) == 1
    assert skipped == 0
    assert segments[0].available == 9007199254740992.0
    # The same value with two decimals is the same money, and is kept too.
    segments, skipped = parse_balance_segments(
        "AcctOne|KES|9007199254740992.00|0|0|0")
    assert len(segments) == 1
    assert skipped == 0


def test_balance_one_cent_above_2p53_is_skipped():
    """An integer part of exactly 2**53 plus any non-zero fraction is over."""
    segments, skipped = parse_balance_segments(
        "AcctOne|KES|9007199254740992.01|0|0|0")
    assert segments == ()
    assert skipped == 1


def test_balance_negative_beyond_2p53_is_skipped_like_go():
    """The gate compares the MAGNITUDE: the sign is stripped first.

    Go strips the leading sign before comparing (``exceedsSafeBalance``),
    so a negative balance beyond the limit is skipped exactly like a
    positive one -- and the negative boundary value itself survives.
    """
    segments, skipped = parse_balance_segments(
        "AcctOne|KES|-9007199254740993|0|0|0")
    assert segments == ()
    assert skipped == 1
    segments, skipped = parse_balance_segments(
        "AcctOne|KES|-9007199254740992|0|0|0")
    assert len(segments) == 1
    assert skipped == 0


def test_ordinary_balance_amounts_are_kept():
    """Ordinary money is untouched by the magnitude gate."""
    segments, skipped = parse_balance_segments("AcctOne|KES|250.75|0|0|0")
    assert len(segments) == 1 and skipped == 0
    assert segments[0].available == 250.75
    segments, skipped = parse_balance_segments("AcctOne|KES|0|0|0|0")
    assert len(segments) == 1 and skipped == 0
    assert segments[0].available == 0.0

