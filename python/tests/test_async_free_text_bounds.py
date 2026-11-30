"""P4 regression: async models must apply the SAME shared validators as
their sync siblings to every free-text / identifier field.

The module docstring promises ONE free-text rule for both request files;
B2C ``Occassion``, TransactionStatus ``Occasion`` and Reversal
``ReceiverParty`` were shipped unvalidated, so a 10 KB run or a control
character reached the gateway and the logs.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa.enums import CommandID
from mpesa.requests_async import (
    B2CPayoutRequest,
    ReversalRequest,
    TransactionStatusRequest,
)

CB = "https://mydomain.com/path"


def _b2c(**over):
    fields = dict(originator_conversation_id="ocid-1", initiator_name="i",
                  security_credential="c", command_id=CommandID.BUSINESS_PAYMENT,
                  amount=10, party_a="600992", party_b="254705912645",
                  remarks="payout", result_url=CB, queue_time_out_url=CB)
    fields.update(over)
    return B2CPayoutRequest(**fields)


def _status(**over):
    fields = dict(initiator="i", security_credential="c",
                  command_id=CommandID.TX_STATUS_QUERY,
                  transaction_id="NLJ7RT61SV", party_a="600992",
                  remarks="status check", result_url=CB,
                  queue_time_out_url=CB)
    fields.update(over)
    return TransactionStatusRequest(**fields)


def _reversal(**over):
    fields = dict(initiator="i", security_credential="c",
                  command_id=CommandID.REVERSAL, transaction_id="NLJ7RT61SV",
                  amount=10, receiver_party="600992", remarks="reversal",
                  result_url=CB, queue_time_out_url=CB)
    fields.update(over)
    return ReversalRequest(**fields)


@pytest.mark.parametrize("model", [
    lambda value: _b2c(occassion=value),
    lambda value: _status(occasion=value),
])
@pytest.mark.parametrize("bad", [
    pytest.param("x" * 10_000, id="10k-chars"),
    pytest.param("bad\noccasion", id="newline"),
    pytest.param("bad\x00occasion", id="nul"),
])
def test_occasion_fields_reject_hostile_text(model, bad):
    with pytest.raises(ValueError):
        model(bad).validate()


@pytest.mark.parametrize("bad", [
    pytest.param("x" * 10_000, id="10k-chars"),
    pytest.param("bad\nparty", id="newline"),
    pytest.param("bad\x00party", id="nul"),
])
def test_receiver_party_rejects_hostile_text(bad):
    with pytest.raises(ValueError):
        _reversal(receiver_party=bad).validate()


def test_occasion_fields_share_the_100_character_free_text_rule():
    # docs/apis/b2c.md and docs/apis/transaction-status.md both bound the
    # optional Occassion/Occasion at 100 characters -- Go and TS accept up
    # to 100, so Python must not reject documented-valid 33-100 char values.
    assert _b2c(occassion="x" * 100).validate() is None
    assert _status(occasion="x" * 100).validate() is None
    with pytest.raises(ValueError, match="exceeds 100 characters"):
        _b2c(occassion="x" * 101).validate()
    with pytest.raises(ValueError, match="exceeds 100 characters"):
        _status(occasion="x" * 101).validate()
    b2c = _b2c(occassion="  note  ")
    b2c.validate()
    assert b2c.occassion == "note"          # normalized in place
    assert b2c.to_payload()["Occassion"] == "note"


def test_receiver_party_shares_the_64_character_identifier_cap():
    assert _reversal(receiver_party="x" * 64).validate() is None
    with pytest.raises(ValueError, match="exceeds 64 characters"):
        _reversal(receiver_party="x" * 65).validate()
    with pytest.raises(ValueError, match="ReceiverParty is required"):
        _reversal(receiver_party="   ").validate()
