"""U-PY verified-fixes pins (2026-12-11 plan, policies C2/C4/C10/C11/C12 + hygiene).

Each behaviour change was written test-first against the pre-fix tree. This
file collects the pins so the red -> green evidence maps 1:1 to the plan's
U-PY item list:

* ``safe_repr`` scrubs the RAW value before ``repr`` (repr escaping used to
  hide separator-split MSISDNs from the scrubber), containers included;
* ``log_safe``/render boundaries strip Cc/Cf/Zl/Zp control classes;
* C11 separator grammar: ``sep*`` between any digits incl. prefixes, plus
  U+2013/U+2014/U+2060/U+FEFF -- without over-redacting safe values;
* ``callback_token_equal`` fails closed on lone surrogates;
* ``isinstance`` guards in ``generate_password``/``security_credential``
  raise ``TypeError`` naming the field;
* transport re-raises strip ``.request``/``.response`` (both legs, plus the
  ``_fresh_error`` waiter copies);
* C10: standard-adapter clone forces ``Retry(total=0, redirect=0)`` and the
  business leg asserts live ``verify`` in ``_send``;
* backward-clock accrual returns the LEDGER day so the refund can land;
* NaN/Infinity literals are rejected by the callback/result parsers;
* metadata/parameter NAMES join the 4096-char scalar cap;
* a huge-int ``PhoneNumber`` decodes to ``None``, never a crash;
* the STK example prints ``str(exc)`` only;
* dead helpers (``_ascii_snippet``, ``_read_capped``) are gone;
* ``new_originator_id`` is barrel-exported;
* C2 (six scalars) and C4 (``expires_in`` grammar) are verified, unchanged;
* signed SSRF hosts and strict-accessor rejections stay pinned;
* C12: ``*.localhost``, non-ASCII-digit (Nd) labels, and IDNA-folded
  numeric labels are rejected by the URL validator.
"""

from __future__ import annotations

import json
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import mpesa
import mpesa._limits as limits_mod
import mpesa.exceptions as exceptions_mod
from mpesa._redaction import safe_repr, scrub_text
from mpesa.auth import TokenManager, _fresh_error, _mark_not_dispatched, _not_dispatched
from mpesa.callback_token import callback_token_equal
from mpesa.callbacks import MetadataItem, StkCallbackResult
from mpesa.client import MpesaClient, _clone_adapter
from mpesa.config import Config
from mpesa.helpers import generate_password, security_credential
from mpesa.limits import ServiceLimits, TransactionLimits
from mpesa.requests_sync import _url
from mpesa.responses import OAuthToken
from mpesa.results import AsyncResult

PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919"
SHORTCODE = "174379"
AT = datetime(2021, 6, 28, 9, 24, 8, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[1]
_CONTROL_CATS = {"Cc", "Cf", "Zl", "Zp"}


def _controls(text: str) -> list[str]:
    return [c for c in text if unicodedata.category(c) in _CONTROL_CATS]


# ---------------------------------------------------------------------------
# safe_repr: scrub the raw value BEFORE repr (repr escapes invisibles)
# ---------------------------------------------------------------------------

def test_safe_repr_masks_separator_split_msisdn_that_repr_would_escape():
    # repr() renders U+200B/newline as backslash escapes, so the old
    # repr-then-scrub order saw "2547\u200b05912645" (literal backslash-u)
    # and matched nothing. Raw-first scrubbing masks the whole token.
    assert safe_repr("2547\u200b05912645") == "'[REDACTED]'"
    assert safe_repr("2547\n05912645") == "'[REDACTED]'"


def test_safe_repr_scrubs_strings_inside_containers():
    assert safe_repr(["2547\u200b05912645"]) == "['[REDACTED]']"
    assert safe_repr({"k": "2547\n05912645"}) == "{'k': '[REDACTED]'}"


def test_safe_repr_keeps_quoting_for_safe_values():
    assert safe_repr("ref") == "'ref'"
    assert safe_repr(174379) == "174379"


# ---------------------------------------------------------------------------
# log_safe / render boundaries: control-class stripping (Cc/Cf/Zl/Zp)
# ---------------------------------------------------------------------------

def test_scrub_text_strips_control_classes():
    rendered = scrub_text("a\nb\u200bc\u2028d\x1b[31m\x07e")
    assert _controls(rendered) == []
    assert rendered == "abcd[31m" + "e"


def test_log_safe_strips_controls_from_rendered_fields():
    item = MetadataItem("Name\n\u200b254712345678", "x\x07y")
    rendered = item.log_safe()
    assert _controls(rendered["name"]) == []
    assert _controls(rendered["value_raw"]) == []
    assert _controls(json.dumps(rendered)) == []


def test_error_render_is_single_line_for_hostile_fields():
    err = exceptions_mod.MpesaError(400, "r\n1", "c\x07", "msg\nline\u2028next")
    rendered = str(err)
    assert "\n" not in rendered
    assert "\x07" not in rendered
    assert _controls(rendered) == []


# ---------------------------------------------------------------------------
# C11 separator grammar: sep* between any digits incl. prefixes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("token", [
    "2 5 4 7 0 5 9 1 2 6 4 5",          # sep* inside the 254 prefix
    "2-5-4-7-0-5-9-1-2-6-4-5",
    "+ 254712345678",                    # sep* between '+' and '2'
    "+2 5 4 7 1 2 3 4 5 6 7 8",
    "0 7 1 2 3 4 5 6 7 8",               # sep* between '0' and '7'
    "2547\u201305912645",                # en dash
    "2547\u201405912645",                # em dash
    "2547\u206005912645",                # word joiner
    "2547\ufeff05912645",                # BOM
    "2547  05912645",                    # sep* (double space)
])
def test_c11_separator_split_msisdn_is_masked_whole(token):
    assert scrub_text(token) == "[REDACTED]", token


def test_c11_separator_split_receipt_is_masked_whole():
    assert scrub_text("NLJ7  RT61SV") == "[REDACTED]"
    assert scrub_text("NLJ7\u2013RT61SV") == "[REDACTED]"


@pytest.mark.parametrize("safe", [
    "20241231123059",        # 14-digit timestamp
    "20210628122408",        # password timestamp shape
    "174379",                # shortcode
    "401.003.01",            # dotted gateway error code
    "254 379",               # short digit run, not an MSISDN
    "2024Q3",                # quarter-style value
    "INV-001",               # hyphenated bill ref (short compact form)
    "Order42",               # mixed-case identifier
])
def test_c11_safe_values_are_not_over_redacted(safe):
    assert scrub_text(safe) == safe
    assert scrub_text(f"at {safe} done") == f"at {safe} done"


# ---------------------------------------------------------------------------
# callback_token_equal: lone surrogates fail closed (never raise)
# ---------------------------------------------------------------------------

def test_callback_token_equal_surrogate_inputs_fail_closed():
    assert callback_token_equal("\ud800token", "\ud800token") is False
    assert callback_token_equal("valid-token", "\udfff") is False
    assert callback_token_equal("\ud800", "") is False


def test_callback_token_equal_still_compares_normal_tokens():
    assert callback_token_equal("abc123", "abc123") is True
    assert callback_token_equal("abc123", "abc124") is False


# ---------------------------------------------------------------------------
# isinstance guards: TypeError naming the field
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("args,field", [
    ((174379, PASSKEY, AT), "shortcode"),
    ((SHORTCODE, 12345, AT), "passkey"),
    ((SHORTCODE, None, AT), "passkey"),
    ((SHORTCODE, PASSKEY, "2021-06-28"), "at"),
    ((SHORTCODE, PASSKEY, None), "at"),
])
def test_generate_password_type_guards_name_the_field(args, field):
    with pytest.raises(TypeError, match=field):
        generate_password(*args)


@pytest.mark.parametrize("password", [12345, None, b"pw"])
def test_security_credential_password_type_guard(password):
    with pytest.raises(TypeError, match="initiator_password"):
        security_credential(b"not a certificate", password)


def test_security_credential_cert_guard_still_first():
    with pytest.raises(TypeError, match="cert_pem_or_der"):
        security_credential("-----BEGIN CERTIFICATE-----", "pw")


# ---------------------------------------------------------------------------
# Transport: strip .request/.response before re-raise (both legs + copies)
# ---------------------------------------------------------------------------

def _bearing_exc() -> requests.exceptions.ConnectionError:
    req = SimpleNamespace(headers={"Authorization": "Bearer SECRET-TOKEN"})
    resp = SimpleNamespace(headers={"Authorization": "Bearer SECRET-TOKEN"})
    return requests.exceptions.ConnectionError(
        "simulated transport failure", request=req, response=resp)


def test_fresh_error_strips_request_and_response_but_keeps_marker():
    exc = _bearing_exc()
    _mark_not_dispatched(exc)
    fresh = _fresh_error(exc)
    assert fresh is not exc
    assert str(fresh) == str(exc)
    assert fresh.request is None
    assert fresh.response is None
    assert _not_dispatched(fresh) is True  # refund classifier still works


class _RaisingSession:
    """Duck session whose dispatch always raises a bearing ConnectionError."""

    verify = True

    def __init__(self) -> None:
        self.calls: list = []

    def request(self, method, url, **kwargs):  # requests-Session-shaped
        self.calls.append((method, url))
        raise _bearing_exc()

    def get(self, url, **kwargs):
        self.calls.append(("GET", url))
        raise _bearing_exc()


def test_business_leg_strips_request_response_before_reraise():
    client = MpesaClient(Config(consumer_key="k", consumer_secret="s",
                                shortcode=SHORTCODE, passkey=PASSKEY))
    stub = _RaisingSession()
    client._session = stub  # type: ignore[assignment]
    with pytest.raises(requests.exceptions.ConnectionError) as excinfo:
        # pre_dispatch=True: this direct _send stands in for a FIRST
        # attempt (the signature default False is the 401-retry-leg-safe
        # spelling, where nothing is tagged -- see _post_model).
        client._send("tok", "POST", "/mpesa/stkpush/v1/processrequest",
                     {}, None, pre_dispatch=True)
    assert excinfo.value.request is None
    assert excinfo.value.response is None
    assert _not_dispatched(excinfo.value) is True
    client.close()


def test_oauth_leg_strips_request_response_before_reraise():
    stub = _RaisingSession()
    tm = TokenManager(stub, "https://sandbox.safaricom.co.ke", "k", "s")  # type: ignore[arg-type]
    with pytest.raises(requests.exceptions.ConnectionError) as excinfo:
        tm.get_token()
    assert excinfo.value.request is None
    assert excinfo.value.response is None
    assert _not_dispatched(excinfo.value) is True


# ---------------------------------------------------------------------------
# C10: adapter clone forces Retry(total=0, redirect=0); exotic unchanged
# ---------------------------------------------------------------------------

def test_standard_adapter_clone_zeroes_retries_but_keeps_pool_tuning():
    from urllib3.util.retry import Retry

    source = requests.Session()
    standard = requests.adapters.HTTPAdapter(
        pool_maxsize=7, max_retries=Retry(total=5, redirect=3))
    source.mount("https://", standard)
    client = MpesaClient(Config(consumer_key="k", consumer_secret="s",
                                shortcode=SHORTCODE, http_client=source))
    clone_adapter = client._session.adapters["https://"]
    assert clone_adapter is not standard
    assert type(clone_adapter) is requests.adapters.HTTPAdapter
    assert clone_adapter.max_retries.total == 0
    assert clone_adapter.max_retries.redirect == 0
    assert clone_adapter._pool_maxsize == 7  # pool tuning still copied
    # The caller's own adapter is untouched.
    assert standard.max_retries.total == 5
    client.close()


class _ExoticAdapter(requests.adapters.HTTPAdapter):
    pass


def test_exotic_adapter_clone_passes_through_by_reference():
    from urllib3.util.retry import Retry

    exotic = _ExoticAdapter(
        max_retries=Retry(total=5, redirect=3))
    assert _clone_adapter(exotic) is exotic
    assert exotic.max_retries.total == 5  # caller's choice untouched


# ---------------------------------------------------------------------------
# C10: business leg asserts live verify in _send (mirrors the OAuth leg)
# ---------------------------------------------------------------------------

def test_send_refuses_unverified_session_before_dispatch():
    client = MpesaClient(Config(consumer_key="k", consumer_secret="s",
                                shortcode=SHORTCODE, passkey=PASSKEY))
    calls: list = []

    class _Stub:
        verify = False

        def request(self, method, url, **kwargs):
            calls.append((method, url))
            raise AssertionError("request must never dispatch unverified")

    client._session = _Stub()  # type: ignore[assignment]
    with pytest.raises(ValueError, match="verifying session"):
        client._send("tok", "POST", "/x", {}, None)
    assert calls == []
    client.close()


# ---------------------------------------------------------------------------
# Backward-clock accrual returns the ledger day; refund lands on it
# ---------------------------------------------------------------------------

class _Clock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def set(self, when: datetime) -> None:
        self.now = when


def test_backward_clock_accrual_returns_ledger_day_and_refund_lands():
    # Nairobi days: 2026-01-02 10:00Z == Jan 2 13:00 EAT; the backward jump
    # to 2026-01-01 10:00Z == Jan 1 13:00 EAT must NOT rewind the ledger.
    clock = _Clock(datetime(2026, 1, 2, 10, 0, tzinfo=timezone.utc))
    client = MpesaClient(Config(
        consumer_key="k", consumer_secret="s", shortcode=SHORTCODE,
        passkey=PASSKEY, now=clock, track_daily=True,
        limits=TransactionLimits(b2c=ServiceLimits(1_000_000, 100_000))))
    try:
        first = client._accrue_daily("b2c", 5_000)
        assert first == "2026-01-02"
        clock.set(datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc))
        second = client._accrue_daily("b2c", 5_000)
        # Mirror of Go's consume(): return the ledger's authoritative day,
        # not the (rewound) wall day the caller read.
        assert second == "2026-01-02"
        assert client.daily_spend == {"b2c": 10_000}
        client._rollback_daily("b2c", 5_000, second)
        assert client.daily_spend == {"b2c": 5_000}
    finally:
        client.close()


# ---------------------------------------------------------------------------
# NaN / Infinity literals rejected by callbacks + results parsers
# ---------------------------------------------------------------------------

_CALLBACK_OK_PREFIX = (
    b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
    b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":'
)
_CALLBACK_OK_SUFFIX = b',"CallbackMetadata":{"Item":[]}}}}'


@pytest.mark.parametrize("literal", [b"NaN", b"Infinity", b"-Infinity"])
def test_callback_parser_rejects_non_standard_literals(literal):
    raw = _CALLBACK_OK_PREFIX + literal + _CALLBACK_OK_SUFFIX
    with pytest.raises(ValueError, match="unparseable callback body"):
        StkCallbackResult.from_json(raw)


def test_callback_parser_rejects_infinity_in_metadata_value():
    raw = (
        b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
        b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok",'
        b'"CallbackMetadata":{"Item":[{"Name":"Amount","Value":Infinity}]}}}}'
    )
    with pytest.raises(ValueError, match="unparseable callback body"):
        StkCallbackResult.from_json(raw)


@pytest.mark.parametrize("literal", [b"NaN", b"Infinity", b"-Infinity"])
def test_result_parser_rejects_non_standard_literals(literal):
    raw = (
        b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":' + literal +
        b',"OriginatorConversationID":"o","ConversationID":"c",'
        b'"TransactionID":"t"}}'
    )
    with pytest.raises(ValueError, match="unparseable result body"):
        AsyncResult.from_json(raw)


# ---------------------------------------------------------------------------
# Metadata / parameter NAME caps (4096) + huge-int phone_number()
# ---------------------------------------------------------------------------

def test_callback_metadata_name_is_capped_at_4096():
    payload = {"Body": {"stkCallback": {
        "MerchantRequestID": "m", "CheckoutRequestID": "c",
        "ResultCode": 0, "ResultDesc": "ok",
        "CallbackMetadata": {"Item": [{"Name": "N" * 5000, "Value": 1}]}}}}
    result = StkCallbackResult.from_json(payload)
    assert len(result.items()[0].name) == 4096


def test_async_parameter_and_reference_keys_are_capped_at_4096():
    payload = {"Result": {
        "ResultType": 0, "ResultCode": 0, "ResultDesc": "ok",
        "OriginatorConversationID": "o", "ConversationID": "c",
        "TransactionID": "t",
        "ResultParameters": {"ResultParameter": [
            {"Key": "K" * 5000, "Value": 1}]},
        "ReferenceData": {"ReferenceItem": [
            {"Key": "R" * 5000, "Value": "v"}]},
    }}
    result = AsyncResult.from_json(payload)
    assert len(next(iter(result.parameters()))) == 4096
    assert len(result.reference_items()[0].key) == 4096


def test_phone_number_huge_int_returns_none_not_crash():
    # A dict-fed huge int bypasses safe_json_int; str() on it would trip
    # CPython's 4300-digit guard. The accessor must degrade to None.
    payload = {"Body": {"stkCallback": {
        "MerchantRequestID": "m", "CheckoutRequestID": "c",
        "ResultCode": 0, "ResultDesc": "ok",
        "CallbackMetadata": {"Item": [
            {"Name": "PhoneNumber", "Value": 10 ** 5000}]}}}}
    result = StkCallbackResult.from_json(payload)
    assert result.phone_number() is None


# ---------------------------------------------------------------------------
# Example hygiene: print str(exc) only (raw attributes stay out of logs)
# ---------------------------------------------------------------------------

def test_stk_example_prints_str_exc_only():
    text = (ROOT / "examples" / "stk_push.py").read_text(encoding="utf-8")
    assert "exc.error_code" not in text
    assert "exc.request_id" not in text
    assert "Daraja error: {exc}" in text


# ---------------------------------------------------------------------------
# Dead helpers deleted (grep-proven unused before removal)
# ---------------------------------------------------------------------------

def test_ascii_snippet_is_deleted():
    assert not hasattr(exceptions_mod, "_ascii_snippet")


def test_read_capped_alias_is_deleted():
    assert not hasattr(limits_mod, "_read_capped")
    assert "_read_capped" not in limits_mod.__all__


# ---------------------------------------------------------------------------
# Barrel export: new_originator_id
# ---------------------------------------------------------------------------

def test_new_originator_id_barrel_exported():
    import mpesa.helpers as helpers

    assert "new_originator_id" in mpesa.__all__
    assert mpesa.new_originator_id is helpers.new_originator_id


# ---------------------------------------------------------------------------
# C2 verify (no change): all six async scalars are required
# ---------------------------------------------------------------------------

_SIX = {
    "ResultType": 0, "ResultCode": 0, "ResultDesc": "ok",
    "OriginatorConversationID": "o", "ConversationID": "c",
    "TransactionID": "t",
}


@pytest.mark.parametrize("missing", list(_SIX))
def test_c2_async_result_requires_all_six_scalars(missing):
    inner = {k: v for k, v in _SIX.items() if k != missing}
    with pytest.raises(ValueError, match=missing):
        AsyncResult.from_json({"Result": inner})
    AsyncResult.from_json({"Result": dict(_SIX)})  # complete shape parses


# ---------------------------------------------------------------------------
# C4 verify (no change): expires_in grammar + 50-minute cadence fallback,
# plus strict-accessor pins for "1e3" strings and 13-digit amounts
# ---------------------------------------------------------------------------

def test_c4_expires_in_grammar_and_cadence_fallback():
    def seconds(value):
        return OAuthToken.from_json(
            {"access_token": "t", "expires_in": value}).expires_in_seconds

    assert seconds("300") == 300          # strict-int string: accepted
    assert seconds(300) == 300            # bare number: accepted
    assert seconds(300.0) == 300          # bare integral float: accepted
    assert seconds("1e3") is None         # exponent string: fallback
    assert seconds("120.0") is None       # decimal string: fallback
    assert TokenManager._cadence(seconds("1e3")) == 3000.0
    assert TokenManager._cadence(seconds(300)) == 240.0


def _callback_with_amount(value_json: bytes) -> StkCallbackResult:
    raw = (b'{"Body":{"stkCallback":{"MerchantRequestID":"m",'
           b'"CheckoutRequestID":"c","ResultCode":0,"ResultDesc":"ok",'
           b'"CallbackMetadata":{"Item":[{"Name":"Amount","Value":'
           + value_json + b"}]}}}}")
    return StkCallbackResult.from_json(raw)


def test_strict_accessors_reject_exponent_and_13_digit_amounts():
    assert _callback_with_amount(b'"1e3"').amount() is None
    assert _callback_with_amount(b'"1000000000000"').amount() is None  # 13 digits
    raw = (b'{"Result":{"ResultType":0,"ResultCode":0,"ResultDesc":"ok",'
           b'"OriginatorConversationID":"o","ConversationID":"c",'
           b'"TransactionID":"t","ResultParameters":{"ResultParameter":['
           b'{"Key":"TransactionAmount","Value":"1e3"}]}}}')
    assert AsyncResult.from_json(raw).amount() is None
    # Bare int above the 10**12 money cap is likewise refused.
    payload = {"Body": {"stkCallback": {
        "MerchantRequestID": "m", "CheckoutRequestID": "c",
        "ResultCode": 0, "ResultDesc": "ok",
        "CallbackMetadata": {"Item": [
            {"Name": "Amount", "Value": 10 ** 13}]}}}}
    assert StkCallbackResult.from_json(payload).amount() is None


# ---------------------------------------------------------------------------
# SSRF pins: signed hosts rejected (already-closed spellings stay closed)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://-1/hook",
    "https://+1/hook",
    "http://-2130706433/hook",     # signed spelling of 127.0.0.1 as int
    "http://+2130706433/hook",
])
def test_signed_numeric_hosts_are_rejected(url):
    with pytest.raises(ValueError):
        _url("CallBackURL", url)


# ---------------------------------------------------------------------------
# C12: *.localhost, Nd labels, IDNA-folded numeric labels
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://sub.localhost/hook",
    "http://a.b.localhost/hook",
    "http://sub.localhost./hook",
    "http://LOCALHOST/hook",
    "http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/hook",  # fullwidth localhost
])
def test_c12_localhost_subdomains_are_rejected(url):
    with pytest.raises(ValueError, match="localhost"):
        _url("CallBackURL", url)


@pytest.mark.parametrize("url", [
    "https://localhost.example.com/hook",
    "https://not-localhost.com/hook",
    "https://example.localhost.com/hook",
])
def test_c12_localhost_lookalikes_stay_accepted(url):
    _url("CallBackURL", url)  # must not raise


@pytest.mark.parametrize("url", [
    "http://\uff11\uff12\uff17.0.0.1/hook",        # fullwidth 127 disguise
    "http://\u0661\u0662\u0663.example.com/hook",  # Arabic-Indic Nd label
    "http://\u00b9\u00b2\u00b3.example.com/hook",  # superscript digits fold to 123
])
def test_c12_non_ascii_digit_and_folded_numeric_labels_are_rejected(url):
    with pytest.raises(ValueError):
        _url("CallBackURL", url)


@pytest.mark.parametrize("url", [
    "https://123.example.com/hook",        # plain ASCII digit label: fine
    "https://b\u00fccher.example/hook",    # genuine IDN label: fine
])
def test_c12_legitimate_digit_and_idn_labels_stay_accepted(url):
    _url("CallBackURL", url)  # must not raise
