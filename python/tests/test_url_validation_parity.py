"""Phase 6.4 -- URL/IP blocklist and callback-policy parity (Python engine).

Mirrors go/requests.go ``requireURL`` and typescript/src/client.ts
``requireURL``/``isBlockedIP``. Every new range is rejected at VALIDATION
time, before any resolver or socket can see the host, and the rejection
text reports lengths only -- never the caller-supplied host.
"""

from __future__ import annotations

import ipaddress
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa.client import MpesaClient
from mpesa.config import Config
from mpesa.enums import CommandID, Environment, TransactionType
from mpesa.requests_async import B2CPayoutRequest
from mpesa.requests_sync import STKPushRequest, _url

PUBLIC = "https://example.com/hook"


# ---------------------------------------------------------------------------
# New blocked ranges
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url,reason", [
    # NAT64 well-known prefix and local-use prefix
    ("http://[64:ff9b::192.0.2.1]/hook", "nat64"),
    ("http://[64:ff9b::7f00:1]/hook", "nat64"),     # embedded loopback
    ("http://[64:ff9b:1::abcd]/hook", "nat64"),
    ("http://[64:ff9b:1:0:0::1]/hook", "nat64"),
    # Legacy IPv6 site-local
    ("http://[fec0::1]/hook", "site-local"),
    ("http://[feff:ffff:ffff:ffff::1]/hook", "site-local"),
    # Carrier-grade NAT
    ("http://100.64.0.1/hook", "cgnat"),
    ("http://100.127.255.254/hook", "cgnat"),       # upper edge of /10
    ("http://[::ffff:100.64.0.1]/hook", "cgnat"),   # mapped form
    # Class E / reserved (includes the broadcast address)
    ("http://240.0.0.1/hook", "reserved"),
    ("http://255.255.255.255/hook", "reserved"),
    ("http://[::ffff:240.0.0.1]/hook", "reserved"),
])
def test_new_ranges_are_rejected(url, reason):
    with pytest.raises(ValueError) as excinfo:
        _url("CallBackURL", url)
    message = str(excinfo.value)
    assert "internal or private IP address" in message
    assert reason in message


@pytest.mark.parametrize("host", [
    "100.64.0.1", "240.0.0.1", "255.255.255.255",
])
def test_aliases_of_new_ranges_are_rejected(host):
    """inet_aton/hex/octal spellings resolve to the SAME blocked value."""
    value = int(ipaddress.IPv4Address(host))
    decimal = f"http://{value}/hook"
    hexadecimal = f"http://0x{value:08x}/hook"
    with pytest.raises(ValueError):
        _url("CallBackURL", decimal)
    with pytest.raises(ValueError):
        _url("CallBackURL", hexadecimal)


@pytest.mark.parametrize("url", [
    "http://100.63.255.255/hook",              # just below CGNAT
    "http://100.128.0.1/hook",                 # just above CGNAT
    "http://223.255.255.255/hook",             # below multicast/240/4
    "http://[64:ff9a::1]/hook",                # one hextet before NAT64
    "http://[64:ff9b:2::1]/hook",              # outside 64:ff9b:1::/48
    "http://[64:ff9b:0:1::1]/hook",            # outside 64:ff9b::/96
    "http://[fe00::1]/hook",                   # before fec0::/10
])
def test_neighbours_of_new_ranges_still_work(url):
    _url("CallBackURL", url)  # must not raise


def test_blocked_literals_never_reach_dns(monkeypatch):
    """The range verdict happens before any name resolution."""
    called = []

    def forbidden(*_args, **_kwargs):
        called.append(True)
        raise AssertionError("resolver reached for a blocked literal")

    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    for url in ("http://100.64.0.1/hook", "http://[64:ff9b::1]/hook",
                "http://[fec0::1]/hook", "http://240.0.0.1/hook"):
        with pytest.raises(ValueError):
            _url("CallBackURL", url)
    assert called == []


# ---------------------------------------------------------------------------
# Whitespace gate
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    " https://example.com/hook",
    "https://example.com/hook ",
    "\thttps://example.com/hook",
    "https://example.com/hook\n",
    "https://example.com/pa th",
])
def test_url_whitespace_is_refused(url):
    with pytest.raises(ValueError) as excinfo:
        _url("CallBackURL", url)
    assert "whitespace" in str(excinfo.value)
    assert url.strip() not in str(excinfo.value)


# ---------------------------------------------------------------------------
# HTTPS-only callbacks in production
# ---------------------------------------------------------------------------

def test_direct_validator_require_https_is_opt_in():
    _url("CallBackURL", "http://example.com/hook")       # sandbox default
    with pytest.raises(ValueError, match="must use https in production"):
        _url("CallBackURL", "http://example.com/hook", require_https=True)
    _url("CallBackURL", PUBLIC, require_https=True)
    with pytest.raises(ValueError, match="must use https in production"):
        _url("CallBackURL", "HTTP://example.com/hook", require_https=True)


def _stk(url):
    return STKPushRequest(
        business_short_code="174379",
        transaction_type=TransactionType.CUSTOMER_PAY_BILL_ONLINE,
        amount=1, party_a="254722000000", party_b="174379",
        phone_number="254722000000", call_back_url=url,
        account_reference="Order1", transaction_desc="pay")


def _b2c(url):
    return B2CPayoutRequest(
        initiator_name="init", security_credential="cred",
        command_id=CommandID.BUSINESS_PAYMENT, amount=10,
        originator_conversation_id="oc-1", party_a="600992",
        party_b="254705912645", remarks="payout",
        queue_time_out_url=url, result_url=url)


@pytest.mark.parametrize("build", [_stk, _b2c])
def test_models_thread_require_https_to_every_callback_field(build):
    build(PUBLIC).validate(require_https=True)           # accepted
    with pytest.raises(ValueError, match="must use https in production"):
        build("http://example.com/hook").validate(require_https=True)
    build("http://example.com/hook").validate()          # sandbox unchanged


def _client(environment):
    return MpesaClient(Config(
        consumer_key="k", consumer_secret="s", shortcode="174379",
        environment=environment))


@pytest.mark.parametrize("build", [_stk, _b2c])
def test_production_client_enforces_https_without_weakening_sandbox(build):
    sandbox = _client(Environment.SANDBOX)
    production = _client(Environment.PRODUCTION)
    try:
        sandbox._validate_request(build("http://example.com/hook"), "test")
        with pytest.raises(ValueError, match="must use https in production"):
            production._validate_request(
                build("http://example.com/hook"), "test")
        production._validate_request(build(PUBLIC), "test")
        # The platform base URL stays exactly the allowlisted one.
        assert production._base_url == "https://api.safaricom.co.ke"
        assert sandbox._base_url == "https://sandbox.safaricom.co.ke"
    finally:
        sandbox.close()
        production.close()


# ---------------------------------------------------------------------------
# Cap wording and invalid-IP error text
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("host", [
    "1.2.3.4.5", "999.1.1.1", "1.0xZZ", "1..2", "0x",
])
def test_invalid_ip_error_reports_host_length_only_in_characters(host):
    with pytest.raises(ValueError) as excinfo:
        _url("CallBackURL", f"http://{host}/hook")
    message = str(excinfo.value)
    assert host not in message
    assert "characters" in message
    assert f"got {len(host)} characters" in message
    assert "octet" not in message
    assert "CallBackURL" in message


def test_url_cap_uses_the_same_character_wording():
    with pytest.raises(ValueError) as excinfo:
        _url("CallBackURL", "https://example.com/" + "a" * 9000)
    assert "exceeds 8192 characters" in str(excinfo.value)


# ---------------------------------------------------------------------------
# Unicode Cf "invisible" characters and fail-closed DNS names
# ---------------------------------------------------------------------------

FORMAT_CHARS = {
    "zero_width_space": "\u200b",
    "word_joiner": "\u2060",
    "bom": "\ufeff",
    "soft_hyphen": "\u00ad",
}
BLOCKED_HOSTS = [
    "169.254.169.254",  # cloud metadata
    "100.64.0.1",       # CGNAT
    "127.0.0.1",        # loopback
    "10.0.0.1",         # private
    "192.168.1.1",      # private
]


@pytest.mark.parametrize("cf", list(FORMAT_CHARS.values()),
                         ids=list(FORMAT_CHARS))
@pytest.mark.parametrize("host", BLOCKED_HOSTS)
def test_format_chars_cannot_smuggle_a_blocked_host_past_dns(monkeypatch, cf,
                                                              host):
    """Cf runes are neither stripped nor \\s; they used to turn a blocked
    literal into a "DNS name" that getaddrinfo happily resolved."""
    called = []

    def forbidden(*_args, **_kwargs):
        called.append(True)
        raise AssertionError("resolver reached for a blocked literal")

    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    with pytest.raises(ValueError) as excinfo:
        _url("CallBackURL", f"http://{host}{cf}/hook")
    message = str(excinfo.value)
    assert "Unicode format characters" in message
    assert host not in message          # value-free diagnostic
    assert "CallBackURL" in message
    assert called == []                 # rejected before any resolver call


@pytest.mark.parametrize("cf", list(FORMAT_CHARS.values()),
                         ids=list(FORMAT_CHARS))
@pytest.mark.parametrize("url", [
    "http://\u200bexample.com/hook",   # leading Cf
    "http://exa\u200bmple.com/hook",   # embedded Cf
    "https://example.com/\u200bhook",  # Cf in the path
])
def test_format_chars_are_refused_everywhere(cf, url):
    # The parametrized URL template uses U+200B as a placeholder; substitute
    # every Cf rune so all four are covered in each position.
    value = url.replace("\u200b", cf)
    with pytest.raises(ValueError, match="Unicode format characters"):
        _url("CallBackURL", value)


@pytest.mark.parametrize("host", [
    "exa$mple.com",        # invalid LDH label
    "exa%mple.com",        # percent suffix on a non-IP host
    "bad..example.com",    # empty label
    "-bad.example.com",    # leading hyphen
    "example.com-.",       # trailing hyphen (after FQDN root strip)
    "a" * 64 + ".com",     # overlong label
    "exa_mple.com",        # underscore is not LDH
])
def test_invalid_dns_names_fail_closed_before_resolution(monkeypatch, host):
    called = []

    def forbidden(*_args, **_kwargs):
        called.append(True)
        raise AssertionError("resolver reached for an invalid name")

    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    with pytest.raises(ValueError, match="must have a valid host"):
        _url("CallBackURL", f"http://{host}/hook")
    assert called == []


@pytest.mark.parametrize("host", BLOCKED_HOSTS)
def test_percent_suffix_cannot_hide_a_blocked_literal(monkeypatch, host):
    """The legacy 'name' spelling with a '%' suffix must not bypass the
    blocklist; only a genuinely public host keeps that spelling accepted."""
    called = []

    def forbidden(*_args, **_kwargs):
        called.append(True)
        raise AssertionError("resolver reached for a blocked literal")

    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    with pytest.raises(ValueError) as excinfo:
        _url("CallBackURL", f"http://{host}%09/hook")
    assert "internal or private IP address" in str(excinfo.value)
    assert called == []
    # Legacy public spelling stays valid (no silent normalization to a bare
    # literal, but still a name, exactly as before this change).
    _url("CallBackURL", "http://8.8.8.8%09/hook")


def test_valid_idna_and_public_hosts_still_validate():
    """The fail-closed gate must not become a foot-gun for real names."""
    for url in ("https://bücher.example/hook",       # Unicode IDN
                "https://xn--bcher-kva.example/hook",  # punycode IDN
                "https://sub.domain.example.co.ke/hook",
                "https://example.com./hook"):         # FQDN root form
        _url("CallBackURL", url)  # must not raise


# ---------------------------------------------------------------------------
# Duck-typed environments cannot weaken production HTTPS
# ---------------------------------------------------------------------------

class _DuckProduction:
    """A look-alike that satisfies .name/.base_url but is not Environment."""

    name = "PRODUCTION"
    base_url = "https://api.safaricom.co.ke"


def test_duck_typed_environment_cannot_disable_production_https():
    with pytest.raises(TypeError, match="Config.environment"):
        Config(environment=_DuckProduction())

    # A genuine production config still enforces HTTPS on callbacks.
    client = _client(Environment.PRODUCTION)
    try:
        with pytest.raises(ValueError, match="must use https in production"):
            client._validate_request(_stk("http://example.com/hook"), "test")
        client._validate_request(_stk(PUBLIC), "test")
    finally:
        client.close()


def test_environment_type_check_keeps_from_config_semantics():
    assert Config(environment=Environment.from_config("prod")).environment \
        is Environment.PRODUCTION
    assert Config(environment=Environment.from_config(None)).environment \
        is Environment.SANDBOX
