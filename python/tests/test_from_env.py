import pytest

from mpesa import MpesaClient
from mpesa.requests_sync import STKPushRequest, STKQueryRequest

REQUIRED_VARS = ("MPESA_CONSUMER_KEY", "MPESA_CONSUMER_SECRET")
OPTIONAL_VARS = ("MPESA_SHORTCODE", "MPESA_PASSKEY")


def _set_credentials(monkeypatch):
    monkeypatch.setenv("MPESA_CONSUMER_KEY", "key")
    monkeypatch.setenv("MPESA_CONSUMER_SECRET", "secret")
    monkeypatch.setenv("MPESA_SHORTCODE", "174379")
    monkeypatch.setenv("MPESA_PASSKEY", "passkey")


def _key_secret_only(monkeypatch):
    """Only the two hard-required vars; everything else unset."""
    monkeypatch.setenv("MPESA_CONSUMER_KEY", "key")
    monkeypatch.setenv("MPESA_CONSUMER_SECRET", "secret")
    monkeypatch.delenv("MPESA_SHORTCODE", raising=False)
    monkeypatch.delenv("MPESA_PASSKEY", raising=False)
    monkeypatch.delenv("MPESA_ENVIRONMENT", raising=False)


def test_from_env_key_and_secret_only_works(monkeypatch):
    _key_secret_only(monkeypatch)

    client = MpesaClient.from_env()
    assert client._cfg.consumer_key == "key"
    assert client._cfg.consumer_secret == "secret"
    assert client._cfg.shortcode == ""      # sensible empty default
    assert client._cfg.passkey == ""        # sensible empty default
    assert client._cfg.environment.name.lower() == "sandbox"
    client.close()


@pytest.mark.parametrize("missing", REQUIRED_VARS)
def test_from_env_names_the_missing_required_variable(monkeypatch, missing):
    _set_credentials(monkeypatch)
    monkeypatch.delenv(missing, raising=False)
    monkeypatch.delenv("MPESA_ENVIRONMENT", raising=False)

    with pytest.raises(ValueError) as excinfo:
        MpesaClient.from_env()
    assert missing in str(excinfo.value)


@pytest.mark.parametrize("name", REQUIRED_VARS)
@pytest.mark.parametrize("blank", [" ", "\t", "\n"])
def test_from_env_rejects_whitespace_only_required_credentials(
        monkeypatch, name, blank):
    _set_credentials(monkeypatch)
    monkeypatch.delenv("MPESA_ENVIRONMENT", raising=False)
    monkeypatch.setenv(name, blank)

    with pytest.raises(ValueError) as excinfo:
        MpesaClient.from_env()
    assert name in str(excinfo.value), (name, repr(blank), str(excinfo.value))


@pytest.mark.parametrize("name", OPTIONAL_VARS)
def test_from_env_optional_var_missing_is_not_an_error(monkeypatch, name):
    _set_credentials(monkeypatch)
    monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("MPESA_ENVIRONMENT", raising=False)

    client = MpesaClient.from_env()
    field = "shortcode" if name == "MPESA_SHORTCODE" else "passkey"
    assert getattr(client._cfg, field) == ""
    client.close()


@pytest.mark.parametrize("name", OPTIONAL_VARS)
@pytest.mark.parametrize("blank", [" ", "\t", "\n"])
def test_from_env_whitespace_only_optional_treated_as_missing(
        monkeypatch, name, blank):
    _set_credentials(monkeypatch)
    monkeypatch.delenv("MPESA_ENVIRONMENT", raising=False)
    monkeypatch.setenv(name, blank)

    client = MpesaClient.from_env()     # must NOT raise
    field = "shortcode" if name == "MPESA_SHORTCODE" else "passkey"
    assert getattr(client._cfg, field) == ""
    client.close()


def test_from_env_trims_values(monkeypatch):
    monkeypatch.setenv("MPESA_CONSUMER_KEY", "  key  ")
    monkeypatch.setenv("MPESA_CONSUMER_SECRET", "\tsecret\n")
    monkeypatch.setenv("MPESA_SHORTCODE", " 174379 ")
    monkeypatch.setenv("MPESA_PASSKEY", " pk ")
    monkeypatch.delenv("MPESA_ENVIRONMENT", raising=False)

    client = MpesaClient.from_env()
    assert client._cfg.consumer_key == "key"
    assert client._cfg.consumer_secret == "secret"
    assert client._cfg.shortcode == "174379"
    assert client._cfg.passkey == "pk"
    client.close()


def test_shortcode_lazily_required_stk_push(monkeypatch):
    """No shortcode in env or request -> field-specific error, no network."""
    _key_secret_only(monkeypatch)
    client = MpesaClient.from_env()
    try:
        req = STKPushRequest(
            transaction_type="CustomerPayBillOnline", amount=1,
            party_a="0722000000", phone_number="0722000000",
            call_back_url="https://x.com/cb", account_reference="Order001",
            transaction_desc="pay",
        )                                   # no business_short_code anywhere
        with pytest.raises(ValueError) as excinfo:
            client.stk_push(req)
        assert "BusinessShortCode" in str(excinfo.value)
    finally:
        client.close()


def test_shortcode_lazily_required_stk_query(monkeypatch):
    """No shortcode in env or request -> field-specific error, no network."""
    _key_secret_only(monkeypatch)
    client = MpesaClient.from_env()
    try:
        with pytest.raises(ValueError) as excinfo:
            client.stk_query(STKQueryRequest(checkout_request_id="ws_CO_1"))
        assert "BusinessShortCode" in str(excinfo.value)
    finally:
        client.close()


def test_passkey_lazily_required_stk_push(monkeypatch):
    """Shortcode supplied but passkey absent -> field-specific error."""
    _key_secret_only(monkeypatch)
    client = MpesaClient.from_env()
    try:
        req = STKPushRequest(
            business_short_code="174379",
            transaction_type="CustomerPayBillOnline", amount=1,
            party_a="0722000000", phone_number="0722000000",
            call_back_url="https://x.com/cb", account_reference="Order001",
            transaction_desc="pay",
        )
        with pytest.raises(ValueError) as excinfo:
            client.stk_push(req)            # no network: fails pre-dispatch
        assert "passkey" in str(excinfo.value)
    finally:
        client.close()


def test_passkey_lazily_required_stk_query(monkeypatch):
    """Shortcode supplied but passkey absent -> field-specific error."""
    _key_secret_only(monkeypatch)
    client = MpesaClient.from_env()
    try:
        req = STKQueryRequest(business_short_code="174379",
                              checkout_request_id="ws_CO_1")
        with pytest.raises(ValueError) as excinfo:
            client.stk_query(req)           # no network: fails pre-dispatch
        assert "passkey" in str(excinfo.value)
    finally:
        client.close()


def test_from_env_accepts_environment_spellings(monkeypatch):
    _set_credentials(monkeypatch)
    for raw, expected in (("", "sandbox"), ("sandbox", "sandbox"),
                          ("production", "production"), ("prod", "production")):
        monkeypatch.setenv("MPESA_ENVIRONMENT", raw)
        client = MpesaClient.from_env()
        assert client._cfg.environment.name.lower() == expected
        client.close()


@pytest.mark.parametrize("blank", ["", " ", "   ", "\t", "\n", " \t\n "])
def test_from_env_blank_environment_is_treated_as_unset(monkeypatch, blank):
    """A whitespace-only MPESA_ENVIRONMENT must behave like an unset one:
    zero-config SANDBOX, never a ValueError (Environment.from_config
    already strips, so from_env only normalizes empty-after-strip)."""
    _set_credentials(monkeypatch)
    monkeypatch.setenv("MPESA_ENVIRONMENT", blank)

    client = MpesaClient.from_env()
    assert client._cfg.environment.name.lower() == "sandbox"
    client.close()


def test_from_env_argument_overrides_environment_variable(monkeypatch):
    _set_credentials(monkeypatch)
    monkeypatch.setenv("MPESA_ENVIRONMENT", "sandbox")

    client = MpesaClient.from_env("prod")
    assert client._cfg.environment.name.lower() == "production"
    client.close()
