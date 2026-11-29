from mpesa import MpesaClient


def _set_credentials(monkeypatch):
    monkeypatch.setenv("MPESA_CONSUMER_KEY", "key")
    monkeypatch.setenv("MPESA_CONSUMER_SECRET", "secret")
    monkeypatch.setenv("MPESA_SHORTCODE", "174379")
    monkeypatch.setenv("MPESA_PASSKEY", "passkey")


def test_from_env_names_the_missing_variable(monkeypatch):
    _set_credentials(monkeypatch)
    monkeypatch.delenv("MPESA_PASSKEY", raising=False)
    monkeypatch.delenv("MPESA_ENVIRONMENT", raising=False)

    try:
        MpesaClient.from_env()
    except ValueError as exc:
        assert "MPESA_PASSKEY" in str(exc)
    else:
        raise AssertionError("expected ValueError naming MPESA_PASSKEY")


def test_from_env_rejects_whitespace_only_credentials(monkeypatch):
    names = (
        "MPESA_CONSUMER_KEY",
        "MPESA_CONSUMER_SECRET",
        "MPESA_SHORTCODE",
        "MPESA_PASSKEY",
    )
    for blank in (" ", "\t", "\n"):
        for name in names:
            _set_credentials(monkeypatch)
            monkeypatch.delenv("MPESA_ENVIRONMENT", raising=False)
            monkeypatch.setenv(name, blank)
            try:
                MpesaClient.from_env()
            except ValueError as exc:
                assert name in str(exc), (name, repr(blank), str(exc))
            else:
                raise AssertionError(
                    f"expected ValueError naming {name} for {blank!r}"
                )


def test_from_env_accepts_environment_spellings(monkeypatch):
    _set_credentials(monkeypatch)
    for raw, expected in (("", "sandbox"), ("sandbox", "sandbox"),
                          ("production", "production"), ("prod", "production")):
        monkeypatch.setenv("MPESA_ENVIRONMENT", raw)
        client = MpesaClient.from_env()
        assert client._cfg.environment.name.lower() == expected
        client.close()


def test_from_env_argument_overrides_environment_variable(monkeypatch):
    _set_credentials(monkeypatch)
    monkeypatch.setenv("MPESA_ENVIRONMENT", "sandbox")

    client = MpesaClient.from_env("prod")
    assert client._cfg.environment.name.lower() == "production"
    client.close()
