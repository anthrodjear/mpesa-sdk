"""PII scrubbing tolerates gateway-echo split tokens, not just clean ones."""

from __future__ import annotations

from mpesa._redaction import scrub_text
from mpesa.exceptions import MpesaError


def test_msisdn_split_by_zero_width_and_hyphen_is_masked():
    for token in (
        "2547\u200b05912645",
        "2547 05912645",
        "2547-05912645",
        "+254712\u200a345678",
        "071234\u00ad5678",
        "2547\ufffd05912645",
    ):
        assert "254705912645" not in scrub_text(token), token
        assert "0706410159" not in scrub_text(token), token
        assert "[REDACTED]" in scrub_text(token), token


def test_msisdn_like_runs_are_not_overmasked():
    assert scrub_text("254 379") == "254 379"
    assert scrub_text("20241231123059") == "20241231123059"
    assert scrub_text("Order42") == "Order42"
    assert scrub_text("2024Q3") == "2024Q3"


def test_receipt_split_by_separator_is_masked():
    assert scrub_text("receipt NLJ7-RT61SV") == "receipt [REDACTED]"
    assert scrub_text("receipt NLJ7\u200bRT61SV") == "receipt [REDACTED]"
    assert scrub_text("receipt NLJ7RT") == "receipt [REDACTED]"
    assert scrub_text("bill_ref_number='INV-001'") == "bill_ref_number='INV-001'"


def test_error_render_is_split_tolerant():
    err = MpesaError(502, "r-1", "500.001.1001", "payer 2547 05912645")
    rendered = str(err)
    assert "254705912645" not in rendered
    assert "[REDACTED]" in rendered


def test_sink_receives_split_tolerant_snippet():
    captured: list[tuple[int, str, bytes]] = []

    def sink(status_code: int, content_type: str, body: bytes) -> None:
        captured.append((status_code, content_type, body))

    body = (
        '{"reason":"payer 2547 \ufffd05912645 receipt NLJ7\ufffdRT61SV"}'
    ).encode("utf-8")
    MpesaError.from_response(502, body, "application/json", error_logger=sink)

    assert len(captured) == 1
    logged = captured[0][2]
    assert b"254705912645" not in logged
    assert b"NLJ7RT61SV" not in logged
    assert b"[REDACTED]" in logged