"""Tests for mpesa.exceptions -- hostile-input safety and envelope parsing.

Mirrors the intent of go/errors_test.go: the wire envelope parses cleanly,
hostile bodies are sanitized to single capped lines, HTML pages yield a
diagnostic, and from_response never raises on garbage bytes.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa.coercion import coerce_str
from mpesa.exceptions import (
    _MAX_SNIPPET_CHARS,
    MpesaError,
    _diagnostic_body,
    _envelope_value,
)

ENVELOPE = (
    b'{"requestId":"43169-3253970-1","errorCode":"500.001.1001",'
    b'"errorMessage":"[MerchantValidate] - Wrong credentials"}'
)


def test_envelope_parse_and_str():
    err = MpesaError.from_response(500, ENVELOPE, "application/json")
    assert err.status_code == 500
    assert err.request_id == "43169-3253970-1"
    assert err.error_code == "500.001.1001"
    assert err.error_message == "[MerchantValidate] - Wrong credentials"
    rendered = str(err)
    assert rendered.startswith("mpesa: HTTP 500 ")
    assert (
        "[MerchantValidate] - Wrong credentials [500.001.1001] "
        "requestId=43169-3253970-1" in rendered
    )


def test_hostile_field_single_line_capped():
    # Control runes travel as valid JSON escapes (\u001b, \n, \x07, ZWSP);
    # after decoding they must be stripped and the field capped at 512.
    evil = "\x1b[31mred\x1b[0m\nsecond\x07line\u200b(zwsp)" + "A" * 600
    body = json.dumps({"requestId": evil}).encode("utf-8")
    err = MpesaError.from_response(400, body)
    assert err.error_code is None
    assert err.error_message is None
    rid = err.request_id
    assert rid is not None
    assert len(rid) == 512, "field must be capped at exactly 512 chars"
    for forbidden in ("\x1b", "\n", "\r", "\x07", "\u200b"):
        assert forbidden not in rid


def test_html_page_diagnostic():
    page = b"<html><body>Request blocked by WAF</body></html>"
    err = MpesaError.from_response(502, page, "text/html; charset=utf-8")
    assert err.request_id is None
    assert err.error_code is None
    # Caller-facing text is GENERIC (go/errors.go parity): the upstream
    # body must never travel inside the exception, because any
    # logger.exception() on the path would ship it off-box.
    assert err.error_message == "unexpected error response from gateway"
    assert "WAF" not in str(err)
    assert str(err).startswith("mpesa: HTTP 502 unexpected error response")


def test_unparseable_body_diagnostics_are_opt_in_only():
    """The raw body reaches the OPT-IN logger and nothing else."""
    page = b"<html><body>Request blocked by WAF</body></html>"
    seen: list[tuple] = []

    def sink(status_code, content_type, body):
        seen.append((status_code, content_type, body))

    err = MpesaError.from_response(502, page, "text/html; charset=utf-8",
                                   error_logger=sink)
    assert "WAF" not in str(err)                     # still generic for callers
    assert seen == [(502, "text/html; charset=utf-8", page)]

    # Default (no logger): diagnostics are DISCARDED, not stashed anywhere.
    err_default = MpesaError.from_response(502, page, "text/html; charset=utf-8")
    assert err_default is not err
    assert "WAF" not in str(err_default)
    assert vars(err_default) == vars(MpesaError.from_response(502, page))


def test_error_logger_that_raises_never_masks_the_typed_error():
    def exploding_sink(status_code, content_type, body):
        raise RuntimeError("logger is down")

    err = MpesaError.from_response(500, b"<html>oops</html>", "text/html",
                                   error_logger=exploding_sink)
    assert err.status_code == 500
    assert err.error_message == "unexpected error response from gateway"


def test_from_response_never_raises_on_garbage():
    cases = [
        b"",
        b"\xff\xfe\x00garbage",
        b"{not json at all",
        b"[1, 2, 3]",
        b'"plain string"',
        b'{"requestId": 123, "errorCode": null}',
        b"\xef\xbb\xbf{\"requestId\":\"bom-prefixed\"}",
        bytes(range(256)),
    ]
    for i, blob in enumerate(cases):
        err = MpesaError.from_response(400 + i, blob)
        assert isinstance(err, MpesaError)
        assert isinstance(str(err), str)


# ---------------------------------------------------------------------------
# Envelope members that arrive as non-strings (D1)
# ---------------------------------------------------------------------------

def test_numeric_error_code_survives_as_its_wire_string():
    """A bare-number ``errorCode`` must not be DROPPED.

    The gateway sends ``"errorCode": 401`` as a number in some captures.
    Go's ``FlexString`` (go/coercion.go:23-47) coerces it to ``"401"`` and
    TypeScript's ``coerceEnvelopeField`` (typescript/src/errors.ts:59) does
    the same, so Python dropping the member made one engine lose the
    gateway's error code while the other two kept it.

    The 401 RETRY is not what this is about: the retry probe keys on the
    DOTTED code ``"401.003.01"`` (mpesa/client.py), which a bare number
    never matched in any engine.
    """
    body = json.dumps({"requestId": "r-1", "errorCode": 401,
                       "errorMessage": "Invalid token"}).encode("utf-8")
    err = MpesaError.from_response(401, body, "application/json")
    assert err.error_code == "401"
    # The other members are untouched by the coercion.
    assert err.request_id == "r-1"
    assert err.error_message == "Invalid token"


def test_boolean_envelope_member_becomes_its_json_text():
    """``true``/``false`` are rendered as JSON text, not dropped."""
    body = json.dumps({"requestId": "r-1", "errorCode": True,
                       "errorMessage": "boom"}).encode("utf-8")
    err = MpesaError.from_response(400, body, "application/json")
    assert err.error_code == "true"

    body = json.dumps({"requestId": "r-1", "errorCode": False,
                       "errorMessage": "boom"}).encode("utf-8")
    err = MpesaError.from_response(400, body, "application/json")
    assert err.error_code == "false"


def test_null_envelope_member_counts_as_absent():
    """A JSON null is absence, not the literal text "None"."""
    body = json.dumps({"requestId": "r-1", "errorCode": None,
                       "errorMessage": "boom"}).encode("utf-8")
    err = MpesaError.from_response(400, body, "application/json")
    assert err.error_code is None
    assert err.request_id == "r-1"
    assert err.error_message == "boom"


@pytest.mark.parametrize("member", [[1, 2], {"a": 1}])
def test_non_scalar_envelope_member_counts_as_absent_while_others_survive(member):
    """An array/object member is absent; the OTHER members survive.

    This is the documented divergence with Go (see
    contract/known-divergences.md): Go's ``FlexString`` rejects an array or
    an object as a HARD error, so the WHOLE envelope is lost there, while
    Python keeps the survivors.
    """
    body = json.dumps({"requestId": "r-1", "errorCode": member,
                       "errorMessage": "boom"}).encode("utf-8")
    err = MpesaError.from_response(400, body, "application/json")
    assert err.error_code is None
    assert err.request_id == "r-1"
    assert err.error_message == "boom"


def test_envelope_coercion_agrees_with_coerce_str_on_scalars():
    """The local envelope helper and the shared coercion agree on the
    scalars listed here.

    That is the WHOLE claim: the two are not the same function, and every
    case this test does NOT list either AGREES with the envelope helper or
    is pinned as a KNOWN DIFFERENCE in
    ``test_envelope_coercion_known_differences_from_coerce_str`` -- the
    differences are pinned there, not hidden here.
    """
    cases = ["401", "Invalid token", 401, 0, 3599.0, 1.5, -7, True, False,
             None]
    for raw in cases:
        assert _envelope_value(raw) == (coerce_str(raw) or ""), raw


def test_envelope_coercion_known_differences_from_coerce_str():
    """Every known difference between the two coercions, named and pinned.

    ``coerce_str`` is the general-purpose wire-value canonicaliser;
    ``_envelope_value`` is the member-level half of the error envelope's
    contract. They are deliberately not interchangeable, so each known
    difference -- and the one case where the two now AGREE -- is
    asserted here rather than left for a reader to rediscover:

    * WHITESPACE-PADDED STRING -- ``coerce_str`` trims it, the envelope
      helper passes it through untouched (the envelope carries a trace
      id, not a canonicalisable value).
    * NON-FINITE FLOAT -- ``coerce_str`` renders NaN/Infinity as
      "nan"/"inf", the envelope helper treats the member as ABSENT so it
      can never reach the caller as text.
    * CONTAINER -- ``coerce_str`` renders a map or a list as compact JSON,
      the envelope helper treats the member as ABSENT: an envelope member
      is a SCALAR field, and a JSON document delivered as one would reach
      the caller inside a scalar field's text.
    * OVER-LONG STRING -- ``coerce_str`` truncates at 4096 characters, the
      envelope helper passes the string through whole. The envelope path
      does bound the member, but at a DIFFERENT limit (512, in
      ``_sanitize``), so the two functions do not agree on the cap.
    * OUT-OF-MAGNITUDE INTEGRAL FLOAT -- the two AGREE ("1e+30"):
      beyond +/-2**53 both fall back to ``repr``, so the envelope never
      prints the ~19 spurious digits of ``str(int(1e30))``.
    """
    # Whitespace-padded string: the trimming difference.
    assert _envelope_value("  x  ") == "  x  "
    assert coerce_str("  x  ") == "x"

    # Non-finite float: absence in the envelope, text in coerce_str.
    assert _envelope_value(float("nan")) == ""
    assert _envelope_value(float("inf")) == ""
    assert coerce_str(float("nan")) == "nan"
    assert coerce_str(float("inf")) == "inf"

    # Container: absence in the envelope, compact JSON in coerce_str.
    assert _envelope_value({"a": 1}) == ""
    assert coerce_str({"a": 1}) == '{"a":1}'
    assert _envelope_value([1, 2]) == ""
    assert coerce_str([1, 2]) == "[1,2]"

    # Over-long string: the envelope passes it whole, coerce_str truncates.
    overlong = "a" * 5000
    assert len(_envelope_value(overlong)) == 5000
    assert len(coerce_str(overlong)) == 4096

    # Out-of-magnitude integral float: the two agree on the honest
    # repr() rendering (the D1-era 31-digit expansion is gone).
    assert _envelope_value(1e30) == "1e+30"
    assert coerce_str(1e30) == "1e+30"


def test_out_of_magnitude_integral_float_is_not_expanded():
    """An integral float beyond 2**53 must not be turned into digits.

    ``str(int(1e30))`` prints 31 digits carrying ~19 spurious ones
    ("1000000000000000019884624838656") -- exactly the corruption the
    coercion module's magnitude rule exists to prevent. The envelope
    helper mirrors ``coerce_str``: within +/-2**53 the integer text is
    produced, beyond it the honest ``repr`` rendering wins.
    """
    assert _envelope_value(1e30) == "1e+30"
    assert _envelope_value(1e30) != "1000000000000000019884624838656"
    assert _envelope_value(3599.0) == "3599"
    assert _envelope_value(2 ** 53) == str(2 ** 53)

    # End to end: the member survives as its repr form, not as digits.
    body = json.dumps({"requestId": "r-1", "errorCode": 1e30,
                       "errorMessage": "boom"}).encode("utf-8")
    err = MpesaError.from_response(400, body, "application/json")
    assert err.error_code == "1e+30"
    assert err.request_id == "r-1"
    assert err.error_message == "boom"


def test_non_finite_float_member_counts_as_absent():
    """``NaN`` / ``Infinity`` are absence, not the text "nan"/"inf".

    Python's ``json`` decoder accepts the bare ``NaN``/``Infinity``
    literals (Go's and TypeScript's reject them outright), so the
    envelope helper must refuse a non-finite member itself -- the same
    defence in depth ``mpesa.results`` applies to balance floats.
    """
    for literal in ("NaN", "Infinity", "-Infinity"):
        body = ('{"requestId":"r-1","errorCode":%s,"errorMessage":"boom"}'
                % literal).encode("utf-8")
        err = MpesaError.from_response(400, body, "application/json")
        assert err.error_code is None, literal
        assert err.request_id == "r-1"
        assert err.error_message == "boom"


# ---------------------------------------------------------------------------
# The opt-in error_logger sink: sanitize BEFORE the handoff
# ---------------------------------------------------------------------------


def test_error_logger_body_strips_control_and_newline_injection():
    """A hostile body must not carry newlines/escapes into the log sink.

    The sink is developer-facing, but it is still a LOG SINK: a gateway
    WAF page can smuggle CRLF, ANSI colour runs, an OSC window-title
    escape, NUL/DEL bytes and zero-width/paragraph separators, and every
    one of them would inject forged log lines (or corrupt the viewer) in
    whatever the caller configured. Control/format runes are stripped
    before the handoff, and the harmless text survives for diagnostics.
    """
    hostile = (
        b"first line\r\n"
        b"\x1b[31mRED\x1b[0m"
        b"\x00\x07\x7f"
        b"\x1b]0;window-title\x07"
    ) + "zwsp\u200bsep\u2028end".encode("utf-8")
    seen: list[tuple] = []

    def sink(status_code, content_type, body):
        seen.append((status_code, content_type, body))

    err = MpesaError.from_response(502, hostile, "text/html; charset=utf-8",
                                   error_logger=sink)
    assert len(seen) == 1
    status_code, content_type, body = seen[0]
    assert (status_code, content_type) == (502, "text/html; charset=utf-8")
    assert isinstance(body, bytes)           # signature is unchanged
    text = body.decode("utf-8")
    for forbidden in ("\r", "\n", "\x1b", "\x00", "\x07", "\x7f",
                      "\u200b", "\u2028"):
        assert forbidden not in text, forbidden
    for kept in ("first line", "RED", "window-title"):
        assert kept in text
    # The typed error is untouched by the diagnostics path.
    assert err.status_code == 502
    assert err.error_message == "unexpected error response from gateway"


def test_error_logger_body_is_capped_at_the_snippet_limit():
    """An unbounded body must reach the sink capped at the snippet limit."""
    seen: list[tuple] = []
    big = b"<html>" + b"A" * 5000 + b"</html>"

    def sink(status_code, content_type, body):
        seen.append((status_code, content_type, body))

    MpesaError.from_response(502, big, "text/html", error_logger=sink)
    assert len(seen) == 1
    (status_code, content_type, body), = seen
    assert len(body) == _MAX_SNIPPET_CHARS
    assert body == b"<html>" + b"A" * (_MAX_SNIPPET_CHARS - 6)


def test_diagnostic_body_caps_bytes_on_a_rune_boundary():
    """The snippet cap is counted in BYTES (Go ``maxSnippetBytes`` parity).

    A 300-rune body of two-byte runes must return exactly
    ``_MAX_SNIPPET_CHARS`` bytes with the straddling rune DROPPED, not cut
    in half -- a half-rune tail would be undecodable garbage in the sink.
    """
    body = _diagnostic_body(("é" * 300).encode("utf-8"))
    assert len(body) == _MAX_SNIPPET_CHARS
    assert body == ("é" * 100).encode("utf-8")
    body.decode("utf-8")                      # no rune was sliced


def test_error_logger_body_scrubs_msisdn_and_receipt():
    """Customer MSISDNs and receipt tokens are masked before the sink.

    A gateway page often echoes the payer's number and the transaction
    receipt back inside the body. The developer who opted in to log
    diagnostics did not thereby opt in to writing customer PII, so the
    same scrubber as the exception text runs over the snippet first.
    """
    body = (b'{"reason":"payer 254712345678 receipt NLJ7RT61SV '
            b'failed to pay"}')
    seen: list[tuple] = []

    def sink(status_code, content_type, body):
        seen.append((status_code, content_type, body))

    err = MpesaError.from_response(502, body, "application/json",
                                   error_logger=sink)
    assert len(seen) == 1
    (status_code, content_type, logged), = seen
    assert b"254712345678" not in logged
    assert b"NLJ7RT61SV" not in logged
    assert logged.count(b"[REDACTED]") == 2
    assert b"payer" in logged                   # diagnostics stay useful
    # The typed error itself is unchanged by the scrub.
    assert err.status_code == 502
    assert err.error_code is None
    assert err.error_message == "unexpected error response from gateway"


def test_error_logger_scrubs_pii_before_applying_the_byte_cap():
    """Masking runs BEFORE truncation, so a straddling token cannot leak.

    The MSISDN starts at byte 194 and the cap is 200 bytes: mask-then-cap
    replaces the whole identifier with ``[REDACTED]`` before truncation, while
    cap-then-mask would keep the first six payer digits and half-expose them.
    """
    body = b"X" * 194 + b" 254712345678"
    seen: list[tuple] = []

    def sink(status_code, content_type, body):
        seen.append((status_code, content_type, body))

    MpesaError.from_response(502, body, "text/plain", error_logger=sink)
    assert len(seen) == 1
    (status_code, content_type, logged), = seen
    assert b"2547" not in logged
    assert logged.endswith(b"[REDA")
    assert len(logged) <= _MAX_SNIPPET_CHARS


@pytest.mark.parametrize("boom", [RuntimeError, ValueError, TypeError])
def test_error_logger_that_raises_still_returns_the_typed_error(boom):
    """A broken sink must never mask the error -- for any Exception type."""

    def exploding_sink(status_code, content_type, body):
        raise boom("sink is down")

    err = MpesaError.from_response(503, b"<html>gateway down</html>",
                                   "text/html", error_logger=exploding_sink)
    assert err.status_code == 503
    assert err.error_code is None
    assert err.request_id is None
    assert err.error_message == "unexpected error response from gateway"
    assert "gateway down" not in str(err)


def test_nil_error_logger_stays_silent():
    """No sink configured: diagnostics are discarded, nothing is stashed."""
    page = b"<html><body>Request blocked by WAF</body></html>"
    err = MpesaError.from_response(502, page, "text/html; charset=utf-8")
    assert err.status_code == 502
    assert err.error_code is None
    assert err.error_message == "unexpected error response from gateway"
    # Nothing leaked onto the instance: same attributes as an error built
    # with no response context at all.
    assert vars(err) == vars(MpesaError.from_response(502, page))
    explicit_nil = MpesaError.from_response(502, page,
                                            "text/html; charset=utf-8",
                                            error_logger=None)
    assert vars(explicit_nil) == vars(err)


def test_envelope_response_never_invokes_the_error_logger():
    """The sink is for NON-envelope bodies only; fields stay untouched."""
    seen: list[tuple] = []

    def sink(status_code, content_type, body):
        seen.append((status_code, content_type, body))

    err = MpesaError.from_response(400, ENVELOPE, "application/json",
                                   error_logger=sink)
    assert seen == []
    assert err.status_code == 400
    assert err.error_code == "500.001.1001"
    assert err.request_id == "43169-3253970-1"
    assert err.error_message == "[MerchantValidate] - Wrong credentials"


def test_logger_diagnostics_do_not_leak_into_the_exception():
    """Configuring the sink changes nothing the caller can observe."""
    page = b"<html><body>Request blocked by WAF</body></html>"
    seen: list[tuple] = []

    def sink(status_code, content_type, body):
        seen.append((status_code, content_type, body))

    err = MpesaError.from_response(502, page, "text/html; charset=utf-8",
                                   error_logger=sink)
    assert len(seen) == 1
    assert vars(err) == vars(
        MpesaError.from_response(502, page, "text/html; charset=utf-8"))
