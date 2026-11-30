"""Pins for the behaviour-neutral typing modernisation (floor >= 3.11).

The Python modules were modernised without touching behaviour:
``typing.Optional``/``typing.Callable`` became PEP 604 unions over
``collections.abc.Callable``, module-level aliases became
``typing.TypeAlias`` (PEP 613), redundant quotes were dropped where
``from __future__ import annotations`` already made annotations lazy, and
the ``Any`` at ``mpesa._limits.read_capped``'s response boundary became a
minimal structural ``Protocol``.

Every one of those is INVISIBLE at runtime, which is exactly why each can
regress silently: a dropped quote that used to hide a missing name, an
alias with a typo that only fails when a caller annotates their own sink,
or a ``Protocol`` somebody turns into an ``isinstance`` gate that rejects
the duck-typed fakes this suite is built on. These tests pin the
observable surface of that modernisation so the next refactor cannot
quietly break it -- no wire or API behaviour is asserted here.
"""

from __future__ import annotations

import sys
import types
import typing
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import mpesa._limits as _limits_mod
import mpesa.auth as auth_mod
import mpesa.callbacks as callbacks_mod
import mpesa.config as config_mod
import mpesa.enums as enums_mod
import mpesa.exceptions as exceptions_mod
import mpesa.responses as responses_mod
import mpesa.results as results_mod

#: Accepted origins for "X or None": ``typing.Optional[X]`` reports
#: ``typing.Union`` while the PEP 604 ``X | None`` spelling reports
#: ``types.UnionType``. The pins below check the CONTRACT (a union that
#: admits ``None``), so either spelling passes -- only a broken annotation
#: (an unresolved name, or a non-optional field) fails.
_UNION_ORIGINS = (typing.Union, types.UnionType)

T0 = datetime(2000, 1, 1, 12, 0, tzinfo=timezone.utc)


class BareResponse:
    """``iter_content`` + ``close`` ONLY: no ``.content``, ``.status_code``,
    ``.headers`` or ``.json`` -- the structural minimum ``read_capped``
    consumes, and the shape of every fake in this suite.
    """

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.closed = 0

    def iter_content(self, chunk_size):
        assert isinstance(chunk_size, int) and chunk_size > 0
        yield from self._chunks

    def close(self):
        self.closed += 1


class _VerifyingSession:
    """Duck-typed session: ``verify=True`` and no network leg."""

    verify = True

    def get(self, *args, **kwargs):  # pragma: no cover - never reached
        raise AssertionError("this test must not touch the network")


# ---------------------------------------------------------------------------
# read_capped's response boundary: Protocol, not Any
# ---------------------------------------------------------------------------

def test_read_capped_boundary_is_the_streaming_protocol():
    hints = typing.get_type_hints(_limits_mod.read_capped)
    assert hints["response"] is _limits_mod._StreamableResponse
    assert hints["response"] is not typing.Any
    assert hints["label"] is str
    assert hints["deadline"] == float | None
    assert hints["return"] is bytes


def test_streaming_protocol_is_not_runtime_checkable():
    """Structural at type-check time ONLY.

    ``read_capped`` never type-checks its response object, and the Protocol
    must stay that way: an ``isinstance`` gate (which requires
    ``@runtime_checkable``) would reject every duck-typed fake. Protocols
    raise ``TypeError`` on ``isinstance`` unless decorated, so this also
    fails loudly if someone decorates it and adds such a gate later.
    """
    with pytest.raises(TypeError):
        isinstance(BareResponse([b"{}"]), _limits_mod._StreamableResponse)


def test_read_capped_still_accepts_a_duck_typed_response():
    """The functional half of the Protocol pin: the minimal fake streams."""
    resp = BareResponse([b'{"a":', b'1}'])
    assert _limits_mod.read_capped(resp, "probe response") == b'{"a":1}'
    assert resp.closed == 1          # released on the success path too


def test_read_capped_rejects_oversize_without_touching_content_attr():
    """Oversize bodies abort mid-stream: no ``.content``/``.json`` probing."""
    over = b'{"x":"' + b"A" * (1 << 20) + b'"}'
    resp = BareResponse([over[:700_000], over[700_000:]])
    assert not hasattr(resp, "content")
    with pytest.raises(ValueError, match="exceeds 1048576 bytes"):
        _limits_mod.read_capped(resp, "probe response")
    assert resp.closed == 1


# ---------------------------------------------------------------------------
# TypeAlias + collections.abc.Callable + PEP 604 unions
# ---------------------------------------------------------------------------

def test_security_event_sink_alias_resolves_for_emitter_and_config():
    import collections.abc

    sink = config_mod.SecurityEventSink
    assert sink == collections.abc.Callable[[config_mod.SecurityEvent], None]
    for owner in (config_mod._SecurityEventEmitter.configure,
                  config_mod.configure_security_event_sink):
        assert typing.get_type_hints(owner)["sink"] == sink | None
    assert typing.get_type_hints(config_mod.Config)[
        "security_event_sink"] == sink | None
    # A registered sink still receives ONE SecurityEvent and nothing else.
    seen = []
    config_mod.configure_security_event_sink(seen.append)
    try:
        config_mod.emit_security_event("probe", service="oauth", outcome="ok")
    finally:
        config_mod.configure_security_event_sink(None)
    assert len(seen) == 1 and seen[0].event == "probe"
    assert isinstance(seen[0], config_mod.SecurityEvent)


def test_error_logger_alias_resolves_and_the_sink_contract_holds():
    import collections.abc

    assert exceptions_mod.ErrorLogger == collections.abc.Callable[
        [int, str, bytes], None]
    hints = typing.get_type_hints(exceptions_mod.MpesaError.from_response)
    assert hints["error_logger"] == exceptions_mod.ErrorLogger | None
    assert typing.get_origin(hints["error_logger"]) in _UNION_ORIGINS
    # Functional: the opt-in sink still receives (status, content type,
    # sanitized bytes) and the hostile body never reaches the error text.
    seen = []

    def sink(status_code, content_type, body):
        seen.append((status_code, content_type, body))

    err = exceptions_mod.MpesaError.from_response(
        502, b"<html>\x1b[31mWAF</html>", "text/html", sink)
    assert err.error_message == "unexpected error response from gateway"
    assert len(seen) == 1
    status_code, content_type, body = seen[0]
    assert status_code == 502 and content_type == "text/html"
    assert isinstance(body, bytes) and b"\x1b" not in body


def test_token_manager_optional_clock_hints_are_pep604_unions():
    hints = typing.get_type_hints(auth_mod.TokenManager.__init__)
    for name in ("now", "monotonic"):
        args = typing.get_args(hints[name])
        assert type(None) in args, name
        assert typing.get_origin(hints[name]) in _UNION_ORIGINS, name
    # An injected clock still drives the manager (no network leg here).
    calls = []
    tm = auth_mod.TokenManager(
        _VerifyingSession(), "https://sandbox.safaricom.co.ke", "k", "s",
        now=lambda: calls.append(T0) or T0)
    assert tm.generation == 0
    assert callable(tm.get_token)
    assert callable(tm.refresh_after_invalid_token)
    assert callable(tm.get_token_with_gen)


# ---------------------------------------------------------------------------
# Unquoted annotations: only safe if every name still resolves
# ---------------------------------------------------------------------------

def test_unquoted_annotations_resolve_for_every_refactored_callable():
    """Each of these lost its quotes; each must still evaluate."""
    callables = (
        auth_mod.TokenManager.__init__,
        auth_mod.TokenManager.get_token_with_gen,
        auth_mod.TokenManager.refresh_after_invalid_token,
        auth_mod.TokenManager._single_flight,
        callbacks_mod.StkCallbackResult.from_json,
        callbacks_mod.StkCallbackResult.amount,
        callbacks_mod.StkCallbackResult.verify_amount,
        results_mod.AsyncResult.from_json,
        results_mod.AsyncResult.amount,
        results_mod.AsyncResult.verify_amount,
        results_mod.parse_balance_segments,
        responses_mod._Response.from_json,
        responses_mod.BillAckResponse.from_json,
        responses_mod.OAuthToken.from_json,
        enums_mod.Environment.from_config,
        enums_mod._WireEnum.coerce,
    )
    for func in callables:
        typing.get_type_hints(func)   # NameError on a typo'd/missing name
    assert typing.get_type_hints(
        enums_mod.Environment.from_config)["return"] is enums_mod.Environment
    assert typing.get_type_hints(
        results_mod.AsyncResult.from_json)["return"] is results_mod.AsyncResult
    assert typing.get_type_hints(
        responses_mod.OAuthToken.from_json)["return"] is responses_mod.OAuthToken
    assert typing.get_type_hints(
        auth_mod.TokenManager._single_flight)["return"] == tuple[str, int]


def test_check_body_size_hints_cover_the_union_inputs():
    hints = typing.get_type_hints(_limits_mod.check_body_size)
    args = typing.get_args(hints["data"])
    for arg in (bytes, bytearray, str):
        assert arg in args
    assert type(None) not in args
    assert typing.get_origin(hints["data"]) in _UNION_ORIGINS