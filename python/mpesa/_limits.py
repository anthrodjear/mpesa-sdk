"""Shared ingestion and streaming guards (single source of truth).

This is the BYTE-CAP module: it bounds how many bytes a wire body may carry
before any decode. Per-merchant amount ceilings (``max_per_transaction`` /
``max_per_day``, KES rather than bytes) live in the separate
``mpesa/limits.py`` module -- different name, different subject, and the two
are never consulted together.

Every Daraja-facing reader in this package enforces the SAME 1 MiB bound
(Go ``maxResponseLen`` / TS ``MAX_RESPONSE_LEN`` parity):

* :data:`MAX_BODY_BYTES` -- the cap, measured in BYTES, not characters.
  A ``str`` body of 1M CJK characters is ~3 MiB on the wire and must not
  bypass a char-count check, so :func:`check_body_size` measures ``str``
  input as ``len(data.encode("utf-8"))`` while ``bytes``/``bytearray``
  input is measured directly.
* :func:`check_body_size` -- pre-parse gate used by the callback, result
  and sync-response models before ``json.loads``.
* :func:`read_capped` (alias :func:`_read_capped`) -- bounded streaming
  reader shared by ``auth.TokenManager._refresh`` and
  ``client.MpesaClient._send`` (previously near-identical ``iter_content``
  cap loops in both places). Reads at most ``MAX_BODY_BYTES + 1`` bytes
  via ``iter_content`` -- Go ``LimitReader`` parity -- so a gzip bomb
  aborts mid-stream instead of being fully materialised by a pre-read
  ``.content`` access. An optional monotonic ``deadline`` marks the TOTAL
  read budget (slowloris defence): the watchdog cannot interrupt a blocked
  read, so the per-read socket timeout bounds each wait and the typed
  TimeoutError may arrive up to one read timeout late. The socket is released in
  ``finally`` so abort paths never leak connections.

Usage::

    from ._limits import MAX_BODY_BYTES, check_body_size, read_capped

    check_body_size(raw, "callback body")   # raises ValueError when over cap
    body = read_capped(response, "oauth/v1/generate response")
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from typing import Protocol

__all__ = ["MAX_BODY_BYTES", "check_body_size", "read_capped", "_read_capped"]

#: Ingestion cap in BYTES (Go maxResponseLen / TS MAX_RESPONSE_LEN parity).
MAX_BODY_BYTES = 1_048_576


def check_body_size(data: bytes | bytearray | str,
                    label: str = "response body") -> None:
    """Reject bodies over :data:`MAX_BODY_BYTES`, measured in UTF-8 bytes.

    ``bytes``/``bytearray`` input is measured directly; ``str`` input is
    measured as ``len(data.encode("utf-8"))`` so multi-byte payloads
    (e.g. 400k CJK chars ~= 1.2 MiB) cannot smuggle up to 4x the intended
    bound past a char-count check. Anything else (already-decoded dicts)
    is unchecked -- the gate only applies to raw wire bodies.

    Args:
        data: Raw wire body (bytes, bytearray or str).
        label: Human context interpolated into the error, e.g.
            ``"callback body"`` or ``"STKPushResponse response"``.

    Raises:
        ValueError: if the byte size exceeds :data:`MAX_BODY_BYTES`.

    Example::

        check_body_size(raw, "callback body")
    """
    if isinstance(data, (bytes, bytearray)):
        size = len(data)
    elif isinstance(data, str):
        size = len(data.encode("utf-8"))
    else:  # decoded dicts carry no wire size: nothing to gate.
        return
    if size > MAX_BODY_BYTES:
        raise ValueError(
            f"mpesa: {label} exceeds {MAX_BODY_BYTES} bytes")


class _StreamableResponse(Protocol):
    """The exact streaming-response contract :func:`read_capped` consumes.

    STRUCTURAL, NOT NOMINAL: the real ``requests.Response`` satisfies it,
    and so does every duck-typed fake in this suite (``iter_content`` plus
    ``close``, nothing else) -- which is why the oversize abort below
    happens before any ``.content``/``.json`` access and stays silent
    about the rest of the response object. Replacing the old ``Any`` at
    this SDK boundary gives a type checker a real contract to check
    against, while the RUNTIME is unchanged: a plain ``Protocol`` performs
    no runtime check (it is not ``runtime_checkable``) and no
    ``isinstance``/``issubclass`` call is made against it anywhere.
    """

    def iter_content(self, chunk_size: int) -> Iterator[bytes]:
        """Yield decoded chunks of at most *chunk_size* bytes."""
        ...

    def close(self) -> None:
        """Release the underlying connection (abort paths included)."""
        ...


def read_capped(response: _StreamableResponse, label: str,
                deadline: float | None = None) -> bytes:
    """Stream at most ``MAX_BODY_BYTES + 1`` bytes from *response*.

    The shared bounded reader for the OAuth leg (auth.py) and the
    business leg (client.py): accumulates ``iter_content`` chunks,
    aborts with ``ValueError`` the moment the total passes the cap
    (BEFORE any ``json`` parse, so oversize bodies never reach the
    decoder), and always releases the connection via ``response.close()``
    in ``finally`` -- including the abort path.

    An optional monotonic *deadline* (an absolute ``time.monotonic()``
    instant) adds a total read budget on top of the byte cap. The
    per-read socket timeout bounds ONE blocked read only: a slowloris peer
    that trickles sub-timeout bytes can keep ``iter_content`` open past the
    deadline while staying under the byte cap. A watchdog timer MARKS expiry
    at the deadline and best-effort closes the response; closing from
    another thread does NOT reliably interrupt a read already blocked in the
    socket, so the surfaced ``TimeoutError`` can arrive up to roughly one
    per-read socket timeout after the deadline (bounded overrun -- about 2x
    when the deadline is short relative to that timeout). The expired flag
    is checked before/after the stream and on any transport exception, so a
    raw connection error is surfaced as a typed ``TimeoutError`` instead.
    ``TimeoutError`` is distinct from the oversize ``ValueError`` so callers
    never mislabel a timeout as a big body.

    Plain ``bytes`` are returned instead of the ``Response`` because
    ``requests.Response.content`` is a getter-only property; callers must
    read status/headers off *response* themselves (safe after close --
    they are already materialised).

    Args:
        response: Streamed HTTP response satisfying the small
            :class:`_StreamableResponse` structural contract --
            ``iter_content`` and ``close`` (real ``requests.Response`` or
            a duck-typed fake, both accepted).
        label: Endpoint context for the oversize/timeout error, e.g.
            ``"oauth/v1/generate response"`` or ``"/mpesa/stkpush/..."``.
        deadline: Absolute ``time.monotonic()`` instant by which the read
            must finish, or ``None`` (default) to keep the historic
            byte-cap-only behaviour. Optional so existing callers and
            tests that pass just ``(response, label)`` keep working.

    Raises:
        ValueError: if the streamed body exceeds :data:`MAX_BODY_BYTES`.
        TimeoutError: if the deadline passes before the body is fully read.

    Example::

        deadline = time.monotonic() + 30.0
        body = read_capped(response, "oauth/v1/generate response",
                           deadline=deadline)
    """
    chunks: list[bytes] = []
    total = 0
    expired = False
    timer: threading.Timer | None = None

    def _expire() -> None:
        # Runs on the watchdog thread: MARK expiry (seen by _check_deadline
        # and the exception handler) and best-effort close the response to
        # release the connection. Closing from another thread does NOT
        # reliably interrupt a read already blocked in the socket -- the
        # per-read socket timeout is what bounds that wait.
        nonlocal expired
        expired = True
        try:
            response.close()
        except Exception:
            pass

    def _check_deadline() -> None:
        if expired or (deadline is not None and time.monotonic() >= deadline):
            raise TimeoutError(f"mpesa: {label} exceeded request deadline")

    try:
        _check_deadline()
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"mpesa: {label} exceeded request deadline")
            timer = threading.Timer(remaining, _expire)
            timer.daemon = True
            timer.start()
        try:
            # Bounded chunks keep byte accounting responsive; the per-read
            # socket timeout bounds a blocked read, the watchdog only marks.
            for chunk in response.iter_content(min(MAX_BODY_BYTES + 1, 65536)):
                _check_deadline()
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_BODY_BYTES:
                    raise ValueError(
                        f"mpesa: {label} exceeds {MAX_BODY_BYTES} bytes")
            _check_deadline()
        except TimeoutError:
            raise
        except Exception as exc:
            if expired:
                raise TimeoutError(
                    f"mpesa: {label} exceeded request deadline") from exc
            raise
    finally:
        if timer is not None:
            timer.cancel()
        response.close()
    return b"".join(chunks)


#: Back-compat alias: the task-level name for the shared streaming reader.
_read_capped = read_capped
