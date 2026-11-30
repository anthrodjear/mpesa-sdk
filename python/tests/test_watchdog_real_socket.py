"""P1 regression: evidence for what the read deadline REALLY does.

The fake-based test at ``test_audit_regression.py`` closes from a
``close()`` that unblocks a threading.Event -- a real socket does not work
that way. This file drives a genuine ``requests`` streaming GET against a
local TCP server that trickles a few bytes and then stalls, proving the
typed ``TimeoutError`` is surfaced within roughly one per-read socket
timeout of the deadline (bounded overrun), not that a Timer thread can
interrupt a blocked read.
"""

import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa._limits import read_capped


def test_read_capped_docstring_describes_the_actual_watchdog_mechanism():
    """The old 'INTERRUPTS the blocked read' claim was false on a socket."""
    doc = read_capped.__doc__ or ""
    normalized = " ".join(doc.split())  # the old claim is line-wrapped
    assert "INTERRUPTS the blocked read" not in normalized
    assert "MARKS expiry" in doc
    assert "per-read socket timeout" in doc
    assert "another thread" in doc


def _serve_trickle(listener, release):
    conn, _ = listener.accept()
    with conn:
        conn.sendall(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: keep-alive\r\n\r\n"
            b"5\r\nhello\r\n")
        release.wait(5.0)  # stall far longer than the socket read timeout


def test_real_socket_trickle_surfaces_a_bounded_timeout_error():
    """A real trickling socket must still surface a typed TimeoutError.

    Deadline 0.05 s, per-read socket timeout 0.5 s: the watchdog MARKS
    expiry but cannot interrupt a blocked read from another thread, so the
    error arrives at roughly one socket timeout later (~2x overrun). The
    server stalls for 5 s, so an unbounded read would fail this assertion.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    release = threading.Event()
    server = threading.Thread(target=_serve_trickle,
                              args=(listener, release), daemon=True)
    server.start()
    session = requests.Session()
    try:
        response = session.get(
            f"http://127.0.0.1:{listener.getsockname()[1]}/slow",
            stream=True, timeout=(2.0, 0.5))
        started = time.monotonic()
        with pytest.raises(TimeoutError, match="exceeded request deadline"):
            read_capped(response, "real slowloris response",
                        deadline=started + 0.05)
        elapsed = time.monotonic() - started
        assert elapsed < 2.0, f"unbounded read: {elapsed:.3f}s"
    finally:
        release.set()
        session.close()
        listener.close()
        server.join(timeout=2.0)
