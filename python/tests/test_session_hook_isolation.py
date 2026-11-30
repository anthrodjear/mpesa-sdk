"""P2 regression: the injected-session clone must not inherit caller hooks
or default query params.

``requests.Session.prepare_request`` merges session-level ``hooks`` and
``params`` into EVERY prepared request. A response hook left on the SDK's
clone would observe Daraja traffic -- including the injected
``Authorization: Bearer`` header and the full gateway body -- and a
retrying hook on B2C/B2B would be a duplicate-payment hazard. Caller params
would be appended to every OAuth and business call. Both are dropped on
the clone, just like ambient ``auth`` and ``trust_env``.
"""

import io
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import requests
from requests.adapters import HTTPAdapter
from requests.models import Response
from requests.structures import CaseInsensitiveDict
from urllib3.response import HTTPResponse as Urllib3HTTPResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mpesa import MpesaClient
from mpesa.config import Config
from mpesa.requests_sync import STKQueryRequest

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919"
OAUTH_OK = b'{"access_token":"tok-1","expires_in":"3599"}'
STK_QUERY_OK = (
    b'{"ResponseCode":"0","ResponseDescription":"ok","MerchantRequestID":"m",'
    b'"CheckoutRequestID":"ws_CO_1","ResultCode":1032,"ResultDesc":"cancelled"}')


def _client_for(source):
    return MpesaClient(Config(
        consumer_key="k", consumer_secret="s", shortcode="174379",
        passkey=PASSKEY, now=lambda: T0, http_client=source))


class _CannedAdapter(HTTPAdapter):
    """Adapter SUBCLASS, so ``_clone_adapter`` passes it through by reference
    and the SDK clone really dispatches through it. Serves canned bodies and
    records every request that reached the transport.
    """

    def __init__(self, bodies):
        super().__init__()
        self.bodies = list(bodies)
        self.calls = []

    def send(self, request, **kwargs):
        self.calls.append(request)
        body = self.bodies.pop(0)
        response = Response()
        response.status_code = 200
        response.reason = "OK"
        response.url = request.url
        response.request = request
        response.headers = CaseInsensitiveDict(
            {"content-type": "application/json"})
        response.raw = Urllib3HTTPResponse(
            body=io.BytesIO(body), status=200, preload_content=False,
            headers={"content-type": "application/json"})
        return response


def test_clone_drops_caller_hooks_and_params_containers():
    """The clone owns fresh EMPTY containers; later caller edits cannot
    reach them (same isolation rule as auth=None / trust_env=False)."""
    source = requests.Session()
    source.hooks["response"].append(lambda response, **kwargs: response)
    source.params = {"caller": "original"}
    client = _client_for(source)
    clone = client._session

    assert clone.hooks is not source.hooks
    assert clone.hooks.get("response", []) == []
    assert clone.params is not source.params
    assert clone.params == {}

    source.hooks["response"].append(lambda response, **kwargs: response)
    source.params["caller"] = "mutated"
    assert clone.hooks.get("response", []) == []
    assert clone.params == {}
    client.close()


def test_caller_response_hook_never_fires_on_sdk_traffic():
    """A real requests.Session hook must NOT observe the OAuth GET or the
    business POST, and caller params must NOT be appended to either URL."""
    adapter = _CannedAdapter([OAUTH_OK, STK_QUERY_OK])
    source = requests.Session()
    source.mount("https://", adapter)
    seen = []

    def caller_hook(response, **kwargs):
        seen.append(response)
        return response

    source.hooks["response"].append(caller_hook)
    source.params = {"caller": "leak"}
    client = _client_for(source)
    try:
        client.stk_query(STKQueryRequest(
            business_short_code="174379", checkout_request_id="ws_CO_1"))
    finally:
        client.close()

    # Proof that SDK traffic actually happened on this session.
    assert len(adapter.calls) == 2  # OAuth GET + business POST
    assert seen == []               # caller hook observed neither
    assert all("caller" not in req.url for req in adapter.calls)
