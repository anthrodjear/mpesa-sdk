# Testing against a mock

The SDK only talks to the two Safaricom hosts. The base-URL allowlist
(`https://sandbox.safaricom.co.ke` / `https://api.safaricom.co.ke`) is a
deliberate security choice: the OAuth leg ships `Basic base64(key:secret)`
to the base URL, so a configurable base URL would let a confused deputy —
or a copied config snippet — point your credentials at an attacker host.
There is **no supported way to repoint the base URL**, and that is not an
oversight.

Instead, every engine exposes a transport/clock injection seam. Use it to
run the SDK against `httptest`, `responses`, or a hand-built fake `fetch`
in your own tests — the SDK code path under test stays identical to
production.

| Engine | Transport seam | Clock seam | Notes |
|--------|---------------|------------|-------|
| Go | `Config.HTTPClient` (`*http.Client`) | `Config.Now` (`func() time.Time`) | Injected `*http.Transport`s are cloned, never mutated; an `InsecureSkipVerify` transport is refused at construction. An opaque custom `RoundTripper`, or a `*http.Transport` with a custom `DialTLS`/`DialTLSContext`, is refused unless `Config.AllowOpaqueHTTPTransport` is set (and pinning still refuses custom transports) |
| Python | `Config.http_client` (`requests.Session`) | `Config.now` (`Callable[[], datetime]`) | The client **clones** the injected session and forces `verify=True`, `trust_env=False`, `auth=None` on its own copy. Credential-bearing default headers (Authorization, Cookie, API-key/token headers) are stripped, non-sensitive custom headers are snapshot-copied, the caller's cookies are not forwarded (fresh empty jar), `hooks`/`params` are dropped, standard `HTTPAdapter`s are pool-isolated with `Retry(total=0, redirect=0)`, and non-standard adapters pass by reference (documented trust transfer). Your global session keeps its behavior and can never pick up netrc/env credentials |
| TypeScript | `MpesaClientOptions.fetch` | `MpesaClientOptions.now` | A custom `fetch` must honor `signal` (the body-cap reader races each read against the abort signal) and must honor the client's `redirect: "error"` (a wrapper that follows or overrides redirects re-opens 307/308 credential replay). It must also preserve TLS verification: the client refuses construction and credential-bearing dispatch when `NODE_TLS_REJECT_UNAUTHORIZED` disables verification |

## Recipe

```go
// Imports: net/http, net/http/httptest, net/url, testing, time,
// mpesa "github.com/anthrodjear/mpesa-sdk/go".
//
// Rewrite the SDK's fixed Safaricom URLs to an in-process httptest server.
// Only string and *http.Transport fields (plus Unwrap) keep this inspectable,
// so NewClient accepts it without AllowOpaqueHTTPTransport.
type rewriteTransport struct {
	baseScheme string
	baseHost   string
	inner      *http.Transport
}

func (t rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = t.baseScheme
	clone.URL.Host = t.baseHost
	clone.Host = t.baseHost
	return t.inner.RoundTrip(clone)
}

// Unwrap lets the SDK's transport inspection reach the real *http.Transport.
func (t rewriteTransport) Unwrap() http.RoundTripper { return t.inner }

func TestAgainstMock(t *testing.T) {
	fixedTime := time.Date(2021, 6, 28, 9, 24, 8, 0, time.UTC)
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":"3599"}`))
	})
	// Register the business paths the SDK requests under /mpesa/... here.
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base, _ := url.Parse(srv.URL) // http://127.0.0.1:<port>

	cfg := mpesa.Config{
		ConsumerKey:    "test-key",    // required — never use real credentials
		ConsumerSecret: "test-secret", // required
		Shortcode:      "174379",
		Passkey:        "test-passkey",
		Environment:    mpesa.Sandbox,
		Now:            func() time.Time { return fixedTime }, // removes time.Sleep
		HTTPClient: &http.Client{
			Transport: rewriteTransport{
				baseScheme: base.Scheme,
				baseHost:   base.Host,
				inner:      &http.Transport{},
			},
		},
	}
	c, err := mpesa.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// call c.STKPush(ctx, req) etc. against the mock
}
```

`httptest.Server.Client()` is **not** usable here: its transport only rewrites
`example.com` hosts and still resolves `sandbox.safaricom.co.ke` via real DNS.
Rewrite the request inside a `RoundTripper` (as above) instead. A bare
`RoundTripperFunc`/closure transport has no inspectable inner transport and is
refused by default — if you prefer one, set
`Config.AllowOpaqueHTTPTransport: true` and own TLS verification (a test double talking to a local HTTP server
does not send real credentials, but never ship that flag with live keys). An
injected `*http.Transport` with a custom `DialTLS`/`DialTLSContext` is likewise
treated as opaque and refused unless `AllowOpaqueHTTPTransport` is set.

```python
import requests
from mpesa import Config

# Mount a mock adapter on this session (e.g. the `responses` or
# `requests-mock` library), or pass a fake session that implements BOTH
# request() and get() (OAuth uses get(), business calls use request()),
# exposes a truthy `verify` plus `headers`/`adapters` (the client forces
# verify=True on its clone, re-checks it before both legs, and snapshots
# headers/remounts adapters).
session = requests.Session()
cfg = Config(
    consumer_key="test-key",
    consumer_secret="test-secret",
    shortcode="174379",
    passkey="test-passkey",
    http_client=session,               # cloned; credential headers/cookies stripped
    now=lambda: FROZEN_DATETIME,
)
```

```ts
// A custom fetch must honor `signal` AND `redirect: "error"`.
const client = new MpesaClient({
  config,                              // Config needs test credentials (key/secret)
  fetch: myFetchThatSpeaksToTheMock,   // must honor `signal` and refuse redirects
  now: () => FROZEN_MS,
});
```

## What still applies under a mock

- **Client-side limits** (per-transaction ceilings) run before any network
  I/O, so they fire against a mock server too.
- **Callback/result URL SSRF rules** are unchanged: a `CallBackURL`
  pointing at loopback/private space is rejected regardless of transport.
- **The 1 MiB response cap** applies to whatever the seam returns, so an
  oversize mock body produces the same typed 413 as a hostile gateway.
- **TLS guards** still apply at construction and before credential-bearing
  dispatch; a mock seam does not disable them.

If your tests need to exercise a non-Safaricom **base URL**, that is a
deliberate non-goal — inject the transport instead and keep the allowlist
doing its job.
