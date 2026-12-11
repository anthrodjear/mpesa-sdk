# OAuth Token Generation

> Verifies app identity; issues the Bearer token used by every business endpoint.

## Endpoint

| Env | URL |
|---|---|
| Sandbox | `GET https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials` |
| Production | `GET https://api.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials` |

- Method: **GET** (the only non-POST endpoint). The SDK clients only ever send this to the two hosts above; to point your tests at a mock, inject the transport seams instead of the base URL — see [testing.md](../testing.md).
- Header: `Authorization: Basic base64(CONSUMER_KEY:CONSUMER_SECRET)` — colon separator, no spaces
- Body: none

Credentials come from a Daraja app (per-app; **not publicly fixed**). Generate per environment — sandbox and production apps differ.

## Success Response (HTTP 200)

```json
{
  "access_token": "c9SQxWWhmdVRlyh0zh8gZDTkubVF",
  "expires_in": "3599"
}
```

⚠️ `expires_in` is a **STRING**, typically `"3599"`–`"3600"` seconds. Parse leniently (string OR number).

## Failure

HTTP 400/401 with the standard envelope:

```json
{ "errorCode": "404.001.04", "errorMessage": "Invalid Authentication" }
```

- `404.001.04` — app not found (bad key/secret)
- Wrong-environment credentials → "Invalid Authentication"

### Refresh rate limiting — `mpesa: refresh rate limited ...`

All three engines throttle their own retry loop, so this error comes from the SDK, not
from Safaricom. After **3 consecutive refresh failures**, the client refuses further
**unforced** OAuth attempts for **5 seconds**. All three engines measure that window on a
**monotonic clock** — Go/Python on their runtime monotonic readings
(`time.Since` of the last-failure stamp / `time.monotonic`), TypeScript on
`performance.now()` (the injectable wall clock is used only for token expiry) — so an
NTP/wall-clock step backwards can neither spuriously trip the gate nor re-arm it, and the
wall clock is still what drives token expiry. A refused
(gated) attempt is not an attempt: it neither counts as a failure nor extends the window:

```
mpesa: refresh rate limited after 3 consecutive failures (last attempt 0.412s ago, need 5.0s)
```

The wording is identical in all three engines — only the rendering differs:

- **Go** — the sentinel `ErrRefreshRateLimited` (exported since 0.12.1, `go/errors.go`), joined into the failure with `%w`: classify with `errors.Is(err, mpesa.ErrRefreshRateLimited)`, never by string comparison. The historical message prefix `mpesa: refresh rate limited after 3 consecutive failures (last attempt 412ms ago, need 5s)` is kept byte-for-byte; a `: mpesa: refresh rate limited` suffix is appended.
- **Python** — the same shape as a typed `RefreshRateLimitedError`: `mpesa: refresh rate limited after 3 consecutive failures (last attempt 0.412s ago, need 5.0s)`.
- **TypeScript** — a typed `MpesaError` (status `429`), so the canonical prefix carries the status: `mpesa: HTTP 429 refresh rate limited after 3 consecutive failures (last attempt 412ms ago, need 5000ms)`.

Match each engine its own way — Go on the `ErrRefreshRateLimited` sentinel (`errors.Is`), the others on the typed error — not on the whole string: the elapsed figure is measured from the last
failure instant and changes with each new attempt, and the window renders as a Go `Duration`
(`5s`), Python seconds (`5.0s`) and milliseconds (`5000ms`). `strings.Contains` on the retained prefix still works in Go, but the sentinel is the contract.

| Engine | Threshold | Window | Clock | Constants |
|---|---|---|---|---|
| Go         | 3 failures | 5 s    | monotonic (`time.Since` of `lastRefreshFailureMono`) | `refreshRateLimit` (`go/client.go`) |
| Python     | 3 failures | 5 s    | monotonic (`_last_attempt_mono`, `time.monotonic`) | `_REFRESH_FAILURE_THRESHOLD`, `_REFRESH_RATE_LIMIT_SECONDS` (`python/mpesa/auth.py`) |
| TypeScript | 3 failures | 5000 ms | monotonic (`performance.now()` via `_monotonicNow`/`defaultMonotonicNow`; `Date.now()` only as an exotic-embedder fallback) | `REFRESH_FAILURE_THRESHOLD`, `REFRESH_RATE_LIMIT_MS` (`typescript/src/auth.ts`) |

- **The counter resets on the first successful refresh**, so a transient gateway blip does
  not accumulate into a permanent block.
- **A 401-triggered forced refresh bypasses the gate.** The `401.003.01` retry path calls
  the refresh with `force=true` specifically so a genuine credential rotation is never
  refused by the breaker. Only *ordinary* (unforced) refreshes are throttled — but forced
  failures still advance the failure counter and the window stamp (Go
  `recordRefreshFailure`), so a burst of forced failures still gates the next unforced
  refresh, and an all-forced crash loop cannot leave the gate reading a stale timestamp.
- **What it protects:** a crash-loop. Without it, a process with bad credentials retries the
  token endpoint as fast as the network allows and can get the app rate-limited by
  Safaricom — turning one config error into a self-inflicted outage.
- **What it does not mean:** the credentials are rejected. Wait out the 5 s window and the
  next refresh proceeds normally. If it recurs, fix the credentials — the usual cause is a
  sandbox key paired with `production` (or vice versa), which yields
  `404.001.04 Invalid Authentication`.

## Token Lifecycle & Caching (SDK requirements)

1. TTL ≈ 1 hour → **cache and reuse until ≤ ~50 min old**; refresh proactively before expiry. For a normal TTL the eager window is `expires_in − 60 s`, clamped to `[60 s, 50 min]`. When the gateway advertises a TTL at or below 60 s, the SDK refreshes at **half the TTL (1 s floor)** instead: the old 60 s floor served an already-expired bearer. Unknown/zero TTLs fall back to 50 minutes.
2. **Requesting a new token invalidates the previous one** (official FAQ) — a naive multi-goroutine/thread refresh storm can invalidate in-flight tokens. Serialize refreshes:
   - Go: singleflight or `sync.RWMutex` around fetch (ADR-010 pattern)
   - Python: `threading.Lock`
   - TypeScript: promise memoization (store the in-flight promise)
3. On any business-API `401.003.01` (invalid/expired token): force-refresh once, retry the call once, surface error if it repeats.
4. The credential does not expire; safe to embed in long-lived client config (still load from env/secret store, never hardcode).
5. The SDKs already break repeated refresh failures so a crash-loop cannot hammer the token endpoint: 3 consecutive failures gate further **unforced** refreshes for 5 s (all three engines measure that window on a monotonic clock — Go `time.Since`, Python `time.monotonic`, TypeScript `performance.now()`; in Go classify the refusal with `errors.Is(err, mpesa.ErrRefreshRateLimited)`), while a 401-triggered **forced** refresh bypasses the gate — see [Refresh rate limiting](#refresh-rate-limiting--mpesa-refresh-rate-limited-) above.

## SDK Design Notes

- Refresh the cached token transparently when stale — the clients own this internally. Public accessors: Go `Client.Token(ctx)`, TypeScript `MpesaClient.token()` (not `getToken()`); Python exposes none at the client level (only `TokenManager.get_token()` on a separately constructed manager).
- Never log the full token (redact middle segment).
- Unit-test: cache hit avoids second HTTP call; concurrent callers produce exactly one fetch (use a counting mock server); expiry boundary triggers refresh at 50 min.
