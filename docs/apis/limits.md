# Transaction limits

Client-side amount ceilings — a cross-cutting control, not an endpoint. Every
amount-carrying request is checked **before any network I/O** against a
per-transaction ceiling. The gateway remains the final authority; the ceiling
only moves validation earlier, closer to your code.

## Service buckets

| Bucket | Covers | Default per-transaction | Default per-day |
|---|---|---|---|
| `stk` | STK Push | 250,000 KES | 500,000 KES |
| `c2b` | C2B Register URL / C2B Simulate | 250,000 KES | 500,000 KES |
| `b2c` | B2C payout | 250,000 KES | 500,000 KES |
| `reversal` | Reversal | 250,000 KES | 500,000 KES |
| `qr` | Dynamic QR | 250,000 KES | 500,000 KES |
| `b2b` | B2B Express Checkout | 250,000 KES | 500,000 KES |
| `tax` | Tax Remittance | 250,000 KES | 500,000 KES |
| `bill` | Bill Manager register / update (the amount-bearing Bill operations) | 250,000 KES | 500,000 KES |
| `default` | Transaction Status, anything unspecialized | 250,000 KES | 500,000 KES |

`b2b`, `tax` and `bill` carry the **same** default pair (250,000 / 500,000 KES) the shared
`default` bucket always had — they exist so a merchant on an approved higher tier for one
service cannot move another's ceiling, exactly like `reversal` and `qr`. Raise them with
`Config.Limits.B2B` / `.Tax` / `.Bill` (Go), `TransactionLimits(b2b=…, tax=…, bill=…)`
(Python) or `limits: { b2b: …, tax: …, bill: … }` (TypeScript).

Per-day ceilings apply **only** when daily tracking is switched on (below).
Defaults follow the published Safaricom caps; B2C details in [b2c.md](b2c.md).

## Semantics: unset vs zero

Limits config is a **partial overlay** on those defaults, resolved once when
the client is built:

- an **unset** field (`nil` in Go, `None` in Python) *inherits* the default;
- an explicit **`0`** (or negative) means **unlimited** — the only value that
  unambiguously disables a ceiling.

A partially-filled config therefore cannot silently disarm a ceiling it never
mentioned, and a merchant on an unlimited tier can still say so.

```go
c, _ := mpesa.NewClient(mpesa.Config{
    // ...
    Limits: &mpesa.TransactionLimits{
        B2C: mpesa.ServiceLimits{MaxPerTransaction: mpesa.Limit(700_000)}, // raise B2C only
    },
})
```

```python
Config(limits=TransactionLimits(b2c=ServiceLimits(max_per_transaction=700_000)))
```

```ts
new Config({ /* ... */ limits: { b2c: { maxPerTransaction: 700_000 } } })
```

Everything left unset keeps its Safaricom default.

**Limit field types are validated when you build the config.**
- **Python**: `ServiceLimits` accepts only `int` or `None` for
  `max_per_transaction`/`max_per_day`; `bool`, `float`, `str` and other types
  raise `ValueError` at construction (naming the field and the offending type).
  `TransactionLimits` likewise requires each service bucket to be a
  `ServiceLimits` (passing `None` or another type raises `ValueError` naming
  the bucket). `Config(limits=…)` raises `TypeError` if the value is neither a
  `TransactionLimits` nor `None`.
- **TypeScript**: `Config` rejects non-number ceilings and positive
  fractional/unsafe-integer ceilings with `ConfigError`; absent fields inherit
  the default, and legacy non-positive/non-finite values normalize to
  unlimited.
- **Go**: unset fields are `nil` (`*int64`) and inherit the default; use
  `mpesa.Limit(v)` (or `LimitFromConfig`) to set a value. `ValidateWithLimits`
  applies a **partial overlay** exactly like Python/TypeScript and
  `Config.Limits`: it resolves through `resolveTransactionLimits`, so nil
  fields inherit `DefaultTransactionLimits`, an explicit `Limit(0)` or
  negative value disables that ceiling, and passing an already-materialized
  set (such as the client's once-resolved `Config.Limits`) is idempotent — a
  direct call may pass a partial `TransactionLimits`.

## Daily tracking is opt-in and process-local

`Config.TrackDaily` (Go) / `Config(track_daily=True)` (Python) / `trackDaily`
(TypeScript) adds the per-day ceiling — **off by default**. One process cannot
observe the replicas that share its shortcode, so a local accumulator
under-counts the platform-wide total: treat it as a circuit breaker for the
single worst-case process, not as a control. Check-and-increment is atomic in
all three engines, and the day rolls at Africa/Nairobi (UTC+3, no DST)
midnight — the merchant-reporting day. Quota is consumed **on attempt**: a
request rejected before dispatch consumes nothing, and a dispatched attempt
keeps its reservation once the gateway may have answered. A 401.003.01 retry
is post-dispatch — the first business attempt already reached the gateway —
so a forced-refresh or retry-leg failure keeps the reservation in all three
engines (TypeScript via its `businessAttemptDispatched` gate; Go and Python
match). Cold-start (first-attempt) pre-business failures are refunded per
engine: Go when the error joins `ErrNotDispatched` and Python when tagged by
`_mark_not_dispatched` (closed/rate-limited client, OAuth non-2xx/decode,
verify gates, transport and body-read failures — so ambiguous timeouts still
refund in Go and Python); TypeScript via `onTransportError` for a genuine
transport failure of the first business attempt or the cold-start OAuth leg
with a non-injected `fetch`, but not aborts (including its internal timeout)
or injected-fetch errors, and it keeps typed cold-start OAuth gateway errors.
The remaining Go/Python answer-based vs TypeScript
dispatch-based difference is intentional — see `contract/known-divergences.md`
F-04. Reversal, Dynamic QR, B2B Express Checkout, Tax Remittance and
the amount-bearing Bill Manager operations each have their own
`reversal` / `qr` / `b2b` / `tax` / `bill` bucket — for the per-transaction ceiling
AND the per-day ceiling — so raising one service's tier never moves another's.

## Error shapes

A ceiling violation is refused before dispatch with one typed error per engine;
each message names the exact config path to raise (or `0` to disable):

| Engine | Type | Shape |
|---|---|---|
| Go | `*mpesa.LimitError` | `mpesa: STK Push Amount <n> exceeds configured max <m> KES (set Config.Limits.STK.MaxPerTransaction, or 0 for unlimited)` |
| Python | `ValueError` | `mpesa: <field> <n> exceeds the <m> KES per-transaction ceiling configured for the <service> service; override it with Config(limits=TransactionLimits(<service>=ServiceLimits(max_per_transaction=<KES>))) -- leave a field unset (None) to keep the Safaricom default for it, or set it to 0 to disable that ceiling entirely` |
| TypeScript | `MpesaError` (HTTP 400) | `STK Push amount <n> exceeds the configured per-transaction limit of <m> KES (raise limits.stk.maxPerTransaction in Config; 0 = unlimited)` |

Malformed limit configuration fails earlier at construction (Python `TypeError`
for a `Config(limits=…)` value that is not `TransactionLimits`/`None`,
`ValueError` for non-int/bool `ServiceLimits` fields or non-`ServiceLimits`
buckets; TypeScript `ConfigError` for non-number or fractional/unsafe positive
ceilings). Those validation errors are distinct from the ceiling-violation
errors above.

## Behavior change vs earlier releases

Earlier releases enforced ceilings only at the gateway. These SDK versions
refuse above-ceiling amounts **locally**, so a flow that previously failed (or
succeeded) at the gateway may now fail in the client with the errors above. To
restore the old pass-through, set that service's ceiling to `0` (unlimited).
