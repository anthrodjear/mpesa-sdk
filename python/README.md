# mpesa-daraja-core

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python)](https://pypi.org/project/mpesa-daraja-core/)

Python SDK for the Safaricom M-Pesa Daraja API. One client from the environment; a first STK Push needs four `MPESA_*` variables.

## Install

```sh
pip install mpesa-daraja-core
```

## Quick start

```python
from mpesa import MpesaClient, STKPushRequest, TransactionType

# reads MPESA_*; sandbox by default. The context manager closes the client
# (and its HTTP session) on exit.
with MpesaClient.from_env() as client:
    resp = client.stk_push(STKPushRequest(
        transaction_type=TransactionType.CUSTOMER_PAY_BILL_ONLINE,
        amount=100,
        party_a="254712345678",
        phone_number="254712345678",
        call_back_url="https://example.com/stk/callback",
        account_reference="Order42",
        transaction_desc="test",
    ))
    print(resp.response_code, resp.checkout_request_id)
```

`from_env()` itself requires only `MPESA_CONSUMER_KEY` and `MPESA_CONSUMER_SECRET`; a missing or whitespace-only value raises `ValueError` naming the variable. The STK Push quick start above also needs `MPESA_SHORTCODE` and `MPESA_PASSKEY` — set all four before running it. `MPESA_SHORTCODE` and `MPESA_PASSKEY` are optional — values are trimmed, and a value that is empty after trimming leaves the field unset until the endpoints that need it raise a field-specific error (the passkey for STK Push/Query, the shortcode for `BusinessShortCode`/`ShortCode`/`PartyA`). `MPESA_ENVIRONMENT` accepts `sandbox` (default), `production` or `prod`; `MpesaClient.from_env("prod")` overrides the variable.

> Accepted ≠ paid. `response_code == "0"` means the prompt was queued. Settle only after an `stk_query` bound to your stored `checkout_request_id`, and require `result.verify_amount(order_amount)`.

> **Money is whole KES.** Amounts are integers, never floats; inbound callback amounts are validated against a canonical grammar with no rounding or fractional KES. A callback amount is advisory until checked against your stored order.

One hardened core is implemented in Go, Python and TypeScript against one executable wire contract; a shared fixture corpus pins the wire values and shape covered across all three engines, and deliberate per-engine behaviours (validation strictness, timeout config, error carriers, token-cache scope) are documented in [contract/known-divergences.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/contract/known-divergences.md). Go and TypeScript have no runtime dependencies; Python uses `requests` and `cryptography`.

## Receiving callbacks

`token_on_file`, `repo`, `events`, `enqueue`, `limiter`, `db`, `log`, `client` and `mark_pending_reconcile` are application code; credentials come from `MpesaClient.from_env()` — no key/secret/passkey literal anywhere.

Daraja callbacks are unsigned; the query round-trip and stored-amount check are the settlement controls. Indeterminate results are never auto-failed — reconcile them. Keep the established four-layer hierarchy intact — settle only via an `stk_query` bound to your stored `checkout_request_id`; gate the endpoint with `new_callback_token()`/`callback_token_equal()`; bind on the ID for **dedup only**, never as authentication; IP allowlists are defense-in-depth. Add a **fifth control**: rate-limit the route per-IP **before** the token gate (`429` + `Retry-After`) and log **structured identifiers only** (`checkout_request_id`, result code, event key) — never full bodies, tokens or secrets.

A valid token proves only that the caller knows the URL; it authenticates nothing about the body or the payment. This example returns 200 for a token mismatch — a deliberate per-engine difference, not a weaker control. Malformed bodies are ACKed 200 rather than returning 5xx. Framework-level body limits (Flask MAX_CONTENT_LENGTH, express.raw() default) can still return 413 before the handler — configure them to match your policy.

**The handler never settles.** Delivery is at-least-once, so a duplicate POST must not double-credit. The handler rate-limits per-IP **before** the token gate (cheap rejection first, so token probing is throttled too), token-gates, reads at most 1 MiB, parses, persists the raw event under a unique key `(checkout_request_id, result_code, receipt)`, ACKs `200` immediately and enqueues. The SDK's query + amount helpers and the settlement run in an app-side worker; `settle()` does a conditional (CAS) transition from pending states plus an outbox write. **Dedup/CAS are application-side, not SDK behaviour (ADR-010)** — `StkCallbackResult.from_json` only parses and validates. **Storage:** never persist outbound `Password`/`SecurityCredential` values, and minimise + encrypt-at-rest any persisted raw callback body (it carries MSISDNs and receipts) — see ADR-010, "Credential & callback storage".

```python
import json

from flask import Flask, request
from mpesa import ResultClass, STKQueryRequest, StkCallbackResult, callback_token_equal

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1 << 20  # 1 MiB cap at the framework too


@app.post("/mpesa/callback/<token>")
def stk_callback(token: str):
    if not limiter.allow(client_ip(request)):                 # 5th control FIRST: per-IP rate limit
        return "", 429, {"Retry-After": "1"}                  # over budget: no ACK, retry later
    if not callback_token_equal(token_on_file, token):        # token gate SECOND
        return "", 200
    raw = request.get_data()                                  # already capped at 1 MiB
    try:
        result = StkCallbackResult.from_json(raw)
    except ValueError:
        return "", 200  # malformed: ACK, never a 5xx
    result_code = result.classify().value                     # "indeterminate" etc. — matches TS String(...)
    key = (result.checkout_request_id, result_code,            # unique key (checkout_request_id,
           result.mpesa_receipt() or "")                       #   result_code, receipt)
    if not events.insert_unique(key, raw_body=raw):           # persist BEFORE any settlement
        return "", 200  # at-least-once redelivery: ACK, ignore
    log.info("stk.callback", checkout_request_id=key[0],      # structured IDs ONLY —
             result_code=result_code, event_id=key)           # never body, token or secrets
    enqueue(key)                                              # app-side worker picks it up
    return "", 200                                            # ACK immediately — no query, no settle


# --- app-side worker (runs after the 200 has been sent) ---
def handle_stk_event(event):
    result = StkCallbackResult.from_json(event.raw_body)
    order = repo.by_checkout(result.checkout_request_id)
    if order is None:
        return  # unknown: nothing to settle
    paid = False
    if result.classify() is ResultClass.SUCCESS:
        resp = client.stk_query(STKQueryRequest(
            checkout_request_id=result.checkout_request_id))
        if resp.result_code == "0" and result.verify_amount(order.amount):
            paid = settle(order, receipt=result.mpesa_receipt(),
                          amount=result.amount())  # CAS + outbox, below
    if not paid:
        mark_pending_reconcile(order)  # failure/indeterminate → stk_query decides, never refund here


# --- settle() stub: conditional (CAS) transition + outbox — application-side (ADR-010) ---
def settle(order, *, receipt, amount):
    with db.transaction():
        n = db.execute(
            "UPDATE orders SET status='paid', receipt=?, amount=? "
            "WHERE id=? AND status IN ('pending','awaiting_callback')",
            (receipt, amount, order.id)).rowcount
        if n != 1:
            return False  # already settled / not pending
        db.execute("INSERT INTO outbox(topic,payload) VALUES('payment.paid',?)",
                   (json.dumps({"order_id": order.id, "receipt": receipt}),))
    return True
```

## What is covered

STK Push/Query, B2C, C2B register/simulate, Transaction Status, Reversal, Account Balance, Dynamic QR, B2B, Tax Remittance and Bill Manager — plus typed callbacks, token refresh with `401.003.01` retry-once, and redacted credential rendering.

## Documentation

Full guide and cross-engine contract: [the repository README](https://github.com/anthrodjear/mpesa-sdk#readme).
