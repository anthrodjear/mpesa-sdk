# M-Pesa Daraja SDK

[![Go](https://img.shields.io/badge/Go-1.26.12+-00ADD8?logo=go&logoColor=white)](https://pkg.go.dev/github.com/anthrodjear/mpesa-sdk/go)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](https://pypi.org/project/mpesa-daraja-core/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9+-3178C6?logo=typescript&logoColor=white)](https://www.npmjs.com/package/@mpesa-sdk/core)
[![npm](https://img.shields.io/npm/v/@mpesa-sdk/core?label=npm)](https://www.npmjs.com/package/@mpesa-sdk/core)
[![CI](https://github.com/anthrodjear/mpesa-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/anthrodjear/mpesa-sdk/actions/workflows/ci.yml)

A production-grade SDK for Safaricom's M-Pesa Daraja API in Go, Python and TypeScript. One wire contract for the shapes covered by the shared fixture corpus, shared test vectors, and a documented per-engine security scope.

All twelve business endpoint families — fifteen calls — are covered (STK Push, STK Query, B2C payouts, C2B register/simulate, Transaction Status, Reversal, Account Balance, Dynamic QR, B2B Express Checkout, Tax Remittance and the four Bill Manager operations) plus OAuth token lifecycle management.

**Scope.** Safaricom Daraja API only — no multi-provider abstraction. **Not implemented:** Pull Transactions and Ratiba standing orders.

## Requirements & installation

| Language   | Version  | Install                        | Import                                  | Runtime deps                          |
|------------|----------|--------------------------------|-----------------------------------------|---------------------------------------|
| Go         | 1.26.12+ | `go get github.com/anthrodjear/mpesa-sdk/go` | `import mpesa "github.com/anthrodjear/mpesa-sdk/go"` | none (stdlib only)                    |
| Python     | 3.11+    | `pip install mpesa-daraja-core` | `import mpesa`                           | `requests`, `cryptography`            |
| TypeScript | Node ≥20.19 | `npm install @mpesa-sdk/core`  | `import { ... } from "@mpesa-sdk/core"`  | none (native `fetch` + `node:crypto`) |

**Version compatibility (1.x).** Breaking changes to previously valid usage ship only in 2.0.0. Python: `mpesa-daraja-core>=1.0.0,<2`; TypeScript: `^1.0.0`; Go has no range syntax and resolves the newest v1 release.

## Getting credentials

1. Create an app at [developer.safaricom.co.ke](https://developer.safaricom.co.ke) and select the products you need (Lipa na M-Pesa Online, B2C, …).
2. Copy the app's **Consumer Key** and **Consumer Secret** — they authenticate every OAuth token request.
3. Sandbox passkeys are **public test values**, published on the portal's *Test Credentials* page.
4. Export the four values as environment variables (table below).
5. Production additionally requires live credentials, HTTPS callback URLs and gateway IP whitelisting — follow the [go-live checklist](docs/apis/getting-started.md#going-live-checklist).
6. Initiator-based APIs (B2C et al.) need the per-environment certificate — sandbox ≠ production (`assets/certs/`).

## Configuration

| Variable               | Purpose                                              | Notes                                    |
|------------------------|------------------------------------------------------|------------------------------------------|
| `MPESA_CONSUMER_KEY`   | OAuth basic-auth username                             | from your Daraja app                      |
| `MPESA_CONSUMER_SECRET`| OAuth basic-auth password                             | secret — never log                        |
| `MPESA_SHORTCODE`      | Default business shortcode                            | injected into requests when you omit it   |
| `MPESA_PASSKEY`        | STK Push/Query password derivation                    | secret — never log                        |
| `MPESA_ENVIRONMENT`    | `sandbox` (default), `production` or `prod`           | trimmed and case-insensitive in all three — see [Choosing the environment](#choosing-the-environment) below |

```dotenv
# .env.example
MPESA_CONSUMER_KEY=your-consumer-key
MPESA_CONSUMER_SECRET=your-consumer-secret
MPESA_SHORTCODE=174379
MPESA_PASSKEY=your-passkey
MPESA_ENVIRONMENT=sandbox
```

#### Choosing the environment

All three env loaders accept the same values for `MPESA_ENVIRONMENT` (`sandbox`, `production` or `prod`, trimmed and case-insensitive). What differs is **where** the variable is read: Go's manual `Config` ignores it (use `ConfigFromEnv()` / `NewClientFromEnv()`), and an explicit blank **argument** to Python `Environment.from_config("")` or TypeScript `fromEnv("")` raises instead of defaulting to sandbox:

| Engine | Accepted `MPESA_ENVIRONMENT` values | Where it is read |
|--------|-------------------------------------|------------------|
| Go | `sandbox` · `production` · `prod` (trimmed, lowercased); manual `Config.Environment` ignores the environment entirely | `ConfigFromEnv()` / `NewClientFromEnv()` |
| Python | `sandbox` · `production` · `prod` (any case, trimmed); explicit `Environment.from_config("")` raises | `Environment.from_config` / `MpesaClient.from_env` |
| TypeScript | `sandbox` · `production` · `prod` (trimmed, lowercased); anything else throws `ConfigError`. Unset (or blank) env var = sandbox; an explicit blank **argument** is rejected | `MpesaClient.fromEnv()` |

Request timeouts are owned by the client object, not by an environment variable: Go sets
`Config.Timeout` (default 30 s) and Python `Config.timeout_seconds` (default 30.0). TypeScript keeps
its only knob on `MpesaClientOptions` as `timeoutMs`, set with `new MpesaClient({ config, timeoutMs })`.
Go and TypeScript **clamp** a value ≤ 0 back to 30 s (TypeScript also treats a non-finite
`timeoutMs` as "use the default"), so a mis-typed config never becomes a zero-timeout client.
Python instead **fails fast at build time**: a non-numeric, non-finite or non-positive
`timeout_seconds` raises `ValueError`
(`mpesa: Config.timeout_seconds must be a finite positive number of seconds, got …`).
An empty `MPESA_ENVIRONMENT` (unset, or set to `""`) means **sandbox** in all three engines:
Go `ConfigFromEnv` maps `""` to `Sandbox`, Python `MpesaClient.from_env` maps an empty
variable to unset before `Environment.from_config`, and TypeScript `MpesaClient.fromEnv`
treats a blank value as sandbox. Go trims and lowercases the variable (`ConfigFromEnv` / `NewClientFromEnv`),
Python treats empty-after-strip as unset, and TypeScript trims/lowercases too — so
`sandbox`, `production` and `prod` work in all three engines regardless of case or padding.
Explicit **arguments** are never defaulted: Python `Environment.from_config("")` and
TypeScript `fromEnv("")` both raise.

Credentials never leak through text rendering: `repr()`/`log_safe()` (Python), `GoString`/`Format` (Go), and `toString()`/`toJSON()`/`logSafe()` (TypeScript) all redact secrets — `consumerSecret`/`passkey` are omitted entirely in all three engines. The `consumerKey` mask keeps first-4/last-4 **anchors** for long keys, but short values render differently per engine: Go emits `""` for an empty value, a fixed `"****"` for 1–8 runes and `first4…last4` (U+2026) for 9+ (`go/config.go` `maskCredential`); Python keeps a same-length `"*"` run for 1–7 characters, `"****"` at exactly 8 and `first4…last4` for 9+ (`python/mpesa/config.py` `_mask_credential`); TypeScript emits a fixed `"****"` for ≤ 8 characters and ASCII `first4...last4` for 9+ (`typescript/src/config.ts`). No engine ever renders the raw key. Log configs freely — but only via those accessors. All three engines now ship a one-call env loader: `MpesaClient.fromEnv()` (TypeScript), `MpesaClient.from_env()` (Python) and `mpesa.NewClientFromEnv()` (Go; `mpesa.ConfigFromEnv()` returns the same loader as a `Config`). Each hard-requires only `MPESA_CONSUMER_KEY` and `MPESA_CONSUMER_SECRET`, naming a missing (or whitespace-only) variable in its error; `MPESA_SHORTCODE` and `MPESA_PASSKEY` are optional and are enforced lazily by the endpoints that need them (field-specific errors). The manual `Config` path remains available in every engine; it does not apply the env loader's trimming (Python's `MpesaClient` constructor still rejects whitespace-only credentials; Go and TypeScript manual `Config` validation only require non-empty values).

### Transaction limits

Every engine now enforces per-transaction amount ceilings client-side (opt-in per-day ceilings too), defaulting to the published Safaricom caps — so **standard usage needs no new code**: every quick-start snippet below still works unchanged, and amounts over a ceiling fail in your process with a typed error instead of reaching the gateway. You only touch config if you run above the defaults (e.g. a Safaricom-approved B2C tier) or want daily tracking: `Config.Limits` + `Config.TrackDaily` (Go), `Config(limits=…, track_daily=…)` (Python), `limits` + `trackDaily` (TypeScript). Full reference: [limits.md](docs/apis/limits.md).

## Quick start

The three Quick-start snippets are complete once you fill the env vars. Later Usage-guide snippets are illustrative fragments that reuse the quick-start `client` (and, in Go, `ctx`, or app objects such as `order`/`settle`/`repo`) unless the snippet shows its own setup; imports needed by a fragment are shown when cheap to include.

> ⚠️ **Accepted ≠ paid.** `ResponseCode "0"` means Daraja queued the prompt; the customer's PIN settles it. The verdict arrives on your callback URL (or via STK Query) — never treat the push ack as a payment.

### Go

```go
package main

import (
	"context"
	"log"

	mpesa "github.com/anthrodjear/mpesa-sdk/go"
)

func main() {
	client, err := mpesa.NewClientFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	resp, err := client.STKPush(ctx, mpesa.STKPushRequest{
		TransactionType: mpesa.TransactionTypePayBillOnline, Amount: 100,
		PartyA: "254712345678", PhoneNumber: "254712345678",
		CallBackURL:      "https://example.com/stk/callback",
		AccountReference: "Order42", TransactionDesc: "test",
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Println(resp.ResponseCode, resp.CheckoutRequestID, resp.CustomerMessage)
}
```

### Python

```python
from mpesa import MpesaClient, STKPushRequest, TransactionType

client = MpesaClient.from_env()

resp = client.stk_push(STKPushRequest(
    transaction_type=TransactionType.CUSTOMER_PAY_BILL_ONLINE,
    amount=100,
    party_a="254712345678",
    phone_number="254712345678",
    call_back_url="https://example.com/stk/callback",
    account_reference="Order42",  # max 12 chars
    transaction_desc="test",      # max 13 chars
))
print(resp.response_code, resp.checkout_request_id, resp.customer_message)
```

### TypeScript

> ⚠️ Enum member names differ across languages: TypeScript uses `TransactionType.PayBillOnline` (wire value `"CustomerPayBillOnline"`), Python `CUSTOMER_PAY_BILL_ONLINE`, Go `TransactionTypePayBillOnline`.

```ts
import { MpesaClient, TransactionType } from "@mpesa-sdk/core";

const client = MpesaClient.fromEnv();

const resp = await client.stkPush({
  transactionType: TransactionType.PayBillOnline, // wire: "CustomerPayBillOnline"
  amount: 100,
  partyA: "254712345678",
  phoneNumber: "254712345678",
  callBackURL: "https://example.com/stk/callback",
  accountReference: "Order42", // max 12 chars
  transactionDesc: "test",     // max 13 chars
});
console.log(resp.ResponseCode, resp.CheckoutRequestID, resp.CustomerMessage);
```

### Enum naming cross-reference

| Concept | Go | Python | TypeScript |
|---------|-----|--------|------------|
| Environment | `mpesa.Production` | `Environment.PRODUCTION` | `Environment.PRODUCTION` |
| Transaction type (paybill) | `mpesa.TransactionTypePayBillOnline` | `TransactionType.CUSTOMER_PAY_BILL_ONLINE` | `TransactionType.PayBillOnline` |
| Transaction type (buy goods) | `mpesa.TransactionTypeBuyGoodsOnline` | `TransactionType.CUSTOMER_BUY_GOODS_ONLINE` | `TransactionType.BuyGoodsOnline` (canonical; `BillPayGoodsGoods` kept as deprecated alias) |
| Result classification | `mpesa.ResultClassIndeterminate` | `ResultClass.INDETERMINATE` | `ResultClass.INDETERMINATE` |
| Response code (success) | `"0"` | `"0"` | `"0"` |
| Command ID (business payment) | `mpesa.CommandBusinessPayment` | `CommandID.BUSINESS_PAYMENT` | `CommandID.BusinessPayment` |
| Command ID (B2B pay bill) | `mpesa.CommandBusinessPayBill` | `CommandID.BUSINESS_PAY_BILL` | `CommandID.BusinessPayBill` |
| Command ID (B2B buy goods) | `mpesa.CommandBusinessBuyGoods` | `CommandID.BUSINESS_BUY_GOODS` | `CommandID.BusinessBuyGoods` |
| Command ID (tax remittance) | `mpesa.CommandTaxRemittance` | `CommandID.TAX_REMITTANCE` | `CommandID.TaxRemittance` |
| Command ID (C2B simulate) | raw string `mpesa.CommandID("CustomerPayBillOnline")` — Go has no typed member | `CommandID.C2B_PAYBILL_ONLINE` / `C2B_BUY_GOODS_ONLINE` | `CommandID.PayBill` / `PayGoods` |
| Response type (C2B register) | `mpesa.ResponseTypeCompleted` / `Cancelled` | `ResponseType.COMPLETED` / `CANCELLED` | `ResponseType.Completed` / `Cancelled` (TS rejects the deprecated `Success`/`Fail` aliases at runtime) |
| QR transaction code | `mpesa.QRTrxPaybill` | `QRTrxCode.PAYBILL` | `QRTrxCode.Paybill` |

> ⚠️ Enum member names differ across languages — the wire values are always identical. Use the tables above or your IDE's autocomplete to pick the right member; the name alone does not tell you the wire string.

> TypeScript keeps deprecated aliases (`TransactionType.BillPayGoods`/`BillPayGoodsGoods`, `ResponseType.Success`/`Fail`) for back-compat — prefer the canonical names above; `c2bRegisterURL` rejects the deprecated `ResponseType` aliases outright.

> `ResultClass.INCONCLUSIVE` is a deprecated alias for `ResultClass.INDETERMINATE` — prefer the canonical name.

### API surface at a glance

| Endpoint              | Go                 | Python                | TypeScript          |
|-----------------------|--------------------|-----------------------|---------------------|
| STK Push              | `STKPush`          | `stk_push`            | `stkPush`           |
| STK Query             | `STKQuery`         | `stk_query`           | `stkQuery`          |
| B2C payout            | `B2CPayout`        | `b2c_payout`          | `b2cPayout`         |
| C2B Register URL      | `C2BRegisterURL`   | `c2b_register_url`    | `c2bRegisterURL`    |
| C2B Simulate          | `C2BSimulate`      | `c2b_simulate`        | `c2bSimulate`       |
| Transaction Status    | `TransactionStatus`| `transaction_status`  | `transactionStatus` |
| Reversal              | `Reversal`         | `reversal`            | `reversal`          |
| Account Balance       | `AccountBalance`   | `account_balance`     | `accountBalance`    |
| Dynamic QR            | `GenerateQRCode`   | `generate_qr_code`    | `generateQRCode`    |
| B2B Express Checkout  | `B2BPayment`       | `b2b_payment`         | `b2bPayment`        |
| Tax Remittance        | `TaxRemittance`    | `tax_remittance`      | `taxRemittance`     |
| Bill Register         | `BillRegister`     | `bill_register`       | `billRegister`      |
| Bill Query            | `BillQuery`        | `bill_query`          | `billQuery`         |
| Bill Update           | `BillUpdate`       | `bill_update`         | `billUpdate`        |
| Bill Delete           | `BillDelete`       | `bill_delete`         | `billDelete`        |

## Core concepts

### Sync vs async endpoints

The STK Push lifecycle in one line: **push → customer sees prompt on their phone → PIN entry settles it → outcome POSTed to your `CallBackURL`** (or polled). The sync/async split for everything else:

| Call                                  | You get immediately            | Final outcome delivered via                        |
|---------------------------------------|--------------------------------|----------------------------------------------------|
| STK Push                              | acceptance ack (`CheckoutRequestID`) | callback POSTed to `CallBackURL` (fallback: poll `stk_query`) |
| STK Query                             | the outcome itself             | — (fully synchronous)                              |
| C2B Register / C2B Simulate           | registration/payment ack       | real payments later hit confirmation/validation URLs |
| OAuth, Dynamic QR                     | the answer itself              | — (fully synchronous)                              |
| B2C, Transaction Status, Reversal, Account Balance | queue ack (`ConversationID`) | `Result` envelope POSTed to `ResultURL`; timeout notice to `QueueTimeOutURL` |

### Result classification: SUCCESS / FAILURE / INDETERMINATE

The golden rule: **never auto-fail an INDETERMINATE outcome.** Debits have been observed landing minutes after timeout-style codes (1037, 1001…); marking such a payment failed risks refunding an order that was actually paid. Success is only ever code `0`; failure is limited to documented terminal codes; everything else is indeterminate — keep querying ([STK Query](docs/apis/stk-query.md)) until a terminal code arrives:

```go
cls := mpesa.ClassifyResultCode("1037") // → mpesa.ResultClassIndeterminate
```

```python
classify_result_code("1037") is ResultClass.INDETERMINATE
```

```ts
classifyResultCode("1037") === ResultClass.INDETERMINATE // canonical member name; serializes as "indeterminate"
```

## Usage guides

### Receiving payment callbacks (STK Push results)

Daraja POSTs the push outcome to your `CallBackURL`. Callbacks are **unsigned** — there is no signature to verify. Keep the established four-layer control hierarchy intact:

1. **Settle only via a query bound to your stored `CheckoutRequestID`** — a forged body parses fine and never survives the round-trip.
2. **Gate the endpoint with URL tokens** (`new_callback_token()` / Go `NewCallbackToken()` / TS `newCallbackToken()`) — a valid token proves only that the caller knows the URL; it authenticates nothing about the body or the payment.
3. **Bind on `CheckoutRequestID` for dedup only** — it authenticates nothing against forgery.
4. **IP allowlists** — defense-in-depth.

Add a **fifth control**: rate-limit the callback route and log **structured identifiers only**. Over-budget requests get `429` plus a `Retry-After` header; log `(checkout_request_id, result_code, event_id)` — never the raw body, never the URL token, never credentials. Full threat model: [SECURITY.md](SECURITY.md).

**The handler never settles.** Callback delivery is at-least-once: the same outcome can be POSTed twice. The handler's only job is token gate → 1 MiB-capped read → parse → persist the raw event under a unique key `(checkout_request_id, result_code, receipt)` → ACK `200` immediately → enqueue. The query, stored-amount check and settlement move to an **app-side worker**; its `settle()` does a conditional/CAS state transition (only from pending states) plus an outbox write. **Dedup and CAS are application-side, not SDK behaviour (ADR-010)** — the SDK parsers only parse and validate.

**Amounts are advisory too.** STK Query does not return an amount, so additionally require the callback's amount to equal the amount **your order stored**: `result.verify_amount(order.amount)` (Python), `res.AmountMatches(order.Amount)` (Go), or `result.amountMatches(order.amount)` (TypeScript). Here `result` is the parsed STK callback for that CheckoutRequestID. These helpers fail closed on absent, duplicate-key, non-positive, malformed or mismatched amounts. The plain `amount()` / `Amount()` accessors are display-grade, never settlement-grade.

All three SDK helpers belong in the **app-side worker**, never in the HTTP handler — the 200 has already been ACKed by the time they run:

```python
# app-side worker (ACK already returned to Daraja)
resp = client.stk_query(STKQueryRequest(checkout_request_id=crid))
if resp.result_code == "0" and result.verify_amount(order.amount):
    settle(order)   # CAS + outbox, stub below — settled by query, never by the bare hit
```

```go
// app-side worker (ACK already returned to Daraja)
q, err := client.STKQuery(ctx, mpesa.STKQueryRequest{CheckoutRequestID: crid})
if err == nil && q.Classify() == mpesa.ResultClassSuccess && res.AmountMatches(order.Amount) {
    settle(order) // CAS + outbox, stub below — settled by query, never by the bare hit
}
```

```ts
// app-side worker (ACK already returned to Daraja)
const q = await client.stkQuery({ checkoutRequestID: crid });
if (q.ResultCode === "0" && result.amountMatches(order.amount)) settle(order); // CAS + outbox, stub below
```

`stkQuery` normalizes `ResultCode` to string; raw callback JSON may carry `"0"` or `0` — normalize with `String()`, never `parseInt` (the number arm fails).

Python has the most convenient parser:

```python
import json

from flask import Flask, request
from mpesa import ResultClass, STKQueryRequest, StkCallbackResult, callback_token_equal

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1 << 20   # 1 MiB cap at the framework too

# token_on_file, repo, events, enqueue, limiter, db, log, client, settle and
# mark_pending_reconcile are application code. Load credentials via
# MpesaClient.from_env() — no key/secret/passkey literal anywhere.

@app.post("/mpesa/callback/<token>")
def stk_callback(token: str):
    if not callback_token_equal(token_on_file, token):          # token gate FIRST
        return "", 200
    if not limiter.allow(client_ip(request)):                   # 5th control: route rate limit
        return "", 429, {"Retry-After": "1"}                    # over budget: no ACK, retry later
    raw = request.get_data()                                    # already capped at 1 MiB
    try:
        result = StkCallbackResult.from_json(raw)
    except ValueError:
        return "", 200                                          # malformed: ACK, never 5xx
    result_code = result.classify().value                       # "indeterminate" etc. — matches TS String(...)
    key = (result.checkout_request_id, result_code,             # unique key (checkout_request_id,
           result.mpesa_receipt() or "")                        #   result_code, receipt)
    if not events.insert_unique(key, raw_body=raw):             # persist BEFORE any settlement
        return "", 200                                          # at-least-once redelivery: ACK, ignore
    log.info("stk.callback", checkout_request_id=key[0],        # structured IDs ONLY —
             result_code=result_code, event_id=key)             # never body, token or secrets
    enqueue(key)                                                # app-side worker picks it up
    return "", 200                                              # ACK immediately — no query, no settle


# --- app-side worker (runs after the 200 has been sent) ---
def handle_stk_event(event):
    result = StkCallbackResult.from_json(event.raw_body)
    order = repo.by_checkout(result.checkout_request_id)
    if order is None:
        return                                                  # unknown: nothing to settle
    paid = False
    if result.classify() is ResultClass.SUCCESS:                # callback = hint only…
        resp = client.stk_query(STKQueryRequest(                # …settle via the query round-trip
            checkout_request_id=result.checkout_request_id))
        if resp.result_code == "0" and result.verify_amount(order.amount):
            paid = settle(order, receipt=result.mpesa_receipt(),
                          amount=result.amount())               # CAS + outbox, stub below
    if not paid:
        mark_pending_reconcile(order)   # failure/indeterminate → stk_query decides, never refund here


# --- settle() stub: conditional (CAS) transition + outbox — application-side (ADR-010) ---
def settle(order, *, receipt, amount):
    with db.transaction():
        n = db.execute(
            "UPDATE orders SET status='paid', receipt=?, amount=? "
            "WHERE id=? AND status IN ('pending','awaiting_callback')",
            (receipt, amount, order.id)).rowcount
        if n != 1:
            return False                                        # already settled / not pending
        db.execute("INSERT INTO outbox(topic,payload) VALUES('payment.paid',?)",
                   (json.dumps({"order_id": order.id, "receipt": receipt}),))
    return True
```

(`client`, `settle`, `mark_pending_reconcile`, `events`, `enqueue`, `limiter`, `db`, `log` and `client_ip` are your application code — the SDK does **not** dedup or perform CAS; that is application-side, ADR-010.) Typed metadata helpers: `amount()`, `mpesa_receipt()`, `phone_number()`, `transaction_date()`, the settlement gate `verify_amount(expected)`, plus `metadata()` for the raw first-wins map — Go exposes `STKCallbackResult.MetadataMap()` plus the strict `Amount()` and `AmountMatches(expected)`; TypeScript `parseSTKCallback(rawBody)` returns a `StkCallback` with `metadata()` (a first-wins `MetadataMap`), `amount()`, `amountMatches(expected)`, `mpesaReceiptNumber()`, `transactionDate()`, `phoneNumber()`, `duplicateKeys()`, and `classify()`; the `MetadataMap` values are also reachable via `.get(key)`. Async results expose the equivalent `verify_amount` / `amountMatches` on `AsyncResult` / `ParsedAsyncResult`. All amount accessors reject non-positive, fractional, sub-cent, whitespace-padded and above-10^12 values; all verification helpers additionally refuse duplicated metadata keys. `parseSTKCallback` accepts the full `{"Body":{"stkCallback":{…}}}` envelope OR a bare result object, refuses bodies over 1 MiB (UTF-8 bytes), and raises a typed `MpesaDecodeError` (never a raw `SyntaxError`/`TypeError`) on malformed shapes. `classifyResultCode` mirrors Python's `classify_result_code`. Cap request bodies at your framework level too; `parseSTKCallback` enforces the same 1 MiB cap itself. Callbacks late or missing? Poll synchronously: `stk_query(STKQueryRequest(checkout_request_id=…))` returns the outcome directly (`resp.result_code`, string-normalized) — back off between polls (+30s/+60s/+120s), classify each result, and only settle on terminal codes.

TypeScript STK callback example:

```ts
import express from "express";
import { callbackTokenEqual, parseSTKCallback, ResultClass } from "@mpesa-sdk/core";

// tokenOnFile, repo, events, enqueue, limiter, db, log, client, settle and
// markPendingReconcile are application code; get credentials via MpesaClient.fromEnv().
app.post("/mpesa/callback/:token", express.raw({ type: "application/json", limit: "1mb" }),
  async (req, res) => {
    if (!callbackTokenEqual(tokenOnFile, req.params.token)) return res.status(404).end();
    if (!limiter.allow(req.ip)) {                       // 5th control: route rate limit
      res.set("Retry-After", "1");
      return res.status(429).end();                     // over budget: no ACK, retry later
    }
    let result: ReturnType<typeof parseSTKCallback>;
    try {
      result = parseSTKCallback(req.body);              // parser also enforces the 1 MiB cap
    } catch {
      return res.status(200).end();                     // malformed: always ACK
    }
    const resultCode = String(result.classify());
    const key = `${result.CheckoutRequestID}|${resultCode}|${result.mpesaReceiptNumber() ?? ""}`;
    if (!events.insertUnique(key, req.body)) return res.status(200).end(); // persist BEFORE settle
    log.info("stk.callback", {                          // structured IDs ONLY —
      checkoutRequestId: result.CheckoutRequestID, resultCode, eventId: key,
    });                                                 // never body, token or secrets
    enqueue(key);                                       // app-side worker picks it up
    return res.status(200).end();                       // ACK immediately — no query, no settle
  });

// --- app-side worker (runs after the 200 has been sent) ---
async function handleStkEvent(event: { key: string; raw: Buffer }) {
  const result = parseSTKCallback(event.raw);
  const order = repo.byCheckout(result.CheckoutRequestID);
  if (!order) return;                                   // unknown: nothing to settle
  let paid = false;
  if (result.classify() === ResultClass.SUCCESS) {      // HINT only —
    const q = await client.stkQuery({ checkoutRequestID: result.CheckoutRequestID });
    if (q.ResultCode === "0" && result.amountMatches(order.amount)) {
      paid = settle(order, result.mpesaReceiptNumber(), result.amount()); // CAS + outbox, below
    }
  }
  if (!paid) markPendingReconcile(order);               // failure/indeterminate → stk_query decides
}

// --- settle() stub: conditional (CAS) transition + outbox — application-side (ADR-010) ---
function settle(order: Order, receipt: string | null, amount: number | null): boolean {
  db.exec("BEGIN IMMEDIATE");                           // CAS + outbox in ONE transaction
  try {
    const updated = db.prepare(
      "UPDATE orders SET status='paid', receipt=?, amount=? " +
      "WHERE id=? AND status IN ('pending','awaiting_callback')"
    ).run(receipt, amount, order.id).changes;
    if (updated !== 1) {                                // already settled / not pending
      db.exec("ROLLBACK");
      return false;
    }
    db.prepare("INSERT INTO outbox(topic,payload) VALUES('payment.paid',?)")
      .run(JSON.stringify({ orderId: order.id, receipt }));
    db.exec("COMMIT");
    return true;
  } catch (err) {
    db.exec("ROLLBACK");                                // never leave the txn open
    throw err;
  }
}
```

### Async results (B2C / Transaction Status / Reversal / Account Balance)

The sync reply is only a **queue ack**. The verdict arrives later as a `{"Result": {…}}` envelope on your `ResultURL`; `QueueTimeOutURL` gets a timeout *notice* (not a failure receipt — treat it as indeterminate and reconcile). Parse it with `AsyncResult.Parameters()` / `parse_balance_segments` equivalents.

**The `{"Result": {…}}` wrapper is mandatory.** TypeScript (`parseAsyncResultBody` / `parseAsyncResult` / `parseAsyncResultJson`, `typescript/src/types.ts`) and Python (`AsyncResult.from_json`, `python/mpesa/results.py`) reject a **flat, unwrapped** `{ResultCode, ResultDesc}` body outright — a forged two-field POST never survives structural validation. Go's entry point is the 1 MiB-capped `mpesa.ParseAsyncResultBody` (`go/results.go`), which requires the `Result` wrapper **before** unmarshal and rejects a flat body outright — the same fail-closed shape in every engine:

```python
from mpesa import AsyncResult, ResultClass, parse_balance_segments

result = AsyncResult.from_json(raw_body)
if result.classify() is ResultClass.SUCCESS:
    receipt = result.transaction_receipt()      # typed accessor
params = result.parameters()                    # flat key→value map
segments, skipped = parse_balance_segments(params["AccountBalance"])
for seg in segments:
    print(seg.account_name, seg.currency, seg.available, seg.raw)
print(f"{skipped} malformed rows skipped")       # skipped + counted, never fatal
```

```go
r, err := mpesa.ParseAsyncResultBody(body)       // 1 MiB cap BEFORE decoding
if err != nil {
    return                                       // malformed: ACK, never settle
}
params := r.Result.Parameters()                  // map[string]string
receipt := params["TransactionReceipt"]
segs, skipped := mpesa.ParseBalanceSegments(params["AccountBalance"])
cls := r.Result.Classify()
```

TypeScript has a full envelope parser: `parseAsyncResultBody(rawBody)` accepts the raw callback POST body (string or `Uint8Array`), enforces the 1 MiB cap before parsing, and returns a `ParsedAsyncResult` with the `{"Result": {...}}` wrapper already unwrapped — `ResultType`, `ResultCode`, `ResultDesc`, `OriginatorConversationID`, `ConversationID`, `TransactionID`, optional `ReferenceData`, plus `parameters()` (a first-wins map, Go `Parameters()` / Python `parameters()` parity) and typed accessors `transactionReceipt()`, `transactionStatus()`, `amount()`, `classify()`:

```ts
import { parseAsyncResultBody, ResultClass, parseBalanceSegments } from "@mpesa-sdk/core";

const result = parseAsyncResultBody(reqBodyText);
if (result.classify() === ResultClass.SUCCESS) {
  const receipt = result.transactionReceipt();            // typed accessor
  const params = result.parameters();                     // first-wins map
  const segments = parseBalanceSegments(String(params.get("AccountBalance")));
  for (const seg of segments) console.log(seg.accountName, seg.currency, seg.available, seg.raw);
}
```

Malformed bodies raise a typed `MpesaDecodeError` (never a raw `SyntaxError`/`TypeError`). Raw-body entry points cap the POST at **1 MiB (UTF-8 bytes) before any parsing** — TypeScript `parseAsyncResultBody` / `parseAsyncResultJson`, Python `AsyncResult.from_json` and Go `mpesa.ParseAsyncResultBody` — so an oversize callback never materialises in memory. For the light-weight envelope only, `parseAsyncResult(body)` (already-decoded JSON) or `parseAsyncResultJson(raw)` (capped raw body) return the `AsyncResultEnvelope` — six required scalars (`ResultType`, `ResultCode`, `ResultDesc`, `OriginatorConversationID`, `ConversationID`, `TransactionID`) plus the optional `MerchantRequestID` and `CheckoutRequestID` fields (8 fields in the TypeScript interface; optional keys are omitted when absent).

These pushes are **unsigned** like every other callback, so a parsed envelope is never proof of payment. Settlement needs four things (the pattern behind `settleFromAuthoritativeStatus` in `typescript/examples/callbacks.ts`):

1. **Bind on `OriginatorConversationID`** — match the value echoed in the result against the operation **you** persisted when you sent the request; an unknown ID stops there.
2. **Amount gate** — require a strict, duplicate-free match against **your** stored amount (`amountMatches` TypeScript / `AmountMatches` Go / `verify_amount` Python). Absent, duplicated, non-positive or mismatched amounts refuse.
3. **Authoritative `transactionStatus`** — settle only from the Result of a `transaction_status` query **you** initiated (its ACK merely queues it). The push's own `ResultCode` and `classify()` are advisory.
4. **CAS** — the settle helper re-checks 1+2, then performs a conditional UPDATE that settles **only from pending states** and only if exactly one row changes, plus an outbox write. Dedup and CAS are application-side (ADR-010), not SDK behaviour.

Per-endpoint specifics on the async result:

| Endpoint             | Result parameters worth reading                                   | Gotcha                                        |
|----------------------|-------------------------------------------------------------------|-----------------------------------------------|
| B2C                  | `TransactionReceipt`, `TransactionAmount`, `B2C*AvailableFunds`    | cannot be reversed via the Reversal API        |
| Transaction Status   | `TransactionStatus`, `ResultType`                                 | query key: receipt **XOR** original conversation ID |
| Reversal             | status + receipt echo                                             | C2B transactions only                          |
| Account Balance      | `AccountBalance` segment blob (see parser above), `BOCompletedTime`| charges account can run negative               |

### B2C prerequisites: InitiatorName + SecurityCredential

B2C, Transaction Status, Reversal and Account Balance require an API-operator **initiator** (created in the M-PESA portal) whose plaintext password is encrypted with the M-Pesa X.509 certificate (RSA PKCS#1 v1.5 — deliberately not OAEP — then base64). Cert validity dates are ignored by design; official certs ship long-expired. Use the matching environment's cert (`assets/certs/SandboxCertificate.cer` vs `ProductionCertificate.cer`).

> ⚠️ **The credential must be encrypted before it is sent to Daraja.** Never pass a plaintext initiator password as the `securityCredential` value — the helpers below perform the RSA encryption for you. Passing unencrypted text will be silently rejected by the gateway.

| Language   | Helper signature                                                        |
|------------|--------------------------------------------------------------------------|
| Go         | `mpesa.SecurityCredential(certPEMorDER []byte, initiatorPassword string)` |
| Python     | `security_credential(cert_pem_or_der: bytes, initiator_password: str)`    |
| TypeScript | `securityCredential(certificatePem, initiatorPassword)` — **cert first! Changed post-0.2.0 — swap your two args.** |

```python
import os
from pathlib import Path

from mpesa import B2CPayoutRequest, CommandID, MpesaClient, security_credential

with MpesaClient.from_env() as client:  # credentials from MPESA_*; sandbox by default
    cert = Path("assets/certs/SandboxCertificate.cer").read_bytes()   # PEM or DER
    cred = security_credential(cert, os.environ["MPESA_INITIATOR_PASSWORD"])
    ack = client.b2c_payout(B2CPayoutRequest(
        initiator_name=os.environ["MPESA_INITIATOR_NAME"],
        security_credential=cred,
        command_id=CommandID.BUSINESS_PAYMENT,
        amount=100,                     # KES 10–250000
        party_b="+254705912645",        # recipient MSISDN (party_a ← cfg.shortcode)
        remarks="payout order 42",      # 2–100 chars
        queue_time_out_url="https://example.com/payments/timeout",
        result_url="https://example.com/payments/result",
    ))
# ack is the queue ticket only — the verdict lands on result_url.
# Persist ack.originator_conversation_id with the pending payout NOW and
# pass it back as originator_conversation_id on EVERY retry: a timeout can
# mean Daraja already dispatched the money even though the reply was lost.
```

Same flow in Go — a fragment that reuses `client` and `ctx` from the Go quick start (which sets `ctx := context.Background()`); add the `os`/`log` imports:

```go
cert, err := os.ReadFile("assets/certs/SandboxCertificate.cer")  // PEM or DER
if err != nil {
    log.Fatal(err)
}
cred, err := mpesa.SecurityCredential(cert, os.Getenv("MPESA_INITIATOR_PASSWORD"))
ack, err := client.B2CPayout(ctx, mpesa.B2CPayoutRequest{
	InitiatorName: os.Getenv("MPESA_INITIATOR_NAME"), SecurityCredential: cred,
	CommandID: mpesa.CommandBusinessPayment, Amount: 100,
	PartyB: "+254705912645", Remarks: "payout order 42",
	QueueTimeOutURL: "https://example.com/payments/timeout",
	ResultURL:       "https://example.com/payments/result",
}) // PartyA ← cfg.Shortcode; OriginatorConversationID auto-generated when empty
// Persist ack.OriginatorConversationID and reuse it on every retry: the ACK
// now echoes the EFFECTIVE key even when Daraja omits it from the reply.
```

> ⚠️ **Idempotency key — persist the ACK key on every async money call.** The
> instant ACK now always carries the effective `OriginatorConversationID`,
> whether you supplied it or the SDK generated it (B2C, B2B Express Checkout and
> Tax Remittance). Historically the SDK's auto-generated key was minted on an
> internal copy and **not returned**, so a timeout with no reply left the caller
> with no key to persist: the retry minted a NEW key and could pay twice. Store
> `ack.OriginatorConversationID` (Go/TS) / `ack.originator_conversation_id`
> (Python) alongside the pending operation and send that same value on every
> retry, including after a lost ACK. A non-empty gateway echo is preserved.

### C2B: register URLs, then simulate a payment

Register your confirmation/validation endpoints once (production registration is effectively one-shot), then fake inbound payments in sandbox:

```python
from mpesa import C2BRegisterRequest, C2BSimulateRequest, CommandID, ResponseType

# client from the Quick start above
client.c2b_register_url(C2BRegisterRequest(
    response_type=ResponseType.COMPLETED,   # accept payment if validation is unreachable
    validation_url="https://example.com/c2b/validation",
    confirmation_url="https://example.com/c2b/confirmation",
))
client.c2b_simulate(C2BSimulateRequest(
    command_id=CommandID.C2B_PAYBILL_ONLINE,
    amount=10,
    msisdn="254712345678",
    bill_ref_number="acct-42",              # required for the paybill direction
))
```

Sandbox only — simulation fails against production. Details: [docs/apis/c2b.md](docs/apis/c2b.md).

### Dynamic QR

Fully synchronous; returns a base64 QR payload. Valid `TrxCode`s: `BG` buy-goods, `WA` withdraw-at-agent, `PB` paybill, `SM` send-money, `SB` send-to-business.

```python
from mpesa import QRCodeRequest, QRTrxCode

# client from the Quick start above
qr = client.generate_qr_code(QRCodeRequest(
    merchant_name="TEST SUPERMARKET",
    ref_no="Invoice 042",
    amount=1500,
    trx_code=QRTrxCode.PAYBILL,   # BG | WA | PB | SM | SB
    cpi="174379",                 # 5–12 digits
    size="300",
))
render(qr.qr_code)                # base64 image payload
```

### Error handling

Every non-2xx Daraja response raises/returns one typed error carrying four diagnostic fields — `status_code`, `error_code`, `error_message`, `request_id` (naming per language below). Fields are sanitized, so hostile gateway output can't inject control characters into your logs.

```python
# req is an STKPushRequest; client from the Quick start above
try:
    client.stk_push(req)
except MpesaError as exc:   # exc.status_code / exc.error_code /
    log.warning(exc)        # exc.error_message / exc.request_id
    raise                   # str(exc): "mpesa: HTTP 500 <msg> [500.001.1001] requestId=..."
```

```go
// req is an mpesa.STKPushRequest; client and ctx from the Quick start above
resp, err := client.STKPush(ctx, req)
var merr *mpesa.MpesaError   // merr.StatusCode / merr.ErrorCode /
if errors.As(err, &merr) {  // merr.ErrorMessage / merr.RequestID
    log.Print(merr)
}
```

```ts
// req is an STKPushRequest; client from the Quick start above
try { await client.stkPush(req); }
catch (err) {
  if (err instanceof MpesaError) log(err.statusCode, err.errorCode, err.errorMessage, err.requestId);
  else throw err;
}
```

`401.003.01` (invalid/expired token) is handled **transparently**: the client force-refreshes its cached token under a generation guard and retries the business call exactly once. You never see the mid-flight 401 — only a final failure if the retry also fails. See [docs/apis/oauth.md](docs/apis/oauth.md).

## Security model

- **Callbacks and async results are unsigned** — anyone who can reach your endpoint can forge a payload. Harden with unguessable URL tokens, `CheckoutRequestID`/`OriginatorConversationID` binding, field validation, and the [gateway IP whitelist](docs/apis/getting-started.md#callback-source-ip-whitelist).
- **Secrets are redacted in every text form** of `Config` and credential-bearing requests — but `pickle`/`asdict`/raw struct copies still carry them; redact at the log boundary. TypeScript request objects are plain interfaces (no `inspect` hook), so log them through `logSafeRequest(req)` — it redacts whole URL values (a callback token may sit in the path), matches secret/URL keys case-insensitively, and recurses through nested objects and arrays (Go: `req.LogSafe()`, Python: `repr(req)`).
- **Tokens live in memory only**, generation-guarded against cross-replica invalidation; nothing touches disk.
- **Transport is hardened**: TLS verification forced on injected sessions (Python) and checked at construction and before each credential-bearing dispatch in TypeScript (refuses `NODE_TLS_REJECT_UNAUTHORIZED=0`); redirects refused (all engines); response sizes capped. Python clones an injected `requests.Session`: credential-bearing default headers are stripped, the caller's cookies are not forwarded (fresh empty jar), non-sensitive custom headers are snapshot-copied, ambient `auth`/`hooks`/`params` are dropped, and standard `HTTPAdapter`s are pool-isolated with retries/redirects disabled; non-standard adapters pass by reference (documented trust transfer). Go clones an injected `*http.Transport`, refuses opaque custom `RoundTripper`s (and `*http.Transport`s with custom `DialTLS`/`DialTLSContext`) unless `Config.AllowOpaqueHTTPTransport` is set, and always enforces its never-follow-redirects policy.
- **Transport pinning (Go only)** — opt-in SPKI certificate pinning is the flagship transport control. Set `Config.TLSPinningEnabled = true` and register each expected host's pin with `mpesa.PinSPKI(hostname, spkiHash)`, where `spkiHash` is the SHA-256 of the DER-encoded SubjectPublicKeyInfo of the server's RSA public key. A host with no registered pin is unaffected, so you can roll pins one host at a time and keep a current + backup pin per host. Pinning is **additive to** ordinary TLS verification, never a replacement: a chain that fails normal validation is rejected before pinning is consulted, and the client refuses transports with `InsecureSkipVerify`. There is no built-in helper to compute the hash — the practical starting point is to fetch the live endpoint's certificate and hash its SPKI with `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary`, then verify the derived hash against a channel you trust before registering it. (Go only: `PinSPKI` and `Config.TLSPinningEnabled` exist in no other engine.)

## Behavior guarantees

| Guarantee            | Detail                                                                                     |
|----------------------|--------------------------------------------------------------------------------------------|
| Default timeout      | 30 s per request; Go and TypeScript clamp values ≤ 0 back to 30 s; Python refuses a non-positive/non-finite `timeout_seconds` at construction |
| Response cap         | Bodies larger than **1 MiB** are rejected before any parsing                                 |
| Redirect refusal     | 307/308-style redirects are never followed (they would replay bodies at an arbitrary host)   |
| Token caching        | Cached bearer refreshed eagerly and single-flight; a generation guard resolves `401.003.01` across replicas without stampedes, and the failed call is retried once with the fresh token — transparently |
| Refresh rate limit   | After **3 consecutive** OAuth refresh failures, further **unforced** refreshes are refused for **5 s** with `mpesa: refresh rate limited ...` — this breaks a crash-loop rather than hammering the token endpoint. The window is measured from the last **failure instant** on a **monotonic clock** in all three engines (`go/client.go` `lastRefreshFailureMono`, Python `_last_attempt_mono` via `time.monotonic`, TypeScript `performance.now()` via `_monotonicNow`), never on the wall clock, so an NTP step backwards cannot spuriously trip it or re-arm it; the wall clock is still what drives token expiry. A refused (gated) attempt is not an attempt: it neither counts as a failure nor extends the window. The counter resets on the first successful refresh, and a 401-triggered **forced** refresh always bypasses the gate while still advancing its failure clock, so an all-forced crash loop cannot leave the gate stale. All three engines. Rendering differs per engine: Go emits the bare prefix **and** joins the exported sentinel `ErrRefreshRateLimited` with `%w` (since 0.12.1 — classify with `errors.Is(err, mpesa.ErrRefreshRateLimited)`, not string equality; the historical prefix is retained byte-for-byte with a `: mpesa: refresh rate limited` suffix appended), Python emits the bare prefix as the typed `RefreshRateLimitedError`, while TypeScript raises a `MpesaError` rendered as `mpesa: HTTP 429 refresh rate limited ...`. Details: [docs/apis/oauth.md](docs/apis/oauth.md#refresh-rate-limiting--mpesa-refresh-rate-limited-) |
| Concurrency          | Go `Client` is safe to share across goroutines; Python `TokenManager` is lock-synchronized; TypeScript dedups refreshes via a shared in-flight promise |
| Value semantics      | Client calls never mutate the caller's request: Go takes request structs by value, Python copies via `dataclasses.replace`, TypeScript shallow-copies — injected defaults stay local to the call. Calling `Validate()`/`validate()` directly normalizes fields in place (Go trims remarks and normalizes MSISDNs/PartyB; Python models normalize in `validate()`), so validate a copy if you reuse the object |
| Secret hygiene       | `Config`/request reprs redact `consumerSecret`, `passkey`, `securityCredential`, tokens      |
| Transaction ceilings | Per-transaction ceilings enforced client-side before any network I/O (default 250,000 KES per service bucket); per-day ceilings only with daily tracking opt-in; an unset field inherits the default and `0` means unlimited — [limits.md](docs/apis/limits.md) |

## Wire-format quirks — handled by the SDK

Listed so log inspection doesn't panic you; the SDKs emit/accept these verbatim:

- **`Occassion`** — double-s on B2C; single-s **`Occasion`** on Transaction Status; STK Push sends neither.
- **`RecieverIdentifierType`** — Reversal's misspelled wire key, defaulted to `"11"` (organization shortcode).
- **`OriginatorCoversationID`** — the C2B register ack misspells it (missing 's'); parsed as-is.
- **`expires_in`** — OAuth TTL arrives as the string `"3599"`, coerced internally (`FlexInt64` / `expires_in_seconds`).

## Project layout

```
.
├── go/                     # Go engine (module github.com/anthrodjear/mpesa-sdk/go) — version.go, examples/stk_push/, testdata/
├── python/                 # PyPI mpesa-daraja-core — mpesa/ package, examples/, tests/
├── typescript/             # npm @mpesa-sdk/core (source version 1.0.0; publishing is owner-gated) — src/, examples/, test/
├── docs/apis/              # per-endpoint reference — source of truth for wire contracts
├── docs/security-audit-0.8.0.md # fresh 0.8.0 Capslock run (fixes shipped 0.9.0)
├── docs/security-audit-0.12.0.md # fresh 0.12.0 Capslock run (fixes shipped 0.12.0)
├── contract/               # shared cross-engine fixtures + known divergences — the executable form of the "one contract" claim
├── assets/certs/           # SandboxCertificate.cer · ProductionCertificate.cer
├── .github/                  # CI, promotion and dependency automation — see CONTRIBUTING.md
├── CHANGES.md              # per-release changelog (1.0.0 is the current source version)
├── SECURITY.md             # vulnerability reporting · supported versions · release automation · hardening notes
└── LICENSE
```

## Development & testing

Setup, local checks, branch workflow, CI checks and code standards are documented in [CONTRIBUTING.md](CONTRIBUTING.md). To test against a mock without calling Daraja, see [testing.md](docs/testing.md). Report vulnerabilities privately via [SECURITY.md](SECURITY.md).

### Examples

Runnable examples for every flow live under each engine's `examples/` directory
(plus the original STK Push example). Fill the `MPESA_*` env vars first; every
example reads `MPESA_ENVIRONMENT` (`sandbox` default, `production`/`prod` opt in)
with the same normalization as the env loaders. Run from the engine directory,
e.g. `cd go/examples/b2c_payout && go run .`,
`cd python && python examples/b2c_payout.py`, or
`cd typescript && npm run build && npx --yes tsx examples/b2c_payout.ts` — every
TypeScript example imports `@mpesa-sdk/core`, whose package `exports` resolve to
the built `dist/` output (`dist/index.js` for ESM), so `npm run build` must run
first. `tsx` is not a dependency of the TypeScript package: `npx --yes tsx`
fetches it on first use (network required), or install `tsx` yourself.

The `examples/callbacks` files below are parser demos over canned callback bodies — they are not
HTTP handlers: they do not token-gate a live request, cap its body, dedup, ACK or reconcile. The
complete HTTP handler patterns live in each engine's README under *Receiving callbacks*
([Go](go/README.md), [Python](python/README.md), [TypeScript](typescript/README.md)).

| Flow | Go | Python | TypeScript |
|------|----|--------|------------|
| STK Push | [`stk_push`](go/examples/stk_push/) | [`stk_push.py`](python/examples/stk_push.py) | [`stk_push.ts`](typescript/examples/stk_push.ts) |
| B2C payout | [`b2c_payout`](go/examples/b2c_payout/) | [`b2c_payout.py`](python/examples/b2c_payout.py) | [`b2c_payout.ts`](typescript/examples/b2c_payout.ts) |
| C2B register + simulate | [`c2b`](go/examples/c2b/) | [`c2b.py`](python/examples/c2b.py) | [`c2b.ts`](typescript/examples/c2b.ts) |
| B2B + Tax Remittance | [`b2b_and_tax`](go/examples/b2b_and_tax/) | [`b2b_and_tax.py`](python/examples/b2b_and_tax.py) | [`b2b_and_tax.ts`](typescript/examples/b2b_and_tax.ts) |
| Bill Manager | [`bill_manager`](go/examples/bill_manager/) | [`bill_manager.py`](python/examples/bill_manager.py) | [`bill_manager.ts`](typescript/examples/bill_manager.ts) |
| Callbacks + settlement | [`callbacks`](go/examples/callbacks/) | [`callbacks.py`](python/examples/callbacks.py) | [`callbacks.ts`](typescript/examples/callbacks.ts) |
| Queries + admin | [`queries_and_admin`](go/examples/queries_and_admin/) | [`queries_and_admin.py`](python/examples/queries_and_admin.py) | [`queries_and_admin.ts`](typescript/examples/queries_and_admin.ts) |

## Documentation index

- [getting-started.md](docs/apis/getting-started.md) — environments, SecurityCredential recipe, callback URL validation & IP whitelist, go-live checklist
- [limits.md](docs/apis/limits.md) — client-side transaction ceilings, opt-in daily tracking, B2C approved-tier overrides
- [stk-push.md](docs/apis/stk-push.md) — prompt fields, two-clock bug, ResultCode catalog · [stk-query.md](docs/apis/stk-query.md) — polling semantics
- [b2c.md](docs/apis/b2c.md) — payout flow, initiator rules, async Result shape · [c2b.md](docs/apis/c2b.md) — registration + simulation
- [transaction-status.md](docs/apis/transaction-status.md) · [reversal.md](docs/apis/reversal.md) — receipt/conversation queries · C2B-only reversal
- [account-balance.md](docs/apis/account-balance.md) — balance blob parsing · [dynamic-qr.md](docs/apis/dynamic-qr.md) — TrxCode matrix
- [b2b.md](docs/apis/b2b.md) · [tax-remittance.md](docs/apis/tax-remittance.md) · [bill-manager.md](docs/apis/bill-manager.md) — the three newer endpoint families (CommandIDs, TaxPayerPIN, bill lifecycle)
- [oauth.md](docs/apis/oauth.md) — token TTL, invalidation-on-refresh, generation guard, refresh rate limit (`mpesa: refresh rate limited ...`)
- [testing.md](docs/testing.md) — transport/clock injection seams for testing against a mock (the base-URL allowlist has no override by design)

## FAQ

**`expires_in` looks like `"3599"` — is that broken?**
No. Daraja sends the OAuth TTL as a string; the SDKs coerce it internally (Go `FlexInt64`, Python `expires_in_seconds`, TS documents `expiresIn: string`). Parse leniently if you call OAuth yourself.

**Why is my callback unsigned?**
Safaricom sends no HMAC on any callback. Protect the endpoint yourself: unguessable URL paths, CheckoutRequestID binding, gateway IP allowlisting, immediate `200` ACKs — and compare the callback amount to your stored order amount with `verify_amount` / `AmountMatches` / `amountMatches` before settling. The callback body, including its amount, is never authoritative.

**Can I run without callbacks?**
For synchronous endpoints yes. STK Push can be settled by polling `stk_query` instead. The async APIs require a reachable `ResultURL` — a missed push (503 ⇒ discarded, no redelivery) must be reconciled via Transaction Status queries.

**How do I test B2C in sandbox?**
Create the test initiator in the Daraja portal, encrypt its password with `SandboxCertificate.cer` via the credential helper above, keep amounts within KES 10–250 000, and tunnel `ResultURL`/`QueueTimeOutURL` to a public host.

**Why did I get INDETERMINATE instead of a clean failure?**
Because the truth is genuinely unknown: timeout-class codes can still settle minutes later, and auto-failing risks refunding money that actually moved. Persist the record and keep querying until a terminal code arrives.

**Does `ResultCode "1037"` mean the payment failed?**

No. It is a DS timeout-class result and is classified as **indeterminate**, not failed. Debits have been observed landing minutes after timeout-style codes, so auto-failing risks refunding an order that was actually paid. Persist the record and keep querying until a terminal code arrives. See [stk-query.md](docs/apis/stk-query.md).

**Is the sandbox certificate the same as production?**

No. Initiator-based APIs (B2C, Transaction Status, Reversal, Account Balance) encrypt the initiator password with the environment's X.509 certificate: `assets/certs/SandboxCertificate.cer` for sandbox and `assets/certs/ProductionCertificate.cer` for production. Using the wrong one produces an opaque gateway rejection. Certificate validity dates are deliberately ignored; Safaricom's published certs are long-expired.

**Does `MPESA_ENVIRONMENT` behave identically in all three engines?**

Yes for the accepted values: all three env loaders accept `sandbox`, `production` or `prod` (trimmed and case-insensitive), and `prod` works in TypeScript's variable as well as in `fromEnv("prod")`. The differences are in where the variable is read: Go's manual `Config` ignores it entirely (use `ConfigFromEnv()` or `NewClientFromEnv()`), and an explicit blank argument - Python `Environment.from_config("")`, TypeScript `fromEnv("")` - raises instead of defaulting to sandbox. See [Configuration](README.md#configuration).

## License

MIT — see [LICENSE](LICENSE).
