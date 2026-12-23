# @mpesa-sdk/core

[![npm](https://img.shields.io/npm/v/@mpesa-sdk/core)](https://www.npmjs.com/package/@mpesa-sdk/core)
[![license](https://img.shields.io/npm/l/@mpesa-sdk/core)](./LICENSE)

Zero-dependency TypeScript SDK for the Safaricom **M-Pesa Daraja API** —
Node ≥ 20.19 native `fetch` + `node:crypto`, no runtime dependencies. The
TypeScript engine of a three-engine SDK (Go, Python, and TypeScript).

## Install

```sh
npm install @mpesa-sdk/core
```

## Quick start

```ts
import { MpesaClient, TransactionType } from "@mpesa-sdk/core";

const client = MpesaClient.fromEnv(); // MPESA_* vars; sandbox by default

const resp = await client.stkPush({
  transactionType: TransactionType.PayBillOnline, // wire "CustomerPayBillOnline"
  amount: 100,
  partyA: "254712345678",
  phoneNumber: "254712345678",
  callBackURL: "https://example.com/stk/callback",
  accountReference: "Order42",
  transactionDesc: "test",
});
console.log(resp.ResponseCode, resp.CheckoutRequestID, resp.CustomerMessage);
```

Accepted **≠** paid: `ResponseCode "0"` means Daraja queued the prompt. The
verdict arrives on your callback URL — settle only via `stkQuery` bound to
the `CheckoutRequestID` you stored when you fired the push, and require
`callback.amountMatches(order.amount)` as well (STK Query does not echo an
amount). `amount()` is display-grade; `amountMatches()` fails closed on
missing, duplicated-key, non-positive, fractional, whitespace-padded, above-10^12 and mismatched amounts.

## Receiving callbacks

`tokenOnFile`, `repo`, `events`, `enqueue`, `limiter`, `db`, `log`, `client`, `settle` and `markPendingReconcile` are application code; `newCallbackToken()` generates the token and `callbackTokenEqual()` compares it in constant time. Credentials come from `MpesaClient.fromEnv()` — no key/secret/passkey literal anywhere.

A valid token proves only that the caller knows the URL; it authenticates nothing about the body or the payment. Keep the established four-layer hierarchy intact — settle only via `stkQuery` bound to your stored `CheckoutRequestID`; gate the endpoint with `newCallbackToken()`/`callbackTokenEqual()`; bind on the ID for **dedup only**, never as authentication; IP allowlists are defense-in-depth. Add a **fifth control**: rate-limit the route per-IP **before** the token gate (`429` + `Retry-After`) and log **structured identifiers only** (`checkoutRequestId`, result code, event key) — never full bodies, tokens or secrets.

Malformed bodies are ACKed 200 rather than returning 5xx. Framework-level body limits (Flask MAX_CONTENT_LENGTH, express.raw() default) can still return 413 before the handler — configure them to match your policy.

**The handler never settles.** Delivery is at-least-once, so a duplicate POST must not double-credit. A pre-parsing middleware rate-limits per-IP **before** the token gate and token-gates **before** `express.raw()` reads any body (cheap rejection first, so oversize/probing traffic costs no body parsing), then the handler reads at most 1 MiB, parses, persists the raw event under a unique key `(checkout_request_id, result_code, receipt)`, ACKs `200` immediately and enqueues. The SDK's query + amount helpers and the settlement run in an app-side worker; `settle()` does a conditional (CAS) transition from pending states plus an outbox write. **Dedup/CAS are application-side, not SDK behaviour (ADR-010)** — `parseSTKCallback` only parses and validates. **Storage:** never persist outbound `Password`/`SecurityCredential` values, and minimise + encrypt-at-rest any persisted raw callback body (it carries MSISDNs and receipts) — see ADR-010, "Credential & callback storage".

```ts
import express from "express";
import { callbackTokenEqual, newCallbackToken, parseSTKCallback, ResultClass } from "@mpesa-sdk/core";

// token = newCallbackToken(); embed it in the registered CallBackURL path.
app.post("/mpesa/callback/:token",
  // Gate BEFORE body parsing: per-IP limiter first, then the token check —
  // neither costs reading (or rejecting as oversize) a body it will refuse.
  (req, res, next) => {
    if (!limiter.allow(req.ip)) {                   // 5th control FIRST: per-IP rate limit
      res.set("Retry-After", "1");
      return res.status(429).end();                // over budget: no ACK, retry later
    }
    // 404 for every bad path — wrong and unknown tokens get the identical answer.
    if (!callbackTokenEqual(tokenOnFile, req.params.token)) return res.status(404).end();
    next();
  },
  express.raw({ type: "application/json", limit: "1mb" }),
  async (req, res) => {
    let result: ReturnType<typeof parseSTKCallback>;
    try {
      result = parseSTKCallback(req.body);          // parser also enforces the 1 MiB cap
    } catch {
      return res.status(200).end();                // malformed: always ACK
    }
    const resultCode = String(result.classify());
    const key = `${result.CheckoutRequestID}|${resultCode}|${result.mpesaReceiptNumber() ?? ""}`;
    if (!events.insertUnique(key, req.body)) return res.status(200).end(); // persist BEFORE settle
    log.info("stk.callback", {                      // structured IDs ONLY —
      checkoutRequestId: result.CheckoutRequestID, resultCode, eventId: key,
    });                                            // never body, token or secrets
    enqueue(key);                                  // app-side worker picks it up
    return res.status(200).end();                  // ACK immediately — no query, no settle
  });

// --- app-side worker (runs after the 200 has been sent) ---
async function handleStkEvent(event: { key: string; raw: Buffer }) {
  const result = parseSTKCallback(event.raw);
  const order = repo.byCheckout(result.CheckoutRequestID);
  if (!order) return;                              // unknown: nothing to settle
  let paid = false;
  if (result.classify() === ResultClass.SUCCESS) { // HINT only —
    const q = await client.stkQuery({ checkoutRequestID: result.CheckoutRequestID });
    if (q.ResultCode === "0" && result.amountMatches(order.amount)) {
      paid = settle(order, result.mpesaReceiptNumber(), result.amount()); // CAS + outbox, below
    }
  }
  if (!paid) markPendingReconcile(order);          // failure/indeterminate → stk_query decides
}

// --- settle() stub: conditional (CAS) transition + outbox — application-side (ADR-010) ---
function settle(order: Order, receipt: string | null, amount: number | null): boolean {
  db.exec("BEGIN IMMEDIATE");                       // CAS + outbox in ONE transaction
  try {
    const updated = db.prepare(
      "UPDATE orders SET status='paid', receipt=?, amount=? " +
      "WHERE id=? AND status IN ('pending','awaiting_callback')"
    ).run(receipt, amount, order.id).changes;
    if (updated !== 1) {                            // already settled / not pending
      db.exec("ROLLBACK");
      return false;
    }
    db.prepare("INSERT INTO outbox(topic,payload) VALUES('payment.paid',?)")
      .run(JSON.stringify({ orderId: order.id, receipt }));
    db.exec("COMMIT");
    return true;
  } catch (err) {
    db.exec("ROLLBACK");                            // never leave the txn open
    throw err;
  }
}
```

> **One hardened core, three languages.** Go, Python and TypeScript share one executable wire contract, with a fixture corpus across all three engines pinning the covered wire shapes; deliberate per-engine behaviours (validation strictness, timeout, error carriers, process-wide token cache) are documented in [contract/known-divergences.md](https://github.com/anthrodjear/mpesa-sdk/blob/main/contract/known-divergences.md). TypeScript has no runtime dependencies (native `fetch` + `node:crypto`).

> **Money is whole KES.** Amounts are integers, never floats; inbound callback amounts are validated against a canonical grammar with no rounding or fractional KES. A callback amount is advisory until checked against your stored order.

## Examples

Runnable examples live in [`examples/`](./examples). The `tsx` runner is
**not** a dependency of this package — invoke it with `npx`, which fetches
it on first use (network required):

```sh
export MPESA_CONSUMER_KEY=... MPESA_CONSUMER_SECRET=... \
       MPESA_SHORTCODE=... MPESA_PASSKEY=... MPESA_CUSTOMER_MSISDN=2547XXXXXXXX
export MPESA_ENVIRONMENT=sandbox   # or production / prod; default is sandbox
npx --yes tsx examples/stk_push.ts
```

Every example reads `MPESA_ENVIRONMENT` (same normalization as
`MpesaClient.fromEnv()` — unset/blank defaults to sandbox, unrecognised
values fail loudly) and builds its `Config` with the resolved environment,
so the same script can target sandbox or production without editing source.

## Module formats

The package ships both ESM (`dist/index.js`) and CommonJS
(`dist/cjs/index.js`) builds behind the `exports` map, each with its own
type declarations, so `import` from ESM/TypeScript and `require()` from
CommonJS consumers both work. The source is TypeScript targeting Node
`>= 20.19`.

## Endpoints

`stkPush` · `stkQuery` · `b2cPayout` · `c2bRegisterURL` · `c2bSimulate` ·
`transactionStatus` · `reversal` · `accountBalance` · `generateQRCode` ·
`b2bPayment` · `taxRemittance` · `billRegister` · `billQuery` ·
`billUpdate` · `billDelete` — plus OAuth token lifecycle management
(transparent refresh, retry-once on `401.003.01`), callback parsers
(`parseSTKCallback`, `parseAsyncResultBody`), `logSafeRequest` for
redacted logging, and configurable transaction limits.

## Documentation

Per-endpoint wire contracts, security model and the cross-engine contract
tables: [the repository docs](https://github.com/anthrodjear/mpesa-sdk/blob/main/README.md).

## License

MIT — see [LICENSE](./LICENSE).
