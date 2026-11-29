# @mpesa-sdk/core

[![npm](https://img.shields.io/npm/v/@mpesa-sdk/core)](https://www.npmjs.com/package/@mpesa-sdk/core)
[![license](https://img.shields.io/npm/l/@mpesa-sdk/core)](./LICENSE)

Zero-dependency TypeScript SDK for the Safaricom **M-Pesa Daraja API** —
Node ≥ 20 native `fetch` + `node:crypto`, no runtime dependencies. The
TypeScript engine of a three-engine SDK (Go, Python, TypeScript) that share
one wire contract.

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

`tokenOnFile`, `repo`, `client`, `settle` and `markPendingReconcile` are application code; `newCallbackToken()` generates the token and `callbackTokenEqual()` compares it in constant time.

A valid token proves only that the caller knows the URL; it authenticates nothing about the body or the payment. Malformed bodies are ACKed 200 rather than returning 5xx. Framework-level body limits (Flask MAX_CONTENT_LENGTH, express.raw() default) can still return 413 before the handler — configure them to match your policy.

```ts
import express from "express";
import { callbackTokenEqual, newCallbackToken, parseSTKCallback, ResultClass } from "@mpesa-sdk/core";

// token = newCallbackToken(); embed it in the registered CallBackURL path.
app.post("/mpesa/callback/:token", express.raw({ type: "application/json" }), async (req, res) => {
  // 404 for every bad path — wrong and unknown tokens get the identical answer.
  if (!callbackTokenEqual(tokenOnFile, req.params.token)) return res.status(404).end();
  let result: ReturnType<typeof parseSTKCallback>;
  try {
    result = parseSTKCallback(req.body);
  } catch {
    return res.status(200).end(); // malformed: always ACK
  }
  const order = repo.byCheckout(result.CheckoutRequestID);
  if (!order) return res.status(200).end();
  let paid = false;
  if (result.classify() === ResultClass.SUCCESS) {
    const q = await client.stkQuery({ checkoutRequestID: result.CheckoutRequestID });
    if (q.ResultCode === "0" && result.amountMatches(order.amount)) {
      settle(order);
      paid = true;
    }
  }
  if (!paid) markPendingReconcile(order);
  return res.status(200).end();
});
```

> **One hardened core, three languages.** Go, Python and TypeScript share one executable wire contract, pinned by a fixture corpus across all three engines. TypeScript has no runtime dependencies (native `fetch` + `node:crypto`).

> **Money is whole KES.** Amounts are integers, never floats; inbound callback amounts are validated against a canonical grammar with no rounding or fractional KES. A callback amount is advisory until checked against your stored order.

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
