/**
 * STK Push example using the M-Pesa Daraja SDK.
 *
 * Run:
 *
 *   export MPESA_CONSUMER_KEY=... MPESA_CONSUMER_SECRET=... \
 *          MPESA_SHORTCODE=... MPESA_PASSKEY=... MPESA_CUSTOMER_MSISDN=2547XXXXXXXX
 *          [MPESA_ENVIRONMENT=sandbox|production]
 *   npx --yes tsx examples/stk_push.ts
 *
 * The payer MSISDN is PII: it is read from the environment at runtime and
 * is never hard-coded here or printed in a log line.
 */
import {
  Config,
  MpesaClient,
  TransactionType,
} from "@mpesa-sdk/core";
import { environmentFromEnv, requiredEnv } from "./_env.js";
import { reportAndExit } from "./_report_error.js";

async function main(): Promise<void> {
  // 1. Build config from environment variables. requiredEnv() names the
  //    missing variable in its error instead of passing undefined to Config.
  const cfg = new Config({
    consumerKey:    requiredEnv("MPESA_CONSUMER_KEY"),
    consumerSecret: requiredEnv("MPESA_CONSUMER_SECRET"),
    shortcode:      requiredEnv("MPESA_SHORTCODE"),
    passkey:        requiredEnv("MPESA_PASSKEY"),
    environment:    environmentFromEnv(),
  });

  // 2. Create a concurrency-safe client (share across calls).
  //    TS keeps its only timeout knob on the client options, not on Config.
  const client = new MpesaClient({ config: cfg, timeoutMs: 15_000 });

  try {
    // 3. Send the STK Push prompt. The customer MSISDN is caller PII —
    //    supply it at runtime, never as a literal in source or logs.
    const customer = requiredEnv("MPESA_CUSTOMER_MSISDN");
    const resp = await client.stkPush({
      transactionType: TransactionType.PayBillOnline,
      amount: 100,
      partyA: customer,
      phoneNumber: customer,
      callBackURL: "https://example.com/callback",
      accountReference: "Order 42",
      transactionDesc: "test payment",
    });

    // 4. Check acceptance (ResponseCode "0" = Daraja accepted the request).
    //    Accepted is NOT paid — settle only via callback or STK Query.
    console.log(`MerchantRequestID:  ${resp.MerchantRequestID}`);
    console.log(`CheckoutRequestID:  ${resp.CheckoutRequestID}`);
    console.log(`ResponseCode:       ${resp.ResponseCode}`);
    console.log(`CustomerMessage:    ${resp.CustomerMessage}`);

    if (resp.ResponseCode === "0") {
      console.log("\n✓ Push accepted — wait for callback or query with stkQuery.");
    } else {
      console.log(
        `\n✗ Push rejected (code ${resp.ResponseCode}): ${resp.ResponseDescription}`,
      );
    }
  } catch (err) {
    reportAndExit(err);
  }
}

main();
