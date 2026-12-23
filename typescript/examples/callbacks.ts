/**
 * Callback parsing example using the M-Pesa Daraja SDK: raw STK callbacks via
 * parseSTKCallback, async Result envelopes via parseAsyncResultBody.
 *
 * Run:
 *
 *   export MPESA_CONSUMER_KEY=... MPESA_CONSUMER_SECRET=... MPESA_SHORTCODE=... \
 *          MPESA_PASSKEY=... MPESA_INITIATOR_NAME=... \
 *          MPESA_INITIATOR_PASSWORD=... MPESA_CERT_PATH=/path/to/public.cer
 *   npx --yes tsx examples/callbacks.ts
 */
import { readFileSync } from "node:fs";
import {
  classifyResultCode,
  Config,
  MpesaClient,
  ParsedAsyncResult,
  ResultClass,
  securityCredential,
  parseAsyncResultBody,
  parseSTKCallback,
} from "@mpesa-sdk/core";
import { environmentFromEnv, requiredEnv } from "./_env.js";
import { reportAndExit } from "./_report_error.js";

// SYNTHETIC illustrative captures — receipts and MSISDNs below are masked,
// never real customer identifiers. In a real handler, cap the POST body at
// >= 1 MiB BEFORE parsing; both parsers enforce their own 1 MiB cap as well.
const STK_CALLBACK = `{"Body":{"stkCallback":{
  "MerchantRequestID":"29115-34620561-1",
  "CheckoutRequestID":"ws_CO_191220191020363925",
  "ResultCode":0,"ResultDesc":"success",
  "CallbackMetadata":{"Item":[
    {"Name":"Amount","Value":100},
    {"Name":"MpesaReceiptNumber","Value":"DEMO-RECEIPT"}
  ]}
}}}`;

const ASYNC_RESULT = `{"Result":{
  "ResultType":0,"ResultCode":0,"ResultDesc":"success",
  "OriginatorConversationID":"a1b2c3d4e5f6a7b8",
  "ConversationID":"AG_20200101_00001abc",
  "TransactionID":"DEMO-RECEIPT",
  "ResultParameters":{"ResultParameter":[
    {"Key":"TransactionReceipt","Value":"DEMO-RECEIPT"}
  ]}
}}`;

// Replayed capture of the RESULT of the transactionStatus query below. In
// production this arrives at your ResultURL; it is NOT the same event as the
// unsigned payout Result above. Kept here so the example runs end-to-end.
const STATUS_RESULT = `{"Result":{
  "ResultType":0,"ResultCode":0,"ResultDesc":"success",
  "OriginatorConversationID":"a1b2c3d4e5f6a7b8",
  "ConversationID":"AG_20200101_00002def",
  "TransactionID":"DEMO-RECEIPT",
  "ResultParameters":{"ResultParameter":[
    {"Key":"TransactionReceipt","Value":"DEMO-RECEIPT"},
    {"Key":"TransactionAmount","Value":100}
  ]}
}}`;

/** The stored payout record keyed by the idempotency key YOU generated. */
const STORED_PAYOUT = {
  originatorConversationID: "a1b2c3d4e5f6a7b8",
  amount: 100, // amount from YOUR database, never from the callback
};

/**
 * APP-CODE STUB — compare-and-swap settlement. Replace with ONE conditional
 * UPDATE guarded by both state and amount, and settle only when exactly one
 * row changed:
 *
 *   UPDATE payouts SET state='settled', receipt=?
 *   WHERE originator_conversation_id=? AND amount=? AND state='queued';
 *
 * A blind UPDATE would let a duplicated callback settle twice.
 */
function casSettleOnce(
  originatorConversationID: string,
  expectedAmount: number,
  receipt: string | null,
): void {
  console.log(
    `CAS UPDATE payouts state=settled receipt=${receipt} ` +
      `WHERE originator=${originatorConversationID} amount=${expectedAmount} ` +
      `AND state=queued (stub — wire to your DB; settle only if 1 row changed)`,
  );
}

/**
 * The ONLY settlement gate in this example: the Result of a transactionStatus
 * query WE initiated, still bound to our stored record and amount-checked.
 * Never call this from the original unsigned payout Result.
 */
function settleFromAuthoritativeStatus(statusResult: ParsedAsyncResult): void {
  if (
    statusResult.OriginatorConversationID !== STORED_PAYOUT.originatorConversationID
  ) {
    console.log("✗ Status result has no matching stored payout — do not settle.");
    return;
  }
  if (!statusResult.amountMatches(STORED_PAYOUT.amount)) {
    console.log("✗ Status result amount is absent/duplicated/mismatched — do not settle.");
    return;
  }
  if (statusResult.classify() !== ResultClass.SUCCESS) {
    console.log(
      `✗ Status result ${statusResult.ResultCode} — keep reconciling; never auto-refund.`,
    );
    return;
  }
  casSettleOnce(
    statusResult.OriginatorConversationID,
    STORED_PAYOUT.amount,
    statusResult.transactionReceipt(),
  );
}

async function main(): Promise<void> {
  const shortcode = requiredEnv("MPESA_SHORTCODE");
  const cfg = new Config({
    consumerKey: requiredEnv("MPESA_CONSUMER_KEY"),
    consumerSecret: requiredEnv("MPESA_CONSUMER_SECRET"),
    shortcode,
    passkey: requiredEnv("MPESA_PASSKEY"), // required by stkQuery
    environment: environmentFromEnv(),
  });
  const client = new MpesaClient({ config: cfg, timeoutMs: 15_000 });

  try {
    // 1. STK callback. UNSIGNED; metadata is ADVISORY. Binding on
    //    CheckoutRequestID is a dedup control, not authentication.
    // A bearer-capability URL token is endpoint control only, not authentication
    // — see SECURITY.md callback hierarchy.
    const result = parseSTKCallback(STK_CALLBACK);
    console.log(`CheckoutRequestID: ${result.CheckoutRequestID} code=${result.ResultCode}`);
    console.log(`Advisory metadata: amount=${result.amount()} receipt=${result.mpesaReceiptNumber()}`);
    console.log(`Class: ${result.classify()} duplicates=${result.duplicateKeys()}`);

    // 2. SETTLE ONLY BY QUERY: stkQuery ResultCode "0" bound to YOUR stored
    //    CheckoutRequestID record AND an advisory amount match. Use the shared
    //    classifier, never a raw string comparison against a wire value.
    const STORED_ORDER_AMOUNT = 100; // amount stored on YOUR order at checkout
    if (!result.amountMatches(STORED_ORDER_AMOUNT)) {
      console.log("✗ Callback amount absent/duplicated/mismatched — do not settle.");
    } else {
      const query = await client.stkQuery({ checkoutRequestID: result.CheckoutRequestID });
      if (classifyResultCode(query.ResultCode) === ResultClass.SUCCESS) {
        // Gate satisfied only — this log is NOT a settlement. Any credit must
        // still go through the CAS-gated helper (settleFromAuthoritativeStatus
        // / casSettleOnce) so a duplicated callback cannot settle twice.
        console.log(
          "✓ Query confirms payment + amount gate satisfied — settle only via the CAS-gated helper.",
        );
      } else {
        console.log(`✗ Not settled (${query.ResultCode}): ${query.ResultDesc}`);
      }
    }

    // 3. Async Result (B2C / TxStatus / Reversal / Balance). UNSIGNED — the
    //    advisory ResultClass below is NEVER a settlement decision.
    const asyncResult = parseAsyncResultBody(ASYNC_RESULT);
    const codeClass = asyncResult.classify();
    console.log(`Async Result: code=${asyncResult.ResultCode} conv=${asyncResult.OriginatorConversationID}`);
    console.log(`  receipt=${asyncResult.transactionReceipt()} advisory class=${codeClass}`);
    if (codeClass === ResultClass.INDETERMINATE) {
      console.log("INDETERMINATE — keep reconciling; never auto-refund.");
    }

    // (a) BIND: the callback's OriginatorConversationID must match the
    //     idempotency key persisted when WE sent the payout. Unknown ID ⇒ stop.
    if (
      asyncResult.OriginatorConversationID !== STORED_PAYOUT.originatorConversationID
    ) {
      console.log("✗ Unknown OriginatorConversationID — no stored record; do not settle.");
      return;
    }
    // (b) STORED-AMOUNT CHECK: strict, duplicated-key-free match on YOUR
    //     record, not the echoed wire amount.
    if (!asyncResult.amountMatches(STORED_PAYOUT.amount)) {
      console.log("✗ Amount absent/duplicated/mismatched — do not settle.");
      return;
    }

    // (c) AUTHORITATIVE PULL: transactionStatus is ITSELF async. Its ACK only
    //     QUEUES the query — never settle on "ResponseCode === 0". The query's
    //     Result callback is the verdict, re-run through (a)+(b) in
    //     settleFromAuthoritativeStatus().
    const statusAck = await client.transactionStatus({
      initiator: requiredEnv("MPESA_INITIATOR_NAME"),
      securityCredential: securityCredential(
        readFileSync(requiredEnv("MPESA_CERT_PATH")),
        requiredEnv("MPESA_INITIATOR_PASSWORD"),
      ),
      originalConversationID: asyncResult.OriginatorConversationID,
      partyA: shortcode,
      remarks: "verify payout outcome",
      resultURL: "https://example.com/ops/result",
      queueTimeOutURL: "https://example.com/ops/timeout",
    });
    console.log(
      `transactionStatus ACK code=${statusAck.ResponseCode} conv=${statusAck.ConversationID}`,
    );
    if (statusAck.ResponseCode !== "0") {
      console.log("✗ Status query not queued — keep reconciling; do not settle.");
      return;
    }

    // (d) CAS SETTLE: only from the authoritative status Result (replayed
    //     capture here; your ResultURL handler calls the same helper).
    settleFromAuthoritativeStatus(parseAsyncResultBody(STATUS_RESULT));
  } catch (err) {
    reportAndExit(err);
  }
}

main();
