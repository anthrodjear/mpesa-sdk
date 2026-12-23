/**
 * Phase 5.2 — PII hygiene (TypeScript engine).
 *
 * MSISDNs and M-Pesa receipts are customer identifiers. Every safe renderer
 * must be a WHITELIST (never a blacklist), and gateway `errorMessage` text
 * must be scrubbed before it reaches an exception message / log line. The
 * typed accessors still return the real values — only the renderings hide
 * them.
 */
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";

import { parseSTKCallback } from "../src/callbacks.js";
import { Config, Environment } from "../src/config.js";
import { MpesaEnum } from "../src/enums.js";
import { MpesaError, scrubPiiFromMessage } from "../src/errors.js";
import { logSafeRequest } from "../src/helpers.js";
import { MetadataMap, ParsedAsyncResult } from "../src/types.js";

const MSISDN = "254708374149";
const RECEIPT = "NLJ7RT61SV";

const STK_CALLBACK = `{"Body":{"stkCallback":{
  "MerchantRequestID":"m-1","CheckoutRequestID":"ws_CO_1",
  "ResultCode":0,"ResultDesc":"ok",
  "CallbackMetadata":{"Item":[
    {"Name":"Amount","Value":100},
    {"Name":"MpesaReceiptNumber","Value":"${RECEIPT}"},
    {"Name":"PhoneNumber","Value":${MSISDN}}
  ]}
}}}`;

describe("logSafeRequest — MSISDN fields and aliases", () => {
  it("redacts PartyA / PhoneNumber / PartyB / msisdn and aliases at every depth", () => {
    const hostile = {
      PartyA: MSISDN,
      phoneNumber: MSISDN,
      PartyB: MSISDN,
      msisdn: MSISDN,
      mobileNumber: MSISDN,
      subscriberNumber: MSISDN,
      recipientNumber: MSISDN,
      nested: { PhoneNumber: MSISDN, items: [{ phone: MSISDN }] },
      // A genuinely non-PII reconciliation key. "ACCOUNT-42" used to sit
      // here and had to change: with the value scrub now running at the
      // leaf (Go LogSafe / Python repr parity), "ACCOUNT-42" compacts to
      // ACCOUNT42 — 7 letters, 2 digits, letter-dominant — and is masked as
      // receipt-shaped in ALL THREE engines. Verified against
      // go.LogSafe() and python scrub_text() before changing this.
      BillRefNumber: "BILL-42",
    };
    const rendered = JSON.stringify(logSafeRequest(hostile));
    expect(rendered).not.toContain(MSISDN);
    expect(rendered).toContain("[REDACTED]");
    // Non-PII reconciliation data must survive logging.
    expect(rendered).toContain("BILL-42");
  });

  it("value-scrubs free-text fields the redaction name sets do not list", () => {
    // Mirrors python/tests/test_pii_hygiene.py: a payer number or receipt
    // smuggled into `accountReference`, `remarks`, a nested object or an
    // array element must not survive into a log line just because the field
    // NAME is not in REDACTED_FIELDS / URL_FIELDS.
    const hostile = {
      accountReference: `ref ${MSISDN}`,
      remarks: `payer ${MSISDN} receipt ${RECEIPT}`,
      nested: { note: `call ${MSISDN}`, receipt: RECEIPT },
      items: [`paid by ${MSISDN}`, "ok"],
    };
    const rendered = JSON.stringify(logSafeRequest(hostile));
    expect(rendered).not.toContain(MSISDN);
    expect(rendered).not.toContain(RECEIPT);
    expect(rendered).toContain("[REDACTED]");
    expect(JSON.parse(rendered).items[1]).toBe("ok");
  });
});

describe("parsed callback / response render hooks (whitelist)", () => {
  it("StkCallback renderings never expose the payer MSISDN or receipt", () => {
    const cb = parseSTKCallback(STK_CALLBACK);
    const rendered = [
      JSON.stringify(cb), JSON.stringify(cb.toJSON()), JSON.stringify(cb.logSafe()),
      cb.toString(), inspect(cb),
    ].join("\n");
    expect(rendered).not.toContain(MSISDN);
    expect(rendered).not.toContain(RECEIPT);
    // Whitelisted scalars still present for debugging.
    expect(cb.toJSON()).toMatchObject({ CheckoutRequestID: "ws_CO_1", ResultCode: "0" });
    // Typed accessors remain the deliberate route to advisory PII.
    expect(cb.phoneNumber()).toBe(MSISDN);
    expect(cb.mpesaReceiptNumber()).toBe(RECEIPT);
  });

  it("ParsedAsyncResult renderings omit receipt parameters and ReferenceData values", () => {
    const body = {
      Result: {
        ResultType: 0, ResultCode: 0, ResultDesc: "ok",
        OriginatorConversationID: "o-1", ConversationID: "c-1",
        TransactionID: RECEIPT,
        ResultParameters: { ResultParameter: [
          { Key: "TransactionReceipt", Value: RECEIPT },
          { Key: "PhoneNumber", Value: MSISDN },
        ] },
        ReferenceData: { ReferenceItem: [{ Key: "phone", Value: MSISDN }] },
      },
    };
    const res = ParsedAsyncResult.parse(body);
    const rendered = [
      JSON.stringify(res), JSON.stringify(res.toJSON()), JSON.stringify(res.logSafe()),
      res.toString(), inspect(res),
    ].join("\n");
    expect(rendered).not.toContain(MSISDN);
    expect(rendered).not.toContain(RECEIPT);
    expect(res.toJSON()).toMatchObject({ ResultCode: "0", ConversationID: "c-1" });
    expect(res.transactionReceipt()).toBe(RECEIPT);
  });

  it("spread, JSON.stringify and inspect(customInspect:false) reveal no PII fields", () => {
    const cb = parseSTKCallback(STK_CALLBACK);
    const asyncBody = {
      Result: {
        ResultType: 0, ResultCode: 0, ResultDesc: "ok",
        OriginatorConversationID: "o-1", ConversationID: "c-1",
        TransactionID: RECEIPT,
        ResultParameters: { ResultParameter: [
          { Key: "TransactionReceipt", Value: RECEIPT },
          { Key: "PhoneNumber", Value: MSISDN },
        ] },
        ReferenceData: { ReferenceItem: [{ Key: "phone", Value: MSISDN }] },
      },
    };
    const res = ParsedAsyncResult.parse(asyncBody);
    const map = new MetadataMap([
      { Name: "PhoneNumber", Value: MSISDN },
      { Name: "MpesaReceiptNumber", Value: RECEIPT },
    ]);
    const renderings = [
      JSON.stringify({ ...cb }),
      inspect({ ...cb }, { customInspect: false, depth: 6, showHidden: true }),
      JSON.stringify({ ...res }),
      inspect({ ...res }, { customInspect: false, depth: 6, showHidden: true }),
      JSON.stringify({ ...map }),
      inspect({ ...map }, { customInspect: false, depth: 6, showHidden: true }),
      inspect(cb, { customInspect: false, depth: 6, showHidden: true }),
      inspect(res, { customInspect: false, depth: 6, showHidden: true }),
      inspect(map, { customInspect: false, depth: 6, showHidden: true }),
    ].join("\n");
    expect(renderings).not.toContain(MSISDN);
    expect(renderings).not.toContain(RECEIPT);
    // No private storage field names leak as own enumerable properties.
    for (const obj of [cb, res, map] as unknown as Array<Record<string, unknown>>) {
      expect(Object.keys(obj)).not.toContain("_items");
      expect(Object.keys(obj)).not.toContain("_metadata");
      expect(Object.keys(obj)).not.toContain("_parameters");
      expect(Object.keys(obj)).not.toContain("items");
      expect(Object.keys(obj)).not.toContain("index");
    }
  });

  it("mutating returned metadata/parameters cannot change the amount gate", () => {
    const cb = parseSTKCallback(
      `{"Body":{"stkCallback":{
        "MerchantRequestID":"m-1","CheckoutRequestID":"ws_CO_1",
        "ResultCode":0,"ResultDesc":"ok",
        "CallbackMetadata":{"Item":[{"Name":"Amount","Value":100}]}
      }}}`,
    );
    const md = cb.metadata();
    (md as unknown as { set(k: string, v: unknown): void }).set("Amount", 9999);
    expect(md.get("Amount")).toBe(100);
    expect(cb.amount()).toBe(100);
    expect(cb.amountMatches(100)).toBe(true);
    expect(cb.amountMatches(9999)).toBe(false);
    expect(cb.items()).toHaveLength(1);

    const res = ParsedAsyncResult.parse({
      Result: {
        ResultType: 0, ResultCode: 0, ResultDesc: "ok",
        OriginatorConversationID: "o-1", ConversationID: "c-1", TransactionID: "t-1",
        ResultParameters: { ResultParameter: [{ Key: "TransactionAmount", Value: 100 }] },
      },
    });
    const params = res.parameters();
    (params as unknown as { set(k: string, v: unknown): void }).set("TransactionAmount", 9999);
    expect(params.get("TransactionAmount")).toBe(100);
    expect(res.amount()).toBe(100);
    expect(res.amountMatches(100)).toBe(true);
    expect(res.amountMatches(9999)).toBe(false);
  });

  it("MetadataMap renderings are key-only — values are never printed", () => {
    const map = new MetadataMap([
      { Name: "PhoneNumber", Value: MSISDN },
      { Name: "MpesaReceiptNumber", Value: RECEIPT },
    ]);
    const rendered = [
      JSON.stringify(map), JSON.stringify(map.toJSON()), JSON.stringify(map.logSafe()),
      map.toString(), inspect(map),
    ].join("\n");
    expect(rendered).not.toContain(MSISDN);
    expect(rendered).not.toContain(RECEIPT);
    expect(map.toJSON().keys).toEqual(["PhoneNumber", "MpesaReceiptNumber"]);
  });
});

describe("errorMessage PII scrub", () => {
  it("scrubs MSISDNs and receipt-like tokens, keeps codes / status / requestId", () => {
    const err = MpesaError.fromResponse(400, JSON.stringify({
      requestId: "req-1",
      errorCode: "400.000.01",
      errorMessage: `payer ${MSISDN} receipt ${RECEIPT} failed`,
    }));
    expect(err.errorMessage).not.toContain(MSISDN);
    expect(err.errorMessage).not.toContain(RECEIPT);
    expect(err.message).not.toContain(MSISDN);
    expect(err.message).not.toContain(RECEIPT);
    expect(err.errorMessage).toContain("[REDACTED]");
    // Untouched wire diagnostics.
    expect(err.statusCode).toBe(400);
    expect(err.errorCode).toBe("400.000.01");
    expect(err.requestId).toBe("req-1");
    expect(err.message).toContain("[400.000.01]");
    expect(err.message).toContain("requestId=req-1");
  });

  it("scrubs PII smuggled into requestId / errorCode (render tail)", () => {
    // `requestId` and `errorCode` are interpolated into MpesaError.message
    // as `requestId=<value>`, so a PII value a gateway echoed into them
    // reached every log line. Go scrubs the same fields at parse time
    // (go/errors.go); the TS behaviour previously asserted verbatim
    // attributes (pin updated here: the scrubbed form is now expected).
    const err = MpesaError.fromResponse(400, JSON.stringify({
      requestId: `req-${MSISDN}`,
      errorCode: `400.000.${MSISDN}`,
      errorMessage: "failed",
    }));
    expect(err.message).not.toContain(MSISDN);
    expect(err.requestId).not.toContain(MSISDN);
    expect(err.requestId).toContain("[REDACTED]");
    expect(err.errorCode).not.toContain(MSISDN);
    expect(err.errorCode).toContain("[REDACTED]");
    // Ordinary wire diagnostics are untouched by the scrub.
    const plain = MpesaError.fromResponse(400, JSON.stringify({
      requestId: "req-1", errorCode: "400.000.01", errorMessage: "failed",
    }));
    expect(plain.requestId).toBe("req-1");
    expect(plain.errorCode).toBe("400.000.01");
  });

  it("scrubPiiFromMessage leaves ordinary diagnostic text unchanged", () => {
    expect(scrubPiiFromMessage("The service request is processed successfully."))
      .toBe("The service request is processed successfully.");
    expect(scrubPiiFromMessage("gateway timeout"))
      .toBe("gateway timeout");
  });
});

describe("canonical MSISDN shapes (Go/Python scrub parity)", () => {
  it.each([
    "254712345678",   // normalized wire form
    "254112345678",   // paybill-side 2541 prefix
    "0712345678",     // local 07 shorthand
    "0112345678",     // local 01 shorthand
    "+254712345678",  // international shorthand
    "ref254712345678end", // embedded in free text: still PII
  ])("redacts %s embedded in free text", (value) => {
    const scrubbed = scrubPiiFromMessage(`payer ${value} end`);
    expect(scrubbed).toContain("[REDACTED]");
    expect(scrubbed).not.toContain(value);
  });

  it("keeps 14-digit timestamps, gateway codes and order IDs untouched", () => {
    const text = "ts 20241231235959 code 401.003.01 order Order123 ref AG_20191219_000043f";
    expect(scrubPiiFromMessage(text)).toBe(text);
  });

  it("scrubs 2541 numbers echoed by a gateway error envelope", () => {
    const err = MpesaError.fromResponse(400, JSON.stringify({
      requestId: "req-1",
      errorCode: "400.000.01",
      errorMessage: "payer 254112345678 failed; ts 20241231235959",
    }));
    expect(err.errorMessage).not.toContain("254112345678");
    expect(err.errorMessage).toContain("[REDACTED]");
    expect(err.errorMessage).toContain("20241231235959");
    expect(err.errorCode).toBe("400.000.01");
    expect(err.requestId).toBe("req-1");
  });
});

describe("whitelisted renders scrub PII from free text (unsigned callbacks)", () => {
  it("StkCallback.toJSON / JSON.stringify scrub ResultDesc and ID fields but keep join keys", () => {
    const body = `{"Body":{"stkCallback":{
      "MerchantRequestID":"mr-${MSISDN}",
      "CheckoutRequestID":"ws_CO_1",
      "ResultCode":"401.003.01",
      "ResultDesc":"payer ${MSISDN} receipt ${RECEIPT} failed"
    }}}`;
    const cb = parseSTKCallback(body);
    const safe = cb.toJSON();
    expect(safe.ResultDesc).not.toContain(MSISDN);
    expect(safe.ResultDesc).not.toContain(RECEIPT);
    expect(safe.ResultDesc).toContain("[REDACTED]");
    expect(safe.MerchantRequestID).not.toContain(MSISDN);
    expect(safe.CheckoutRequestID).toBe("ws_CO_1"); // usable correlation key
    expect(safe.ResultCode).toBe("401.003.01"); // gateway code untouched
    expect(JSON.stringify(cb)).not.toContain(MSISDN);
    expect(JSON.stringify(cb)).not.toContain(RECEIPT);
    // The raw field stays available to callers; only renders are scrubbed.
    expect(cb.ResultDesc).toContain(MSISDN);
  });

  it("ParsedAsyncResult.toJSON / JSON.stringify scrub ResultDesc and conversation IDs", () => {
    const res = ParsedAsyncResult.parse({
      Result: {
        ResultType: 0,
        ResultCode: 0,
        ResultDesc: `payer ${MSISDN} receipt ${RECEIPT} failed`,
        OriginatorConversationID: `o-${MSISDN}`,
        ConversationID: "c-1",
        TransactionID: "t-1",
        MerchantRequestID: "mr-1",
        CheckoutRequestID: "ws_CO_1",
      },
    });
    const safe = res.toJSON();
    expect(safe.ResultDesc).not.toContain(MSISDN);
    expect(safe.ResultDesc).not.toContain(RECEIPT);
    expect(safe.ResultDesc).toContain("[REDACTED]");
    expect(safe.OriginatorConversationID).not.toContain(MSISDN);
    expect(safe.ConversationID).toBe("c-1"); // usable correlation key
    expect(safe.CheckoutRequestID).toBe("ws_CO_1");
    expect(safe.ResultCode).toBe("0");
    expect(JSON.stringify(res)).not.toContain(MSISDN);
    expect(JSON.stringify(res)).not.toContain(RECEIPT);
    expect(res.transactionReceipt()).toBeNull(); // no metadata in this body
  });

  it("toString() scrubs a hostile ResultCode (inspect hooks route through it)", () => {
    const cb = parseSTKCallback(`{"Body":{"stkCallback":{
      "MerchantRequestID":"mr-1","CheckoutRequestID":"ws_CO_1",
      "ResultCode":"${MSISDN}","ResultDesc":"ok"
    }}}`);
    expect(cb.toString()).not.toContain(MSISDN);
    expect(cb.toString()).toContain("[REDACTED]");

    const res = ParsedAsyncResult.parse({
      Result: {
        ResultType: 0,
        ResultCode: MSISDN,
        ResultDesc: "ok",
        OriginatorConversationID: "o-1",
        ConversationID: "c-1",
        TransactionID: "t-1",
        MerchantRequestID: "mr-1",
        CheckoutRequestID: "ws_CO_1",
      },
    });
    expect(res.toString()).not.toContain(MSISDN);
    expect(res.toString()).toContain("[REDACTED]");
  });
});

describe("C9 render control-stripping and MetadataMap key scrubbing", () => {
  it("MetadataMap.toJSON/logSafe scrub MSISDN-shaped and control-bearing keys", () => {
    const map = new MetadataMap([
      { Name: MSISDN, Value: "x" },
      { Name: "bad\nkey\x07", Value: "y" },
      { Name: "Amount", Value: 100 },
    ]);
    expect(map.toJSON().keys).toEqual(["[REDACTED]", "badkey", "Amount"]);
    expect(map.logSafe().keys).toEqual(["[REDACTED]", "badkey", "Amount"]);
    const blob = JSON.stringify(map);
    expect(blob).not.toContain(MSISDN);
    expect(blob).not.toContain("\n");
    expect(blob).not.toContain("\x07");
    // Typed access still reaches values by their real key.
    expect(map.get(MSISDN)).toBe("x");
  });

  it("StkCallback renders strip control characters from whitelisted fields", () => {
    const raw = JSON.stringify({ Body: { stkCallback: {
      MerchantRequestID: "mr-1", CheckoutRequestID: "ws_CO_1",
      ResultCode: "0\n1", ResultDesc: "line1\nline2\x1b[31mred\u200bzwsp",
    } } });
    const cb = parseSTKCallback(raw);
    const safe = cb.toJSON();
    expect(safe.ResultDesc).toBe("line1line2[31mredzwsp");
    expect(safe.ResultCode).toBe("01");
    expect(cb.toString()).not.toContain("\n");
    expect(cb.toString()).not.toContain("\x1b");
    // The raw field is untouched — only renders are stripped.
    expect(cb.ResultDesc).toContain("\n");
  });

  it("ParsedAsyncResult renders strip control characters from whitelisted fields", () => {
    const res = ParsedAsyncResult.parse({
      Result: {
        ResultType: 0, ResultCode: "0", ResultDesc: "ok\x07done",
        OriginatorConversationID: "o-1", ConversationID: "c-1", TransactionID: "t-1",
      },
    });
    expect(res.toJSON().ResultDesc).toBe("okdone");
    expect(res.toString()).not.toContain("\x07");
  });

  it("Config and Environment renders strip controls from the environment name", () => {
    const env = new Environment("pro\x07d\nlive", "https://sandbox.safaricom.co.ke");
    const cfg = new Config({
      consumerKey: "test-key-1234", consumerSecret: "s", shortcode: "174379", passkey: "p",
      environment: env,
    });
    expect(cfg.toString()).not.toContain("\x07");
    expect(cfg.toString()).not.toContain("\n");
    expect(cfg.toJSON().environment).toBe("prodlive");
    expect(env.toString()).toBe("prodlive");
    expect(env.toJSON()).toBe("prodlive");
  });

  it("MpesaEnum renders strip controls from a hostile custom wire key", () => {
    const hostile = new MpesaEnum("BAD\nVALUE\x1b");
    expect(hostile.toString()).toBe("BADVALUE");
    expect(hostile.toJSON()).toBe("BADVALUE");
    expect(JSON.stringify(hostile)).toBe('"BADVALUE"');
  });
});
