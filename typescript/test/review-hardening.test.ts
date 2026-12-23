/**
 * Regression tests for the 1.0.0 hardening review: endpoint guards, daily
 * rollback parity for c2b/reversal/qr, and a real local HTTP transport check.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createServer, type Server } from "node:http";
import { MpesaClient } from "../src/client.js";
import { Config, Environment } from "../src/config.js";
import { CommandID, QRTrxCode, ResponseType, TransactionType } from "../src/enums.js";
import { MpesaError } from "../src/errors.js";
import { NotDispatchedError } from "../src/auth.js";

const REAL_FETCH = globalThis.fetch.bind(globalThis);
const PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919";
const VALID_TOKEN_RESPONSE = { access_token: "tok-abc123", expires_in: "3599", token_type: "Bearer" };
const NOW_MS = new Date("2021-06-28T09:24:08Z").getTime();

let fetchMock: ReturnType<typeof vi.fn>;

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

function makeClient(opts?: { trackDaily?: boolean; limits?: Record<string, unknown> }): MpesaClient {
  return new MpesaClient({
    config: new Config({
      consumerKey: "test-key",
      consumerSecret: "test-secret",
      shortcode: "174379",
      passkey: PASSKEY,
      environment: Environment.SANDBOX,
      ...(opts?.trackDaily !== undefined && { trackDaily: opts.trackDaily }),
      ...(opts?.limits !== undefined && { limits: opts.limits as never }),
    }),
    now: () => NOW_MS,
  });
}

function okFor(path: string): Record<string, unknown> {
  if (path === "/mpesa/qrcode/v1/generate") {
    return { ResponseCode: "00", RequestID: "r", ResponseDescription: "ok", QRCode: "qr" };
  }
  if (path === "/mpesa/c2b/v2/simulate" || path === "/mpesa/c2b/v2/registerurl") {
    return { OriginatorCoversationID: "x", ResponseCode: "0", ResponseDescription: "ok" };
  }
  return { OriginatorConversationID: "o", ConversationID: "AG_1", ResponseCode: "0", ResponseDescription: "ok" };
}

function reqFor(service: "c2b" | "reversal" | "qr", amount: number) {
  if (service === "c2b") {
    return {
      commandID: CommandID.PayBill, amount, msisdn: "0712345678", billRefNumber: "acct-1",
    };
  }
  if (service === "reversal") {
    return {
      initiator: "testapi", securityCredential: "cred", transactionID: "NLJ7RT61SV",
      amount, receiverParty: "600992", remarks: "wrong deposit",
      resultURL: "https://mydomain.com/result", queueTimeOutURL: "https://mydomain.com/timeout",
    };
  }
  return {
    merchantName: "TEST SUPERMARKET", refNo: "Invoice Test", amount,
    trxCode: QRTrxCode.BuyGoods, cpi: "174379", size: "300",
  };
}

async function callService(client: MpesaClient, service: "c2b" | "reversal" | "qr", amount: number) {
  if (service === "c2b") return client.c2bSimulate(reqFor("c2b", amount));
  if (service === "reversal") return client.reversal(reqFor("reversal", amount));
  return client.generateQRCode(reqFor("qr", amount));
}

describe("daily rollback parity for c2b / reversal / qr", () => {
  for (const service of ["c2b", "reversal", "qr"] as const) {
    it(`${service}: transport failure refunds, gateway error sticks`, async () => {
      const client = makeClient({
        trackDaily: true,
        limits: { [service]: { maxPerTransaction: 0, maxPerDay: 400_000 } },
      });
      fetchMock.mockImplementation(async (url: string) => {
        if (new URL(url).pathname === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
        throw new TypeError("fetch failed");
      });
      await expect(callService(client, service, 300_000)).rejects.toThrow(/fetch failed/);

      // Refunded: the full 300_000 fits again.
      fetchMock.mockImplementation(async (url: string) => {
        const path = new URL(url).pathname;
        if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
        return jsonResponse(okFor(path));
      });
      await expect(callService(client, service, 300_000)).resolves.toBeDefined();

      // 300_000 consumed; a further 150_000 would exceed the 400_000 ceiling.
      await expect(callService(client, service, 150_000)).rejects.toThrow(/daily limit reached/);

      // Gateway error keeps the reservation: fill the rest, then reject.
      fetchMock.mockImplementation(async (url: string) => {
        if (new URL(url).pathname === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
        return jsonResponse({ errorCode: "400.000.01", errorMessage: "bad" }, 400);
      });
      await expect(callService(client, service, 99_999)).rejects.toThrow(MpesaError);
      fetchMock.mockImplementation(async (url: string) => {
        const path = new URL(url).pathname;
        if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
        return jsonResponse(okFor(path));
      });
      // 300_000 (success) + 99_999 (gateway error, sticks) = 399_999 used:
      // 99_998 would exceed 400_000, while the final 1 KES still fits.
      await expect(callService(client, service, 99_998)).rejects.toThrow(/daily limit reached/);
      await expect(callService(client, service, 1)).resolves.toBeDefined();
    });
  }
});

describe("endpoint enum guards for untyped JS callers", () => {
  it("missing or forged CommandID / ResponseType is rejected before any fetch", async () => {
    fetchMock.mockImplementation(async () => jsonResponse(okFor("/")));
    const client = makeClient();

    const baseB2c = {
      initiatorName: "i", securityCredential: "c", amount: 100, partyA: "600992",
      partyB: "254705912645", remarks: "ok",
      queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
    };
    const forged = { value: "BusinessPayment" } as unknown as CommandID;
    const cases: Array<() => Promise<unknown>> = [
      () => client.b2cPayout({ ...baseB2c, commandID: forged }),
      () => client.b2cPayout({ ...baseB2c, commandID: undefined as unknown as CommandID }),
      () => client.b2bPayment({
        initiator: "i", securityCredential: "c", commandID: undefined as never,
        amount: 1000, partyA: "600000", partyB: "600123",
        accountReference: "INV", remarks: "services",
        queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
      }),
      () => client.taxRemittance({
        initiator: "i", securityCredential: "c", commandID: undefined as never,
        amount: 1000, partyA: "600000", partyB: "572700",
        accountReference: "TAX", remarks: "VAT", taxPeriod: "2024Q3",
        taxObligation: "VAT", taxPayerPIN: "A001234567X",
        queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
      }),
      () => client.transactionStatus({
        initiator: "i", securityCredential: "c", commandID: forged,
        transactionID: "NLJ7RT61SV", partyA: "600992", remarks: "ok",
        resultURL: "https://a.com/r", queueTimeOutURL: "https://a.com/t",
      }),
      () => client.accountBalance({
        initiator: "i", securityCredential: "c", commandID: forged,
        partyA: "600992", remarks: "ok",
        queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
      }),
      () => client.reversal({
        initiator: "i", securityCredential: "c", commandID: forged,
        transactionID: "NLJ7RT61SV", amount: 10, receiverParty: "600992", remarks: "ok",
        resultURL: "https://a.com/r", queueTimeOutURL: "https://a.com/t",
      }),
      () => client.c2bSimulate({
        commandID: forged, amount: 10, msisdn: "0712345678", billRefNumber: "acct-1",
      }),
      () => client.c2bRegisterURL({
        responseType: { value: "Completed" } as unknown as ResponseType,
        confirmationURL: "https://a.com/c", validationURL: "https://a.com/v",
      }),
    ];
    for (const call of cases) {
      await expect(call()).rejects.toThrow();
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("STK Push still accepts a real TransactionType instance and serializes the wire string", async () => {
    let body: Record<string, unknown> = {};
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return jsonResponse({
        MerchantRequestID: "mr", CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0", ResponseDescription: "ok", CustomerMessage: "ok",
      });
    });
    await makeClient().stkPush({
      transactionType: TransactionType.BillPayGoods,
      amount: 1, partyA: "254722000000", phoneNumber: "254722111111",
      callBackURL: "https://mydomain.com/path",
      accountReference: "accountref", transactionDesc: "txndesc",
    });
    expect(body["TransactionType"]).toBe("CustomerPayBillOnline");
    expect(typeof body["TransactionType"]).toBe("string");
  });

  it("rejects crafted MpesaEnum instances whose value/wireKey disagree and Object.create forgeries", async () => {
    fetchMock.mockImplementation(async (url: string) =>
      jsonResponse(url.includes("/oauth/") ? VALID_TOKEN_RESPONSE : okFor("/")),
    );
    const client = makeClient();

    const tamperedCommand = new CommandID("BusinessPayment", "WIRE-INJECTED");
    const tamperedTx = new TransactionType("CustomerPayBillOnline", "WIRE-INJECTED");
    const tamperedResponse = new ResponseType("Completed", "WIRE-INJECTED");
    const tamperedQr = new QRTrxCode("BG", "WIRE-INJECTED");

    const inherited = Object.create(CommandID.BusinessPayment) as CommandID;
    Object.defineProperty(inherited, "value", { value: "BusinessPayment" });
    Object.defineProperty(inherited, "wireKey", { value: "WIRE-INJECTED" });

    const forgedSame = Object.create(CommandID.BusinessPayment) as CommandID;
    Object.defineProperty(forgedSame, "value", { value: "BusinessPayment" });
    Object.defineProperty(forgedSame, "wireKey", { value: "BusinessPayment" });

    const baseB2c = {
      initiatorName: "i", securityCredential: "c", amount: 100, partyA: "600992",
      partyB: "254705912645", remarks: "ok",
      queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
    };
    const cases: Array<() => Promise<unknown>> = [
      () => client.stkPush({
        transactionType: tamperedTx,
        amount: 1, partyA: "254722000000", phoneNumber: "254722111111",
        callBackURL: "https://mydomain.com/path",
        accountReference: "accountref", transactionDesc: "txndesc",
      }),
      () => client.b2cPayout({ ...baseB2c, commandID: tamperedCommand }),
      () => client.b2cPayout({ ...baseB2c, commandID: inherited }),
      () => client.b2cPayout({ ...baseB2c, commandID: forgedSame }),
      () => client.c2bRegisterURL({
        responseType: tamperedResponse,
        confirmationURL: "https://a.com/c", validationURL: "https://a.com/v",
      }),
      () => client.generateQRCode({
        merchantName: "m", refNo: "r", amount: 1,
        trxCode: tamperedQr, cpi: "174379", size: "300",
      }),
    ];
    for (const call of cases) {
      await expect(call()).rejects.toThrow(/MpesaEnum|wireKey|value/);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("serializes validated enum arguments as wire strings on every endpoint", async () => {
    const bodies = new Map<string, Record<string, unknown>>();
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      bodies.set(path, JSON.parse(String(init?.body)) as Record<string, unknown>);
      return jsonResponse(okFor(path));
    });
    const client = makeClient();

    await client.stkPush({
      transactionType: TransactionType.PayBillOnline,
      amount: 1, partyA: "254722000000", phoneNumber: "254722111111",
      callBackURL: "https://mydomain.com/path",
      accountReference: "accountref", transactionDesc: "txndesc",
    });
    await client.b2cPayout({
      initiatorName: "i", securityCredential: "c", commandID: CommandID.BusinessPayment,
      amount: 100, partyA: "600992", partyB: "254705912645", remarks: "ok",
      queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
    });
    await client.b2bPayment({
      initiator: "i", securityCredential: "c", commandID: CommandID.BusinessPayBill,
      amount: 1000, partyA: "600000", partyB: "600123",
      accountReference: "INV", remarks: "services",
      queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
    });
    await client.taxRemittance({
      initiator: "i", securityCredential: "c", commandID: CommandID.TaxRemittance,
      amount: 1000, partyA: "600000", partyB: "572700",
      accountReference: "TAX", remarks: "VAT", taxPeriod: "2024Q3",
      taxObligation: "VAT", taxPayerPIN: "A001234567X",
      queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
    });
    await client.transactionStatus({
      initiator: "i", securityCredential: "c", commandID: CommandID.TransactionStatusQuery,
      transactionID: "NLJ7RT61SV", partyA: "600992", remarks: "ok",
      resultURL: "https://a.com/r", queueTimeOutURL: "https://a.com/t",
    });
    await client.reversal({
      initiator: "i", securityCredential: "c", commandID: CommandID.ReverseTransaction,
      transactionID: "NLJ7RT61SV", amount: 10, receiverParty: "600992", remarks: "ok",
      resultURL: "https://a.com/r", queueTimeOutURL: "https://a.com/t",
    });
    await client.accountBalance({
      initiator: "i", securityCredential: "c", commandID: CommandID.AccountBalance,
      partyA: "600992", remarks: "ok",
      queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
    });
    await client.c2bRegisterURL({
      responseType: ResponseType.Completed,
      confirmationURL: "https://a.com/c", validationURL: "https://a.com/v",
    });
    await client.c2bSimulate({
      commandID: CommandID.PayBill, amount: 10, msisdn: "0712345678", billRefNumber: "acct-1",
    });
    await client.generateQRCode({
      merchantName: "m", refNo: "r", amount: 1,
      trxCode: QRTrxCode.BuyGoods, cpi: "174379", size: "300",
    });

    const expectations: Array<[string, string, string]> = [
      ["/mpesa/stkpush/v1/processrequest", "TransactionType", "CustomerPayBillOnline"],
      ["/mpesa/b2c/v3/paymentrequest", "CommandID", "BusinessPayment"],
      ["/mpesa/b2b/v3/paymentrequest", "CommandID", "BusinessPayBill"],
      ["/mpesa/b2b/v1/remittax", "CommandID", "TaxRemittance"],
      ["/mpesa/transactionstatus/v1/query", "CommandID", "TransactionStatusQuery"],
      ["/mpesa/reversal/v1/request", "CommandID", "TransactionReversal"],
      ["/mpesa/accountbalance/v1/query", "CommandID", "AccountBalance"],
      ["/mpesa/c2b/v2/registerurl", "ResponseType", "Completed"],
      ["/mpesa/c2b/v2/simulate", "CommandID", "CustomerPayBillOnline"],
      ["/mpesa/qrcode/v1/generate", "TrxCode", "BG"],
    ];
    for (const [path, field, expected] of expectations) {
      const body = bodies.get(path);
      expect(body, path).toBeDefined();
      expect(body?.[field], path).toBe(expected);
      expect(typeof body?.[field], path).toBe("string");
    }
  });

  it("accepts single-BOM response bytes but rejects double-BOM bytes over HTTP (client + OAuth parity)", async () => {
    const oauthJson = JSON.stringify({ access_token: "tok-abc123", expires_in: "3599", token_type: "Bearer" });
    const stkJson = JSON.stringify({
      MerchantRequestID: "mr", CheckoutRequestID: "ws_CO_1",
      ResponseCode: "0", ResponseDescription: "ok", CustomerMessage: "ok",
    });
    let oauthMode: "single" | "double" = "single";
    let apiMode: "single" | "double" = "single";

    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      const raw = path === "/oauth/v1/generate" ? oauthJson : stkJson;
      const mode = path === "/oauth/v1/generate" ? oauthMode : apiMode;
      const bytes = new TextEncoder().encode((mode === "double" ? "\ufeff\ufeff" : "\ufeff") + raw);
      return new Response(bytes, { status: 200, headers: { "Content-Type": "application/json" } });
    });

    const client = makeClient();
    await expect(client.stkPush({
      transactionType: TransactionType.BillPayGoods,
      amount: 1, partyA: "254722000000", phoneNumber: "254722111111",
      callBackURL: "https://mydomain.com/path",
      accountReference: "accountref", transactionDesc: "txndesc",
    })).resolves.toMatchObject({ CheckoutRequestID: "ws_CO_1" });

    apiMode = "double";
    await expect(client.stkPush({
      transactionType: TransactionType.BillPayGoods,
      amount: 1, partyA: "254722000000", phoneNumber: "254722111111",
      callBackURL: "https://mydomain.com/path",
      accountReference: "accountref", transactionDesc: "txndesc",
    })).rejects.toThrow();

    // A fresh client forces the OAuth leg to run against double BOM bytes.
    apiMode = "single";
    oauthMode = "double";
    const freshClient = new MpesaClient({
      config: new Config({
        consumerKey: "test-key-2", consumerSecret: "test-secret-2",
        shortcode: "174379", passkey: PASSKEY, environment: Environment.SANDBOX,
      }),
      now: () => NOW_MS,
    });
    await expect(freshClient.stkPush({
      transactionType: TransactionType.BillPayGoods,
      amount: 1, partyA: "254722000000", phoneNumber: "254722111111",
      callBackURL: "https://mydomain.com/path",
      accountReference: "accountref", transactionDesc: "txndesc",
    })).rejects.toThrow();
  });
});

describe("BillRefNumber trim parity (c2bSimulate + Bill Manager)", () => {
  function captureBodies(): Map<string, Record<string, unknown>> {
    const bodies = new Map<string, Record<string, unknown>>();
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      if (init?.body) bodies.set(path, JSON.parse(String(init.body)) as Record<string, unknown>);
      return jsonResponse(okFor(path));
    });
    return bodies;
  }

  const billBase = {
    shortCode: "600000", billName: "Invoice 001", amount: 100,
    expiryDate: "2024-12-31", callBackURL: "https://mydomain.com/bill",
  };

  it("trims padded BillRefNumber onto the wire for all five endpoints", async () => {
    const bodies = captureBodies();
    const client = makeClient();

    await client.c2bSimulate({
      commandID: CommandID.PayBill, amount: 10, msisdn: "0712345678",
      billRefNumber: "  acct-1  ",
    });
    await client.billRegister({ ...billBase, billRefNumber: "  INV-001  " });
    await client.billQuery({ shortCode: "600000", billRefNumber: "  INV-001  " });
    await client.billUpdate({ shortCode: "600000", billRefNumber: "  INV-001  " });
    await client.billDelete({ shortCode: "600000", billRefNumber: "  INV-001  " });

    expect(bodies.get("/mpesa/c2b/v2/simulate")?.["BillRefNumber"]).toBe("acct-1");
    expect(bodies.get("/mpesa/billmanager/v1/register")?.["BillRefNumber"]).toBe("INV-001");
    expect(bodies.get("/mpesa/billmanager/v1/query")?.["BillRefNumber"]).toBe("INV-001");
    expect(bodies.get("/mpesa/billmanager/v1/update")?.["BillRefNumber"]).toBe("INV-001");
    expect(bodies.get("/mpesa/billmanager/v1/delete")?.["BillRefNumber"]).toBe("INV-001");

    // The 32-char cap is measured on the trimmed value, not the padded input.
    const exactly32 = "r".repeat(32);
    await client.billQuery({ shortCode: "600000", billRefNumber: `  ${exactly32}  ` });
    expect(bodies.get("/mpesa/billmanager/v1/query")?.["BillRefNumber"]).toBe(exactly32);
  });

  it("rejects >32 chars, control characters, and non-strings before fetch", async () => {
    const client = makeClient();
    const tooLong = "r".repeat(33);
    const withControl = "INV\n1";
    const calls: Array<() => Promise<unknown>> = [
      () => client.c2bSimulate({
        commandID: CommandID.PayBill, amount: 10, msisdn: "0712345678", billRefNumber: tooLong,
      }),
      () => client.c2bSimulate({
        commandID: CommandID.PayBill, amount: 10, msisdn: "0712345678", billRefNumber: withControl,
      }),
      () => client.c2bSimulate({
        commandID: CommandID.PayBill, amount: 10, msisdn: "0712345678",
        billRefNumber: 123 as unknown as string,
      }),
      () => client.billRegister({ ...billBase, billRefNumber: tooLong }),
      () => client.billRegister({ ...billBase, billRefNumber: withControl }),
      () => client.billRegister({ ...billBase, billRefNumber: 123 as unknown as string }),
      () => client.billQuery({ shortCode: "600000", billRefNumber: tooLong }),
      () => client.billQuery({ shortCode: "600000", billRefNumber: withControl }),
      () => client.billQuery({ shortCode: "600000", billRefNumber: 123 as unknown as string }),
      () => client.billUpdate({ shortCode: "600000", billRefNumber: tooLong }),
      () => client.billUpdate({ shortCode: "600000", billRefNumber: withControl }),
      () => client.billUpdate({ shortCode: "600000", billRefNumber: 123 as unknown as string }),
      () => client.billDelete({ shortCode: "600000", billRefNumber: tooLong }),
      () => client.billDelete({ shortCode: "600000", billRefNumber: withControl }),
      () => client.billDelete({ shortCode: "600000", billRefNumber: 123 as unknown as string }),
    ];
    for (const call of calls) {
      let caught: unknown;
      try { await call(); } catch (err) { caught = err; }
      expect(caught).toBeInstanceOf(Error);
      expect(caught).not.toBeInstanceOf(TypeError);
      expect((caught as Error).message).toMatch(/BillRefNumber/);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects missing / whitespace-only BillRefNumber for PayBill simulation", async () => {
    const client = makeClient();
    const base = { commandID: CommandID.PayBill, amount: 10, msisdn: "0712345678" };
    await expect(client.c2bSimulate(base)).rejects.toThrow(
      "mpesa: BillRefNumber is required for CustomerPayBillOnline simulation",
    );
    await expect(client.c2bSimulate({ ...base, billRefNumber: " \t\n " })).rejects.toThrow(
      "mpesa: BillRefNumber is required for CustomerPayBillOnline simulation",
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("omits BillRefNumber from the wire for Buy Goods when absent or whitespace-only", async () => {
    const bodies = captureBodies();
    const client = makeClient();
    await client.c2bSimulate({
      commandID: CommandID.PayGoods, amount: 10, msisdn: "0712345678",
    });
    await client.c2bSimulate({
      commandID: CommandID.PayGoods, amount: 10, msisdn: "0712345678", billRefNumber: "   ",
    });
    expect(bodies.get("/mpesa/c2b/v2/simulate")).toBeDefined();
    expect(bodies.get("/mpesa/c2b/v2/simulate")).not.toHaveProperty("BillRefNumber");
  });
});

describe("real local HTTP transport", () => {
  let server: Server;
  let port = 0;
  let mode: "ok" | "oversizeBody" | "slowHeaders" | "drop" = "ok";

  beforeEach(async () => {
    mode = "ok";
    server = createServer((req, res) => {
      if (req.url?.startsWith("/oauth")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(VALID_TOKEN_RESPONSE));
        return;
      }
      if (mode === "drop") {
        req.socket.destroy();
        return;
      }
      if (mode === "slowHeaders") {
        return; // never respond
      }
      if (mode === "oversizeBody") {
        res.writeHead(200, { "Content-Type": "application/json" });
        // Stream over 1 MiB with no Content-Length (chunked).
        const chunk = "A".repeat(64 * 1024);
        for (let i = 0; i < 20; i++) res.write(chunk);
        res.end();
        return;
      }
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": JSON.stringify({
          MerchantRequestID: "mr-real", CheckoutRequestID: "ws_CO_real",
          ResponseCode: "0", ResponseDescription: "ok", CustomerMessage: "ok",
        }).length,
      });
      res.end(JSON.stringify({
        MerchantRequestID: "mr-real", CheckoutRequestID: "ws_CO_real",
        ResponseCode: "0", ResponseDescription: "ok", CustomerMessage: "ok",
      }));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("no port");
    port = address.port;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  function localFetch(): typeof globalThis.fetch {
    return ((input: string | URL | Request, init?: RequestInit) => {
      const u = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      return REAL_FETCH(`http://127.0.0.1:${port}${u.pathname}${u.search}`, init);
    }) as typeof globalThis.fetch;
  }

  function localClient(timeoutMs = 2000): MpesaClient {
    return new MpesaClient({
      config: new Config({
        consumerKey: "test-key", consumerSecret: "test-secret",
        shortcode: "174379", passkey: PASSKEY, environment: Environment.SANDBOX,
      }),
      timeoutMs, now: () => NOW_MS, fetch: localFetch(),
    });
  }

  const stkReq = {
    transactionType: TransactionType.BillPayGoods,
    amount: 1, partyA: "254722000000", phoneNumber: "254722111111",
    callBackURL: "https://mydomain.com/path",
    accountReference: "accountref", transactionDesc: "txndesc",
  };

  it("performs OAuth + STK Push over real HTTP and decodes the response", async () => {
    const resp = await localClient().stkPush(stkReq);
    expect(resp.CheckoutRequestID).toBe("ws_CO_real");
  });

  it("aborts a stalled real response within the timeout budget", async () => {
    mode = "slowHeaders";
    const started = Date.now();
    await expect(localClient(80).stkPush(stkReq)).rejects.toThrow(NotDispatchedError);
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it("rejects a streamed body over the cap without Content-Length", async () => {
    mode = "oversizeBody";
    let caught: unknown;
    try {
      await localClient().stkPush(stkReq);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(MpesaError);
    expect((caught as MpesaError).statusCode).toBe(413);
  });

  it("wraps a dropped socket as NotDispatchedError with cause", async () => {
    mode = "drop";
    let caught: unknown;
    try {
      await localClient().stkPush(stkReq);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(NotDispatchedError);
  });
});
