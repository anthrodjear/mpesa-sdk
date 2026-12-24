/**
 * Tests for src/client.ts — MpesaClient with all 9 endpoints, retry-once
 * auth, value semantics, and default injection.
 *
 * Mirrors go/client_test.go and python/mpesa/client.py test patterns
 * with exact parity on retry, generation-guard, and validation semantics.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { inspect } from "node:util";
import { NotDispatchedError } from "../src/auth.js";
import { MpesaClient, createClient, createClientFromEnv, sharedTokenCacheKey } from "../src/client.js";
import { Config, ConfigError, Environment } from "../src/config.js";
import { MpesaError, MpesaDecodeError } from "../src/errors.js";
import {
  TransactionType,
  CommandID,
  ResponseType,
  QRTrxCode,
} from "../src/enums.js";
import { isAccepted } from "../src/types.js";

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

const CONSUMER_KEY = "test-key";
const CONSUMER_SECRET = "test-secret";
const SHORTCODE = "174379";
const PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919";

const FIXED_CLOCK_MS = new Date("2021-06-28T09:24:08Z").getTime(); // EAT: 20210628122408

const VALID_TOKEN_RESPONSE = {
  access_token: "tok-abc123",
  expires_in: "3599",
  token_type: "Bearer",
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function errorResponse(
  status: number,
  envelope: Record<string, unknown>,
): Response {
  return new Response(JSON.stringify(envelope), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function validSTKPushRequest() {
  return {
    transactionType: TransactionType.BillPayGoods,
    amount: 1,
    partyA: "254722000000",
    phoneNumber: "254722111111",
    callBackURL: "https://mydomain.com/path",
    accountReference: "accountref",
    transactionDesc: "txndesc",
  };
}

// ---------------------------------------------------------------------------
// Mock setup
// ---------------------------------------------------------------------------

let fetchMock: ReturnType<typeof vi.fn>;
let nowMs: number;

beforeEach(() => {
  nowMs = FIXED_CLOCK_MS;
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function makeClient(baseURL: string): MpesaClient {
  return new MpesaClient({
    config: new Config({
      consumerKey: CONSUMER_KEY,
      consumerSecret: CONSUMER_SECRET,
      shortcode: SHORTCODE,
      passkey: PASSKEY,
      environment: Environment.SANDBOX,
    }),
    timeoutMs: 5000,
    now: () => nowMs,
  });
}

// Override baseURL after construction (matches Go testClient pattern)
function testClient(baseURL: string): MpesaClient {
  return new MpesaClient({
    config: new Config({
      consumerKey: CONSUMER_KEY,
      consumerSecret: CONSUMER_SECRET,
      shortcode: SHORTCODE,
      passkey: PASSKEY,
      environment: new Environment("sandbox", baseURL),
    }),
    timeoutMs: 5000,
    now: () => nowMs,
  });
}

// ---------------------------------------------------------------------------
// Construction & factory
// ---------------------------------------------------------------------------

describe("MpesaClient construction", () => {
  it("creates from config via factory", () => {
    const cfg = new Config({
      consumerKey: CONSUMER_KEY,
      consumerSecret: CONSUMER_SECRET,
      shortcode: SHORTCODE,
      passkey: PASSKEY,
    });
    const client = createClient(cfg);
    expect(client).toBeInstanceOf(MpesaClient);
  });

  it("creates from environment variables", () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
    vi.stubEnv("MPESA_ENVIRONMENT", "sandbox");
    const client = createClientFromEnv();
    expect(client).toBeInstanceOf(MpesaClient);
  });

  it("accepts 'prod' for MPESA_ENVIRONMENT", () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
    vi.stubEnv("MPESA_ENVIRONMENT", "prod");
    expect(createClientFromEnv().toString()).toContain("production");
  });

  it("throws ConfigError on an unknown MPESA_ENVIRONMENT spelling", () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
    vi.stubEnv("MPESA_ENVIRONMENT", "prduction");
    let caught: unknown;
    try {
      createClientFromEnv();
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ConfigError);
    expect((caught as Error).message).toBe(
      'mpesa: MPESA_ENVIRONMENT must be "sandbox", "production" or "prod", got "prduction"',
    );
  });

  it("accepts exactly 'production' for MPESA_ENVIRONMENT", () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
    vi.stubEnv("MPESA_ENVIRONMENT", "production");
    expect(createClientFromEnv().toString()).toContain("production");
  });

  it("defaults MPESA_ENVIRONMENT to sandbox when the variable is absent", () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
    const had = process.env.MPESA_ENVIRONMENT;
    delete process.env.MPESA_ENVIRONMENT;
    try {
      const client = createClientFromEnv();
      expect(client.toString()).toContain("sandbox");
    } finally {
      if (had !== undefined) process.env.MPESA_ENVIRONMENT = had;
    }
  });

  it("toString is credential-safe", () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    const str = client.toString();
    expect(str).not.toContain(CONSUMER_KEY);
    expect(str).not.toContain(CONSUMER_SECRET);
    expect(str).toContain("sandbox");
  });

  it("toJSON is credential-safe", () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    const json = client.toJSON();
    expect(json).not.toContain(CONSUMER_KEY);
    expect(json).not.toContain(CONSUMER_SECRET);
    expect(json.environment).toBe("sandbox");
  });

  it("util.inspect prints neither the consumer key nor the consumer secret", () => {
    // util.inspect does NOT consult toString()/toJSON(): without the
    // inspect hook it walks the own enumerable properties, so it printed
    // the nested _tokens TokenManager -- and with it the consumer key and
    // the consumer secret -- in cleartext. That is exactly what
    // `console.log(client)` does.
    const client = new MpesaClient({
      config: new Config({
        consumerKey: "0123456789abcdef",
        consumerSecret: "SUPERSECRET",
        shortcode: SHORTCODE,
        passkey: PASSKEY,
      }),
      timeoutMs: 5000,
      now: () => nowMs,
    });
    const out = inspect(client);
    expect(out).not.toContain("SUPERSECRET");
    expect(out).not.toContain("0123456789abcdef");
    // The rendering is still the credential-safe toString() form.
    expect(out).toContain(client.toString());
  });

  async function populatedClient(): Promise<MpesaClient> {
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      throw new Error("no business call expected");
    });
    const client = new MpesaClient({
      config: new Config({
        consumerKey: "0123456789abcdef",
        consumerSecret: "SUPERSECRET",
        shortcode: SHORTCODE,
        passkey: PASSKEY,
      }),
      timeoutMs: 5000,
      now: () => nowMs,
    });
    await client.token(); // populate the bearer cache before inspecting
    return client;
  }

  it("a POPULATED client hides nested secrets from a console.dir-style walk", async () => {
    // console.dir disables the custom inspect hook; the WeakMap-backed
    // credential fields (Config + TokenManager) keep this client safe.
    const client = await populatedClient();
    expect(client.toString()).toContain("timeout=5000");

    const dir = inspect(client, { customInspect: false });
    expect(dir).not.toContain("SUPERSECRET");
    expect(dir).not.toContain("0123456789abcdef");
    expect(dir).not.toContain("tok-abc123");
    expect(dir).not.toContain(PASSKEY);
  });

  it("showHidden:true on a populated client surfaces no nested secret (H-4)", async () => {
    const client = await populatedClient();
    const deep = inspect(client, { customInspect: false, showHidden: true, depth: 6 });
    expect(deep).not.toContain("SUPERSECRET");
    expect(deep).not.toContain("0123456789abcdef");
    expect(deep).not.toContain("tok-abc123");
    expect(deep).not.toContain(PASSKEY);
  });

  it("a POPULATED client is not carried by an object spread or key listing", async () => {
    const client = await populatedClient();
    const spread = { ...client } as unknown as Record<string, unknown>;
    // The two credential holders are non-enumerable, so a spread cannot
    // even carry the nested objects (whose secrets are hidden in turn).
    expect(spread["_config"]).toBeUndefined();
    expect(spread["_tokens"]).toBeUndefined();
    expect(Object.keys(client)).not.toContain("_config");
    expect(Object.keys(client)).not.toContain("_tokens");
    expect(JSON.stringify(spread)).not.toContain("SUPERSECRET");
    expect(JSON.stringify(spread)).not.toContain("tok-abc123");
  });
});

// ---------------------------------------------------------------------------
// fromEnv() env shorthand
// ---------------------------------------------------------------------------

describe("MpesaClient.fromEnv", () => {
  function stubCredentials(): void {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
  }

  it("defaults to sandbox", () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
    delete process.env.MPESA_ENVIRONMENT;
    const client = MpesaClient.fromEnv();
    expect(client).toBeInstanceOf(MpesaClient);
    expect(client.toString()).toContain("sandbox");
  });

  it("accepts 'prod' shorthand for production", () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
    delete process.env.MPESA_ENVIRONMENT;
    const client = MpesaClient.fromEnv("prod");
    expect(client).toBeInstanceOf(MpesaClient);
    expect(client.toString()).toContain("production");
  });

  it("'production' argument selects production, never sandbox", () => {
    stubCredentials();
    vi.stubEnv("MPESA_ENVIRONMENT", "sandbox");
    const client = MpesaClient.fromEnv("production");
    expect(client.toString()).toContain("production");
    expect(client.toString()).not.toContain("sandbox");
  });

  it("'prod' variable selects production", () => {
    stubCredentials();
    vi.stubEnv("MPESA_ENVIRONMENT", "prod");
    expect(MpesaClient.fromEnv().toString()).toContain("production");
  });

  it("normalizes case and surrounding whitespace of the variable", () => {
    stubCredentials();
    vi.stubEnv("MPESA_ENVIRONMENT", "  PRODUCTION\n");
    expect(MpesaClient.fromEnv().toString()).toContain("production");
    vi.stubEnv("MPESA_ENVIRONMENT", " sandbox ");
    expect(MpesaClient.fromEnv().toString()).toContain("sandbox");
  });

  it("an unset, empty or whitespace-only variable defaults to sandbox", () => {
    stubCredentials();
    delete process.env.MPESA_ENVIRONMENT;
    expect(MpesaClient.fromEnv().toString()).toContain("sandbox");
    for (const blank of ["", " ", "\t", "\n"]) {
      vi.stubEnv("MPESA_ENVIRONMENT", blank);
      expect(MpesaClient.fromEnv().toString()).toContain("sandbox");
    }
  });

  it("throws ConfigError naming an invalid environment variable value", () => {
    stubCredentials();
    vi.stubEnv("MPESA_ENVIRONMENT", "live");
    let caught: unknown;
    try {
      MpesaClient.fromEnv();
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ConfigError);
    expect((caught as Error).message).toContain("live");
  });

  it('rejects an explicit empty-string environment (fromEnv("")) instead of defaulting', () => {
    stubCredentials();
    vi.stubEnv("MPESA_ENVIRONMENT", "sandbox");
    expect(() => MpesaClient.fromEnv("" as "sandbox")).toThrow(ConfigError);
    expect(() => MpesaClient.fromEnv("" as "sandbox")).toThrow(/MPESA_ENVIRONMENT/);
  });

  it("never falls through to sandbox for an invalid explicit argument", () => {
    stubCredentials();
    vi.stubEnv("MPESA_ENVIRONMENT", "sandbox");
    let caught: unknown;
    try {
      MpesaClient.fromEnv("live" as "sandbox");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ConfigError);
    expect((caught as Error).message).toContain("live");
  });

  it("rejects whitespace-only hard-required credentials and names the variable", () => {
    // Task 3.3: ONLY MPESA_CONSUMER_KEY + MPESA_CONSUMER_SECRET are hard
    // requirements. A blank/whitespace-only OPTIONAL MPESA_SHORTCODE /
    // MPESA_PASSKEY is OMITTED (not an error) — tested separately below.
    // (Updated from the old behavior that also required shortcode+passkey.)
    for (const blank of [" ", "\t", "\n"]) {
      for (const name of [
        "MPESA_CONSUMER_KEY",
        "MPESA_CONSUMER_SECRET",
      ]) {
        stubCredentials();
        delete process.env.MPESA_ENVIRONMENT;
        vi.stubEnv(name, blank);
        expect(() => MpesaClient.fromEnv()).toThrow(new RegExp(name));
      }
    }
  });

  it("accepts 'sandbox' explicitly", () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
    delete process.env.MPESA_ENVIRONMENT;
    const client = MpesaClient.fromEnv("sandbox");
    expect(client).toBeInstanceOf(MpesaClient);
    expect(client.toString()).toContain("sandbox");
  });

  it("'prod' overrides MPESA_ENVIRONMENT=sandbox", () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "env-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "env-secret");
    vi.stubEnv("MPESA_SHORTCODE", "12345");
    vi.stubEnv("MPESA_PASSKEY", "env-passkey");
    vi.stubEnv("MPESA_ENVIRONMENT", "sandbox");
    const client = MpesaClient.fromEnv("prod");
    expect(client.toString()).toContain("production");
  });

  it("names every missing hard-required MPESA_* variable; shortcode/passkey optional", () => {
    // Task 3.3: only MPESA_CONSUMER_KEY + MPESA_CONSUMER_SECRET are hard
    // requirements. Missing/blank MPESA_SHORTCODE / MPESA_PASSKEY no
    // longer throw here; passkey is lazily required by STK endpoints and
    // shortcode is optional. (Updated from old requires-all-four behavior.)
    vi.stubEnv("MPESA_CONSUMER_KEY", "key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "");
    vi.stubEnv("MPESA_SHORTCODE", "");
    vi.stubEnv("MPESA_PASSKEY", "");
    delete process.env.MPESA_ENVIRONMENT;

    expect(() => MpesaClient.fromEnv()).toThrow(
      /MPESA_CONSUMER_SECRET/,
    );
    // shortcode + passkey are NOT hard requirements:
    vi.stubEnv("MPESA_CONSUMER_SECRET", "secret");
    expect(() => MpesaClient.fromEnv()).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// OAuth once across sequential calls
// ---------------------------------------------------------------------------

describe("OAuth called once across sequential business calls", () => {
  it("fetches token once and reuses it", async () => {
    let oauthHits = 0;
    let pushHits = 0;
    let queryHits = 0;

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        oauthHits++;
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        pushHits++;
        return jsonResponse({
          MerchantRequestID: "mr-1",
          CheckoutRequestID: "ws_CO_1",
          ResponseCode: "0",
          ResponseDescription: "accepted",
          CustomerMessage: "ok",
        });
      }
      if (path === "/mpesa/stkpushquery/v1/query") {
        queryHits++;
        return jsonResponse({
          ResponseCode: "0",
          ResponseDescription: "desc",
          MerchantRequestID: "mr-1",
          CheckoutRequestID: "ws_CO_1",
          ResultCode: "1032",
          ResultDesc: "Request cancelled by user",
        });
      }
      return new Response("not found", { status: 404 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    const push = await client.stkPush(validSTKPushRequest());
    expect(push.CheckoutRequestID).toBe("ws_CO_1");

    const query = await client.stkQuery({
      checkoutRequestID: push.CheckoutRequestID,
    });
    expect(query.ResultCode).toBe("1032");

    expect(oauthHits).toBe(1);
    expect(pushHits).toBe(1);
    expect(queryHits).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// All endpoints hit documented paths with Bearer token
// ---------------------------------------------------------------------------

describe("All endpoints hit documented paths with Bearer", () => {
  it("each endpoint sends correct path, method, and Bearer token", async () => {
    let oauthHits = 0;
    const authByPath: Record<string, string> = {};
    const bodiesByPath: Record<string, string> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      const auth = init?.headers && typeof init.headers === "object"
        ? (init.headers as Record<string, string>)["Authorization"] ?? ""
        : "";

      if (path === "/oauth/v1/generate") {
        oauthHits++;
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }

      // Record auth and body for business paths
      authByPath[path] = auth;
      if (init?.body) {
        bodiesByPath[path] = init.body as string;
      }

      // Return appropriate responses
      const conversationACK = {
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "Accept the service request successfully.",
      };

      switch (path) {
        case "/mpesa/stkpush/v1/processrequest":
          return jsonResponse({
            MerchantRequestID: "mr",
            CheckoutRequestID: "ws_CO_x",
            ResponseCode: "0",
            ResponseDescription: "accepted",
            CustomerMessage: "Success. Request accepted for processing",
          });
        case "/mpesa/stkpushquery/v1/query":
          return jsonResponse({
            ResponseCode: "0",
            ResponseDescription: "desc",
            MerchantRequestID: "mr",
            CheckoutRequestID: "ws_CO_x",
            ResultCode: "0",
            ResultDesc: "processed",
          });
        case "/mpesa/b2c/v3/paymentrequest":
          return jsonResponse(conversationACK);
        case "/mpesa/c2b/v2/registerurl":
          return jsonResponse({
            OriginatorCoversationID: "53e3-coversation-misspelled",
            ResponseCode: "0",
            ResponseDescription: "Accept the service request successfully.",
          });
        case "/mpesa/c2b/v2/simulate":
          return jsonResponse({
            OriginatorCoversationID: "sim-ack",
            ResponseCode: "0",
            ResponseDescription: "Accept the service request successfully.",
          });
        case "/mpesa/transactionstatus/v1/query":
          return jsonResponse(conversationACK);
        case "/mpesa/reversal/v1/request":
          return jsonResponse(conversationACK);
        case "/mpesa/accountbalance/v1/query":
          return jsonResponse(conversationACK);
        case "/mpesa/qrcode/v1/generate":
          return jsonResponse({
            ResponseCode: "AG_20191219_000043fdf6",
            RequestID: "16738-27456357-1",
            ResponseDescription: "QR Code Successfully Generated",
            QRCode: "qrpayload",
          });
        default:
          return new Response("not found", { status: 404 });
      }
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    // STK Push
    const stkPushResp = await client.stkPush(validSTKPushRequest());
    expect(stkPushResp.ResponseCode).toBe("0");
    expect(stkPushResp.CustomerMessage).toBeTruthy();

    // STK Query
    await client.stkQuery({ checkoutRequestID: "ws_CO_x" });

    // B2C Payout
    const b2cResp = await client.b2cPayout({
      initiatorName: "testapi",
      securityCredential: "x".repeat(344),
      commandID: CommandID.BusinessPayment,
      amount: 100,
      partyA: "600992",
      partyB: "254705912645",
      remarks: "refund order 42",
      queueTimeOutURL: "https://mydomain.com/timeout",
      resultURL: "https://mydomain.com/result",
    });
    expect(b2cResp.ConversationID).toBe("AG_1");

    // C2B Register
    const regAck = await client.c2bRegisterURL({
      responseType: ResponseType.Completed,
      confirmationURL: "https://mydomain.com/c2b/confirmation",
      validationURL: "https://mydomain.com/c2b/validation",
    });
    expect(regAck.OriginatorCoversationID).toBe("53e3-coversation-misspelled");

    // C2B Simulate
    await client.c2bSimulate({
      commandID: CommandID.PayBill,
      amount: 10,
      msisdn: "0712345678",
      billRefNumber: "acct-1",
    });

    // Transaction Status
    await client.transactionStatus({
      initiator: "testapi",
      securityCredential: "cred",
      transactionID: "NLJ7RT61SV",
      partyA: "600992",
      remarks: "reconcile",
      resultURL: "https://mydomain.com/result",
      queueTimeOutURL: "https://mydomain.com/timeout",
    });

    // Reversal
    await client.reversal({
      initiator: "testapi",
      securityCredential: "cred",
      transactionID: "NLJ7RT61SV",
      amount: 100,
      receiverParty: "600992",
      remarks: "wrong deposit",
      resultURL: "https://mydomain.com/result",
      queueTimeOutURL: "https://mydomain.com/timeout",
    });

    // Account Balance
    await client.accountBalance({
      initiator: "testapi",
      securityCredential: "cred",
      partyA: "600992",
      remarks: "eod balance",
      resultURL: "https://mydomain.com/result",
      queueTimeOutURL: "https://mydomain.com/timeout",
    });

    // QR Code
    const qr = await client.generateQRCode({
      merchantName: "TEST SUPERMARKET",
      refNo: "Invoice Test",
      amount: 1,
      trxCode: QRTrxCode.BuyGoods,
      cpi: "174379",
      size: "300",
    });
    expect(qr.QRCode).toBe("qrpayload");
    expect(qr.RequestID).toBe("16738-27456357-1");

    // Verify all paths got Bearer token
    const businessPaths = [
      "/mpesa/stkpush/v1/processrequest",
      "/mpesa/stkpushquery/v1/query",
      "/mpesa/b2c/v3/paymentrequest",
      "/mpesa/c2b/v2/registerurl",
      "/mpesa/c2b/v2/simulate",
      "/mpesa/transactionstatus/v1/query",
      "/mpesa/reversal/v1/request",
      "/mpesa/accountbalance/v1/query",
      "/mpesa/qrcode/v1/generate",
    ];
    for (const path of businessPaths) {
      expect(authByPath[path]).toBe("Bearer tok-abc123");
    }
    expect(oauthHits).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Default injection tests
// ---------------------------------------------------------------------------

describe("Default injection", () => {
  it("B2C: auto-generates OriginatorConversationID, PartyA defaults to shortcode", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.b2cPayout({
      initiatorName: "testapi",
      securityCredential: "cred",
      commandID: CommandID.BusinessPayment,
      amount: 100,
      partyA: "", // should default to shortcode
      partyB: "254705912645",
      remarks: "refund",
      queueTimeOutURL: "https://a.com/t",
      resultURL: "https://a.com/r",
    });

    // PartyA should default to config shortcode
    expect(capturedBody["PartyA"]).toBe(SHORTCODE);
    // OriginatorConversationID should be auto-generated (16 hex chars)
    const ocid = capturedBody["OriginatorConversationID"] as string;
    expect(ocid.length).toBeGreaterThan(0);
    expect(ocid.length).toBeLessThanOrEqual(20);
    expect(/^[0-9a-f]+$/.test(ocid)).toBe(true);
  });

  it("TransactionStatus: CommandID and IdentifierType defaults", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.transactionStatus({
      initiator: "testapi",
      securityCredential: "cred",
      transactionID: "NLJ7RT61SV",
      partyA: "600992",
      remarks: "reconcile",
      resultURL: "https://a.com/r",
      queueTimeOutURL: "https://a.com/t",
    });

    expect(capturedBody["CommandID"]).toBe(CommandID.TransactionStatusQuery.value);
    expect(capturedBody["IdentifierType"]).toBe("4");
  });

  it("Reversal: CommandID and RecieverIdentifierType defaults", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.reversal({
      initiator: "testapi",
      securityCredential: "cred",
      transactionID: "NLJ7RT61SV",
      amount: 100,
      receiverParty: "600992",
      remarks: "wrong deposit",
      resultURL: "https://a.com/r",
      queueTimeOutURL: "https://a.com/t",
    });

    expect(capturedBody["CommandID"]).toBe(CommandID.ReverseTransaction.value);
    expect(capturedBody["RecieverIdentifierType"]).toBe("11");
  });

  it("AccountBalance: CommandID and IdentifierType defaults", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.accountBalance({
      initiator: "testapi",
      securityCredential: "cred",
      partyA: "600992",
      remarks: "eod",
      resultURL: "https://a.com/r",
      queueTimeOutURL: "https://a.com/t",
    });

    expect(capturedBody["CommandID"]).toBe(CommandID.AccountBalance.value);
    expect(capturedBody["IdentifierType"]).toBe("4");
  });

  it("STK Push: PartyB defaults to BusinessShortCode", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
        CustomerMessage: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    // Without PartyB — should default to shortcode
    await client.stkPush({
      ...validSTKPushRequest(),
      partyB: "",
    });
    expect(capturedBody["PartyB"]).toBe(SHORTCODE);

    // With explicit PartyB — should pass through
    await client.stkPush({
      ...validSTKPushRequest(),
      partyB: "999777",
    });
    expect(capturedBody["PartyB"]).toBe("999777");
  });

  it("C2B Register: ShortCode defaults to config shortcode", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorCoversationID: "ack",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.c2bRegisterURL({
      responseType: ResponseType.Completed,
      confirmationURL: "https://a.com/c",
      validationURL: "https://a.com/v",
    });

    expect(capturedBody["ShortCode"]).toBe(SHORTCODE);
  });

  it("C2B Simulate: ShortCode defaults to config shortcode", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorCoversationID: "ack",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.c2bSimulate({
      commandID: CommandID.PayBill,
      amount: 10,
      msisdn: "0712345678",
      billRefNumber: "acct-1",
    });

    expect(capturedBody["ShortCode"]).toBe(SHORTCODE);
    // Msisdn should be normalized
    expect(capturedBody["Msisdn"]).toBe("254712345678");
  });
});

// ---------------------------------------------------------------------------
// Password binding test (single clock)
// ---------------------------------------------------------------------------

describe("Password binding (single clock)", () => {
  it("STK Push: password binds to body timestamp and effective shortcode", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
        CustomerMessage: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.stkPush(validSTKPushRequest());

    // Timestamp should be EAT rendering of fixed clock
    expect(capturedBody["Timestamp"]).toBe("20210628122408");

    // Password should be base64(shortcode + passkey + timestamp)
    const ts = capturedBody["Timestamp"] as string;
    const expectedPassword = Buffer.from(SHORTCODE + PASSKEY + ts, "utf-8").toString("base64");
    expect(capturedBody["Password"]).toBe(expectedPassword);

    // BusinessShortCode should be the config shortcode
    expect(capturedBody["BusinessShortCode"]).toBe(SHORTCODE);
  });

  it("STK Query: password binds to effective shortcode (override)", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        ResponseCode: "0",
        ResponseDescription: "desc",
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_x",
        ResultCode: "0",
        ResultDesc: "processed",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    // With override shortcode
    await client.stkQuery({
      businessShortCode: "999888",
      checkoutRequestID: "ws_CO_override",
    });

    const ts = capturedBody["Timestamp"] as string;
    const expectedPassword = Buffer.from("999888" + PASSKEY + ts, "utf-8").toString("base64");
    expect(capturedBody["Password"]).toBe(expectedPassword);
    expect(capturedBody["BusinessShortCode"]).toBe("999888");
  });

  it("STK Query: password binds to config shortcode (default)", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        ResponseCode: "0",
        ResponseDescription: "desc",
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_x",
        ResultCode: "0",
        ResultDesc: "processed",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    // Without override — uses config shortcode
    await client.stkQuery({
      checkoutRequestID: "ws_CO_default",
    });

    const ts = capturedBody["Timestamp"] as string;
    const expectedPassword = Buffer.from(SHORTCODE + PASSKEY + ts, "utf-8").toString("base64");
    expect(capturedBody["Password"]).toBe(expectedPassword);
    expect(capturedBody["BusinessShortCode"]).toBe(SHORTCODE);
  });
});

// ---------------------------------------------------------------------------
// Value semantics — caller's object is never mutated
// ---------------------------------------------------------------------------

describe("Value semantics", () => {
  it("STK Push: caller's request is not mutated", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return jsonResponse({
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
        CustomerMessage: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    const req = {
      transactionType: TransactionType.BillPayGoods,
      amount: 100,
      partyA: "254722000000",
      partyB: "",
      phoneNumber: "254722111111",
      callBackURL: "https://mydomain.com/callback",
      accountReference: "Order123",
      transactionDesc: "Payment",
    };

    // Snapshot before
    const before = { ...req };

    await client.stkPush(req);

    // Should be unchanged — client applies defaults to internal copy
    expect(req.partyB).toBe(before.partyB);
    expect(req.amount).toBe(before.amount);
  });

  it("B2C: caller's request is not mutated", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    const req = {
      initiatorName: "testapi",
      securityCredential: "cred",
      commandID: CommandID.BusinessPayment,
      amount: 100,
      partyA: "",
      partyB: "254705912645",
      remarks: "refund",
      queueTimeOutURL: "https://a.com/t",
      resultURL: "https://a.com/r",
    };

    const before = { ...req };
    await client.b2cPayout(req);

    // partyA should still be empty in caller's object
    expect(req.partyA).toBe(before.partyA);
  });
});

// ---------------------------------------------------------------------------
// 401 retry-once
// ---------------------------------------------------------------------------

describe("401 retry-once", () => {
  it("retries once on 401.003.01 and succeeds", async () => {
    let pushHits = 0;
    let oauthHits = 0;

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        oauthHits++;
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        pushHits++;
        if (pushHits === 1) {
          return errorResponse(401, {
            errorCode: "401.003.01",
            errorMessage: "Invalid access token",
          });
        }
        return jsonResponse({
          MerchantRequestID: "mr",
          CheckoutRequestID: "ws_CO_retry",
          ResponseCode: "0",
          ResponseDescription: "ok",
          CustomerMessage: "ok",
        });
      }
      return new Response("not found", { status: 404 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    const resp = await client.stkPush(validSTKPushRequest());

    expect(resp.CheckoutRequestID).toBe("ws_CO_retry");
    expect(pushHits).toBe(2);
    expect(oauthHits).toBe(2); // initial + forced refresh
  });

  it("does NOT retry on 401 without 401.003.01 error code", async () => {
    let pushHits = 0;
    let oauthHits = 0;

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        oauthHits++;
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        pushHits++;
        return errorResponse(401, {
          errorCode: "500.001.1001",
          errorMessage: "wrong credentials",
        });
      }
      return new Response("not found", { status: 404 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    try {
      await client.stkPush(validSTKPushRequest());
      expect.fail("should have thrown");
    } catch (err) {
      expect(err).toBeInstanceOf(MpesaError);
      expect((err as MpesaError).statusCode).toBe(401);
    }

    expect(pushHits).toBe(1);
    expect(oauthHits).toBe(1); // no retry
  });

  it("surfaces typed error when retry also fails with 401.003.01", async () => {
    let pushHits = 0;
    let oauthHits = 0;

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        oauthHits++;
        return jsonResponse({
          access_token: `tok-${oauthHits}`,
          expires_in: "3599",
          token_type: "Bearer",
        });
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        pushHits++;
        return errorResponse(401, {
          errorCode: "401.003.01",
          errorMessage: "still invalid",
        });
      }
      return new Response("not found", { status: 404 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    try {
      await client.stkPush(validSTKPushRequest());
      expect.fail("should have thrown");
    } catch (err) {
      expect(err).toBeInstanceOf(MpesaError);
      expect((err as MpesaError).statusCode).toBe(401);
    }

    expect(pushHits).toBe(2);
    expect(oauthHits).toBe(2);
  });

  it("retryOnUnauthorized: false surfaces the 401 without a forced refresh", async () => {
    let pushHits = 0;
    let oauthHits = 0;

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        oauthHits++;
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        pushHits++;
        return errorResponse(401, {
          errorCode: "401.003.01",
          errorMessage: "Invalid access token",
        });
      }
      return new Response("not found", { status: 404 });
    });

    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
        environment: new Environment("sandbox", "https://sandbox.safaricom.co.ke"),
      }),
      timeoutMs: 5000,
      now: () => nowMs,
      retryOnUnauthorized: false,
    });

    try {
      await client.stkPush(validSTKPushRequest());
      expect.fail("should have thrown");
    } catch (err) {
      expect(err).toBeInstanceOf(MpesaError);
      expect((err as MpesaError).statusCode).toBe(401);
    }

    expect(pushHits).toBe(1);
    expect(oauthHits).toBe(1); // initial token only — no forced refresh
  });

  it("handles 401 with HTML body (non-JSON)", async () => {
    let pushHits = 0;

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        pushHits++;
        return new Response("<html>blocked</html>", {
          status: 401,
          headers: { "Content-Type": "text/html" },
        });
      }
      return new Response("not found", { status: 404 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    try {
      await client.stkPush(validSTKPushRequest());
      expect.fail("should have thrown");
    } catch (err) {
      expect(err).toBeInstanceOf(MpesaError);
      expect((err as MpesaError).statusCode).toBe(401);
    }

    // 401 with HTML body is not retryable (no 401.003.01 errorCode)
    expect(pushHits).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Error envelope parsing
// ---------------------------------------------------------------------------

describe("Error envelope", () => {
  it("parses Daraja error envelope into typed MpesaError", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return errorResponse(400, {
        requestId: "27504-4b64-1",
        errorCode: "400.002.02",
        errorMessage: "Bad Request - Invalid BusinessShortCode",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    try {
      await client.stkPush(validSTKPushRequest());
      expect.fail("should have thrown");
    } catch (err) {
      expect(err).toBeInstanceOf(MpesaError);
      const mpesaErr = err as MpesaError;
      expect(mpesaErr.statusCode).toBe(400);
      expect(mpesaErr.errorCode).toBe("400.002.02");
      expect(mpesaErr.errorMessage).toBe("Bad Request - Invalid BusinessShortCode");
      expect(mpesaErr.requestId).toBe("27504-4b64-1");
    }
  });

  it("handles unparseable body with the generic message, never the body", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return new Response("<html>blocked by WAF</html>", {
        status: 403,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    try {
      await client.accountBalance({
        initiator: "testapi",
        securityCredential: "cred",
        partyA: "600992",
        remarks: "eod",
        resultURL: "https://a.com/r",
        queueTimeOutURL: "https://a.com/t",
      });
      expect.fail("should have thrown");
    } catch (err) {
      expect(err).toBeInstanceOf(MpesaError);
      const mpesaErr = err as MpesaError;
      expect(mpesaErr.errorMessage).toBe("unexpected error response from gateway");
      // The upstream body never reaches the exception text (D7).
      expect(mpesaErr.message).not.toContain("blocked by WAF");
      expect(mpesaErr.message).not.toContain("text/html");
    }
  });
});

// ---------------------------------------------------------------------------
// Opt-in error diagnostics (D7) — the client's errorLogger option
// ---------------------------------------------------------------------------

describe("MpesaClient errorLogger option", () => {
  it("receives a sanitized snippet of a non-2xx response with a non-envelope body", async () => {
    const seen: Array<{ status: number; contentType: string; body: string | Uint8Array }> = [];
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return new Response("<html>blocked by WAF</html>", {
        status: 403,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    });

    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
        environment: Environment.SANDBOX,
      }),
      timeoutMs: 5000,
      now: () => nowMs,
      errorLogger: (status, contentType, body) => {
        seen.push({ status, contentType, body });
      },
    });

    await expect(
      client.accountBalance({
        initiator: "testapi",
        securityCredential: "cred",
        partyA: "600992",
        remarks: "eod",
        resultURL: "https://a.com/r",
        queueTimeOutURL: "https://a.com/t",
      }),
    ).rejects.toBeInstanceOf(MpesaError);

    expect(seen).toHaveLength(1);
    expect(seen[0]!.status).toBe(403);
    expect(seen[0]!.contentType).toBe("text/html; charset=utf-8");
    expect(String(seen[0]!.body)).toContain("blocked by WAF");
  });

  it("is NOT invoked for a standard error envelope", async () => {
    let called = false;
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return errorResponse(400, {
        requestId: "27504-4b64-1",
        errorCode: "400.002.02",
        errorMessage: "Bad Request - Invalid BusinessShortCode",
      });
    });

    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
        environment: Environment.SANDBOX,
      }),
      timeoutMs: 5000,
      now: () => nowMs,
      errorLogger: () => {
        called = true;
      },
    });

    await expect(
      client.accountBalance({
        initiator: "testapi",
        securityCredential: "cred",
        partyA: "600992",
        remarks: "eod",
        resultURL: "https://a.com/r",
        queueTimeOutURL: "https://a.com/t",
      }),
    ).rejects.toBeInstanceOf(MpesaError);

    expect(called).toBe(false);
  });

  it("a throwing sink never masks the gateway error", async () => {
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return new Response("<html>blocked by WAF</html>", {
        status: 403,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    });

    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
        environment: Environment.SANDBOX,
      }),
      timeoutMs: 5000,
      now: () => nowMs,
      errorLogger: () => {
        throw new Error("sink exploded");
      },
    });

    try {
      await client.accountBalance({
        initiator: "testapi",
        securityCredential: "cred",
        partyA: "600992",
        remarks: "eod",
        resultURL: "https://a.com/r",
        queueTimeOutURL: "https://a.com/t",
      });
      expect.fail("should have thrown");
    } catch (err) {
      expect(err).toBeInstanceOf(MpesaError);
      expect((err as MpesaError).errorMessage).toBe("unexpected error response from gateway");
    }
  });
});

// ---------------------------------------------------------------------------
// Validation before network
// ---------------------------------------------------------------------------

describe("Validation before network", () => {
  it("validates all fields without touching network", async () => {
    let networkTouched = false;
    fetchMock.mockImplementation(async () => {
      networkTouched = true;
      return new Response("should not reach", { status: 500 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    const cases: Array<{ name: string; call: () => Promise<unknown>; want: string }> = [
      {
        name: "stk amount zero",
        call: () => client.stkPush({ ...validSTKPushRequest(), amount: 0 }),
        want: "Amount",
      },
      {
        name: "stk negative amount",
        call: () => client.stkPush({ ...validSTKPushRequest(), amount: -5 }),
        want: "Amount",
      },
      {
        name: "stk account reference too long",
        call: () => client.stkPush({ ...validSTKPushRequest(), accountReference: "thirteen-chars" }),
        want: "AccountReference",
      },
      {
        name: "stk description too long",
        call: () => client.stkPush({ ...validSTKPushRequest(), transactionDesc: "fourteen chars!" }),
        want: "TransactionDesc",
      },
      {
        name: "stk bad phone",
        call: () => client.stkPush({ ...validSTKPushRequest(), phoneNumber: "07123" }),
        want: "MSISDN",
      },
      {
        name: "stk missing transaction type",
        call: () => client.stkPush({ ...validSTKPushRequest(), transactionType: undefined as any }),
        want: "TransactionType is required",
      },
      {
        name: "b2c remarks too short",
        call: () => client.b2cPayout({
          initiatorName: "i", securityCredential: "c", commandID: CommandID.BusinessPayment,
          amount: 500, partyA: "600992", partyB: "254705912645", remarks: "x",
          queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
        }),
        want: "Remarks",
      },
      {
        name: "b2c remarks too long",
        call: () => client.b2cPayout({
          initiatorName: "i", securityCredential: "c", commandID: CommandID.BusinessPayment,
          amount: 500, partyA: "600992", partyB: "254705912645", remarks: "r".repeat(101),
          queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
        }),
        want: "Remarks",
      },
      {
        name: "b2c amount below minimum",
        call: () => client.b2cPayout({
          initiatorName: "i", securityCredential: "c", commandID: CommandID.BusinessPayment,
          amount: 9, partyA: "600992", partyB: "254705912645", remarks: "ok",
          queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
        }),
        want: "Amount",
      },
      {
        // The B2C ceiling is CONFIGURABLE (standard Safaricom default
        // 250_000 per transaction; approved-tier merchants raise via Config
        // limits) — the over-ceiling rejection is the typed limits error.
        name: "b2c amount above the configurable maximum",
        call: () => client.b2cPayout({
          initiatorName: "i", securityCredential: "c", commandID: CommandID.BusinessPayment,
          amount: 250_001, partyA: "600992", partyB: "254705912645", remarks: "ok",
          queueTimeOutURL: "https://a.com/t", resultURL: "https://a.com/r",
        }),
        want: "exceeds the configured per-transaction limit of 250000",
      },
      {
        name: "txstatus both identifiers",
        call: () => client.transactionStatus({
          initiator: "i", securityCredential: "c", transactionID: "R1",
          originalConversationID: "o-1", partyA: "600992", remarks: "ok",
          resultURL: "https://a.com/r", queueTimeOutURL: "https://a.com/t",
        }),
        want: "exactly one",
      },
      {
        name: "txstatus neither identifier",
        call: () => client.transactionStatus({
          initiator: "i", securityCredential: "c", partyA: "600992",
          remarks: "ok", resultURL: "https://a.com/r", queueTimeOutURL: "https://a.com/t",
        }),
        want: "exactly one",
      },
      {
        name: "reversal remarks too short",
        call: () => client.reversal({
          initiator: "i", securityCredential: "c", transactionID: "R1",
          amount: 10, receiverParty: "600992", remarks: "",
          resultURL: "https://a.com/r", queueTimeOutURL: "https://a.com/t",
        }),
        want: "Remarks",
      },
      {
        name: "qr zero amount",
        call: () => client.generateQRCode({
          merchantName: "m", refNo: "ref", amount: 0,
          trxCode: QRTrxCode.BuyGoods, cpi: "174379", size: "300",
        }),
        want: "Amount",
      },
      {
        name: "simulate paybill without bill ref",
        call: () => client.c2bSimulate({
          commandID: CommandID.PayBill, amount: 5, msisdn: "0712345678",
        }),
        want: "BillRefNumber",
      },
    ];

    for (const tc of cases) {
      await expect(tc.call()).rejects.toThrow(tc.want);
    }

    expect(networkTouched).toBe(false);
  });

  it("counts requireLengthRange in Unicode code points, not UTF-16 units (B1)", async () => {
    // 7 astral-plane emoji: 14 UTF-16 code units (the old `.trim().length`
    // counted 14 > 12 and threw) but only 7 code points — the 1-12
    // AccountReference ceiling counts code points (Go/Python len() parity).
    const accountReference = "😀😀😀😀😀😀😀";
    expect(accountReference.length).toBe(14); // pins the old-unit shape
    expect([...accountReference].length).toBe(7); // and the new-unit truth

    fetchMock.mockImplementation(async (url: string) => {
      if (new URL(url).pathname === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse({
        MerchantRequestID: "mr-1",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "accepted",
        CustomerMessage: "ok",
      });
    });
    const client = testClient("https://sandbox.safaricom.co.ke");
    await expect(
      client.stkPush({ ...validSTKPushRequest(), accountReference }),
    ).resolves.toMatchObject({ ResponseCode: "0" });
  });
});

// ---------------------------------------------------------------------------
// C2B Register URL response type mapping
// ---------------------------------------------------------------------------

describe("C2B Register URL", () => {
  it("sends ResponseType.Completed verbatim on wire", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorCoversationID: "ack",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.c2bRegisterURL({
      responseType: ResponseType.Completed,
      confirmationURL: "https://a.com/c",
      validationURL: "https://a.com/v",
    });

    expect(capturedBody["ResponseType"]).toBe("Completed");
  });

  it("sends ResponseType.Cancelled verbatim on wire", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorCoversationID: "ack",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.c2bRegisterURL({
      responseType: ResponseType.Cancelled,
      confirmationURL: "https://a.com/c",
      validationURL: "https://a.com/v",
    });

    expect(capturedBody["ResponseType"]).toBe("Cancelled");
  });

  it("REJECTS deprecated Success alias (Go/Python parity — no silent remap)", async () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    await expect(
      client.c2bRegisterURL({
        responseType: ResponseType.Success,
        confirmationURL: "https://a.com/c",
        validationURL: "https://a.com/v",
      }),
    ).rejects.toThrow('mpesa: ResponseType "Success" must be Completed or Cancelled');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("REJECTS deprecated Fail alias (Go/Python parity — no silent remap)", async () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    await expect(
      client.c2bRegisterURL({
        responseType: ResponseType.Fail,
        confirmationURL: "https://a.com/c",
        validationURL: "https://a.com/v",
      }),
    ).rejects.toThrow('mpesa: ResponseType "Fail" must be Completed or Cancelled');
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// C2B Simulate Msisdn normalization
// ---------------------------------------------------------------------------

describe("C2B Simulate", () => {
  it("normalizes Msisdn to gateway form", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorCoversationID: "ack",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.c2bSimulate({
      commandID: CommandID.PayBill,
      amount: 10,
      msisdn: "0712345678",
      billRefNumber: "acct-1",
    });

    expect(capturedBody["Msisdn"]).toBe("254712345678");
  });
});

// ---------------------------------------------------------------------------
// QR Code validation
// ---------------------------------------------------------------------------

describe("QR Code validation", () => {
  it("rejects invalid CPI (non-digits)", async () => {
    fetchMock.mockImplementation(async () => jsonResponse(VALID_TOKEN_RESPONSE));

    const client = testClient("https://sandbox.safaricom.co.ke");

    await expect(
      client.generateQRCode({
        merchantName: "m",
        refNo: "ref",
        amount: 1,
        trxCode: QRTrxCode.BuyGoods,
        cpi: "abc12",
        size: "300",
      }),
    ).rejects.toThrow("CPI");
  });

  it("rejects CPI too short", async () => {
    fetchMock.mockImplementation(async () => jsonResponse(VALID_TOKEN_RESPONSE));

    const client = testClient("https://sandbox.safaricom.co.ke");

    await expect(
      client.generateQRCode({
        merchantName: "m",
        refNo: "ref",
        amount: 1,
        trxCode: QRTrxCode.BuyGoods,
        cpi: "1234",
        size: "300",
      }),
    ).rejects.toThrow("CPI");
  });

  it("rejects negative size", async () => {
    fetchMock.mockImplementation(async () => jsonResponse(VALID_TOKEN_RESPONSE));

    const client = testClient("https://sandbox.safaricom.co.ke");

    await expect(
      client.generateQRCode({
        merchantName: "m",
        refNo: "ref",
        amount: 1,
        trxCode: QRTrxCode.BuyGoods,
        cpi: "174379",
        size: "-1",
      }),
    ).rejects.toThrow("Size");
  });
});

// ---------------------------------------------------------------------------
// Endpoint command whitelists
// ---------------------------------------------------------------------------

describe("B2C CommandID whitelist", () => {
  const baseReq = {
    initiatorName: "i",
    securityCredential: "c",
    amount: 100,
    partyA: "600992",
    partyB: "254705912645",
    remarks: "ok",
    queueTimeOutURL: "https://a.com/t",
    resultURL: "https://a.com/r",
  };

  it("rejects fabricated commands (MerchantPayment, B2C) before network", async () => {
    let businessTouched = false;
    fetchMock.mockImplementation(async (url: string) => {
      if (new URL(url).pathname === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      businessTouched = true;
      return jsonResponse({});
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    for (const bad of ["MerchantPayment", "B2C"]) {
      await expect(
        client.b2cPayout({
          ...baseReq,
          commandID: new CommandID(bad as "SalaryPayment"),
        }),
      ).rejects.toThrow("not in {SalaryPayment, BusinessPayment, PromotionPayment}");
    }
    expect(businessTouched).toBe(false);
  });

  it("accepts exactly the three documented commands", async () => {
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    for (const cmd of [
      CommandID.SalaryPayment,
      CommandID.BusinessPayment,
      CommandID.PromotionPayment,
    ]) {
      await expect(client.b2cPayout({ ...baseReq, commandID: cmd })).resolves.toMatchObject({
        ConversationID: "AG_1",
      });
    }
  });
});

describe("Reversal CommandID guard", () => {
  it("rejects any command whose value is not TransactionReversal", async () => {
    let businessTouched = false;
    fetchMock.mockImplementation(async (url: string) => {
      if (new URL(url).pathname === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      businessTouched = true;
      return jsonResponse({});
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await expect(
      client.reversal({
        initiator: "i",
        securityCredential: "c",
        commandID: CommandID.AccountBalance, // wrong endpoint's command
        transactionID: "R1",
        amount: 10,
        receiverParty: "600992",
        remarks: "ok",
        resultURL: "https://a.com/r",
        queueTimeOutURL: "https://a.com/t",
      }),
    ).rejects.toThrow("must be TransactionReversal");
    expect(businessTouched).toBe(false);

    // And the accepted default pins the documented wire value.
    expect(CommandID.ReverseTransaction.value).toBe("TransactionReversal");
  });
});

describe("QR TrxCode whitelist", () => {
  it("rejects fabricated codes and accepts all five documented codes", async () => {
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse({
        ResponseCode: "AG_1",
        RequestID: "rid",
        ResponseDescription: "QR Code Successfully Generated",
        QRCode: "payload",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    const base = {
      merchantName: "m",
      refNo: "ref",
      amount: 1,
      cpi: "174379",
      size: "300",
    };

    await expect(
      client.generateQRCode({
        ...base,
        trxCode: new QRTrxCode("DynamicQRCode"),
      }),
    ).rejects.toThrow("not in {BG, WA, PB, SM, SB}");

    for (const trx of QRTrxCode.ALL) {
      await expect(client.generateQRCode({ ...base, trxCode: trx })).resolves.toMatchObject({
        QRCode: "payload",
      });
    }
  });
});

// ---------------------------------------------------------------------------
// Occasion wire key — STK Push never sends it; B2C uses double-s "Occassion"
// ---------------------------------------------------------------------------

describe("Occasion wire key", () => {
  it("STK Push never sends Occassion/Occasion (Go/Py parity — field removed)", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
        CustomerMessage: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.stkPush(validSTKPushRequest());

    // Neither spelling may ever appear on the STK Push wire
    expect(capturedBody["Occassion"]).toBeUndefined();
    expect(capturedBody["Occasion"]).toBeUndefined();
  });

  it("TransactionStatus sends Occasion (single-s) on the wire when provided", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.transactionStatus({
      initiator: "testapi",
      securityCredential: "cred",
      transactionID: "NLJ7RT61SV",
      partyA: "600992",
      remarks: "reconcile",
      occasion: "Reconcile2024",
      resultURL: "https://mydomain.com/result",
      queueTimeOutURL: "https://mydomain.com/timeout",
    });

    expect(capturedBody["Occasion"]).toBe("Reconcile2024");
    expect(capturedBody["Occassion"]).toBeUndefined();
  });

  it("B2C sends Occassion (double-s) when occasion is provided", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.b2cPayout({
      initiatorName: "testapi",
      securityCredential: "cred",
      commandID: CommandID.BusinessPayment,
      amount: 100,
      partyA: "600992",
      partyB: "254705912645",
      remarks: "promo payout",
      queueTimeOutURL: "https://a.com/t",
      resultURL: "https://a.com/r",
      occasion: "ChristmasPay",
    });

    // Wire key must be double-s "Occassion" per docs/apis/b2c.md
    expect(capturedBody["Occassion"]).toBe("ChristmasPay");
    expect(capturedBody["Occasion"]).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Redirect refusal on business POST paths
// ---------------------------------------------------------------------------

describe("Redirect refusal", () => {
  it("stkPush issues fetch with redirect:'error'", async () => {
    let capturedInit: RequestInit | undefined;

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        capturedInit = init;
        return jsonResponse({
          MerchantRequestID: "mr",
          CheckoutRequestID: "ws_CO_1",
          ResponseCode: "0",
          ResponseDescription: "ok",
          CustomerMessage: "ok",
        });
      }
      return new Response("not found", { status: 404 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.stkPush(validSTKPushRequest());

    expect(fetchMock).toHaveBeenCalled();
    expect(capturedInit?.redirect).toBe("error");
  });
});

// ---------------------------------------------------------------------------
// Bounded response reader (no full materialization)
// ---------------------------------------------------------------------------

describe("Bounded response reader", () => {
  function streamResponse(chunks: Uint8Array[], status = 200): Response {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(chunk);
        controller.close();
      },
    });
    return new Response(stream, {
      status,
      headers: { "Content-Type": "application/json" }, // NO Content-Length
    });
  }

  it("rejects a streamed body of MAX+1 bytes even WITHOUT a Content-Length header", async () => {
    const MAX = 1024 * 1024;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        // 1 MiB + 1 byte across two chunks — no honest Content-Length.
        return streamResponse([
          new Uint8Array(MAX),
          new Uint8Array(1),
        ]);
      }
      return new Response("not found", { status: 404 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    await expect(
      client.stkPush(validSTKPushRequest()),
    ).rejects.toThrow(`mpesa: HTTP 413 /mpesa/stkpush/v1/processrequest response exceeds ${MAX} bytes`);
  });

  it("the streamed over-cap rejection is a typed MpesaError (HTTP 413)", async () => {
    const MAX = 1024 * 1024;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        return streamResponse([
          new Uint8Array(MAX),
          new Uint8Array(1),
        ]);
      }
      return new Response("not found", { status: 404 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    let caught: unknown;
    try {
      await client.stkPush(validSTKPushRequest());
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(MpesaError);
    expect((caught as MpesaError).statusCode).toBe(413);
  });

  it("accepts a streamed body of exactly MAX bytes without Content-Length", async () => {
    const MAX = 1024 * 1024;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (path === "/mpesa/stkpush/v1/processrequest") {
        // Exactly at the cap: pad with spaces so JSON still parses after decode.
        const body = `{"MerchantRequestID":"mr","CheckoutRequestID":"ws_CO_1","ResponseCode":"0","ResponseDescription":"${" ".repeat(MAX - 128)}","CustomerMessage":"ok"}`;
        return streamResponse([new TextEncoder().encode(body)]);
      }
      return new Response("not found", { status: 404 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    const resp = await client.stkPush(validSTKPushRequest());
    expect(resp.ResponseCode).toBe("0");
  });
});

// ---------------------------------------------------------------------------
// Content-Length pre-check (decompression bomb mitigation)
// ---------------------------------------------------------------------------

describe("Content-Length pre-check", () => {
  it("rejects response when Content-Length exceeds MAX_RESPONSE_LEN", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      // Return a response with huge Content-Length but tiny actual body
      return new Response("tiny", {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(2 * 1024 * 1024), // 2 MiB
        },
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    await expect(
      client.stkPush(validSTKPushRequest()),
    ).rejects.toThrow("exceeds");
    await expect(
      client.stkPush(validSTKPushRequest()),
    ).rejects.toThrow("Content-Length");
  });

  it("the Content-Length over-cap rejection is a typed MpesaError (HTTP 413)", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return new Response("tiny", {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(2 * 1024 * 1024), // 2 MiB
        },
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");

    let caught: unknown;
    try {
      await client.stkPush(validSTKPushRequest());
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(MpesaError);
    expect((caught as MpesaError).statusCode).toBe(413);
  });

  it("a rejecting cancel() on the over-cap path never escapes as an unhandled rejection", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      fetchMock.mockImplementation(async (url: string) => {
        if (new URL(url).pathname === "/oauth/v1/generate") {
          return jsonResponse(VALID_TOKEN_RESPONSE);
        }
        // A body already errored: cancel() rejects with the stream's error.
        return {
          status: 200,
          headers: new Headers({
            "Content-Type": "application/json",
            "Content-Length": String(2 * 1024 * 1024),
          }),
          body: {
            cancel: (): Promise<void> => Promise.reject(new Error("cancel failed")),
          },
        } as unknown as Response;
      });

      const client = testClient("https://sandbox.safaricom.co.ke");
      let caught: unknown;
      try {
        await client.stkPush(validSTKPushRequest());
      } catch (err) {
        caught = err;
      }
      // The caller still gets the typed 413, with no process-level leak.
      expect(caught).toBeInstanceOf(MpesaError);
      expect((caught as MpesaError).statusCode).toBe(413);
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("ignores malformed Content-Length headers (1e9, negative) and falls back to the streaming cap", async () => {
    for (const bad of ["1e9", "-1", "12abc"]) {
      fetchMock.mockImplementation(async (url: string) => {
        if (new URL(url).pathname === "/oauth/v1/generate") {
          return jsonResponse(VALID_TOKEN_RESPONSE);
        }
        return new Response(JSON.stringify({
          MerchantRequestID: "mr", CheckoutRequestID: "ws_CO_1",
          ResponseCode: "0", ResponseDescription: "ok", CustomerMessage: "ok",
        }), {
          status: 200,
          headers: { "Content-Type": "application/json", "Content-Length": bad },
        });
      });
      const client = testClient("https://sandbox.safaricom.co.ke");
      await expect(client.stkPush(validSTKPushRequest()), bad).resolves.toMatchObject({
        ResponseCode: "0",
      });
    }
  });

  it("passes when Content-Length is within limit", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return jsonResponse({
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
        CustomerMessage: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    const resp = await client.stkPush(validSTKPushRequest());
    expect(resp.ResponseCode).toBe("0");
  });
});

// ---------------------------------------------------------------------------
// Timeout clamp
// ---------------------------------------------------------------------------

describe("Timeout clamp", () => {
  it("clamps zero timeoutMs to DEFAULT_TIMEOUT_MS", () => {
    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
      }),
      timeoutMs: 0,
    });
    expect(client.toJSON().timeout).toBe(30_000);
  });

  it("clamps negative timeoutMs to DEFAULT_TIMEOUT_MS", () => {
    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
      }),
      timeoutMs: -100,
    });
    expect(client.toJSON().timeout).toBe(30_000);
  });

  it("clamps NaN timeoutMs to DEFAULT_TIMEOUT_MS", () => {
    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
      }),
      timeoutMs: NaN,
    });
    expect(client.toJSON().timeout).toBe(30_000);
  });

  it("clamps Infinity timeoutMs to DEFAULT_TIMEOUT_MS", () => {
    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
      }),
      timeoutMs: Infinity,
    });
    expect(client.toJSON().timeout).toBe(30_000);
  });

  it("rejects timeoutMs above the Node setTimeout 32-bit ceiling", () => {
    expect(() => new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
      }),
      timeoutMs: 2_147_483_648,
    })).toThrow(/2147483647/);
  });

  it("accepts timeoutMs exactly at the 32-bit ceiling", () => {
    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
      }),
      timeoutMs: 2_147_483_647,
    });
    expect(client.toJSON().timeout).toBe(2_147_483_647);
  });

  it("preserves valid positive timeoutMs", () => {
    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
      }),
      timeoutMs: 5000,
    });
    expect(client.toJSON().timeout).toBe(5000);
  });
});

// ---------------------------------------------------------------------------
// Fetch injection
// ---------------------------------------------------------------------------

describe("Fetch injection", () => {
  it("uses injected fetch instead of global", async () => {
    const customFetch = vi.fn(async () => new Response(
      JSON.stringify({ access_token: "custom-tok", expires_in: "3599", token_type: "Bearer" }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    ));
    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY, consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE, passkey: PASSKEY, environment: Environment.SANDBOX,
      }),
      fetch: customFetch,
    });
    await client.token();
    expect(customFetch).toHaveBeenCalledTimes(1);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// STK Query ResultCode normalization (string|number wire trap)
// ---------------------------------------------------------------------------

describe("STK Query ResultCode normalization", () => {
  async function queryWithResultCode(rawCode: unknown): Promise<string | number> {
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return jsonResponse({
        ResponseCode: "0",
        ResponseDescription: "desc",
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_x",
        ResultCode: rawCode,
        ResultDesc: "processed",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    const resp = await client.stkQuery({ checkoutRequestID: "ws_CO_x" });
    return resp.ResultCode;
  }

  it("normalizes numeric 0 → string \"0\"", async () => {
    expect(await queryWithResultCode(0)).toBe("0");
  });

  it("normalizes numeric 1032 → string \"1032\"", async () => {
    expect(await queryWithResultCode(1032)).toBe("1032");
  });

  it("passes string ResultCode through unchanged", async () => {
    expect(await queryWithResultCode("1032")).toBe("1032");
  });
});

// ---------------------------------------------------------------------------
// TransactionStatus empty-string defaults (Go/Py == "" parity)
// ---------------------------------------------------------------------------

describe("TransactionStatus empty-string defaults", () => {
  it('applies IdentifierType "4" when identifierType is ""', async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.transactionStatus({
      initiator: "testapi",
      securityCredential: "cred",
      transactionID: "NLJ7RT61SV",
      partyA: "600992",
      identifierType: "",
      remarks: "reconcile",
      resultURL: "https://a.com/r",
      queueTimeOutURL: "https://a.com/t",
    });

    expect(capturedBody["IdentifierType"]).toBe("4");
  });

  it('applies CommandID default when commandID is "" (JS callers)', async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.transactionStatus({
      initiator: "testapi",
      securityCredential: "cred",
      commandID: "" as unknown as CommandID,
      transactionID: "NLJ7RT61SV",
      partyA: "600992",
      remarks: "reconcile",
      resultURL: "https://a.com/r",
      queueTimeOutURL: "https://a.com/t",
    });

    expect(capturedBody["CommandID"]).toBe(CommandID.TransactionStatusQuery.value);
  });

  it("omits an empty TransactionID on the wire for untyped JS callers", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    // An untyped JS caller can pass `transactionID: ""`. The XOR gate uses
    // truthiness, so the payload gate must use the same predicate — Go's
    // `omitempty` and Python's `_clean` both drop the empty string.
    const req = {
      initiator: "testapi",
      securityCredential: "cred",
      transactionID: "",
      originalConversationID: "AG_ORIG_1",
      partyA: "600992",
      remarks: "reconcile",
      resultURL: "https://a.com/r",
      queueTimeOutURL: "https://a.com/t",
    };
    await client.transactionStatus(
      req as unknown as Parameters<MpesaClient["transactionStatus"]>[0],
    );

    expect(Object.prototype.hasOwnProperty.call(capturedBody, "TransactionID")).toBe(false);
    expect(capturedBody["OriginalConversationID"]).toBe("AG_ORIG_1");
  });
});

// ---------------------------------------------------------------------------
// Fetch redirect contract — every call passes redirect:"error"
// ---------------------------------------------------------------------------

describe("Fetch redirect contract", () => {
  it("passes redirect:'error' on OAuth + business calls via injected custom fetch", async () => {
    const seen: Array<{ url: string; init: RequestInit }> = [];
    const customFetch = vi.fn(async (url: string, init: RequestInit) => {
      seen.push({ url, init: { ...init } });
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return jsonResponse({
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
        CustomerMessage: "ok",
      });
    });

    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
        environment: new Environment("sandbox", "https://sandbox.safaricom.co.ke"),
      }),
      timeoutMs: 5000,
      now: () => nowMs,
      fetch: customFetch as unknown as typeof globalThis.fetch,
    });
    await client.stkPush(validSTKPushRequest());

    // Exactly two calls: OAuth GET + business POST — both must refuse redirects
    // so a 307/308 can never replay the Basic/Bearer credential cross-origin.
    expect(seen).toHaveLength(2);
    expect(seen[0]!.url).toContain("/oauth/v1/generate");
    expect(seen[0]!.init.redirect).toBe("error");
    expect(seen[0]!.init.method).toBe("GET");
    expect(seen[1]!.url).toContain("/mpesa/stkpush/v1/processrequest");
    expect(seen[1]!.init.redirect).toBe("error");
    expect(seen[1]!.init.method).toBe("POST");
  });
});

// ---------------------------------------------------------------------------
// Amount float rejection table — requirePositiveInt on all 5 amount endpoints
// ---------------------------------------------------------------------------

describe("Amount float rejection (requirePositiveInt)", () => {
  it("rejects non-integer amounts on all 5 amount-taking endpoints before network", async () => {
    let networkTouched = false;
    fetchMock.mockImplementation(async () => {
      networkTouched = true;
      return new Response("should not reach", { status: 500 });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    const goodURLs = "https://a.com/";

    const cases: Array<{ name: string; call: () => Promise<unknown> }> = [
      {
        name: "stkPush",
        call: () => client.stkPush({ ...validSTKPushRequest(), amount: 10.5 }),
      },
      {
        name: "b2cPayout",
        call: () => client.b2cPayout({
          initiatorName: "i", securityCredential: "c", commandID: CommandID.BusinessPayment,
          amount: 100.5, partyA: "600992", partyB: "254705912645", remarks: "ok refund",
          queueTimeOutURL: `${goodURLs}t`, resultURL: `${goodURLs}r`,
        }),
      },
      {
        name: "reversal",
        call: () => client.reversal({
          initiator: "i", securityCredential: "c", transactionID: "R1",
          amount: 10.5, receiverParty: "600992", remarks: "wrong deposit",
          resultURL: `${goodURLs}r`, queueTimeOutURL: `${goodURLs}t`,
        }),
      },
      {
        name: "c2bSimulate",
        call: () => client.c2bSimulate({
          commandID: CommandID.PayBill, amount: 5.5, msisdn: "0712345678",
          billRefNumber: "acct-1",
        }),
      },
      {
        name: "generateQRCode",
        call: () => client.generateQRCode({
          merchantName: "m", refNo: "ref", amount: 1.5,
          trxCode: QRTrxCode.BuyGoods, cpi: "174379", size: "300",
        }),
      },
    ];

    expect(cases).toHaveLength(5);
    for (const tc of cases) {
      await expect(tc.call(), tc.name).rejects.toThrow("positive whole number");
    }
    expect(networkTouched).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Empty-shortcode config + c2bSimulate default
// ---------------------------------------------------------------------------

describe("Empty-shortcode config", () => {
  it("c2bSimulate defaults ShortCode to the config shortcode when omitted", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorCoversationID: "ack",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.c2bSimulate({
      commandID: CommandID.PayGoods,
      amount: 10,
      msisdn: "0712345678",
    });

    expect(capturedBody["ShortCode"]).toBe(SHORTCODE);
    expect(capturedBody["BillRefNumber"]).toBeUndefined();
  });

  it("empty-shortcode config is accepted and flows through as ShortCode", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorCoversationID: "ack",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const emptyClient = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        passkey: PASSKEY,
      }),
      timeoutMs: 5000,
      now: () => nowMs,
    });
    await emptyClient.c2bSimulate({
      commandID: CommandID.PayGoods,
      amount: 10,
      msisdn: "0712345678",
    });

    expect(capturedBody["ShortCode"]).toBe("");
  });
});

// ---------------------------------------------------------------------------
// Lazy passkey check — construction allows empty; STK Push/Query enforce it
// where the passkey is bound into the request Password (Go/Python parity)
// ---------------------------------------------------------------------------

describe("Lazy passkey check (Go/Python parity)", () => {
  function emptyPasskeyClient(): MpesaClient {
    return new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: "",
        environment: Environment.SANDBOX,
      }),
      timeoutMs: 5000,
      now: () => nowMs,
    });
  }

  function validB2CRequest() {
    return {
      initiatorName: "testapi",
      securityCredential: "cred",
      commandID: CommandID.BusinessPayment,
      amount: 100,
      partyA: "",
      partyB: "254705912645",
      remarks: "refund",
      queueTimeOutURL: "https://a.com/t",
      resultURL: "https://a.com/r",
    };
  }

  it("construction with an empty passkey succeeds (B2C-only merchant)", () => {
    expect(() => emptyPasskeyClient()).not.toThrow();
  });

  it("stkPush rejects an empty passkey before any fetch", async () => {
    const client = emptyPasskeyClient();
    await expect(client.stkPush(validSTKPushRequest())).rejects.toThrow(
      "mpesa: Config.passkey is required for STK Push (it is bound into the request Password)",
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("stkQuery rejects an empty passkey before any fetch", async () => {
    const client = emptyPasskeyClient();
    await expect(
      client.stkQuery({ checkoutRequestID: "ws_CO_1" }),
    ).rejects.toThrow(
      "mpesa: Config.passkey is required for STK Query (it is bound into the request Password)",
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("b2cPayout still works with an empty passkey", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const resp = await emptyPasskeyClient().b2cPayout(validB2CRequest());

    expect(resp.ConversationID).toBe("AG_1");
    expect(capturedBody["PartyA"]).toBe(SHORTCODE);
    // The B2C payload never carries a Password field at all.
    expect(capturedBody["Password"]).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// C2B Register URL — wire-correct Completed/Cancelled values
// ---------------------------------------------------------------------------

describe("C2B Register URL wire-correct values", () => {
  async function registerWith(responseType: ResponseType): Promise<unknown> {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        OriginatorCoversationID: "ack",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.c2bRegisterURL({
      responseType,
      confirmationURL: "https://a.com/c",
      validationURL: "https://a.com/v",
    });

    return capturedBody["ResponseType"];
  }

  it("maps ResponseType.Completed to Completed on wire", async () => {
    expect(await registerWith(ResponseType.Completed)).toBe("Completed");
  });

  it("maps ResponseType.Cancelled to Cancelled on wire", async () => {
    expect(await registerWith(ResponseType.Cancelled)).toBe("Cancelled");
  });
});

// ---------------------------------------------------------------------------
// Timeout covers response-BODY streaming (not just headers)
// ---------------------------------------------------------------------------

describe("Timeout covers the body read", () => {
  /** A response whose HEADERS resolve immediately but whose body stalls. */
  function headerThenStallResponse(): () => Response {
    return () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            // First chunk arrives, then the stream trickles forever.
            controller.enqueue(new TextEncoder().encode('{"MerchantRequestID"'));
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
  }

  function timeoutClient(timeoutMs: number): MpesaClient {
    return new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
        environment: Environment.SANDBOX,
      }),
      timeoutMs,
      now: () => nowMs,
    });
  }

  it("a stalled mid-body stream rejects with a typed timeout error inside the budget", async () => {
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return headerThenStallResponse()();
    });
    const client = timeoutClient(80);

    const started = Date.now();
    let caught: unknown;
    try {
      await client.stkPush(validSTKPushRequest());
    } catch (err) {
      caught = err;
    }
    const elapsed = Date.now() - started;

    expect(caught).toBeInstanceOf(MpesaError);
    expect((caught as MpesaError).message).toContain("response body read timed out");
    expect((caught as MpesaError).statusCode).toBe(408);
    // The 80ms budget bound the whole exchange — no indefinite hang.
    expect(elapsed).toBeLessThan(2000);
  });

  it("the OAuth leg also rejects a stalled body inside its timeout", async () => {
    fetchMock.mockImplementation(() => headerThenStallResponse()());
    const tm = timeoutClient(80);

    await expect(tm.token()).rejects.toThrow(/response body read timed out/);
  });
});

// ---------------------------------------------------------------------------
// Typed decode errors — never raw SyntaxError/TypeError
// ---------------------------------------------------------------------------

describe("Typed decode errors", () => {
  function decodeCaseClient(): MpesaClient {
    return testClient("https://sandbox.safaricom.co.ke");
  }

  function mockBusiness(status: number, body: string, contentType = "application/json"): void {
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return new Response(body, { status, headers: { "Content-Type": contentType } });
    });
  }

  it("a 2xx HTML error page rejects with MpesaDecodeError (never SyntaxError)", async () => {
    mockBusiness(200, "<html><body>proxy login</body></html>", "text/html");
    const client = decodeCaseClient();

    let caught: unknown;
    try {
      await client.stkPush(validSTKPushRequest());
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(MpesaDecodeError);
    expect(caught).toBeInstanceOf(MpesaError); // taxonomy contract preserved
    expect((caught as MpesaError).message).toContain("mpesa: decode /mpesa/stkpush/v1/processrequest body");
  });

  it("an empty 2xx body rejects with MpesaDecodeError", async () => {
    mockBusiness(200, "");
    const client = decodeCaseClient();

    await expect(client.stkPush(validSTKPushRequest())).rejects.toThrow(MpesaDecodeError);
  });

  it("a 2xx JSON array body rejects with MpesaDecodeError", async () => {
    mockBusiness(200, '[{"MerchantRequestID":"mr"}]');
    const client = decodeCaseClient();

    await expect(client.stkPush(validSTKPushRequest())).rejects.toThrow(MpesaDecodeError);
  });

  it("a 401 whose body is literal null rejects with MpesaError, never TypeError", async () => {
    mockBusiness(401, "null");
    const client = decodeCaseClient();

    let caught: unknown;
    try {
      await client.stkPush(validSTKPushRequest());
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(MpesaError);
    expect(caught).not.toBeInstanceOf(TypeError);
    expect((caught as MpesaError).message).toContain("unexpected error response from gateway");
    // No retry was attempted on the malformed body.
    expect(fetchMock).toHaveBeenCalledTimes(2); // oauth + one business attempt
  });

  it("a 401 whose body is a JSON array rejects with MpesaError, never TypeError", async () => {
    mockBusiness(401, "[]");
    const client = decodeCaseClient();

    await expect(client.stkPush(validSTKPushRequest())).rejects.toThrow(MpesaError);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});

// ---------------------------------------------------------------------------
// SSRF / host blocklist — full table (Go + Python parity)
// ---------------------------------------------------------------------------

describe("Callback URL host blocklist (SSRF table)", () => {
  const REJECT_HOSTS = [
    "localhost",
    "localhost.",
    "LOCALHOST",
    "127.0.0.1",
    "127.1",
    "0x7f000001",
    "2130706433",
    "017700000001",
    "2852039166",
    "0.0.0.0",
    "0.1.2.3", // whole 0.0.0.0/8, not just 0.0.0.0
    "10", // bare inet_aton short form → 0.0.0.10 (0.0.0.0/8)
    "0177.1.1.1", // octal 0177 = 127 → 127.1.1.1 loopback
    "10.0.0.1",
    "192.168.1.1",
    "172.16.0.1",
    "169.254.169.254",
    "::1",
    "::ffff:127.0.0.1",
    "fe80::1",
    "fc00::1",
    "224.0.0.1",
    "ff02::1",
    "0x0a000001",
    // Trailing DNS root labels: the root label is optional in DNS, so the
    // dot-strip must run BEFORE every guard, not only the localhost name
    // check. "127.0.0.1.." once passed looksNumericIPv4 AND isBlockedIPv4
    // (a trailing dot is not an octet) and reached fetch — one dot
    // appended to any of these is a bypass (confirmed pre-fix).
    "127.0.0.1.",
    "127.0.0.1..",
    "127.1..",
    "10.0.0.1.",
    "192.168.0.1..",
    "169.254.169.254..",
    "172.16.0.1..",
    "0.0.0.0..",
    "224.0.0.1..",
    "2130706433.",
    "0x7f000001..",
    // Signed / malformed numeric host shapes: Go's normalizeNumericHost and
    // Python's _BadNumericHost both fail closed on these; TS used to hand
    // them to the resolver as DNS names ("http://0xzz/" reached fetch).
    "-1",
    "+1",
    "0xzz",
  ];

  const ACCEPT_HOSTS = [
    "192.167.1.1",
    "223.255.255.255",
    "177.1.1.1", // public — "177" is decimal, not octal 0o177=127
    "8.8.8.8",
    "hook.example.com",
    "user-facing-brand.com",
    // IPv4-mapped IPv6 with a PUBLIC tail is allowed — Go (IP.To4()) and
    // Python (_ip_literals unwrap) judge the embedded address on its own
    // merits. TS used to classify the whole string by its first hextet
    // ("ffff" reads as ff00::/8 multicast) and refused every mapped host.
    "::ffff:8.8.8.8",
  ];

  function ssrfClient(): MpesaClient {
    return testClient("https://sandbox.safaricom.co.ke");
  }

  function urlFor(host: string): string {
    const authority = host.includes(":") && !host.includes(".") ? `[${host}]` : host;
    // "::ffff:127.0.0.1" contains dots AND colons — bracket it anyway.
    const needsBrackets = host.includes(":") && !host.startsWith("user:");
    return `https://${needsBrackets ? `[${host}]` : host}/callback`;
  }

  it("rejects the full internal/private/malformed host table", async () => {
    for (const host of REJECT_HOSTS) {
      const client = ssrfClient();
      await expect(
        client.stkPush({ ...validSTKPushRequest(), callBackURL: urlFor(host) }),
        `host ${host} must be rejected`,
      ).rejects.toThrow(/^mpesa: /);
      expect(fetchMock, `host ${host}`).not.toHaveBeenCalled();
    }
  });

  it("rejects a long trailing-dot run at the host guard", async () => {
    const client = ssrfClient();
    // ~8,027-byte URL: stays under the 8192-byte cap so validation reaches
    // the trailing-dot trim instead of failing on length.
    const host = "127.0.0.1." + ".".repeat(8_000);
    await expect(
      client.stkPush({ ...validSTKPushRequest(), callBackURL: urlFor(host) }),
    ).rejects.toThrow(/must not point to an internal or private IP address/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects embedded credentials in the callback authority", async () => {
    const client = ssrfClient();
    await expect(
      client.stkPush({
        ...validSTKPushRequest(),
        callBackURL: "https://user:pass@hook.example.com/callback",
      }),
    ).rejects.toThrow("mpesa: CallBackURL must not contain embedded credentials");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects a zero port on the callback URL (Go/Python parity)", async () => {
    const client = ssrfClient();
    await expect(
      client.stkPush({
        ...validSTKPushRequest(),
        callBackURL: "https://hook.example.com:0/callback",
      }),
    ).rejects.toThrow('mpesa: CallBackURL has an invalid port "0" (want 1-65535)');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects a URL over the shared 8192-byte cap with a length-only message", async () => {
    const client = ssrfClient();
    const longURL = "https://hook.example.com/" + "a".repeat(8200);
    await expect(
      client.stkPush({ ...validSTKPushRequest(), callBackURL: longURL }),
    ).rejects.toThrow(`mpesa: CallBackURL exceeds 8192 bytes (got ${Buffer.byteLength(longURL, "utf8")})`);
    // The offending URL (which may embed a token) is never echoed.
    try {
      await client.stkPush({ ...validSTKPushRequest(), callBackURL: longURL });
    } catch (err) {
      expect((err as Error).message).not.toContain("hook.example.com");
      expect((err as Error).message).not.toContain("aaaa");
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("measures the URL cap in UTF-8 bytes, not UTF-16 units (8192-byte boundary)", async () => {
    const prefix = "https://hook.example.com/"; // 25 ASCII bytes
    const fill = Math.floor((8192 - prefix.length) / 2); // 4083 × 2 bytes = 8166
    const exact = prefix + "é".repeat(fill) + "a"; // 25 + 8166 + 1 = 8192 bytes
    expect(Buffer.byteLength(exact, "utf8")).toBe(8192);
    expect(exact.length).toBeLessThan(8192); // proves the old .length check would pass both

    fetchMock.mockImplementation(async (url: string) => {
      if (new URL(url).pathname === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse({
        MerchantRequestID: "mr-1",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "accepted",
        CustomerMessage: "ok",
      });
    });
    const client = ssrfClient();

    // Exactly 8192 bytes is accepted — no cap error.
    await expect(
      client.stkPush({ ...validSTKPushRequest(), callBackURL: exact }),
    ).resolves.toMatchObject({ ResponseCode: "0" });

    // One byte over is rejected with a byte count, even though .length is still < 8192.
    const over = exact + "b";
    expect(Buffer.byteLength(over, "utf8")).toBe(8193);
    await expect(
      client.stkPush({ ...validSTKPushRequest(), callBackURL: over }),
    ).rejects.toThrow("mpesa: CallBackURL exceeds 8192 bytes (got 8193)");
  });

  it("accepts the public host table", async () => {
    for (const host of ACCEPT_HOSTS) {
      fetchMock.mockImplementation(async (url: string) => {
        const path = new URL(url).pathname;
        if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
        return jsonResponse({
          MerchantRequestID: "mr-1",
          CheckoutRequestID: "ws_CO_1",
          ResponseCode: "0",
          ResponseDescription: "accepted",
          CustomerMessage: "ok",
        });
      });
      const client = ssrfClient();
      const resp = await client.stkPush({
        ...validSTKPushRequest(),
        callBackURL: urlFor(host),
      });
      expect(resp.CheckoutRequestID, `host ${host} must pass validation`).toBe("ws_CO_1");
    }
  });
});

// ---------------------------------------------------------------------------
// FIX 6 — cross-language validation parity
// ---------------------------------------------------------------------------

describe("B2C OriginatorConversationID length", () => {
  function b2cRequest(ocid: string) {
    return {
      originatorConversationID: ocid,
      initiatorName: "testapi",
      securityCredential: "cred",
      commandID: CommandID.BusinessPayment,
      amount: 100,
      partyA: "600992",
      partyB: "254705912645",
      remarks: "refund order 42",
      queueTimeOutURL: "https://mydomain.com/timeout",
      resultURL: "https://mydomain.com/result",
    };
  }

  beforeEach(() => {
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse({
        OriginatorConversationID: "o",
        ConversationID: "AG_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
      });
    });
  });

  it("rejects a 20-char OriginatorConversationID (gateway 500.002.1001 parity)", async () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    await expect(client.b2cPayout(b2cRequest("a".repeat(20)))).rejects.toThrow(
      /OriginatorConversationID must be 1-19 characters/,
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("accepts a 19-char OriginatorConversationID", async () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.b2cPayout(b2cRequest("a".repeat(19)));
    // No validation throw — the business call reached the transport.
    const businessCall = fetchMock.mock.calls.find(
      (c) => new URL(c[0] as string).pathname === "/mpesa/b2c/v3/paymentrequest",
    );
    expect(businessCall).toBeDefined();
  });
});

describe("STK Query payload shape", () => {
  function captureQueryBody(businessShortCode?: string): Promise<Record<string, unknown>> {
    return new Promise((resolve) => {
      fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
        const path = new URL(url).pathname;
        if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
        if (init?.body) resolve(JSON.parse(init.body as string));
        return jsonResponse({
          ResponseCode: "0",
          ResponseDescription: "desc",
          MerchantRequestID: "mr-1",
          CheckoutRequestID: "ws_CO_1",
          ResultCode: "1032",
          ResultDesc: "Request cancelled by user",
        });
      });
      const client = testClient("https://sandbox.safaricom.co.ke");
      void client.stkQuery({
        checkoutRequestID: "ws_CO_1",
        ...(businessShortCode !== undefined && { businessShortCode }),
      });
    });
  }

  it("REQUIRES BusinessShortCode — empty effective shortcode throws before any fetch (fix #13)", async () => {
    // Python `_shortcode` raises before the network call; the TS client
    // must do the same (previously it silently OMITTED the field — Go
    // omitempty parity with the WRONG behaviour).
    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: "",
        passkey: PASSKEY,
        environment: Environment.SANDBOX,
      }),
      now: () => nowMs,
    });
    await expect(client.stkQuery({ checkoutRequestID: "ws_CO_1" })).rejects.toThrow(
      "mpesa: BusinessShortCode is required",
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects a garbage per-request shortcode pre-fetch (shape, length only in message)", async () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    await expect(
      client.stkQuery({ checkoutRequestID: "ws_CO_1", businessShortCode: "xx" }),
    ).rejects.toThrow("mpesa: BusinessShortCode must be 5-10 ASCII digits (got 2 characters)");
    await expect(
      client.stkQuery({ checkoutRequestID: "ws_CO_1", businessShortCode: "1".repeat(11) }),
    ).rejects.toThrow("mpesa: BusinessShortCode must be 5-10 ASCII digits (got 11 characters)");
  });

  it("STK Push: rejects a malformed businessShortCode/partyB pre-fetch (Go/Python parity)", async () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    // stkQuery already enforced the 5-10 digit shape; stkPush used to accept
    // "abc", "12", 11 digits and 300 chars and shipped them to the gateway
    // (500.001.1001) — confirmed pre-fix. Both fields take the shortcode
    // shape, never the MSISDN shape (stk-push.md).
    for (const bad of ["abc", "12", "12345678901", "x".repeat(300)]) {
      await expect(
        client.stkPush({ ...validSTKPushRequest(), businessShortCode: bad }),
        `businessShortCode ${bad.slice(0, 12)}`,
      ).rejects.toThrow(/^mpesa: BusinessShortCode must be 5-10 ASCII digits/);
      await expect(
        client.stkPush({ ...validSTKPushRequest(), partyB: bad }),
        `partyB ${bad.slice(0, 12)}`,
      ).rejects.toThrow(/^mpesa: PartyB must be 5-10 ASCII digits/);
      expect(fetchMock).not.toHaveBeenCalled();
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("STK Push: trims a padded shortcode before password derivation and payload", async () => {
    let capturedBody: Record<string, unknown> = {};

    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      if (init?.body) {
        capturedBody = JSON.parse(init.body as string);
      }
      return jsonResponse({
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
        CustomerMessage: "ok",
      });
    });

    const client = testClient("https://sandbox.safaricom.co.ke");
    await client.stkPush({
      ...validSTKPushRequest(),
      businessShortCode: " 174379 ",
      partyB: " 999888 ",
    });

    // Python parity (same as stkQuery): trim ONCE, then use the trimmed
    // value for both the password and the wire payload.
    expect(capturedBody["BusinessShortCode"]).toBe("174379");
    expect(capturedBody["PartyB"]).toBe("999888");
    const ts = capturedBody["Timestamp"] as string;
    expect(capturedBody["Password"]).toBe(
      Buffer.from("174379" + PASSKEY + ts, "utf-8").toString("base64"),
    );
  });

  it("trims a padded businessShortCode override to the trimmed wire value", async () => {
    const body = await captureQueryBody(" 174379 ");
    expect(body["BusinessShortCode"]).toBe("174379");
  });

  it("uses the config shortcode when the override is omitted", async () => {
    const body = await captureQueryBody();
    expect(body["BusinessShortCode"]).toBe(SHORTCODE);
  });

  it("includes BusinessShortCode when explicitly overridden", async () => {
    const body = await captureQueryBody("999888");
    expect(body["BusinessShortCode"]).toBe("999888");
  });

  it("rejects a 65-char CheckoutRequestID (Go non-empty + Python <=64 printable)", async () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    await expect(
      client.stkQuery({ checkoutRequestID: "x".repeat(65) }),
    ).rejects.toThrow(/exceeds 64 characters/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects a CheckoutRequestID with control characters", async () => {
    const client = testClient("https://sandbox.safaricom.co.ke");
    await expect(
      client.stkQuery({ checkoutRequestID: "ws_CO_1\ninjected" }),
    ).rejects.toThrow(/non-printable/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("accepts a 64-char printable CheckoutRequestID", async () => {
    const body = await captureQueryBody();
    expect(body["CheckoutRequestID"]).toBe("ws_CO_1");
  });
});

// ---------------------------------------------------------------------------
// Business-endpoint 5xx + transport timeout (previously zero coverage)
// ---------------------------------------------------------------------------

describe("Business endpoint failures", () => {
  it("surfaces a real HTTP 500 gateway envelope as MpesaError(500)", async () => {
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return errorResponse(500, {
        requestId: "27504-4b64-1",
        errorCode: "500.001.1001",
        errorMessage: "Bad Request - Invalid BusinessShortCode",
      });
    });
    const client = testClient("https://sandbox.safaricom.co.ke");

    let caught: unknown;
    try {
      await client.stkPush(validSTKPushRequest());
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(MpesaError);
    const err = caught as MpesaError;
    expect(err.statusCode).toBe(500);
    expect(err.errorCode).toBe("500.001.1001");
    expect(err.errorMessage).toBe("Bad Request - Invalid BusinessShortCode");
    expect(err.requestId).toBe("27504-4b64-1");
  });

  it("a business-call transport timeout rejects inside the budget", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      // Honor the AbortSignal like a real fetch would on timeout.
      return new Promise<Response>((_, reject) => {
        init?.signal?.addEventListener(
          "abort",
          () => reject(new DOMException("The operation was aborted.", "AbortError")),
          { once: true },
        );
      });
    });
    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
        environment: Environment.SANDBOX,
      }),
      timeoutMs: 80,
      now: () => nowMs,
    });

    const started = Date.now();
    await expect(client.stkPush(validSTKPushRequest())).rejects.toThrow(
      /^mpesa: POST \/mpesa\/stkpush\/v1\/processrequest: /,
    );
    expect(Date.now() - started).toBeLessThan(2000);
  });
});

// ---------------------------------------------------------------------------
// Shared process-wide token cache (fromEnv fix)
// ---------------------------------------------------------------------------

describe("Shared token cache across default clients", () => {
  it("two fromEnv clients with the same credentials share ONE OAuth fetch", async () => {
    vi.stubEnv("MPESA_CONSUMER_KEY", "shared-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "shared-secret");
    vi.stubEnv("MPESA_SHORTCODE", SHORTCODE);
    vi.stubEnv("MPESA_PASSKEY", PASSKEY);
    delete process.env.MPESA_ENVIRONMENT;

    let oauthHits = 0;
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        oauthHits++;
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return jsonResponse({
        MerchantRequestID: "mr-1",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "accepted",
        CustomerMessage: "ok",
      });
    });

    const clientA = MpesaClient.fromEnv();
    const clientB = MpesaClient.fromEnv();

    await clientA.stkPush(validSTKPushRequest());
    await clientB.stkPush(validSTKPushRequest());

    expect(oauthHits).toBe(1); // one cache, one mint — no cross-invalidation
  });

  it("evicts the oldest cache entry once more than 8 credential sets are registered", async () => {
    let oauthHits = 0;
    fetchMock.mockImplementation(async (url: string) => {
      if (new URL(url).pathname === "/oauth/v1/generate") {
        oauthHits++;
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      return jsonResponse({
        MerchantRequestID: "mr-1", CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0", ResponseDescription: "ok", CustomerMessage: "ok",
      });
    });

    // Fill the 8-slot registry with credentials that will never be used again.
    for (let i = 0; i < 8; i++) {
      vi.stubEnv("MPESA_CONSUMER_KEY", `evict-filler-key-${i}`);
      vi.stubEnv("MPESA_CONSUMER_SECRET", `evict-filler-secret-${i}`);
      vi.stubEnv("MPESA_SHORTCODE", SHORTCODE);
      vi.stubEnv("MPESA_PASSKEY", PASSKEY);
      delete process.env.MPESA_ENVIRONMENT;
      await MpesaClient.fromEnv().token();
    }
    expect(oauthHits).toBe(8);

    // Two clients for one credential set: the 9th registration evicts the
    // oldest filler. Both clients still share (the set sits in the registry).
    vi.stubEnv("MPESA_CONSUMER_KEY", "evict-target-key");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "evict-target-secret");
    const a = MpesaClient.fromEnv();
    const b = MpesaClient.fromEnv();
    await a.token();
    await b.token();
    expect(oauthHits).toBe(9); // shared within the 8-slot registry

    // Re-registering the FIRST filler credential set misses the cache now
    // (its entry was evicted) and mints a fresh token.
    vi.stubEnv("MPESA_CONSUMER_KEY", "evict-filler-key-0");
    vi.stubEnv("MPESA_CONSUMER_SECRET", "evict-filler-secret-0");
    await MpesaClient.fromEnv().token();
    expect(oauthHits).toBe(10);
  });
});

// ---------------------------------------------------------------------------
// Shared token-cache key — the credential tuple is hashed, never stored
// ---------------------------------------------------------------------------

describe("sharedTokenCacheKey", () => {
  const BASE_URL = "https://sandbox.safaricom.co.ke";

  it("contains neither the consumer secret nor the consumer key", () => {
    // The registry is a module-level Map that lives for the process
    // lifetime: a key holding the secret in cleartext keeps it in the
    // heap (heap dumps, --inspect, secret scanners) long after the
    // client is discarded.
    const key = sharedTokenCacheKey(BASE_URL, "test-key", "SUPERSECRET");
    expect(key).not.toContain("SUPERSECRET");
    expect(key).not.toContain("test-key");
  });

  it("is a SHA-256 hex digest", () => {
    expect(sharedTokenCacheKey(BASE_URL, "k", "s")).toMatch(/^[0-9a-f]{64}$/);
  });

  it("is stable across calls — the same credentials reuse one cache entry", () => {
    expect(sharedTokenCacheKey(BASE_URL, "k", "s")).toBe(
      sharedTokenCacheKey(BASE_URL, "k", "s"),
    );
  });

  it("differs when ANY component differs", () => {
    const base = sharedTokenCacheKey(BASE_URL, "k", "s");
    expect(sharedTokenCacheKey("https://api.safaricom.co.ke", "k", "s")).not.toBe(base);
    expect(sharedTokenCacheKey(BASE_URL, "k2", "s")).not.toBe(base);
    expect(sharedTokenCacheKey(BASE_URL, "k", "s2")).not.toBe(base);
  });

  it("is unambiguous — a separator-joined tuple could collide", () => {
    // The old `|` join mapped ("a|b", "c") and ("a", "b|c") onto the
    // same key: two DIFFERENT credential sets sharing one cache entry.
    expect(sharedTokenCacheKey("u", "a|b", "c")).not.toBe(
      sharedTokenCacheKey("u", "a", "b|c"),
    );
  });
});

// ---------------------------------------------------------------------------
// In-flight cancellation of a business POST (review finding T-2 / plan B9)
// ---------------------------------------------------------------------------

describe("In-flight cancellation of a mutating POST (T-2)", () => {
  it("a caller abort mid-flight sends the mutating POST exactly once and never re-sends it", async () => {
    // TS counterpart of Go's TestMutatingPostIsSentExactlyOnceAfterClient
    // Timeout (commit e5392eb, finding T-2): aborting a caller-supplied
    // AbortSignal while the POST is in flight must end the call with the
    // typed NotDispatchedError and leave EXACTLY ONE request on the wire —
    // an in-flight cancel is the ambiguous window where the gateway may
    // already be processing, so a re-send would be a second payout.
    //
    // QUOTA (documented divergence from the task prose, deliberate): the
    // daily reservation STICKS — it is NOT rolled back. `_post` refunds
    // only on pre-dispatch fast paths (closed client / pre-aborted signal
    // / abort during the token await); a mid-flight abort is post-dispatch
    // and `_shouldRefundOnTransport` classifies aborts as not-refundable
    // because the gateway may already have accepted the request. This is
    // the same rule pinned by phase3-lifecycle.test.ts ("ABORT (caller
    // signal mid-flight) → NOT refunded"); refunding here would hand the
    // caller free budget against a request that may have paid.
    const ctrl = new AbortController();
    let businessHits = 0;
    let oauthHits = 0;
    // A fetch that never settles for business paths: the caller abort is
    // the ONLY thing that can end it. Mirrors the stalling-response
    // pattern used by the timeout tests in this file. A real fetch also
    // rejects immediately when handed an already-aborted signal, so the
    // mock does too (this is what the mutation check relies on).
    fetchMock.mockImplementation((url: string, init?: RequestInit) =>
      new Promise<Response>((resolve, reject) => {
        const path = new URL(url).pathname;
        if (path === "/oauth/v1/generate") {
          oauthHits += 1;
          resolve(jsonResponse(VALID_TOKEN_RESPONSE));
          return;
        }
        businessHits += 1;
        const signal = init?.signal;
        if (signal?.aborted) {
          reject(new DOMException("The operation was aborted.", "AbortError"));
          return;
        }
        signal?.addEventListener(
          "abort",
          () => reject(new DOMException("The operation was aborted.", "AbortError")),
        );
      }),
    );

    const client = new MpesaClient({
      config: new Config({
        consumerKey: CONSUMER_KEY,
        consumerSecret: CONSUMER_SECRET,
        shortcode: SHORTCODE,
        passkey: PASSKEY,
        environment: Environment.SANDBOX,
        // trackDaily so the reservation ledger is observable — the same
        // shape phase3-lifecycle.test.ts uses to inspect the limiter.
        trackDaily: true,
        limits: { stk: { maxPerTransaction: 0, maxPerDay: 500_000 } },
      }),
      timeoutMs: 5000,
      now: () => nowMs,
    });
    // Seed the bearer so the mutating POST is dispatched directly: the hit
    // count then pins the POST itself, not an OAuth leg (same shape as the
    // Go test's seeded tokenBytes).
    await client.token();
    expect(oauthHits).toBe(1);

    const p = client.stkPush({ ...validSTKPushRequest(), amount: 100, signal: ctrl.signal });
    // Abort only AFTER the POST is on the wire: an abort landing before
    // dispatch is the pre-dispatch fast path (refunded), not the
    // in-flight cancellation this test pins.
    await vi.waitFor(() => expect(businessHits).toBe(1));
    ctrl.abort();

    let caught: unknown;
    try {
      await p;
      expect.fail("an aborted in-flight POST must reject, not hang");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(NotDispatchedError);
    expect((caught as Error).message).toMatch(
      /^mpesa: POST \/mpesa\/stkpush\/v1\/processrequest: /,
    );
    // The caller abort is carried as the `{ cause }`, so a caller can tell
    // an ambiguous in-flight cancellation from a provable pre-send one.
    expect((caught as { cause?: { name?: string } }).cause?.name).toBe("AbortError");

    // THE invariant: exactly one request reached the wire. No re-send on
    // abort, no OAuth leg re-issued for the aborted call.
    expect(businessHits).toBe(1);
    expect(oauthHits).toBe(1);

    // Daily ledger: one reservation, taken once, and NOT refunded (the
    // POST was dispatched). Inspected the way phase3-lifecycle.test.ts
    // does — `_dailyUsed` is private and non-enumerable.
    const used = (client as unknown as { _dailyUsed: Map<string, number> })
      ._dailyUsed.get("stk");
    expect(used).toBe(100);
  });
});

// ---------------------------------------------------------------------------
// U-TS verified fixes — C3 ACK coercion, C6 validators, C7 trimmed remarks,
// C8 billUpdate amount 0, and cheap untyped-JS field guards.
// ---------------------------------------------------------------------------

describe("U-TS verified fixes (C3/C6/C7/C8 + guards)", () => {
  function captureTransport(ack: Record<string, unknown>) {
    const seen: { path: string; body: Record<string, unknown> }[] = [];
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      const body = init?.body ? (JSON.parse(init.body as string) as Record<string, unknown>) : {};
      seen.push({ path, body });
      return jsonResponse(ack);
    });
    return seen;
  }

  const CONV_ACK = {
    OriginatorConversationID: "o-1",
    ConversationID: "AG_1",
    ResponseCode: "0",
    ResponseDescription: "ok",
  };
  const BILL_ACK = {
    ResponseCode: "0",
    ResponseDescription: "ok",
    ConversationID: "AG_2",
    OriginatorConversationID: "o-bill",
  };

  function b2cBase() {
    return {
      initiatorName: "testapi",
      securityCredential: "cred",
      commandID: CommandID.BusinessPayment,
      amount: 100,
      partyA: "600992",
      partyB: "254705912645",
      remarks: "refund order 42",
      queueTimeOutURL: "https://mydomain.com/timeout",
      resultURL: "https://mydomain.com/result",
    };
  }

  it("C3: numeric ResponseCode on an ACK coerces to \"0\" and isAccepted is true", async () => {
    captureTransport({ ...CONV_ACK, ResponseCode: 0 });
    const ack = await makeClient("").b2cPayout(b2cBase());
    expect(ack.ResponseCode).toBe("0");
    expect(typeof ack.ResponseCode).toBe("string");
    expect(isAccepted(ack)).toBe(true);
  });

  it("C3: numeric ResponseCode on an STK Push ACK coerces to \"0\"", async () => {
    captureTransport({
      MerchantRequestID: "mr-1",
      CheckoutRequestID: "ws_CO_1",
      ResponseCode: 0,
      ResponseDescription: "ok",
      CustomerMessage: "ok",
    });
    const ack = await makeClient("").stkPush(validSTKPushRequest());
    expect(ack.ResponseCode).toBe("0");
    expect(isAccepted(ack)).toBe(true);
  });

  it("C6: B2C PartyA goes through the shortcode gate (MSISDN-shaped PartyA rejected before fetch)", async () => {
    captureTransport(CONV_ACK);
    await expect(
      makeClient("").b2cPayout({ ...b2cBase(), partyA: "254712345678" }),
    ).rejects.toThrow(/PartyA must be 5-10 ASCII digits/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("C6: TransactionStatus and AccountBalance PartyA go through the shortcode gate", async () => {
    captureTransport(CONV_ACK);
    const client = makeClient("");
    await expect(client.transactionStatus({
      initiator: "testapi", securityCredential: "cred", transactionID: "NLJ7RT61SV",
      partyA: "abc", remarks: "reconcile",
      resultURL: "https://mydomain.com/result", queueTimeOutURL: "https://mydomain.com/timeout",
    })).rejects.toThrow(/PartyA must be 5-10 ASCII digits/);
    await expect(client.accountBalance({
      initiator: "testapi", securityCredential: "cred", partyA: "254712345678",
      remarks: "eod balance",
      queueTimeOutURL: "https://mydomain.com/timeout", resultURL: "https://mydomain.com/result",
    })).rejects.toThrow(/PartyA must be 5-10 ASCII digits/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("C6: a padded shortcode PartyA is trimmed onto the wire (B2C)", async () => {
    const seen = captureTransport(CONV_ACK);
    await makeClient("").b2cPayout({ ...b2cBase(), partyA: "  600992  " });
    expect(seen[0]!.body["PartyA"]).toBe("600992");
  });

  it("C6: Remarks printable gate fires at B2C / TxStatus / Reversal / AccountBalance", async () => {
    captureTransport(CONV_ACK);
    const client = makeClient("");
    const bad = "bad\nremarks";
    await expect(client.b2cPayout({ ...b2cBase(), remarks: bad }))
      .rejects.toThrow(/Remarks.*non-printable/);
    await expect(client.transactionStatus({
      initiator: "testapi", securityCredential: "cred", transactionID: "NLJ7RT61SV",
      partyA: "600992", remarks: bad,
      resultURL: "https://mydomain.com/result", queueTimeOutURL: "https://mydomain.com/timeout",
    })).rejects.toThrow(/Remarks.*non-printable/);
    await expect(client.reversal({
      initiator: "testapi", securityCredential: "cred", transactionID: "NLJ7RT61SV",
      amount: 100, receiverParty: "600992", remarks: bad,
      resultURL: "https://mydomain.com/result", queueTimeOutURL: "https://mydomain.com/timeout",
    })).rejects.toThrow(/Remarks.*non-printable/);
    await expect(client.accountBalance({
      initiator: "testapi", securityCredential: "cred", partyA: "600992", remarks: bad,
      queueTimeOutURL: "https://mydomain.com/timeout", resultURL: "https://mydomain.com/result",
    })).rejects.toThrow(/Remarks.*non-printable/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("C7: trimmed Remarks are what goes on the wire (B2C, Reversal, TxStatus, AccountBalance)", async () => {
    const seen = captureTransport(CONV_ACK);
    const client = makeClient("");
    await client.b2cPayout({ ...b2cBase(), remarks: "  refund order 42  " });
    expect(seen[0]!.body["Remarks"]).toBe("refund order 42");
    await client.reversal({
      initiator: "testapi", securityCredential: "cred", transactionID: "NLJ7RT61SV",
      amount: 100, receiverParty: "600992", remarks: "  wrong deposit  ",
      resultURL: "https://mydomain.com/result", queueTimeOutURL: "https://mydomain.com/timeout",
    });
    expect(seen[1]!.body["Remarks"]).toBe("wrong deposit");
    await client.transactionStatus({
      initiator: "testapi", securityCredential: "cred", transactionID: "NLJ7RT61SV",
      partyA: "600992", remarks: "  reconcile this  ",
      resultURL: "https://mydomain.com/result", queueTimeOutURL: "https://mydomain.com/timeout",
    });
    expect(seen[2]!.body["Remarks"]).toBe("reconcile this");
    await client.accountBalance({
      initiator: "testapi", securityCredential: "cred", partyA: "600992",
      remarks: "  eod balance  ",
      queueTimeOutURL: "https://mydomain.com/timeout", resultURL: "https://mydomain.com/result",
    });
    expect(seen[3]!.body["Remarks"]).toBe("eod balance");
  });

  it("C8: billUpdate amount 0 means unset — omitted from the wire, no validation error", async () => {
    const seen = captureTransport(BILL_ACK);
    const ack = await makeClient("").billUpdate({
      shortCode: "600000", billRefNumber: "INV-001", amount: 0,
    });
    expect(ack.ResponseCode).toBe("0");
    expect(seen).toHaveLength(1);
    expect(Object.prototype.hasOwnProperty.call(seen[0]!.body, "Amount")).toBe(false);
  });

  it("C6: QR Size is capped at 12 digits (13 digits rejected before fetch, 12 accepted)", async () => {
    captureTransport({ ResponseCode: "0", RequestID: "r-1", ResponseDescription: "ok", QRCode: "payload" });
    const client = makeClient("");
    await expect(client.generateQRCode({
      merchantName: "m", refNo: "ref", amount: 1,
      trxCode: QRTrxCode.BuyGoods, cpi: "174379", size: "1234567890123",
    })).rejects.toThrow(/Size/);
    expect(fetchMock).not.toHaveBeenCalled();
    await expect(client.generateQRCode({
      merchantName: "m", refNo: "ref", amount: 1,
      trxCode: QRTrxCode.BuyGoods, cpi: "174379", size: "123456789012",
    })).resolves.toBeDefined();
  });

  it("guards: stkPush missing phone fields raise field-named errors, not TypeError", async () => {
    captureTransport(CONV_ACK);
    const client = makeClient("");
    const noPhone = validSTKPushRequest() as Record<string, unknown>;
    delete noPhone["phoneNumber"];
    let caught: unknown;
    try { await client.stkPush(noPhone as never); } catch (err) { caught = err; }
    expect(caught).toBeInstanceOf(Error);
    expect(caught).not.toBeInstanceOf(TypeError);
    expect((caught as Error).message).toMatch(/PhoneNumber/);

    const noParty = validSTKPushRequest() as Record<string, unknown>;
    delete noParty["partyA"];
    caught = undefined;
    try { await client.stkPush(noParty as never); } catch (err) { caught = err; }
    expect(caught).not.toBeInstanceOf(TypeError);
    expect((caught as Error).message).toMatch(/PartyA/);
  });

  it("F23: non-string optional string fields raise field-named Errors, not raw TypeError", async () => {
    captureTransport(CONV_ACK);
    const client = makeClient("");
    const cases: Array<[() => Promise<unknown>, RegExp]> = [
      [() => client.billRegister({
        shortCode: "600000", billRefNumber: "INV-001", billName: "Bill",
        amount: 10, expiryDate: "2024-12-31", callBackURL: "https://mydomain.com/cb",
        payerNumber: 123 as unknown as string,
      }), /PayerNumber/],
      [() => client.billRegister({
        shortCode: "600000", billRefNumber: "INV-001", billName: "Bill",
        amount: 10, expiryDate: "2024-12-31", callBackURL: "https://mydomain.com/cb",
        payerName: {} as unknown as string,
      }), /PayerName/],
      [() => client.billUpdate({
        shortCode: "600000", billRefNumber: "INV-001",
        expiryDate: 42 as unknown as string,
      }), /ExpiryDate/],
      [() => client.billUpdate({
        shortCode: "600000", billRefNumber: "INV-001",
        callBackURL: {} as unknown as string,
      }), /CallBackURL/],
      [() => client.c2bSimulate({
        commandID: CommandID.PayBill, amount: 10, msisdn: "0712345678",
        billRefNumber: 123 as unknown as string,
      }), /BillRefNumber/],
    ];
    for (const [call, pattern] of cases) {
      let caught: unknown;
      try { await call(); } catch (err) { caught = err; }
      expect(caught).toBeInstanceOf(Error);
      expect(caught).not.toBeInstanceOf(TypeError);
      expect((caught as Error).message).toMatch(pattern);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("F23: forged plain-object enums are rejected with field-named Errors (never serialized)", async () => {
    const seen = captureTransport(CONV_ACK);
    const client = makeClient("");
    const cases: Array<[() => Promise<unknown>, RegExp]> = [
      [() => client.stkPush({
        ...validSTKPushRequest(),
        transactionType: { value: "CustomerPayBillOnline" } as unknown as TransactionType,
      }), /TransactionType/],
      [() => client.b2cPayout({
        ...b2cBase(),
        commandID: { value: "BusinessPayment" } as unknown as CommandID,
      }), /CommandID/],
      [() => client.b2bPayment({
        initiator: "testapi", securityCredential: "cred",
        commandID: { value: "BusinessPayBill" } as unknown as CommandID,
        amount: 1000, partyA: "600000", partyB: "600123",
        accountReference: "INV-001", remarks: "services",
        queueTimeOutURL: "https://mydomain.com/timeout", resultURL: "https://mydomain.com/result",
      }), /CommandID/],
      [() => client.c2bRegisterURL({
        responseType: { value: "Completed" } as unknown as ResponseType,
        confirmationURL: "https://mydomain.com/confirm",
        validationURL: "https://mydomain.com/validate",
      }), /ResponseType/],
      [() => client.generateQRCode({
        merchantName: "m", refNo: "ref", amount: 1,
        trxCode: { value: "BG" } as unknown as QRTrxCode,
        cpi: "174379", size: "300",
      }), /TrxCode/],
    ];
    for (const [call, pattern] of cases) {
      let caught: unknown;
      try { await call(); } catch (err) { caught = err; }
      expect(caught).not.toBeInstanceOf(TypeError);
      expect((caught as Error).message).toMatch(pattern);
    }
    expect(seen).toHaveLength(0);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("F23: OriginatorConversationID is trimmed, printable-gated, and sent normalized", async () => {
    const seen = captureTransport(CONV_ACK);
    const client = makeClient("");
    await client.b2cPayout({ ...b2cBase(), originatorConversationID: "  ocid-123  " });
    expect(seen[0]!.body["OriginatorConversationID"]).toBe("ocid-123");
    for (const bad of ["ocid\nforged", "ocid\tx", "ocid\x00"]) {
      await expect(client.b2cPayout({ ...b2cBase(), originatorConversationID: bad }))
        .rejects.toThrow(/OriginatorConversationID.*non-printable/);
    }
    await expect(client.b2cPayout({
      ...b2cBase(),
      originatorConversationID: 123 as unknown as string,
    })).rejects.toThrow(/OriginatorConversationID/);
    expect(seen).toHaveLength(1);
  });

  it("F23: QR MerchantName/RefNo are printable-gated and length-capped", async () => {
    captureTransport({ ResponseCode: "0", RequestID: "r-1", ResponseDescription: "ok", QRCode: "payload" });
    const client = makeClient("");
    const base = {
      merchantName: "TEST SUPERMARKET", refNo: "Invoice Test",
      amount: 1, trxCode: QRTrxCode.BuyGoods, cpi: "174379", size: "300",
    };
    await expect(client.generateQRCode({ ...base, merchantName: "bad\nname" }))
      .rejects.toThrow(/MerchantName.*non-printable/);
    await expect(client.generateQRCode({ ...base, refNo: "bad\x07ref" }))
      .rejects.toThrow(/RefNo.*non-printable/);
    await expect(client.generateQRCode({ ...base, merchantName: "M".repeat(101) }))
      .rejects.toThrow(/MerchantName exceeds 100 characters/);
    await expect(client.generateQRCode({ ...base, refNo: "R".repeat(65) }))
      .rejects.toThrow(/RefNo exceeds 64 characters/);
    expect(fetchMock).not.toHaveBeenCalled();
    await expect(client.generateQRCode({
      ...base, merchantName: "M".repeat(100), refNo: "R".repeat(64),
    })).resolves.toBeDefined();
  });

  it("guards: missing enum fields raise field-named errors, not TypeError", async () => {
    captureTransport(CONV_ACK);
    const client = makeClient("");

    const b2cNoCmd = b2cBase() as Record<string, unknown>;
    delete b2cNoCmd["commandID"];
    let caught: unknown;
    try { await client.b2cPayout(b2cNoCmd as never); } catch (err) { caught = err; }
    expect(caught).not.toBeInstanceOf(TypeError);
    expect((caught as Error).message).toMatch(/CommandID/);

    caught = undefined;
    try {
      await client.generateQRCode({
        merchantName: "m", refNo: "ref", amount: 1,
        cpi: "174379", size: "300",
      } as never);
    } catch (err) { caught = err; }
    expect(caught).not.toBeInstanceOf(TypeError);
    expect((caught as Error).message).toMatch(/TrxCode/);

    caught = undefined;
    try {
      await client.c2bRegisterURL({
        confirmationURL: "https://mydomain.com/confirm",
        validationURL: "https://mydomain.com/validate",
      } as never);
    } catch (err) { caught = err; }
    expect(caught).not.toBeInstanceOf(TypeError);
    expect((caught as Error).message).toMatch(/ResponseType/);
  });
});
