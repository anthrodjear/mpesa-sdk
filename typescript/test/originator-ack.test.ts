/**
 * Idempotency-key regression tests for the async ACK.
 *
 * A gateway that accepts a request but omits OriginatorConversationID from
 * its instant ACK used to leave the caller with no key to persist: the key
 * was generated on an internal value copy. These tests pin that the EFFECTIVE
 * key (SDK-minted or caller-supplied) now comes back on the ACK for every
 * endpoint that carries one, and that C2B (which carries none) invents none.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MpesaClient } from "../src/client.js";
import { Config, Environment } from "../src/config.js";
import { CommandID, ResponseType, TransactionType } from "../src/enums.js";

const CONSUMER_KEY = "test-key";
const CONSUMER_SECRET = "test-secret";
const SHORTCODE = "174379";
const PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919";

const VALID_TOKEN_RESPONSE = {
  access_token: "tok-abc123",
  expires_in: "3599",
  token_type: "Bearer",
};

/** The ACK shape when Daraja accepts a request but omits the key entirely. */
const CONV_ACK_NO_OCID = {
  ConversationID: "AG_1",
  ResponseCode: "0",
  ResponseDescription: "Accept",
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.restoreAllMocks();
});

function makeClient(): MpesaClient {
  return new MpesaClient({
    config: new Config({
      consumerKey: CONSUMER_KEY,
      consumerSecret: CONSUMER_SECRET,
      shortcode: SHORTCODE,
      passkey: PASSKEY,
      environment: Environment.SANDBOX,
    }),
    timeoutMs: 5000,
    now: () => new Date("2021-06-28T09:24:08Z").getTime(),
  });
}

/** Route all business calls to one ACK, recording each wire body by path. */
function mockTransport(ack: Record<string, unknown>) {
  const seen: { path: string; body: Record<string, unknown> }[] = [];
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    const path = new URL(url).pathname;
    if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
    const body = init?.body
      ? (JSON.parse(init.body as string) as Record<string, unknown>)
      : {};
    seen.push({ path, body });
    return jsonResponse(ack);
  });
  return seen;
}

function b2cReq(ocid = "") {
  return {
    ...(ocid ? { originatorConversationID: ocid } : {}),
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

function b2bReq(ocid = "") {
  return {
    ...(ocid ? { originatorConversationID: ocid } : {}),
    initiator: "testapi",
    securityCredential: "cred",
    commandID: CommandID.BusinessPayBill,
    amount: 1000,
    partyA: "600000",
    partyB: "600123",
    accountReference: "INV-001",
    remarks: "services",
    queueTimeOutURL: "https://mydomain.com/timeout",
    resultURL: "https://mydomain.com/result",
  };
}

function taxReq(ocid = "") {
  return {
    ...b2bReq(ocid),
    commandID: CommandID.TaxRemittance,
    accountReference: "TAX-2024-Q3",
    remarks: "VAT Q3 2024",
    partyB: "572700",
    taxPeriod: "2024Q3",
    taxObligation: "VAT",
    taxPayerPIN: "A001234567X",
  };
}

describe("async ACK carries the effective OriginatorConversationID", () => {
  it("restores SDK-minted keys for B2C, B2B and Tax", async () => {
    const seen = mockTransport(CONV_ACK_NO_OCID);
    const client = makeClient();

    const b2c = await client.b2cPayout(b2cReq());
    const b2b = await client.b2bPayment(b2bReq());
    const tax = await client.taxRemittance(taxReq());

    for (const [path, ack] of [
      ["/mpesa/b2c/v3/paymentrequest", b2c],
      ["/mpesa/b2b/v3/paymentrequest", b2b],
      ["/mpesa/b2b/v1/remittax", tax],
    ] as const) {
      expect(ack.OriginatorConversationID).not.toBe("");
      const wire = seen.find((call) => call.path === path)?.body[
        "OriginatorConversationID"
      ];
      expect(wire).toBe(ack.OriginatorConversationID);
      expect(String(wire)).toHaveLength(16); // SDK-minted lowercase hex
    }
  });

  it("echoes caller keys and reuses the same key on every retry", async () => {
    const key = "my-own-idempotency"; // 18 chars, within Daraja's <20
    const seen = mockTransport(CONV_ACK_NO_OCID);
    const client = makeClient();

    for (let i = 0; i < 2; i++) {
      expect((await client.b2cPayout(b2cReq(key))).OriginatorConversationID).toBe(key);
      expect((await client.b2bPayment(b2bReq(key))).OriginatorConversationID).toBe(key);
      expect((await client.taxRemittance(taxReq(key))).OriginatorConversationID).toBe(key);
    }

    for (const path of [
      "/mpesa/b2c/v3/paymentrequest",
      "/mpesa/b2b/v3/paymentrequest",
      "/mpesa/b2b/v1/remittax",
    ]) {
      const keys = seen
        .filter((call) => call.path === path)
        .map((call) => call.body["OriginatorConversationID"]);
      expect(keys).toEqual([key, key]); // no new mint on retry
    }
  });

  it("lets a generated key be persisted and reused explicitly", async () => {
    const seen = mockTransport(CONV_ACK_NO_OCID);
    const client = makeClient();
    const first = await client.b2cPayout(b2cReq());
    const persisted = first.OriginatorConversationID;
    expect(persisted).not.toBe("");

    await client.b2cPayout(b2cReq(persisted));
    const keys = seen.map((call) => call.body["OriginatorConversationID"]);
    expect(keys).toEqual([persisted, persisted]);
  });

  it("never overwrites a non-empty gateway echo", async () => {
    mockTransport({ ...CONV_ACK_NO_OCID, OriginatorConversationID: "gateway-echo" });
    const ack = await makeClient().b2cPayout(b2cReq());
    expect(ack.OriginatorConversationID).toBe("gateway-echo");
  });

  it("does not invent an ID for C2B", async () => {
    mockTransport({ ResponseCode: "0", ResponseDescription: "Accept" });
    const client = makeClient();
    const reg = await client.c2bRegisterURL({
      responseType: ResponseType.Completed,
      validationURL: "https://mydomain.com/validate",
      confirmationURL: "https://mydomain.com/confirm",
    });
    expect(reg.OriginatorCoversationID).toBeUndefined();
    const sim = await client.c2bSimulate({
      commandID: TransactionType.BillPayGoods,
      amount: 10,
      msisdn: "0712345678",
      billRefNumber: "acct-1",
    });
    expect(sim.OriginatorCoversationID).toBeUndefined();
    expect(fetchMock.mock.calls.every((call) => {
      const init = call[1] as RequestInit | undefined;
      return !init?.body || !JSON.parse(init.body as string).OriginatorConversationID;
    })).toBe(true);
  });
});
