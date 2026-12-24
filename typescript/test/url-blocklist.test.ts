/**
 * Phase 6.4 — URL / IP blocklist parity (TypeScript engine).
 *
 * Every new range is rejected by the callback URL gate BEFORE any fetch (and
 * before the daily reservation). Production callbacks require HTTPS; the
 * trusted BASE-URL allowlist is a separate, unchanged control. Wire shapes
 * are untouched — these are fail-fast gates only.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { MpesaClient } from "../src/client.js";
import { Config, Environment, TRUSTED_BASE_URLS } from "../src/config.js";
import { TransactionType } from "../src/enums.js";
import { parseAsyncResult } from "../src/types.js";

const PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919";
const TOKEN_RESPONSE = { access_token: "tok-abc123", expires_in: "3599", token_type: "Bearer" };
const STK_ACK = {
  MerchantRequestID: "mr-1", CheckoutRequestID: "ws_CO_1",
  ResponseCode: "0", ResponseDescription: "accepted", CustomerMessage: "ok",
};

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200, headers: { "Content-Type": "application/json" },
  });
}

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetchMock = vi.fn(async (url: string) =>
    new URL(url).pathname === "/oauth/v1/generate" ? json(TOKEN_RESPONSE) : json(STK_ACK));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

function config(environment: Environment = Environment.SANDBOX): Config {
  return new Config({
    consumerKey: "test-key",
    consumerSecret: "test-secret",
    shortcode: "174379",
    passkey: PASSKEY,
    environment,
  });
}

function stkReq(callBackURL: string) {
  return {
    transactionType: TransactionType.PayBillOnline,
    amount: 100,
    partyA: "254722000000",
    phoneNumber: "254722111111",
    callBackURL,
    accountReference: "Order123",
    transactionDesc: "Payment",
  };
}

/** Every rejected URL must fail before ANY fetch (no OAuth, no business). */
async function expectRejectedBeforeFetch(url: string): Promise<string> {
  const client = new MpesaClient({ config: config() });
  let message = "";
  try {
    await client.stkPush(stkReq(url));
  } catch (err) {
    message = err instanceof Error ? err.message : String(err);
  }
  expect(message).not.toBe("");
  expect(fetchMock).not.toHaveBeenCalled();
  return message;
}

describe("extended IP blocklists (reject before fetch)", () => {
  const BLOCKED = [
    "http://100.64.0.1/cb",          // CGNAT 100.64.0.0/10
    "http://100.127.255.254/cb",     // CGNAT upper edge
    "http://240.0.0.1/cb",           // 240.0.0.0/4
    "http://255.255.255.255/cb",     // broadcast (inside 240/4)
    "http://[64:ff9b::7f00:1]/cb",   // NAT64 well-known 64:ff9b::/96 → 127.0.0.1
    "http://[64:ff9b::c000:201]/cb", // NAT64 well-known → 192.0.2.1
    "http://[64:ff9b:1::1]/cb",      // NAT64 local-use 64:ff9b:1::/48
    "http://[64:ff9b:1:1::1]/cb",    // NAT64 local-use upper hextet, still /48
    "http://[fec0::1]/cb",           // legacy site-local fec0::/10
    "http://[feff::1]/cb",           // site-local upper edge
  ];
  it.each(BLOCKED)("rejects %s", async (url) => {
    expect(await expectRejectedBeforeFetch(url)).toMatch(/internal or private IP address/);
  });

  it("still allows a public IPv4 and a public IPv6 callback host", async () => {
    const client = new MpesaClient({ config: config() });
    await expect(client.stkPush(stkReq("http://8.8.8.8/cb"))).resolves.toBeDefined();
    await expect(client.stkPush(stkReq("http://[2606:4700:4700::1111]/cb"))).resolves.toBeDefined();
    expect(fetchMock).toHaveBeenCalled();
  });

  it("blocks only the two NAT64 CIDRs, not every 64:ff9b:* address", async () => {
    // A string-prefix check would overblock 64:ff9b:2::/32 (RFC 6052 is
    // only 64:ff9b::/96). Keep the CIDR match exact for cross-engine parity.
    const client = new MpesaClient({ config: config() });
    await expect(client.stkPush(stkReq("http://[64:ff9b:2::1]/cb"))).resolves.toBeDefined();
    expect(fetchMock).toHaveBeenCalled();
  });
});

describe("production HTTPS callbacks", () => {
  it("rejects plaintext http:// in PRODUCTION before fetch", async () => {
    const client = new MpesaClient({ config: config(Environment.PRODUCTION) });
    await expect(client.stkPush(stkReq("http://example.com/cb")))
      .rejects.toThrow(/must use https in production/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("still allows https:// in PRODUCTION and http:// in SANDBOX", async () => {
    const prod = new MpesaClient({ config: config(Environment.PRODUCTION) });
    await expect(prod.stkPush(stkReq("https://example.com/cb"))).resolves.toBeDefined();
    const sandbox = new MpesaClient({ config: config() });
    await expect(sandbox.stkPush(stkReq("http://localhost/cb"))).rejects.toThrow(/localhost/);
    await expect(sandbox.stkPush(stkReq("http://example.com/cb"))).resolves.toBeDefined();
  });

  it("rejects http:// when Environment is value-equal to PRODUCTION, not the singleton", async () => {
    // Identity comparison (`env === Environment.PRODUCTION`) would skip the
    // HTTPS gate for this structurally identical instance.
    const valueEqualProd = new Environment("production", "https://api.safaricom.co.ke");
    const client = new MpesaClient({ config: config(valueEqualProd) });
    await expect(client.stkPush(stkReq("http://example.com/cb")))
      .rejects.toThrow(/must use https in production/);
    expect(fetchMock).not.toHaveBeenCalled();
    await expect(client.stkPush(stkReq("https://example.com/cb"))).resolves.toBeDefined();
  });

  it("applies the HTTPS rule when the production base URL carries another name", async () => {
    const client = new MpesaClient({
      config: config(new Environment("live", "https://api.safaricom.co.ke")),
    });
    await expect(client.stkPush(stkReq("http://example.com/cb")))
      .rejects.toThrow(/must use https in production/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("base-URL allowlist is unchanged by the callback HTTPS rule", () => {
    expect([...TRUSTED_BASE_URLS].sort()).toEqual([
      "https://api.safaricom.co.ke",
      "https://sandbox.safaricom.co.ke",
    ]);
    // Credentials-only config still constructs (shortcode/passkey optional).
    expect(() => new Config({
      consumerKey: "k", consumerSecret: "s",
      environment: Environment.SANDBOX,
    })).not.toThrow();
    // An untrusted BASE URL is still refused by Config (defense in depth).
    expect(() => new Config({
      consumerKey: "k", consumerSecret: "s",
      environment: new Environment("rogue", "https://evil.example.com"),
    })).toThrow(/untrusted base_url/);
  });
});

describe("URL gates — whitespace, invalid IP, scalar caps", () => {
  it("rejects whitespace in a callback URL (gate retained)", async () => {
    expect(await expectRejectedBeforeFetch("https://example.com/a b"))
      .toMatch(/must not contain whitespace/);
  });

  it("invalid numeric-IP error reports host LENGTH only, in the URL cap's bytes unit", async () => {
    const hostileHost = "0xzz"; // numeric-shaped, unparseable → fail closed
    const message = await expectRejectedBeforeFetch(`http://${hostileHost}/cb`);
    expect(message).toMatch(/not a valid IPv4 literal \(got \d+ bytes\)/);
    expect(message).not.toContain(hostileHost);
  });

  it("caps simplified async-result callback scalars at 4096 chars", () => {
    const huge = "X".repeat(10_000);
    const parsed = parseAsyncResult({
      Result: {
        ResultType: 0,
        ResultCode: 0,
        ResultDesc: huge,
        OriginatorConversationID: "o-1",
        ConversationID: "c-1",
        TransactionID: "t-1",
        MerchantRequestID: huge,
        CheckoutRequestID: huge,
      },
    });
    expect(parsed.ResultDesc).toHaveLength(4096);
    expect(parsed.MerchantRequestID).toHaveLength(4096);
    expect(parsed.CheckoutRequestID).toHaveLength(4096);
    expect(parsed.ResultCode).toBe("0");
  });
});

describe("URL scheme and shape rejection (reject before fetch)", () => {
  it.each([
    ["ftp://example.com/cb", /must use http or https scheme/],
    ["javascript:alert(1)", /must use http or https scheme/],
    ["data:text/plain,x", /must use http or https scheme/],
    ["notaurl", /not a valid URL/],
    ["http://[::1", /not a valid URL/],
    ["http://[fe80::1%25eth0]/cb", /not a valid URL/],
  ])("rejects %s before any fetch", async (url, pattern) => {
    const message = await expectRejectedBeforeFetch(url);
    expect(message).toMatch(pattern);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("production HTTPS callbacks - normalized base URL", () => {
  it("rejects http:// when the production base URL has a trailing slash", async () => {
    const trailingSlashProd = new Environment("custom", "https://api.safaricom.co.ke/");
    const client = new MpesaClient({ config: config(trailingSlashProd) });
    await expect(client.stkPush(stkReq("http://example.com/cb")))
      .rejects.toThrow(/must use https in production/);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("callback URLs with an empty authority", () => {
  // WHATWG special-authority-slashes turns "https:///cb" into
  // "https://cb/": `new URL(...).hostname` is "cb", so the hostname guard
  // passes and the callback is accepted. Go/Python reject an empty
  // authority outright; pin that fail-closed behaviour here.
  it.each(["https:///cb", "https:///internal.example/cb", "https:/cb"])(
    "rejects %s with a non-empty-host error before fetch",
    async (url) => {
      expect(await expectRejectedBeforeFetch(url)).toMatch(/non-empty host/);
    },
  );

  it("rejects a triple-slash URL with credentials before fetch", async () => {
    // Already refused pre-fix by the credentials gate; keep it pinned so a
    // future reordering of the authority guards cannot let it through.
    expect(await expectRejectedBeforeFetch("https:///user:pass@host/")).not.toBe("");
  });
});

describe("malformed DNS names and Unicode Cf decorations (fail closed, before fetch)", () => {
  it.each([
    "http://-bad.example/cb",         // leading hyphen label
    "http://bad..example.com/cb",     // empty label
    "http://exa_mple.example.com/cb", // underscore — not strict ASCII LDH
    "http://example.com-./cb",        // trailing hyphen after the root-label strip
  ])("rejects malformed DNS host %s before fetch", async (url) => {
    expect(await expectRejectedBeforeFetch(url)).toMatch(/must have a valid host/);
  });

  it("rejects a Cf-decorated blocked-IP host before fetch", async () => {
    // WHATWG would strip the zero-width space from the host and hand
    // 169.254.169.254 to the IP blocklist; the explicit Cf gate fires
    // first, so the message names the format characters instead.
    expect(await expectRejectedBeforeFetch("http://169.254.169.254\u200b/cb"))
      .toMatch(/Unicode format characters/);
  });

  it("rejects a Cf decoration in the URL path before fetch", async () => {
    expect(await expectRejectedBeforeFetch("https://example.com/a\u200b"))
      .toMatch(/Unicode format characters/);
  });

  it("still allows a public DNS name, public IPv4-mapped IPv6, and raw or punycoded IDN callback hosts", async () => {
    const client = new MpesaClient({ config: config() });
    await expect(client.stkPush(stkReq("https://example.com/cb"))).resolves.toBeDefined();
    // WHATWG punycodes the raw IDN to xn--bcher-kva.example, so both
    // spellings reach the DNS-name gate as the same LDH name and pass.
    await expect(client.stkPush(stkReq("https://bücher.example/cb"))).resolves.toBeDefined();
    await expect(client.stkPush(stkReq("https://xn--bcher-kva.example/cb"))).resolves.toBeDefined();
    // A public IPv4-mapped IPv6 literal passes: WHATWG normalises it to
    // ::ffff:808:808 and the gate unwraps the embedded 8.8.8.8, which is
    // public (private mapped addresses are blocked by the ranges pinned
    // above). Bare public IPv4/IPv6 are covered in the earlier describe.
    await expect(client.stkPush(stkReq("http://[::ffff:8.8.8.8]/cb"))).resolves.toBeDefined();
    expect(fetchMock).toHaveBeenCalled();
  });

  it("accepts a 63-byte DNS label but rejects a 64-byte one before fetch", async () => {
    // Reject asserted first: the accept half below populates fetchMock,
    // which expectRejectedBeforeFetch requires to be untouched.
    expect(await expectRejectedBeforeFetch(`https://${"a".repeat(64)}.example/cb`))
      .toMatch(/must have a valid host/);
    const client = new MpesaClient({ config: config() });
    await expect(client.stkPush(stkReq(`https://${"a".repeat(63)}.example/cb`)))
      .resolves.toBeDefined();
  });

  it.each([
    "http://foo.localhost/cb",        // *.localhost — resolves to loopback on many resolvers
    "http://a.b.localhost/cb",        // nested *.localhost
    "http://foo.localhost./cb",       // root-label spelling of *.localhost
  ])("rejects *.localhost host %s before fetch", async (url) => {
    expect(await expectRejectedBeforeFetch(url)).toMatch(/localhost/);
  });

  it("still allows a public host that merely contains 'localhost' as a label", async () => {
    const client = new MpesaClient({ config: config() });
    await expect(client.stkPush(stkReq("https://localhost.example.com/cb"))).resolves.toBeDefined();
    await expect(client.stkPush(stkReq("https://mylocalhost.example.com/cb"))).resolves.toBeDefined();
  });

  it.each([
    "https://example.com%2e/cb",      // %2e-suffixed host — zone-slice / dot-decode reduces it to example.com.
    "https://example.com%2E/cb",      // uppercase spelling
    "https://example%2ecom/cb",       // %2e inside the host
    "https://foo%2elocalhost/cb",     // decodes to foo.localhost
    "https://127.0.0.1%2e/cb",        // decodes to a blocked literal with a root dot
  ])("rejects percent-encoded-dot host %s before fetch", async (url) => {
    // The validator's real message for this class is the valid-host refusal
    // (raw-authority %2e check in requireURLInner) — pinned explicitly, and
    // expectRejectedBeforeFetch still asserts zero fetch calls.
    expect(await expectRejectedBeforeFetch(url)).toMatch(/must have a valid host/);
  });

  it("still allows a percent sign in the path/query (not the host)", async () => {
    const client = new MpesaClient({ config: config() });
    await expect(client.stkPush(stkReq("https://example.com/cb%2e?next=%2e"))).resolves.toBeDefined();
  });

  it("accepts a 253-char DNS host but rejects a 254-char one before fetch", async () => {
    // 63.63.63.61 with three dots = 253; one more byte in the last label
    // crosses the RFC 1035 total-length ceiling (see expectRejectedBeforeFetch
    // ordering note in the label-boundary test above).
    const host253 = ["a".repeat(63), "a".repeat(63), "a".repeat(63), "a".repeat(61)].join(".");
    const host254 = ["a".repeat(63), "a".repeat(63), "a".repeat(63), "a".repeat(62)].join(".");
    expect(host253).toHaveLength(253);
    expect(await expectRejectedBeforeFetch(`https://${host254}/cb`))
      .toMatch(/must have a valid host/);
    const client = new MpesaClient({ config: config() });
    await expect(client.stkPush(stkReq(`https://${host253}/cb`))).resolves.toBeDefined();
  });
});
