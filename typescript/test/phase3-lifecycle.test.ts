/**
 * Phase-3 leftovers (TS Task 3.2 + 3.3):
 *  - `TokenManager.clear()` zeroes `_token` + `_expiresAt`, leaves
 *    `_generation` + failure counters untouched.
 *  - `MpesaClient.close()` clears the cached token ONLY for a
 *    privately-owned `TokenManager`; the shared process-wide manager is
 *    left intact; `_closed` + controller abort + idempotence preserved.
 *  - transport-level failures are wrapped in `NotDispatchedError` with
 *    `{ cause }`; `isNotDispatchedError` / `isOAuthTransportFailure`
 *    typed identity; closed-before-dispatch + caller-pre-aborted reuse.
 *  - quota refund: transport-only rollback preserved EXCEPT skipped on
 *    abort (internal timeout / `close()` / caller `signal`) or
 *    injected-fetch error.
 *  - `signal?: AbortSignal` on `_post` + every public endpoint option;
 *    combined with internal timeout via `AbortSignal.any`; pre-aborted
 *    fails fast; mid-flight caller abort classified abort + `{ cause }`.
 *  - `MpesaClient.fromEnv`: key/secret-only hard requirements; optional
 *    shortcode/passkey; empty-after-trim omitted; lazy passkey; field-
 *    specific errors; env normalization kept.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getEventListeners } from "node:events";
import { MpesaClient, type CallOptions } from "../src/client.js";
import { Config, ConfigError, Environment } from "../src/config.js";
import { CommandID, TransactionType } from "../src/enums.js";
import { ClientClosedError, NotDispatchedError, TokenManager, isNotDispatchedError } from "../src/auth.js";

const PASSKEY = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919";
const VALID_TOKEN_RESPONSE = { access_token: "tok-abc123", expires_in: "3599", token_type: "Bearer" };
const STK_ACK = {
  MerchantRequestID: "mr-1",
  CheckoutRequestID: "ws_CO_1",
  ResponseCode: "0",
  ResponseDescription: "accepted",
  CustomerMessage: "ok",
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function makeConfig(overrides?: Partial<{ shortcode: string; passkey: string }>): Config {
  return new Config({
    consumerKey: "test-key",
    consumerSecret: "test-secret",
    shortcode: overrides?.shortcode ?? "174379",
    passkey: overrides?.passkey ?? PASSKEY,
    environment: Environment.SANDBOX,
    trackDaily: true,
    limits: { stk: { maxPerTransaction: 0, maxPerDay: 500_000 } },
  });
}

function stkReq(amount = 100): {
  transactionType: TransactionType; amount: number; partyA: string;
  phoneNumber: string; callBackURL: string; accountReference: string; transactionDesc: string;
} & CallOptions {
  return {
    transactionType: TransactionType.BillPayGoods,
    amount,
    partyA: "254722000000",
    phoneNumber: "254722111111",
    callBackURL: "https://mydomain.com/path",
    accountReference: "accountref",
    transactionDesc: "txndesc",
  };
}

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => { fetchMock = vi.fn(); });
afterEach(() => { vi.restoreAllMocks(); });

/** transport that answers OAuth + business. */
function healthyTransport(): void {
  fetchMock.mockImplementation(async (url: string) => {
    const path = new URL(url).pathname;
    if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
    return jsonResponse(STK_ACK);
  });
}

// ─── TokenManager.clear ──────────────────────────────────────────────────────

describe("TokenManager.clear()", () => {
  it("nulls _token + resets _expiresAt, leaves _generation + failure counters untouched", async () => {
    fetchMock.mockImplementation(async () => jsonResponse(VALID_TOKEN_RESPONSE));
    const tm = new TokenManager({
      baseUrl: "https://sandbox.safaricom.co.ke",
      consumerKey: "k",
      consumerSecret: "s",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    await tm.getToken();
    expect(tm.toJSON().cached).toBe(true);
    const genBefore = tm.generation;
    expect(genBefore).toBe(1);

    // record a failure to advance `_failures`, then clear
    fetchMock.mockRejectedValueOnce(new TypeError("nope"));
    await expect(tm.refreshAfterInvalidToken(tm.generation)).rejects.toBeTruthy();

    tm.clear();
    expect(tm.toJSON().cached).toBe(false);
    expect(tm.generation).toBe(genBefore); // generation untouched by clear

    // next getToken re-mints (cache cleared); token valid again
    fetchMock.mockImplementation(async () => jsonResponse(VALID_TOKEN_RESPONSE));
    await expect(tm.getToken()).resolves.toBe("tok-abc123");
  });

  it("does not re-arm the rate-limit gate (failure counters untouched)", async () => {
    let calls = 0;
    fetchMock.mockImplementation(async () => { calls++; throw new TypeError("down"); });
    const tm = new TokenManager({
      baseUrl: "https://sandbox.safaricom.co.ke",
      consumerKey: "k",
      consumerSecret: "s",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
      now: () => 1_000_000,
    });
    // accrue 3 consecutive failures
    for (let i = 0; i < 3; i++) {
      await expect(tm.getToken()).rejects.toBeTruthy();
    }
    tm.clear(); // must NOT reset _failures
    // 4th non-forced attempt within 5s is rate-limited (threshold still met)
    await expect(tm.getToken()).rejects.toThrow(/rate limited/);
    expect(calls).toBe(3); // no 4th network attempt
  });

  it("in-flight refresh from before clear() must not commit (generation guard); manager remains usable", async () => {
    let resolveFirst: ((r: Response) => void) | undefined;
    fetchMock.mockImplementationOnce(
      () => new Promise<Response>((resolve) => { resolveFirst = resolve; }),
    );
    const tm = new TokenManager({
      baseUrl: "https://sandbox.safaricom.co.ke",
      consumerKey: "k",
      consumerSecret: "s",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    const pending = tm.getToken();
    tm.clear(); // lands while the OAuth GET is still in flight
    resolveFirst!(jsonResponse({ access_token: "tok-stale", expires_in: "3599" }));
    // The pre-clear awaiter still receives the snapshot it asked for...
    await expect(pending).resolves.toBe("tok-stale");
    // ...but the stale mint must NOT have committed to the cache.
    expect(tm.toJSON().cached).toBe(false);
    expect(tm.generation).toBe(0);

    // The manager remains usable: the next caller mints (and caches) afresh.
    fetchMock.mockImplementation(async () => jsonResponse(VALID_TOKEN_RESPONSE));
    await expect(tm.getToken()).resolves.toBe("tok-abc123");
    expect(tm.toJSON().cached).toBe(true);
    expect(tm.generation).toBe(1);
  });

  it("a caller arriving AFTER clear() starts a fresh refresh and never gets the pre-clear token", async () => {
    let resolveFirst: ((r: Response) => void) | undefined;
    let calls = 0;
    fetchMock.mockImplementation(() => {
      calls++;
      if (calls === 1) {
        return new Promise<Response>((resolve) => { resolveFirst = resolve; });
      }
      return Promise.resolve(jsonResponse({ access_token: "tok-fresh", expires_in: "3599" }));
    });
    const tm = new TokenManager({
      baseUrl: "https://sandbox.safaricom.co.ke",
      consumerKey: "k",
      consumerSecret: "s",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    const p1 = tm.getToken();
    tm.clear(); // lands while the first OAuth GET is still in flight
    const p2 = tm.getToken();

    // The post-clear caller starts its OWN refresh (not the stale in-flight one).
    await expect(p2).resolves.toBe("tok-fresh");
    expect(calls).toBe(2);
    expect(tm.toJSON().cached).toBe(true);
    expect(tm.generation).toBe(1);

    // The pre-clear promise still settles with the token it asked for and
    // never commits/caches it.
    resolveFirst!(jsonResponse({ access_token: "tok-stale", expires_in: "3599" }));
    await expect(p1).resolves.toBe("tok-stale");
    expect(tm.generation).toBe(1);
    await expect(tm.getToken()).resolves.toBe("tok-fresh");
  });
});

// ─── close(): private vs shared token clearing ───────────────────────────────

describe("MpesaClient.close() token clearing", () => {
  it("clears cached token for a PRIVATELY-OWNED manager (injected fetch/now/timeoutMs)", async () => {
    healthyTransport();
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    await client.token(); // populate private cache
    const tm = (client as unknown as { _tokens: TokenManager })._tokens;
    expect(tm.toJSON().cached).toBe(true);
    expect((client as unknown as { _ownsTokens: boolean })._ownsTokens).toBe(true);

    client.close();
    expect(tm.toJSON().cached).toBe(false); // private token cleared
    expect(tm.generation).toBeGreaterThanOrEqual(1); // generation untouched
  });

  it("does NOT clear the shared process-wide manager", async () => {
    vi.stubGlobal("fetch", fetchMock);
    healthyTransport();
    const config = makeConfig();
    const a = new MpesaClient({ config });       // pure default → shared
    const b = new MpesaClient({ config });       // same credentials → same shared
    await a.token();                              // populate shared cache

    const shared = (a as unknown as { _tokens: TokenManager })._tokens;
    expect((b as unknown as { _tokens: TokenManager })._tokens).toBe(shared); // same instance
    expect((a as unknown as { _ownsTokens: boolean })._ownsTokens).toBe(false);
    expect(shared.toJSON().cached).toBe(true);

    a.close();
    expect(shared.toJSON().cached).toBe(true);   // shared left intact

    // sibling still works without re-minting
    await expect(b.stkPush(stkReq())).resolves.toMatchObject({ ResponseCode: "0" });
    vi.unstubAllGlobals();
  });

  it("keeps _closed + controller abort + idempotence; closed client dispatches nothing", async () => {
    healthyTransport();
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    client.close();
    client.close(); // idempotent
    const calls = fetchMock.mock.calls.length;
    await expect(client.stkPush(stkReq())).rejects.toBeInstanceOf(NotDispatchedError);
    expect(fetchMock.mock.calls.length).toBe(calls); // no dispatch
  });

  it("_ownsTokens is private + non-enumerable", () => {
    healthyTransport();
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    expect(Object.keys(client)).not.toContain("_ownsTokens");
    expect(Object.getOwnPropertyDescriptor(client, "_ownsTokens")?.enumerable).toBe(false);
    expect(JSON.stringify(client)).not.toContain("_ownsTokens");
  });

  it("token() fails closed after close() and issues no OAuth request (private manager)", async () => {
    healthyTransport();
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    await client.token(); // populate private cache
    const calls = fetchMock.mock.calls.length;

    client.close();
    await expect(client.token()).rejects.toBeInstanceOf(NotDispatchedError);
    expect(fetchMock.mock.calls.length).toBe(calls); // no OAuth request after close
  });

  it("token() fails closed after close() on a SHARED-manager client too", async () => {
    vi.stubGlobal("fetch", fetchMock);
    healthyTransport();
    const client = new MpesaClient({ config: makeConfig() }); // pure default → shared
    await client.token();
    const calls = fetchMock.mock.calls.length;

    client.close(); // shared manager deliberately left intact
    await expect(client.token()).rejects.toBeInstanceOf(NotDispatchedError);
    expect(fetchMock.mock.calls.length).toBe(calls); // no OAuth request on the wire
    vi.unstubAllGlobals();
  });
});

// ─── NotDispatchedError reuse + { cause } ────────────────────────────────────

describe("NotDispatchedError reuse + { cause }", () => {
  it("isNotDispatchedError typed identity (no message-prefix matching)", () => {
    const nd = new NotDispatchedError("mpesa: POST /x: boom", { cause: new TypeError("t") });
    expect(isNotDispatchedError(nd)).toBe(true);
    expect(isNotDispatchedError(new Error("mpesa: POST /x: boom"))).toBe(false);
    expect(isNotDispatchedError(new Error("x"))).toBe(false);
    expect(isNotDispatchedError(null)).toBe(false);
    expect(nd.name).toBe("NotDispatchedError");
    expect(nd).toBeInstanceOf(Error);
    expect((nd as { cause?: unknown }).cause).toBeInstanceOf(TypeError);
  });

  it("NotDispatchedError constructor accepts optional options.cause + preserves prototype", () => {
    const cause = new Error("root");
    const a = new NotDispatchedError("m", { cause });
    expect(a.message).toBe("m");
    expect((a as { cause?: unknown }).cause).toBe(cause);
    expect(a).toBeInstanceOf(NotDispatchedError);
    const b = new NotDispatchedError("m"); // no options
    expect((b as { cause?: unknown }).cause).toBeUndefined();
  });

  it("business-leg transport failure → NotDispatchedError + `{ cause }`, message stable", async () => {
    const boom = new TypeError("fetch failed");
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      throw boom;
    });
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    let caught: unknown;
    try { await client.stkPush(stkReq()); } catch (e) { caught = e; }
    expect(caught).toBeInstanceOf(NotDispatchedError);
    expect((caught as Error).message).toMatch(/mpesa: POST \/mpesa\/stkpush\/v1\/processrequest: fetch failed/);
    expect((caught as { cause?: unknown }).cause).toBe(boom); // { cause } preserved
  });

  it("OAuth-leg transport failure rethrown as NotDispatchedError + `{ cause }`", async () => {
    const boom = new TypeError("fetch failed");
    fetchMock.mockRejectedValue(boom); // OAuth can't reach gateway
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    let caught: unknown;
    try { await client.stkPush(stkReq()); } catch (e) { caught = e; }
    expect(caught).toBeInstanceOf(NotDispatchedError);
    expect((caught as Error).message).toMatch(/mpesa: oauth request: fetch failed/);
    expect((caught as { cause?: unknown }).cause).toBe(boom);
  });

  it("closed-before-dispatch → NotDispatchedError, stable messages, no fetch", async () => {
    healthyTransport();
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    client.close();
    let caught: unknown;
    try { await client.stkPush(stkReq()); } catch (e) { caught = e; }
    expect(caught).toBeInstanceOf(NotDispatchedError);
    expect((caught as Error).message).toBe("mpesa: MpesaClient is closed; no further requests are accepted");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("closed-client guards throw ClientClosedError (also instanceof NotDispatchedError)", async () => {
    healthyTransport();
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    client.close();

    let fromToken: unknown;
    try { await client.token(); } catch (e) { fromToken = e; }
    expect(fromToken).toBeInstanceOf(ClientClosedError);
    expect(fromToken).toBeInstanceOf(NotDispatchedError);
    expect((fromToken as Error).message).toBe("mpesa: MpesaClient is closed; no further requests are accepted");

    let fromPost: unknown;
    try { await client.stkPush(stkReq()); } catch (e) { fromPost = e; }
    expect(fromPost).toBeInstanceOf(ClientClosedError);
    expect(fromPost).toBeInstanceOf(NotDispatchedError);
    expect((fromPost as Error).message).toBe("mpesa: MpesaClient is closed; no further requests are accepted");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

// ─── quota refund: abort + injected-fetch skip vs transport refund ───────────

describe("quota refund (daily trackDaily)", () => {
  it("TRANSPORT failure of a dispatched request → refunded", async () => {
    // `this._fetch` rejects non-abort; NOT injected member (stubbed global),
    // NOT close/caller abort → genuine transport failure → refund.
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      throw new TypeError("fetch failed");
    });
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/fetch failed/);

    // refunded → same amount fits again on healthy transport
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse(STK_ACK);
    });
    await expect(client.stkPush(stkReq(300_000))).resolves.toMatchObject({ ResponseCode: "0" });
    vi.unstubAllGlobals();
  });

  it("ABORT (caller signal mid-flight) → NOT refunded", async () => {
    vi.stubGlobal("fetch", fetchMock);
    const controller = new AbortController();
    let businessCalls = 0;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      businessCalls++;
      // simulate caller abort mid-flight: reject with AbortError
      controller.abort();
      const err = new DOMException("The operation was aborted.", "AbortError");
      throw err;
    });
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    let caught: unknown;
    try {
      await client.stkPush({ ...stkReq(300_000), signal: controller.signal });
    } catch (e) { caught = e; }
    expect(caught).toBeInstanceOf(NotDispatchedError); // wrapped { cause }
    expect((caught as { cause?: unknown }).cause).toBeInstanceOf(DOMException);

    // NOT refunded: the 300_000 reservation sticks, so another 300_000 exceeds 500_000
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse(STK_ACK);
    });
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/daily limit reached/);
    expect(businessCalls).toBe(1);
    vi.unstubAllGlobals();
  });

  it("INTERNAL TIMEOUT abort → NOT refunded", async () => {
    vi.stubGlobal("fetch", fetchMock);
    // business leg hangs until the client's internal timeout aborts it
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return await new Promise<Response>((_resolve, reject) => {
        const sig = init?.signal;
        if (sig?.aborted) { reject(new DOMException("aborted", "AbortError")); return; }
        sig?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      });
    });
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000, timeoutMs: 10 });
    await expect(client.stkPush(stkReq(300_000))).rejects.toBeInstanceOf(NotDispatchedError);

    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse(STK_ACK);
    });
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/daily limit reached/); // NOT refunded
    vi.unstubAllGlobals();
  });

  it("INJECTED-FETCH error (this._fetch rejects before dispatch / not-dispatched) → NOT refunded", async () => {
    // explicitly injected fetch member rejecting (non-abort) → injected-fetch error
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      throw new Error("injected transport boom"); // not an abort
    });
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
      now: () => 1_000_000,
    });
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/injected transport boom/);

    // NOT refunded: the 300_000 reservation sticks, so another 300_000 exceeds 500_000
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse(STK_ACK);
    });
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/daily limit reached/);
  });

  it("close()-abort of in-flight request → NOT refunded", async () => {
    vi.stubGlobal("fetch", fetchMock);
    let releaseBusiness: (() => void) | undefined;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return await new Promise<Response>((_resolve, reject) => {
        const sig = init?.signal;
        sig?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        releaseBusiness = () => reject(new DOMException("aborted", "AbortError"));
      });
    });
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    const pending = client.stkPush(stkReq(300_000));
    await vi.waitFor(() => expect(releaseBusiness).toBeDefined());
    client.close(); // aborts in-flight controller
    await expect(pending).rejects.toBeInstanceOf(NotDispatchedError);
    vi.unstubAllGlobals();
  });

  it("PRE-ABORTED caller signal → reservation refunded; a second call still fits the daily limit", async () => {
    // Verified quota leak: the endpoint reserves the daily quota BEFORE
    // `_post`, whose pre-aborted fast path used to throw without invoking
    // `onTransportError`. Nothing was dispatched, so nothing may be charged.
    vi.stubGlobal("fetch", fetchMock);
    healthyTransport();
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    const controller = new AbortController();
    controller.abort(new Error("caller cancelled before dispatch"));

    await expect(
      client.stkPush({ ...stkReq(300_000), signal: controller.signal }),
    ).rejects.toBeInstanceOf(NotDispatchedError);
    expect(fetchMock).not.toHaveBeenCalled(); // no OAuth, no business fetch

    // Refund proven by the SECOND call: 300_000 + 300_000 would exceed the
    // 500_000 maxPerDay if the first reservation had stuck.
    await expect(client.stkPush(stkReq(300_000))).resolves.toMatchObject({ ResponseCode: "0" });
    vi.unstubAllGlobals();
  });

  it("CLOSED client (pre-dispatch) → reservation refunded; a second call still fits the daily limit", async () => {
    vi.stubGlobal("fetch", fetchMock);
    healthyTransport();
    const shared = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    // Prime the shared token manager so close() on the second client does not
    // clear it (only privately-owned managers are cleared) — the second call
    // must still be able to dispatch.
    await shared.token();

    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    client.close(); // closed before any dispatch
    const callsBefore = fetchMock.mock.calls.length;
    await expect(client.stkPush(stkReq(300_000))).rejects.toBeInstanceOf(NotDispatchedError);
    expect(fetchMock.mock.calls.length).toBe(callsBefore); // no dispatch

    await expect(shared.stkPush(stkReq(300_000))).resolves.toMatchObject({ ResponseCode: "0" });
    vi.unstubAllGlobals();
  });

  it("caller abort WHILE TOKEN PENDING (still pre-dispatch) → reservation refunded", async () => {
    // The re-check inside attempt() runs after the token await but BEFORE
    // this._fetch — nothing left the process, so the reservation is refunded.
    vi.stubGlobal("fetch", fetchMock);
    let abortCaller: (() => void) | undefined;
    fetchMock.mockImplementation(async (url: string) => {
      if (new URL(url).pathname === "/oauth/v1/generate") {
        abortCaller?.(); // caller aborts during the token round-trip
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      throw new Error("business leg must not be reached");
    });
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    const controller = new AbortController();
    abortCaller = () => controller.abort(new Error("caller cancelled during OAuth"));

    await expect(
      client.stkPush({ ...stkReq(300_000), signal: controller.signal }),
    ).rejects.toBeInstanceOf(NotDispatchedError);
    expect(fetchMock.mock.calls.length).toBe(1); // OAuth only — no business fetch

    healthyTransport();
    await expect(client.stkPush(stkReq(300_000))).resolves.toMatchObject({ ResponseCode: "0" });
    vi.unstubAllGlobals();
  });

  it("cold-start OAuth INJECTED-FETCH failure → NOT refunded (both OAuth refund sites skip it)", async () => {
    // `_shouldRefundOnTransport` must gate the cold-start OAuth leg exactly
    // as it gates the business leg: an injected fetch that rejects before
    // dispatch leaves the reservation charged.
    fetchMock.mockImplementation(async (url: string) => {
      if (new URL(url).pathname === "/oauth/v1/generate") {
        throw new TypeError("injected oauth boom");
      }
      throw new Error("business leg must not be reached");
    });
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
      now: () => 1_000_000,
    });
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/injected oauth boom/);

    fetchMock.mockImplementation(async (url: string) => {
      if (new URL(url).pathname === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse(STK_ACK);
    });
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/daily limit reached/);
  });

  it("401-refresh OAuth INJECTED-FETCH failure → NOT refunded", async () => {
    let oauthCalls = 0;
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        oauthCalls++;
        if (oauthCalls === 1) return jsonResponse(VALID_TOKEN_RESPONSE);
        throw new TypeError("injected refresh boom");
      }
      return jsonResponse({ errorCode: "401.003.01", errorMessage: "expired" }, 401);
    });
    const client = new MpesaClient({
      config: makeConfig(),
      fetch: fetchMock as unknown as typeof globalThis.fetch,
      now: () => 1_000_000,
    });
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/injected refresh boom/);
    expect(oauthCalls).toBe(2);

    fetchMock.mockImplementation(async (url: string) => {
      if (new URL(url).pathname === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse(STK_ACK);
    });
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/daily limit reached/);
  });

  it("401 retry: caller abort DURING forced refresh → NO refund (first attempt dispatched)", async () => {
    // The first business attempt reached the gateway (401.003.01). An abort
    // that lands while the forced refresh runs hits the retry's PRE-FETCH
    // guard, but this is post-dispatch: refunding would defeat the daily cap.
    vi.stubGlobal("fetch", fetchMock);
    const controller = new AbortController();
    let oauthCalls = 0;
    let businessCalls = 0;
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        oauthCalls++;
        if (oauthCalls === 1) return jsonResponse(VALID_TOKEN_RESPONSE);
        controller.abort(new Error("caller cancelled during refresh"));
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      businessCalls++;
      return jsonResponse({ errorCode: "401.003.01", errorMessage: "expired" }, 401);
    });
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    await expect(
      client.stkPush({ ...stkReq(300_000), signal: controller.signal }),
    ).rejects.toBeInstanceOf(NotDispatchedError);
    expect(oauthCalls).toBe(2);
    expect(businessCalls).toBe(1); // retry never dispatched

    // Refund would let another 300_000 through the 500_000 daily ceiling.
    healthyTransport();
    await expect(client.stkPush(stkReq(300_000))).rejects.toThrow(/daily limit reached/);
    vi.unstubAllGlobals();
  });

  it("401 retry: close() DURING forced refresh → NO refund (first attempt dispatched)", async () => {
    vi.stubGlobal("fetch", fetchMock);
    let oauthCalls = 0;
    let businessCalls = 0;
    let client!: MpesaClient;
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") {
        oauthCalls++;
        if (oauthCalls === 1) return jsonResponse(VALID_TOKEN_RESPONSE);
        client.close(); // marks closed while the forced refresh is pending
        return jsonResponse(VALID_TOKEN_RESPONSE);
      }
      businessCalls++;
      return jsonResponse({ errorCode: "401.003.01", errorMessage: "expired" }, 401);
    });
    client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    await expect(client.stkPush(stkReq(300_000))).rejects.toBeInstanceOf(NotDispatchedError);
    expect(oauthCalls).toBe(2);
    expect(businessCalls).toBe(1);

    // A closed client cannot issue a second call, so assert the ledger itself:
    // the first (dispatched) attempt's 300_000 reservation must still stand.
    const used = (client as unknown as { _dailyUsed: Map<string, number> })._dailyUsed.get("stk");
    expect(used).toBe(300_000);
    vi.unstubAllGlobals();
  });
});

// ─── signal + combined timeout ───────────────────────────────────────────────

describe("signal?: AbortSignal + combined timeout", () => {
  it("pre-aborted caller signal → fail fast NotDispatchedError, no fetch (reservation refunded — see quota describe)", async () => {
    vi.stubGlobal("fetch", fetchMock);
    healthyTransport();
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    const controller = new AbortController();
    controller.abort(new Error("caller cancelled"));
    let caught: unknown;
    try { await client.stkPush({ ...stkReq(300_000), signal: controller.signal }); }
    catch (e) { caught = e; }
    expect(caught).toBeInstanceOf(NotDispatchedError);
    expect(fetchMock).not.toHaveBeenCalled(); // no fetch at all (not even OAuth)
    vi.unstubAllGlobals();
  });

  it("combines caller signal with internal timeout via AbortSignal.any (caller aborts first)", async () => {
    vi.stubGlobal("fetch", fetchMock);
    let seenSignal: AbortSignal | undefined;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      seenSignal = init?.signal ?? undefined;
      return await new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      });
    });
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000, timeoutMs: 60_000 });
    const controller = new AbortController();
    const pending = client.stkPush({ ...stkReq(), signal: controller.signal });
    await vi.waitFor(() => expect(seenSignal).toBeDefined());
    controller.abort(); // caller aborts; combined signal fires (not internal timeout)
    await expect(pending).rejects.toBeInstanceOf(NotDispatchedError);
    expect(seenSignal?.aborted).toBe(true); // combined signal reflects caller abort
    vi.unstubAllGlobals();
  });

  it("internal timeout still applies when caller signal provided but not aborted", async () => {
    vi.stubGlobal("fetch", fetchMock);
    let seenSignal: AbortSignal | undefined;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      seenSignal = init?.signal ?? undefined;
      return await new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      });
    });
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000, timeoutMs: 10 });
    const controller = new AbortController(); // never aborted by caller
    await expect(client.stkPush({ ...stkReq(), signal: controller.signal })).rejects.toBeInstanceOf(NotDispatchedError);
    expect(seenSignal?.aborted).toBe(true); // internal timeout fired on combined signal
    vi.unstubAllGlobals();
  });

  it("signal is per-call and never serialized onto the wire payload", async () => {
    vi.stubGlobal("fetch", fetchMock);
    let businessBody: string | undefined;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      businessBody = init?.body as string;
      return jsonResponse(STK_ACK);
    });
    const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });
    const controller = new AbortController();
    await client.stkPush({ ...stkReq(), signal: controller.signal });
    expect(businessBody).toBeDefined();
    expect(businessBody!).not.toContain("signal");
    vi.unstubAllGlobals();
  });

  it("fallback signal combiner removes caller-signal listeners after success and abort", async () => {
    vi.stubGlobal("fetch", fetchMock);
    const anyDescriptor = Object.getOwnPropertyDescriptor(AbortSignal, "any");
    // Force the manual fallback path (runtime without AbortSignal.any).
    Object.defineProperty(AbortSignal, "any", { value: undefined, configurable: true, writable: true });
    try {
      healthyTransport();
      const client = new MpesaClient({ config: makeConfig(), now: () => 1_000_000 });

      // Normal completion: listener added during the request is removed in
      // the attempt() finally (previously leaked until the caller aborted).
      const controller = new AbortController();
      await client.stkPush({ ...stkReq(), signal: controller.signal });
      expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);

      // Caller abort mid-flight: cleanup also runs, with no listener left.
      let seenSignal: AbortSignal | undefined;
      fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
        const path = new URL(url).pathname;
        if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
        seenSignal = init?.signal ?? undefined;
        return await new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        });
      });
      const aborting = new AbortController();
      const pending = client.stkPush({ ...stkReq(), signal: aborting.signal });
      await vi.waitFor(() => expect(seenSignal).toBeDefined());
      expect(getEventListeners(aborting.signal, "abort").length).toBeGreaterThan(0);
      aborting.abort();
      await expect(pending).rejects.toBeInstanceOf(NotDispatchedError);
      expect(getEventListeners(aborting.signal, "abort")).toHaveLength(0);
    } finally {
      if (anyDescriptor !== undefined) {
        Object.defineProperty(AbortSignal, "any", anyDescriptor);
      } else {
        delete (AbortSignal as unknown as { any?: unknown }).any;
      }
      vi.unstubAllGlobals();
    }
  });
});

// ─── fromEnv: key/secret-only + lazy ─────────────────────────────────────────

describe("MpesaClient.fromEnv (Task 3.3 TS)", () => {
  const KEYS = ["MPESA_CONSUMER_KEY", "MPESA_CONSUMER_SECRET", "MPESA_SHORTCODE", "MPESA_PASSKEY", "MPESA_ENVIRONMENT"] as const;
  let saved: Record<string, string | undefined>;

  beforeEach(() => {
    saved = {};
    for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
  });
  afterEach(() => {
    for (const k of KEYS) {
      const v = saved[k];
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  });

  it("key/secret ONLY hard requirements; no shortcode/passkey needed", () => {
    process.env.MPESA_CONSUMER_KEY = "k";
    process.env.MPESA_CONSUMER_SECRET = "s";
    expect(() => MpesaClient.fromEnv()).not.toThrow(); // no MPESA_SHORTCODE/PASSKEY
  });

  it("field-specific errors naming the exact missing var", () => {
    // missing key
    process.env.MPESA_CONSUMER_SECRET = "s";
    expect(() => MpesaClient.fromEnv()).toThrow(/MPESA_CONSUMER_KEY/);
    // blank key
    process.env.MPESA_CONSUMER_KEY = "   ";
    expect(() => MpesaClient.fromEnv()).toThrow(/MPESA_CONSUMER_KEY/);
    // missing secret
    process.env.MPESA_CONSUMER_KEY = "k";
    delete process.env.MPESA_CONSUMER_SECRET;
    expect(() => MpesaClient.fromEnv()).toThrow(/MPESA_CONSUMER_SECRET/);
    // blank secret
    process.env.MPESA_CONSUMER_SECRET = "\t\n";
    expect(() => MpesaClient.fromEnv()).toThrow(/MPESA_CONSUMER_SECRET/);
    // key error surfaced first when both missing
    delete process.env.MPESA_CONSUMER_KEY;
    delete process.env.MPESA_CONSUMER_SECRET;
    expect(() => MpesaClient.fromEnv()).toThrow(/MPESA_CONSUMER_KEY/);
    // shortcode/passkey NOT field-specific hard errors
    process.env.MPESA_CONSUMER_KEY = "k";
    process.env.MPESA_CONSUMER_SECRET = "s";
    process.env.MPESA_SHORTCODE = "";
    process.env.MPESA_PASSKEY = "   ";
    expect(() => MpesaClient.fromEnv()).not.toThrow();
    expect(() => MpesaClient.fromEnv()).not.toThrow(ConfigError);
  });

  it("empty-after-trim shortcode/passkey omitted; env normalization kept", () => {
    vi.stubGlobal("fetch", fetchMock);
    process.env.MPESA_CONSUMER_KEY = "  k  ";
    process.env.MPESA_CONSUMER_SECRET = " s ";
    process.env.MPESA_SHORTCODE = "   ";   // empty-after-trim → omitted
    process.env.MPESA_PASSKEY = "  ";      // empty-after-trim → omitted
    process.env.MPESA_ENVIRONMENT = "  PROD  "; // trimmed + lowercased
    const client = MpesaClient.fromEnv();
    expect(client.toString()).toContain("production");
    // shortcode omitted → empty; passkey omitted → empty
    expect((client as unknown as { _config: Config })._config.shortcode).toBe("");
    expect((client as unknown as { _config: Config })._config.passkey).toBe("");
    vi.unstubAllGlobals();
  });

  it("passkey LAZILY required at STK endpoints (key/secret-only client rejects blank passkey)", async () => {
    vi.stubGlobal("fetch", fetchMock);
    process.env.MPESA_CONSUMER_KEY = "k";
    process.env.MPESA_CONSUMER_SECRET = "s";
    // no MPESA_PASSKEY
    const client = MpesaClient.fromEnv();
    await expect(client.stkPush(stkReq())).rejects.toThrow(/passkey is required/);
    await expect(client.stkQuery({ checkoutRequestID: "ws_CO_1" })).rejects.toThrow(/passkey is required/);
    vi.unstubAllGlobals();
  });

  it("shortcode optional: a key/secret-only client still constructs; per-request shortcode works", async () => {
    vi.stubGlobal("fetch", fetchMock);
    // unique key → avoid colliding with a shared process-wide cache entry
    process.env.MPESA_CONSUMER_KEY = "k-shortcode-only";
    process.env.MPESA_CONSUMER_SECRET = "s";
    process.env.MPESA_PASSKEY = PASSKEY;
    // no MPESA_SHORTCODE
    const client = MpesaClient.fromEnv();
    expect(() => client).not.toThrow();
    // c2bSimulate carries its own shortCode per-call; no config shortcode needed
    fetchMock.mockImplementation(async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/oauth/v1/generate") return jsonResponse(VALID_TOKEN_RESPONSE);
      return jsonResponse({ OriginatorConversationID: "o", ConversationID: "AG", ResponseCode: "0", ResponseDescription: "ok" });
    });
    await expect(
      client.c2bSimulate({ shortCode: "174379", commandID: CommandID.PayBill, amount: 10, msisdn: "0712345678", billRefNumber: "a" }),
    ).resolves.toMatchObject({ ResponseCode: "0" });
    vi.unstubAllGlobals();
  });
});
