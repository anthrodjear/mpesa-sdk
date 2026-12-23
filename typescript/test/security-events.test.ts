/**
 * Phase 5 / Task 5.1 — dependency-free, opt-in security event sink.
 *
 * Covers the closed event schema, non-secret field values, real detection
 * sites, ordering, isolation (no sink = no work) and sink-fault tolerance.
 * Mirrors python/mpesa/tests/test_security_events.py and the Go sink tests.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  MpesaClient,
} from "../src/client.js";
import {
  Config,
  Environment,
} from "../src/config.js";
import { readFileSync } from "node:fs";
import { NotDispatchedError, TokenManager } from "../src/auth.js";
import { callbackTokenEqual } from "../src/callback-token.js";
import { TransactionType } from "../src/enums.js";
import {
  configureSecurityEventSink,
  parseAsyncResultBody,
  parseAsyncResultJson,
  securityAmountBucket,
} from "../src/types.js";
import type {
  SecurityEvent,
  SecurityEventName,
  SecurityEventSink,
} from "../src/types.js";

// ---------------------------------------------------------------------------
// Schema contract (compile-time + runtime)
// ---------------------------------------------------------------------------

const EXPECTED_KEYS = [
  "event", "sdk", "sdkVersion", "timestampUTC", "sequence",
  "service", "outcome", "statusCode", "gatewayErrorCode",
  "generation", "amountBucket",
] as const;

type Assert<T extends true> = T;
type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2)
    ? true
    : false;
/** Enforced in src/types.ts (which `npm run typecheck` covers); repeated here
 *  so an editor reading this suite sees the same closed-field contract. */
export type ClosedSecurityEventShape = Assert<
  Equal<keyof SecurityEvent, (typeof EXPECTED_KEYS)[number]>
>;

const SDK_VERSION = (
  JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string }
).version;
// Obviously fake fixture values (never real credentials): the assertions
// below verify none of them can reach an emitted event.
const FIXTURE_KEY = "fixture-key-0000";
const FIXTURE_SECRET = "fixture-secret-1111";
const MSISDN = "254712345678";
const CALLBACK_SECRET = "fixture-capability-token-2222";

let events: SecurityEvent[] = [];
const sink: SecurityEventSink = (event) => {
  events.push(event);
};

/** Microtask-delivered events become observable at the next microtask tick. */
async function flush(): Promise<void> {
  await Promise.resolve();
}

function config(overrides: Record<string, unknown> = {}): Config {
  return new Config({
    consumerKey: FIXTURE_KEY,
    consumerSecret: FIXTURE_SECRET,
    shortcode: "174379",
    passkey: "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919",
    environment: Environment.SANDBOX,
    ...overrides,
  });
}

function validSTK() {
  return {
    transactionType: TransactionType.BillPayGoods,
    amount: 100,
    partyA: MSISDN,
    phoneNumber: MSISDN,
    callBackURL: "https://example.com/callback",
    accountReference: "Order42",
    transactionDesc: "test",
  };
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

/** A fresh Response per call: a Response body can only be consumed once. */
function token(): Response {
  return json({ access_token: "tok-abc123", expires_in: "3599" });
}

function stagedFetch(responses: Response[]): typeof globalThis.fetch {
  let i = 0;
  return vi.fn(async () => {
    const next = responses[Math.min(i++, responses.length - 1)];
    if (next === undefined) throw new Error("no staged response");
    return next;
  }) as unknown as typeof globalThis.fetch;
}

beforeEach(() => {
  events = [];
  configureSecurityEventSink(null);
});

afterEach(() => {
  configureSecurityEventSink(null);
  vi.restoreAllMocks();
  // Match audit-client.test.ts: a test's stubEnv of the process-wide TLS
  // switch must not leak into later tests (the guard would fail them closed).
  vi.unstubAllEnvs();
});

// ---------------------------------------------------------------------------
// 1. Schema — every field set, closed key set, no secret/PII representation
// ---------------------------------------------------------------------------

describe("SecurityEvent schema", () => {
  it("emits EXACTLY the 11 agreed fields, all populated with typed values", async () => {
    configureSecurityEventSink(sink);
    expect(() => parseAsyncResultJson("not json")).toThrow();
    await flush();

    expect(events).toHaveLength(1);
    const event = events[0]!;
    expect([...Object.keys(event)].sort()).toEqual([...EXPECTED_KEYS].sort());
    expect(event.event).toBe<SecurityEventName>("callback_parse_rejected");
    expect(event.sdk).toBe("typescript");
    expect(event.sdkVersion).toBe(SDK_VERSION);
    expect(event.timestampUTC).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    expect(Number.isFinite(Date.parse(event.timestampUTC))).toBe(true);
    expect(event.sequence).toBeGreaterThan(0);
    expect(Number.isSafeInteger(event.sequence)).toBe(true);
    expect(event.service).toBe("callback");
    expect(event.outcome).toBe("rejected");
    expect(event.statusCode).toBe(0); // unknown status is 0, never omitted
    expect(event.gatewayErrorCode).toBeNull();
    expect(event.generation).toBeNull();
    expect(event.amountBucket).toBeNull();
  });

  it("has no field that could carry a body, URL, token, key, MSISDN, receipt or amount", async () => {
    const forbidden = [
      "body", "rawbody", "url", "rawurl", "uri", "query", "token", "accesstoken",
      "refreshtoken", "secret", "consumerkey", "consumersecret", "passkey",
      "password", "credential", "authorization", "cookie", "msisdn", "phone",
      "phonenumber", "party", "receipt", "amount", "exactamount", "email",
      "cpf", "card", "errormessage", "requestid", "metadata", "stack",
    ];
    configureSecurityEventSink(sink);

    // A URL rejection is the highest-risk site: the rejected value embeds a
    // capability token, a consumer secret and a customer MSISDN.
    const client = new MpesaClient({ config: config(), securityEventSink: sink });
    await expect(client.stkPush({
      ...validSTK(),
      callBackURL: `https://${CALLBACK_SECRET}@127.0.0.1/hook?key=${FIXTURE_SECRET}&phone=${MSISDN}`,
      accountReference: MSISDN,
    })).rejects.toThrow();
    await flush();

    expect(events.length).toBeGreaterThan(0);
    const serialized = JSON.stringify(events);
    for (const event of events) {
      for (const key of Object.keys(event)) {
        expect(forbidden).not.toContain(key.toLowerCase());
      }
    }
    expect(serialized).not.toContain(FIXTURE_KEY);
    expect(serialized).not.toContain(FIXTURE_SECRET);
    expect(serialized).not.toContain(CALLBACK_SECRET);
    expect(serialized).not.toContain(MSISDN);
    expect(serialized).not.toContain("127.0.0.1");
    expect(serialized).not.toContain("/hook");
    expect(serialized).not.toContain("?key=");
  });

  it("keeps amountBucket coarse — a power-of-ten exponent, never the value", () => {
    expect(securityAmountBucket(100)).toBe(2);
    expect(securityAmountBucket(999)).toBe(2);
    expect(securityAmountBucket(1000)).toBe(3);
    expect(securityAmountBucket(1)).toBe(0);
    expect(securityAmountBucket(0)).toBeNull();
    expect(securityAmountBucket(-5)).toBeNull();
    expect(securityAmountBucket(Number.MAX_VALUE)).toBe(308);
    expect(securityAmountBucket("100")).toBeNull();
    expect(securityAmountBucket(Number.NaN)).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 2. Real detection sites → exact event names
// ---------------------------------------------------------------------------

describe("event name / trigger mapping", () => {
  it("callback_parse_rejected — async Result body decode failure", async () => {
    configureSecurityEventSink(sink);
    expect(() => parseAsyncResultJson("{")).toThrow();
    expect(() => parseAsyncResultBody("{")).toThrow();
    await flush();
    expect(events.map((e) => e.event)).toEqual([
      "callback_parse_rejected", "callback_parse_rejected",
    ]);
    expect(events[0]!.service).toBe("callback");
  });

  it("oversize_rejected — async Result body cap and gateway body cap", async () => {
    configureSecurityEventSink(sink);
    expect(() => parseAsyncResultJson("x".repeat((1 << 20) + 1))).toThrow();
    await flush();
    expect(events[0]!.event).toBe<SecurityEventName>("oversize_rejected");
    expect(events[0]!.statusCode).toBe(413);
    expect(events[0]!.service).toBe("callback");
  });

  it("oversize_rejected — business response Content-Length over the cap", async () => {
    configureSecurityEventSink(sink);
    const oversize = new Response("", {
      status: 200,
      headers: { "Content-Length": String((1 << 20) + 1) },
    });
    const client = new MpesaClient({
      config: config(),
      now: () => 1000,
      fetch: stagedFetch([token(), oversize]),
      securityEventSink: sink,
    });
    await expect(client.stkPush(validSTK())).rejects.toThrow();
    await flush();
    expect(events.map((e) => e.event)).toContain("oversize_rejected");
    expect(events.find((e) => e.event === "oversize_rejected")!.statusCode).toBe(413);
    expect(events.find((e) => e.event === "oversize_rejected")!.service).toBe("stk");
  });

  it("url_rejected — callback URL validation and untrusted OAuth base URL", async () => {
    configureSecurityEventSink(sink);
    const client = new MpesaClient({ config: config(), securityEventSink: sink });
    await expect(client.stkPush({
      ...validSTK(), callBackURL: "http://127.0.0.1/hook",
    })).rejects.toThrow();
    expect(() => new TokenManager({
      baseUrl: "https://evil.example.com",
      consumerKey: "k", consumerSecret: "s",
    })).toThrow();
    await flush();
    expect(events.map((e) => e.event)).toEqual(["url_rejected", "url_rejected"]);
    expect(events[0]!.service).toBe("callback");
    expect(events[1]!.service).toBe("oauth");
  });

  it("transaction_limit_rejected and daily_limit_rejected — fail-fast quota gates", async () => {
    configureSecurityEventSink(sink);
    const perTxn = new MpesaClient({
      config: config({ limits: { stk: { maxPerTransaction: 5 } } }),
      securityEventSink: sink,
    });
    await expect(perTxn.stkPush(validSTK())).rejects.toThrow(/per-transaction limit/);

    const perDay = new MpesaClient({
      config: config({
        trackDaily: true,
        limits: { stk: { maxPerTransaction: 1000, maxPerDay: 5 } },
      }),
      securityEventSink: sink,
    });
    await expect(perDay.stkPush(validSTK())).rejects.toThrow(/daily limit/);
    await flush();

    expect(events.map((e) => e.event)).toEqual([
      "transaction_limit_rejected", "daily_limit_rejected",
    ]);
    for (const event of events) {
      expect(event.service).toBe("stk");
      expect(event.statusCode).toBe(400);
      expect(event.outcome).toBe("rejected");
      // 100 KES -> 10^2, never 100.
      expect(event.amountBucket).toBe(2);
    }
  });

  it("unauthorized_retry + refresh_forced — 401.003.01 retry-once path", async () => {
    configureSecurityEventSink(sink);
    const client = new MpesaClient({
      config: config(),
      now: () => 1000,
      fetch: stagedFetch([
        token(),
        json({ errorCode: "401.003.01" }, 401),
        json({ access_token: "tok-fresh", expires_in: "3599" }),
        json({}),
      ]),
      securityEventSink: sink,
    });
    await expect(client.stkPush(validSTK())).resolves.toBeDefined();
    await flush();

    expect(events.map((e) => e.event)).toEqual([
      "unauthorized_retry", "refresh_forced",
    ]);
    const retry = events[0]!;
    expect(retry.service).toBe("stk");
    expect(retry.outcome).toBe("retried");
    expect(retry.statusCode).toBe(401);
    expect(retry.gatewayErrorCode).toBe("401.003.01");
    const forced = events[1]!;
    expect(forced.service).toBe("oauth");
    expect(forced.outcome).toBe("forced");
    // Cold start minted generation 1; the forced mint has not committed yet.
    expect(forced.generation).toBe(1);
  });

  it("refresh_rate_limited — OAuth throttle after three failures", async () => {
    configureSecurityEventSink(sink);
    const tm = new TokenManager({
      baseUrl: "https://sandbox.safaricom.co.ke",
      consumerKey: "k",
      consumerSecret: "s",
      now: () => 1000,
      fetch: (async () => {
        throw new Error("offline");
      }) as unknown as typeof globalThis.fetch,
    });
    for (let i = 0; i < 3; i++) {
      await expect(tm.getToken()).rejects.toBeInstanceOf(NotDispatchedError);
    }
    await expect(tm.getToken()).rejects.toMatchObject({ statusCode: 429 });
    await flush();

    expect(events.map((e) => e.event)).toEqual(["refresh_rate_limited"]);
    const event = events[0]!;
    expect(event.service).toBe("oauth");
    expect(event.outcome).toBe("rate_limited");
    expect(event.statusCode).toBe(429);
    expect(event.generation).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 3. Ordering, opt-in isolation, fault tolerance
// ---------------------------------------------------------------------------

describe("sink semantics", () => {
  it("sequence is atomic, monotonic and consecutive across sites", async () => {
    configureSecurityEventSink(sink);
    expect(() => parseAsyncResultJson("{")).toThrow();
    expect(() => parseAsyncResultBody("{")).toThrow();
    expect(() => new TokenManager({
      baseUrl: "https://evil.example.com", consumerKey: "k", consumerSecret: "s",
    })).toThrow();
    await flush();
    expect(events).toHaveLength(3);
    const first = events[0]!.sequence;
    expect(events.map((e) => e.sequence)).toEqual([first, first + 1, first + 2]);
  });

  it("no sink means zero events and zero injected observer calls", async () => {
    configureSecurityEventSink(null);
    expect(() => parseAsyncResultJson("{")).toThrow();
    expect(() => new TokenManager({
      baseUrl: "https://evil.example.com", consumerKey: "k", consumerSecret: "s",
    })).toThrow();
    const client = new MpesaClient({ config: config() });
    await expect(client.stkPush({
      ...validSTK(), callBackURL: "http://127.0.0.1/hook",
    })).rejects.toThrow();
    await flush();
    expect(events).toHaveLength(0);
  });

  it("a throwing (sync or async) sink cannot change the caller's outcome", async () => {
    const boom: SecurityEventSink = () => {
      throw new Error("sink is broken");
    };
    configureSecurityEventSink(boom);
    const client = new MpesaClient({ config: config(), securityEventSink: boom });

    // A rejected request still rejects with its ORIGINAL validation error.
    await expect(client.stkPush({
      ...validSTK(), callBackURL: "http://127.0.0.1/hook",
    })).rejects.toThrow(/internal or private IP/);

    // A successful request still succeeds even while the sink throws.
    const okFetch = stagedFetch([token(), json({})]);
    const okClient = new MpesaClient({
      config: config(), now: () => 1000, fetch: okFetch, securityEventSink: boom,
    });
    await expect(okClient.stkPush(validSTK())).resolves.toBeDefined();
    await flush();
  });

  it("an async sink that REJECTS does not become an unhandled rejection", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const rejecting = (() => Promise.reject(new Error("async sink boom"))) as unknown as SecurityEventSink;
      configureSecurityEventSink(rejecting);
      expect(() => parseAsyncResultJson("{")).toThrow();
      await flush();
      await new Promise((resolve) => setTimeout(resolve, 0));
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(unhandled).toHaveLength(0);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("a sink registered by a client survives construction of a sink-less client", async () => {
    // Documented process-wide rule (Python parity): constructing a client
    // WITHOUT a sink does not clear another client's registration.
    configureSecurityEventSink(sink);
    const noSink = new MpesaClient({ config: config() });
    void noSink;
    expect(() => parseAsyncResultJson("{")).toThrow();
    await flush();
    expect(events).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// 4. Events this engine cannot observe (documented, never invented)
// ---------------------------------------------------------------------------

describe("not wired in TypeScript", () => {
  it("callback_token_mismatch — a real wrong-token comparison emits nothing", async () => {
    configureSecurityEventSink(sink);
    // Exercise the actual detection candidate: callbackTokenEqual with a
    // wrong (same-length) token returns false, but src/callback-token.ts
    // emits no security event — the comparison is a pure predicate the
    // CALLER's endpoint gate observes, not an SDK detection site.
    expect(callbackTokenEqual("expected-token-0001", "wrong-token-0000001")).toBe(false);
    expect(callbackTokenEqual("expected-token-0001", "expected-token-0001")).toBe(true);
    await flush();
    expect(events).toEqual([]);
  });

  it("tls_pin_failed is Go-only — the TLS-downgrade guard fires but emits no pin event", async () => {
    configureSecurityEventSink(sink);
    // Exercise the real guard site: stubbing the process-wide disable switch
    // makes TokenManager construction fail closed. The stub is vitest-managed
    // (vi.stubEnv, undone in afterEach) so this file contains no direct
    // process.env assignment — and it exercises the guard's detection path
    // only: NO network connection is ever made, so no TLS session exists to
    // downgrade. That refusal is a configuration gate, not an SPKI
    // pin-verification failure, so no tls_pin_failed (or any other) event is
    // emitted for it.
    vi.stubEnv("NODE_TLS_REJECT_UNAUTHORIZED", "0");
    expect(() => new TokenManager({
      baseUrl: "https://sandbox.safaricom.co.ke",
      consumerKey: "k", consumerSecret: "s",
    })).toThrow(/NODE_TLS_REJECT_UNAUTHORIZED/);
    await flush();
    expect(events.map((e) => e.event)).not.toContain("tls_pin_failed");
    expect(events).toEqual([]);
  });
});
