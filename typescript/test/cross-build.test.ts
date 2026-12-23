/**
 * Dual-package (ESM + CJS) build-level contract: a client compiled in one
 * module format must accept canonical enum instances created by the other
 * build, even though the two copies have distinct class objects (so
 * `instanceof MpesaEnum` cannot work across builds). Also verifies forged
 * plain objects and wireKey/value mismatches stay rejected.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

interface EnumLike {
  readonly value: string;
  readonly wireKey: string;
}

interface EnumClass {
  new (value: string, wireKey?: string): EnumLike;
}

interface ClientLike {
  stkPush(req: Record<string, unknown>): Promise<{ CheckoutRequestID?: string }>;
  b2cPayout(req: Record<string, unknown>): Promise<Record<string, unknown>>;
}

interface ClientCtor {
  new (opts: {
    config: unknown;
    fetch: typeof globalThis.fetch;
    now: () => number;
  }): ClientLike;
}

interface EsmSdk {
  TransactionType: EnumClass & { PayBillOnline: EnumLike };
  CommandID: EnumClass & { BusinessPayment: EnumLike; PayBill: EnumLike };
  MpesaClient: ClientCtor;
  Config: new (opts: Record<string, unknown>) => unknown;
  Environment: { SANDBOX: unknown };
}

interface CjsSdk extends EsmSdk {
  MpesaEnum: abstract new (...args: never[]) => unknown;
}

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const DIST_ESM = join(ROOT, "dist", "index.js");
const DIST_CJS = join(ROOT, "dist", "cjs", "index.js");
const DIST_CJS_PACKAGE = join(ROOT, "dist", "cjs", "package.json");

function ensureFreshDist(): void {
  const targets = [DIST_ESM, DIST_CJS, DIST_CJS_PACKAGE];
  let stale = targets.some((target) => !existsSync(target));
  if (!stale) {
    const oldestDist = Math.min(...targets.map((target) => statSync(target).mtimeMs));
    const srcDir = join(ROOT, "src");
    const newestSrc = Math.max(
      ...readdirSync(srcDir)
        .filter((file) => file.endsWith(".ts"))
        .map((file) => statSync(join(srcDir, file)).mtimeMs),
    );
    stale = newestSrc > oldestDist;
  }
  if (!stale) return;

  const tsc = join(ROOT, "node_modules", "typescript", "bin", "tsc");
  try {
    execFileSync(process.execPath, [tsc, "-p", "tsconfig.json"], { cwd: ROOT, stdio: "pipe" });
    execFileSync(process.execPath, [tsc, "-p", "tsconfig.cjs.json"], { cwd: ROOT, stdio: "pipe" });
    execFileSync(process.execPath, [join(ROOT, "scripts", "write-cjs-package.mjs")], {
      cwd: ROOT,
      stdio: "pipe",
    });
  } catch (err) {
    const error = err as { stdout?: unknown; stderr?: unknown };
    throw new Error(
      `cross-build test failed to build dist: ${String(error.stderr ?? "")}${String(error.stdout ?? "")}`,
    );
  }
}

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

let esm: EsmSdk;
let cjs: CjsSdk;
let importedEsm: unknown;

beforeAll(async () => {
  ensureFreshDist();
  importedEsm = await import(/* @vite-ignore */ pathToFileURL(DIST_ESM).href);
  esm = importedEsm as EsmSdk;
  const require = createRequire(import.meta.url);
  cjs = require(DIST_CJS) as CjsSdk;
}, 180_000);

describe("ESM <-> CJS dual-build enum interop", () => {
  const configFor = (mod: EsmSdk) =>
    new mod.Config({
      consumerKey: "test-key",
      consumerSecret: "test-secret",
      shortcode: "174379",
      passkey: "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919",
      environment: mod.Environment.SANDBOX,
    });

  function clientWithBodies(mod: EsmSdk, bodies: Record<string, unknown>[]) {
    const fetchStub = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (new URL(url).pathname === "/oauth/v1/generate") {
        return jsonResponse({ access_token: "tok-abc123", expires_in: "3599", token_type: "Bearer" });
      }
      bodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return jsonResponse({
        MerchantRequestID: "mr",
        CheckoutRequestID: "ws_CO_1",
        ResponseCode: "0",
        ResponseDescription: "ok",
        CustomerMessage: "ok",
        OriginatorConversationID: "o-1",
        ConversationID: "AG_1",
      });
    }) as unknown as typeof globalThis.fetch;
    return new mod.MpesaClient({
      config: configFor(mod),
      fetch: fetchStub,
      now: () => new Date("2021-06-28T09:24:08Z").getTime(),
    });
  }

  it("the two builds really have separate MpesaEnum class identities", () => {
    // Guards the test's premise: a plain instanceof check would fail here.
    expect(esm.TransactionType.PayBillOnline instanceof cjs.MpesaEnum).toBe(false);
  });

  it("CJS client accepts ESM enum instances and serializes validated wire strings", async () => {
    const bodies: Record<string, unknown>[] = [];
    const client = clientWithBodies(cjs, bodies);

    await client.stkPush({
      transactionType: esm.TransactionType.PayBillOnline,
      amount: 1,
      partyA: "254722000000",
      phoneNumber: "254722111111",
      callBackURL: "https://mydomain.com/path",
      accountReference: "accountref",
      transactionDesc: "txndesc",
    });
    await client.b2cPayout({
      initiatorName: "testapi",
      securityCredential: "cred",
      commandID: esm.CommandID.BusinessPayment,
      amount: 100,
      partyA: "600992",
      partyB: "254705912645",
      remarks: "refund",
      queueTimeOutURL: "https://mydomain.com/timeout",
      resultURL: "https://mydomain.com/result",
    });

    expect(bodies[0]?.["TransactionType"]).toBe("CustomerPayBillOnline");
    expect(typeof bodies[0]?.["TransactionType"]).toBe("string");
    expect(bodies[1]?.["CommandID"]).toBe("BusinessPayment");
    expect(typeof bodies[1]?.["CommandID"]).toBe("string");
  });

  it("CJS client still rejects forged objects and wireKey mismatches from the ESM build", async () => {
    const bodies: Record<string, unknown>[] = [];
    const client = clientWithBodies(cjs, bodies);
    const base = {
      initiatorName: "testapi",
      securityCredential: "cred",
      amount: 100,
      partyA: "600992",
      partyB: "254705912645",
      remarks: "refund",
      queueTimeOutURL: "https://mydomain.com/timeout",
      resultURL: "https://mydomain.com/result",
    };
    const forged = { value: "BusinessPayment", wireKey: "BusinessPayment" };
    const mismatch = new esm.CommandID("BusinessPayment", "WIRE-INJECTED");

    await expect(
      client.b2cPayout({ ...base, commandID: forged }),
    ).rejects.toThrow(/CommandID/);
    await expect(
      client.b2cPayout({ ...base, commandID: mismatch }),
    ).rejects.toThrow(/CommandID/);
    expect(bodies).toHaveLength(0);
  });

  it("ESM client accepts CJS enum instances (symmetric)", async () => {
    const bodies: Record<string, unknown>[] = [];
    const client = clientWithBodies(esm, bodies);
    await client.stkPush({
      transactionType: cjs.TransactionType.PayBillOnline,
      amount: 1,
      partyA: "254722000000",
      phoneNumber: "254722111111",
      callBackURL: "https://mydomain.com/path",
      accountReference: "accountref",
      transactionDesc: "txndesc",
    });
    expect(bodies[0]?.["TransactionType"]).toBe("CustomerPayBillOnline");
  });
});
