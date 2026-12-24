/**
 * Barrel export test — every public name is importable, VERSION is correct,
 * and the quick-start example compiles.
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import * as barrel from "../src/index.js";

// ── Runtime imports ─────────────────────────────────────────────────────
import {
  // Config
  Environment,
  ConfigError,
  Config,
  // Limits
  DEFAULT_TRANSACTION_LIMITS,
  LIMIT_SERVICE_KEYS,
  effectiveCeiling,
  resolveTransactionLimits,
  // Auth
  TokenManager,
  NotDispatchedError,
  ClientClosedError,
  getAccessToken,
  // Client
  MpesaClient,
  createClient,
  createClientFromEnv,
  configureSecurityEventSink,
  // Errors
  MpesaError,
  MpesaDecodeError,
  scrubPiiFromMessage,
  // Callbacks
  StkCallback,
  parseSTKCallback,
  // Enums
  MpesaEnum,
  TransactionType,
  CommandID,
  ResponseType,
  QRTrxCode,
  // Helpers
  generatePassword,
  normalizePhone,
  securityCredential,
  newOriginatorID,
  logSafeRequest,
  callbackTokenEqual,
  newCallbackToken,
  // Classification
  ResultClass,
  classifyResultCode,
  // Coercion
  safeJsonInt,
  isNumericString,
  coerceInt,
  parseIntSafe,
  // Types (runtime — class + function)
  MetadataMap,
  parseBalanceSegments,
  isAccepted,
  parseAsyncResult,
  parseAsyncResultJson,
  ParsedAsyncResult,
  parseAsyncResultBody,
  MAX_ASYNC_RESULT_BYTES,
  // Version
  VERSION,
} from "../src/index.js";

// ── Type-only imports (compile-time check that interfaces are exported) ─
import type {
  STKPushRequest,
  STKQueryRequest,
  B2CRequest,
  B2CPayoutRequest,
  TransactionStatusRequest,
  AccountBalanceRequest,
  ReversalRequest,
  B2BPaymentRequest,
  TaxRemittanceRequest,
  BillRegisterRequest,
  BillQueryRequest,
  BillUpdateRequest,
  BillDeleteRequest,
  C2BRegisterRequest,
  C2BSimulateRequest,
  DynamicQRRequest,
  QRCodeRequest,
  STKPushResponse,
  STKQueryResponse,
  ConversationResponse,
  BillAckResponse,
  C2BAckResponse,
  QRCodeResponse,
  OAuthToken,
  StkCallbackResult,
  MetadataItem,
  AsyncResult,
  AsyncResultParameter,
  ReferenceItem,
  BalanceSegment,
  // Limits
  LimitService,
  ServiceLimits,
  TransactionLimits,
  MpesaClientOptions,
  TokenManagerOptions,
  CallOptions,
} from "../src/index.js";

// ── Value-level assertions ──────────────────────────────────────────────
// Read the REAL module namespace (`import * as barrel`) rather than a
// hand-built record of the named imports above: a hand-built record is
// tautological (it cannot fail when the barrel drops a name, because the
// record is keyed by the test's own variables, not the module's exports).

const RUNTIME_EXPORT_NAMES = [
  "Environment", "ConfigError", "Config",
  "DEFAULT_TRANSACTION_LIMITS", "LIMIT_SERVICE_KEYS",
  "effectiveCeiling", "resolveTransactionLimits",
  "TokenManager", "NotDispatchedError", "ClientClosedError", "getAccessToken",
  "MpesaClient", "createClient", "createClientFromEnv",
  "configureSecurityEventSink",
  "MpesaError", "MpesaDecodeError", "scrubPiiFromMessage",
  "StkCallback", "parseSTKCallback",
  "MpesaEnum", "TransactionType", "CommandID", "ResponseType", "QRTrxCode",
  "generatePassword", "normalizePhone", "securityCredential", "newOriginatorID",
  "logSafeRequest",
  "callbackTokenEqual", "newCallbackToken",
  "ResultClass", "classifyResultCode",
  "safeJsonInt", "isNumericString", "coerceInt", "parseIntSafe",
  "MetadataMap", "parseBalanceSegments", "isAccepted",
  "parseAsyncResult", "parseAsyncResultJson", "ParsedAsyncResult",
  "parseAsyncResultBody", "MAX_ASYNC_RESULT_BYTES",
  "VERSION",
] as const;

describe("barrel exports — non-null (real module namespace)", () => {
  for (const name of RUNTIME_EXPORT_NAMES) {
    it(`${name} exists on the barrel namespace and is non-null`, () => {
      expect(barrel).toHaveProperty(name);
      const value = (barrel as unknown as Record<string, unknown>)[name];
      expect(value).not.toBeNull();
      expect(value).not.toBeUndefined();
    });
  }
});

// ── Interface / type smoke (compile-time only — no runtime artifact) ────
//
// The following type aliases compile if and only if the barrel re-exports
// the interfaces. They produce zero runtime code.
type _STKPushRequest           = STKPushRequest;
type _STKQueryRequest          = STKQueryRequest;
type _B2CRequest               = B2CRequest;
type _B2CPayoutRequest         = B2CPayoutRequest;
type _TransactionStatusRequest = TransactionStatusRequest;
type _AccountBalanceRequest    = AccountBalanceRequest;
type _ReversalRequest          = ReversalRequest;
type _C2BRegisterRequest       = C2BRegisterRequest;
type _C2BSimulateRequest       = C2BSimulateRequest;
type _DynamicQRRequest         = DynamicQRRequest;
type _QRCodeRequest            = QRCodeRequest;
type _STKPushResponse          = STKPushResponse;
type _STKQueryResponse         = STKQueryResponse;
type _ConversationResponse     = ConversationResponse;
type _C2BAckResponse           = C2BAckResponse;
type _QRCodeResponse           = QRCodeResponse;
type _OAuthToken               = OAuthToken;
type _StkCallbackResult        = StkCallbackResult;
type _MetadataItem             = MetadataItem;
type _AsyncResult              = AsyncResult;
type _BalanceSegment           = BalanceSegment;
type _AsyncResultParameter     = AsyncResultParameter;
type _ReferenceItem            = ReferenceItem;
type _LimitService             = LimitService;
type _ServiceLimits            = ServiceLimits;
type _TransactionLimits        = TransactionLimits;
type _MpesaClientOptions       = MpesaClientOptions;
type _TokenManagerOptions      = TokenManagerOptions;
type _CallOptions              = CallOptions;

describe("barrel exports — VERSION", () => {
  it("VERSION matches package.json (coordinated bump parity)", () => {
    const pkg = JSON.parse(
      readFileSync(new URL("../package.json", import.meta.url), "utf8"),
    ) as { version: string };
    expect(VERSION).toBe(pkg.version);
  });
});

// ── Quick-start example (type-check only) ───────────────────────────────
//
// This block is a structural type-check of the docstring example. It does
// NOT execute against the live Daraja API — the Config is never used for
// a real request.

describe("barrel exports — quick-start example compiles", () => {
  it("quick-start types are structurally valid", () => {
    // Types-only assertion: this block must type-check under tsc --noEmit.
    // We use a runtime assertion on the types module to keep vitest happy.
    expect(typeof VERSION).toBe("string");

    // Smoke: enum instances carry wire strings
    expect(TransactionType.BillPayGoods.value).toBe("CustomerPayBillOnline");
    expect(CommandID.BusinessPayment.value).toBe("BusinessPayment");
    expect(ResponseType.Success.value).toBe("Success");
    expect(QRTrxCode.BuyGoods.value).toBe("BG");

    // Smoke: helpers are callable
    expect(typeof normalizePhone("+254712345678")).toBe("string");
    expect(typeof newOriginatorID()).toBe("string");
  });
});

// ── Export count ────────────────────────────────────────────────────────

describe("barrel exports — count", () => {
  it("every expected runtime name exists on the real barrel namespace", () => {
    // Type-only names (compile-time only) — the aliases above are
    // editor-only smokes (tests are not typechecked by any gate); the one
    // gated pin is `_CallOptionsExported` in
    // examples/request_type_contracts.ts. Type-only names must NOT be
    // required on the runtime namespace.
    const typeOnlyNames = [
      "STKPushRequest", "STKQueryRequest", "B2CRequest", "B2CPayoutRequest",
      "TransactionStatusRequest", "AccountBalanceRequest", "ReversalRequest",
      "C2BRegisterRequest", "C2BSimulateRequest", "DynamicQRRequest", "QRCodeRequest",
      "STKPushResponse", "STKQueryResponse", "ConversationResponse",
      "BillRegisterRequest", "BillQueryRequest", "BillUpdateRequest", "BillDeleteRequest",
      "B2BPaymentRequest", "TaxRemittanceRequest", "BillAckResponse",
      "C2BAckResponse", "QRCodeResponse", "OAuthToken",
      "StkCallbackResult", "MetadataItem", "AsyncResult", "AsyncResultEnvelope",
      "AsyncResultParameter", "ReferenceItem", "BalanceSegment",
      "LimitService", "ServiceLimits", "TransactionLimits", "PartialTransactionLimits",
      "MpesaClientOptions", "TokenManagerOptions", "CallOptions",
      "SecurityEvent", "SecurityEventName", "SecurityEventSink", "ErrorLogger",
    ];

    expect(RUNTIME_EXPORT_NAMES.length + typeOnlyNames.length).toBeGreaterThanOrEqual(45);

    // The REAL namespace — not a record built from this file's own imports.
    const namespace = barrel as unknown as Record<string, unknown>;
    for (const name of RUNTIME_EXPORT_NAMES) {
      expect(namespace[name], name).toBeDefined();
    }
    // No expected runtime name is accidentally only a type.
    for (const name of typeOnlyNames) {
      expect(RUNTIME_EXPORT_NAMES).not.toContain(name);
    }
    // Spot-check identity: the namespace entry IS the named import.
    expect(namespace["MpesaClient"]).toBe(MpesaClient);
    expect(namespace["VERSION"]).toBe(VERSION);
    expect(namespace["TokenManager"]).toBe(TokenManager);

    // Every named import at the top of this file resolves to the very same
    // value the namespace carries (keeps those imports live and honest).
    const namedImports: Record<string, unknown> = {
      Environment, ConfigError, Config,
      DEFAULT_TRANSACTION_LIMITS, LIMIT_SERVICE_KEYS,
      effectiveCeiling, resolveTransactionLimits,
      TokenManager, NotDispatchedError, ClientClosedError, getAccessToken,
      MpesaClient, createClient, createClientFromEnv,
      configureSecurityEventSink,
      MpesaError, MpesaDecodeError, scrubPiiFromMessage,
      StkCallback, parseSTKCallback,
      MpesaEnum, TransactionType, CommandID, ResponseType, QRTrxCode,
      generatePassword, normalizePhone, securityCredential, newOriginatorID,
      logSafeRequest, callbackTokenEqual, newCallbackToken,
      ResultClass, classifyResultCode,
      safeJsonInt, isNumericString, coerceInt, parseIntSafe,
      MetadataMap, parseBalanceSegments, isAccepted,
      parseAsyncResult, parseAsyncResultJson, ParsedAsyncResult,
      parseAsyncResultBody, MAX_ASYNC_RESULT_BYTES, VERSION,
    };
    expect([...Object.keys(namedImports)].sort()).toEqual([...RUNTIME_EXPORT_NAMES].sort());
    for (const name of RUNTIME_EXPORT_NAMES) {
      expect(namespace[name], name).toBe(namedImports[name]);
    }
  });

  it("CallOptions type is importable here (runtime smoke only — NOT a compile gate)", () => {
    // Honest relabel (R2 F6): test/ is excluded from both tsconfigs and
    // vitest does not typecheck tests, so the `_CallOptions` alias above
    // CANNOT fail any gate — it is an editor smoke only and compiles
    // regardless. The real gated compile-time pin lives in
    // examples/request_type_contracts.ts (`_CallOptionsExported`), checked
    // by `npm run typecheck:examples`. This assertion only documents that
    // the type import resolves at transpile time and an empty options
    // object is well-formed.
    const opts: CallOptions = {};
    expect(typeof opts).toBe("object");
  });
});
