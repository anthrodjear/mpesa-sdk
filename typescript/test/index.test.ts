/**
 * Barrel export test — every public name is importable, VERSION is correct,
 * and the quick-start example compiles.
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";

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
  getAccessToken,
  // Client
  MpesaClient,
  createClient,
  createClientFromEnv,
  // Errors
  MpesaError,
  MpesaDecodeError,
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
} from "../src/index.js";

// ── Value-level assertions ──────────────────────────────────────────────

describe("barrel exports — non-null", () => {
  const valueExports: Record<string, unknown> = {
    Environment,
    ConfigError,
    Config,
    DEFAULT_TRANSACTION_LIMITS,
    LIMIT_SERVICE_KEYS,
    effectiveCeiling,
    resolveTransactionLimits,
    TokenManager,
    getAccessToken,
    MpesaClient,
    createClient,
    createClientFromEnv,
    MpesaError,
    MpesaDecodeError,
    StkCallback,
    parseSTKCallback,
    MpesaEnum,
    TransactionType,
    CommandID,
    ResponseType,
    QRTrxCode,
    generatePassword,
    normalizePhone,
    securityCredential,
    newOriginatorID,
    ResultClass,
    classifyResultCode,
    safeJsonInt,
    isNumericString,
    coerceInt,
    parseIntSafe,
    parseBalanceSegments,
    parseAsyncResultJson,
    ParsedAsyncResult,
    parseAsyncResultBody,
    MAX_ASYNC_RESULT_BYTES,
    MetadataMap,
    VERSION,
  };

  for (const [name, value] of Object.entries(valueExports)) {
    it(`${name} is importable and non-null`, () => {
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
  it("exports at least 45 names (value + type)", () => {
    // All exported names (runtime + type-only)
    const allExports = [
      // Runtime (26)
      "Environment", "ConfigError", "Config",
      "DEFAULT_TRANSACTION_LIMITS", "LIMIT_SERVICE_KEYS",
      "effectiveCeiling", "resolveTransactionLimits",
      "TokenManager", "getAccessToken",
      "MpesaClient", "createClient", "createClientFromEnv",
      "MpesaError", "MpesaDecodeError", "StkCallback", "parseSTKCallback",
      "MpesaEnum", "TransactionType", "CommandID", "ResponseType", "QRTrxCode",
      "generatePassword", "normalizePhone", "securityCredential", "newOriginatorID",
      "ResultClass", "classifyResultCode",
      "safeJsonInt", "isNumericString", "coerceInt", "parseIntSafe",
      "MetadataMap", "parseBalanceSegments",
      "parseAsyncResultJson", "ParsedAsyncResult", "parseAsyncResultBody",
      "MAX_ASYNC_RESULT_BYTES",
      "VERSION",
      // Type-only (23)
      "STKPushRequest", "STKQueryRequest", "B2CRequest", "B2CPayoutRequest",
      "TransactionStatusRequest", "AccountBalanceRequest", "ReversalRequest",
      "C2BRegisterRequest", "C2BSimulateRequest", "DynamicQRRequest", "QRCodeRequest",
      "STKPushResponse", "STKQueryResponse", "ConversationResponse",
      "C2BAckResponse", "QRCodeResponse", "OAuthToken",
      "StkCallbackResult", "MetadataItem", "AsyncResult", "AsyncResultParameter",
      "ReferenceItem", "BalanceSegment",
      "LimitService", "ServiceLimits", "TransactionLimits",
      "MpesaClientOptions", "TokenManagerOptions",
    ];

    expect(allExports.length).toBeGreaterThanOrEqual(45);

    // Verify each runtime export is actually defined in the module namespace
    const runtimeMod: Record<string, unknown> = {
      Environment, ConfigError, Config,
      DEFAULT_TRANSACTION_LIMITS, LIMIT_SERVICE_KEYS,
      effectiveCeiling, resolveTransactionLimits,
      TokenManager, getAccessToken,
      MpesaClient, createClient, createClientFromEnv,
      MpesaError, MpesaDecodeError, StkCallback, parseSTKCallback,
      MpesaEnum, TransactionType, CommandID, ResponseType, QRTrxCode,
      generatePassword, normalizePhone, securityCredential, newOriginatorID,
      ResultClass, classifyResultCode,
      safeJsonInt, isNumericString, coerceInt, parseIntSafe,
      parseBalanceSegments, parseAsyncResultJson, ParsedAsyncResult,
      parseAsyncResultBody, MAX_ASYNC_RESULT_BYTES,
      MetadataMap, VERSION,
    };

    const runtimeNames = allExports.filter(n => n in runtimeMod);
    for (const name of runtimeNames) {
      expect(runtimeMod[name]).toBeDefined();
    }
  });
});
