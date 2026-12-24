/**
 * @mpesa-sdk/core — TypeScript client for Safaricom's Daraja M-Pesa API.
 *
 * Twelve endpoints covered:
 * {@link MpesaClient.stkPush | STK Push},
 * {@link MpesaClient.stkQuery | STK Query},
 * {@link MpesaClient.b2cPayout | B2C},
 * {@link MpesaClient.c2bRegisterURL | C2B Register},
 * {@link MpesaClient.c2bSimulate | C2B Simulate},
 * {@link MpesaClient.transactionStatus | Transaction Status},
 * {@link MpesaClient.reversal | Reversal},
 * {@link MpesaClient.accountBalance | Account Balance},
 * {@link MpesaClient.generateQRCode | Dynamic QR},
 * {@link MpesaClient.b2bPayment | B2B Express Checkout},
 * {@link MpesaClient.taxRemittance | Tax Remittance},
 * {@link MpesaClient.billRegister | Bill Manager}
 * (register / query / update / delete).
 *
 * Quick-start:
 * ```ts
 * import { MpesaClient, TransactionType } from "@mpesa-sdk/core";
 *
 * const client = MpesaClient.fromEnv();
 *
 * const stkResp = await client.stkPush({
 *   phoneNumber: "+254712345678",
 *   amount:      100,
 *   accountReference: "Order 42",
 *   transactionDesc:  "test",
 *   transactionType: TransactionType.PayBillOnline, // wire "CustomerPayBillOnline"
 *   partyA: "+254712345678",
 *   callBackURL: "https://example.com/callback",
 * });
 * ```
 *
 * ## Safety notes
 *
 * - **Indeterminate results never auto-fail.** When Daraja returns a
 *   timeout, `ResultClass.INDETERMINATE`, or a callback status that is
 *   neither success nor failure, the SDK surfaces the raw result
 *   verbatim — callers must reconcile externally.
 * - **Callbacks are unsigned.** Daraja sends NO signature to verify.
 *   Binding on CheckoutRequestID is a dedup/idempotency control, not origin
 *   authentication — settle only via {@link MpesaClient.stkQuery} bound to
 *   your stored CheckoutRequestID; see the bearer-capability bullet below
 *   for endpoint gating, and reserve IP allowlisting for defense-in-depth.
 * - **Parse callback bodies with {@link parseSTKCallback}** — malformed or
 *   hostile bodies surface as typed {@link MpesaDecodeError}s, never as raw
 *   `SyntaxError`/`TypeError` escaping the {@link MpesaError} contract.
 * - **Callback URLs are bearer capabilities.** Embed
 *   {@link newCallbackToken} in your CallBackURL path and gate hits with
 *   {@link callbackTokenEqual}; a hit proves URL knowledge only — never
 *   settle from a callback body. Reconcile via {@link MpesaClient.stkQuery}
 *   bound to your CheckoutRequestID, and scrub tokens from access logs/APM.
 * - **Secrets are redacted in representations.** {@link Config.toString},
 *   {@link Config.toJSON}, and {@link Config.logSafe} omit
 *   `consumerSecret` and `passkey` entirely, while `consumerKey` renders
 *   MASKED (first-4/last-4, e.g. `abcd...wxyz`). Never log the raw
 *   {@link Config} object.
 * - **Gateway error bodies never ride along in exceptions.** A non-2xx
 *   response whose body is not a Daraja error envelope yields the generic
 *   "unexpected error response from gateway"; the raw bytes reach you ONLY
 *   through the opt-in `errorLogger` option on {@link MpesaClientOptions}.
 *
 * @packageDocumentation
 */

// ── Config ──────────────────────────────────────────────────────────────
export { Environment, ConfigError, Config } from "./config.js";

// ── Limits (configurable transaction ceilings) ──────────────────────────
export {
  DEFAULT_TRANSACTION_LIMITS,
  LIMIT_SERVICE_KEYS,
  effectiveCeiling,
  resolveTransactionLimits,
} from "./limits.js";
export type {
  LimitService,
  PartialTransactionLimits,
  ServiceLimits,
  TransactionLimits,
} from "./limits.js";

// ── Auth ────────────────────────────────────────────────────────────────
export { TokenManager, NotDispatchedError, getAccessToken } from "./auth.js";
export type { TokenManagerOptions } from "./auth.js";

// ── Client ──────────────────────────────────────────────────────────────
export { MpesaClient, createClient, createClientFromEnv } from "./client.js";
export type { MpesaClientOptions, CallOptions } from "./client.js";

// ── Security observability ──────────────────────────────────────────────
export { configureSecurityEventSink } from "./types.js";
export type {
  SecurityEvent,
  SecurityEventName,
  SecurityEventSink,
} from "./types.js";

// ── Errors ──────────────────────────────────────────────────────────────
export { MpesaError, MpesaDecodeError, ClientClosedError, scrubPiiFromMessage } from "./errors.js";
export type { ErrorLogger } from "./errors.js";

// ── Callbacks (STK Push ingestion) ──────────────────────────────────────
export { StkCallback, parseSTKCallback } from "./callbacks.js";

// ── Enums ───────────────────────────────────────────────────────────────
export {
  MpesaEnum,
  TransactionType,
  CommandID,
  ResponseType,
  QRTrxCode,
} from "./enums.js";

// ── Helpers ─────────────────────────────────────────────────────────────
export {
  generatePassword,
  normalizePhone,
  securityCredential,
  newOriginatorID,
  logSafeRequest,
} from "./helpers.js";

// ── Callback tokens ─────────────────────────────────────────────────────
export { callbackTokenEqual, newCallbackToken } from "./callback-token.js";

// ── Classification ──────────────────────────────────────────────────────
export { ResultClass, classifyResultCode } from "./classification.js";

// ── Coercion ────────────────────────────────────────────────────────────
export {
  safeJsonInt,
  isNumericString,
  coerceInt,
  parseIntSafe,
} from "./coercion.js";

// ── Types (request / response interfaces + helpers) ─────────────────────
// Runtime exports (classes, functions, consts)
export {
  MetadataMap,
  parseBalanceSegments,
  isAccepted,
  parseAsyncResult,
  parseAsyncResultJson,
  ParsedAsyncResult,
  parseAsyncResultBody,
  MAX_ASYNC_RESULT_BYTES,
} from "./types.js";

// Type-only exports (interfaces)
export type {
  // Request types
  STKPushRequest,
  STKQueryRequest,
  B2CRequest,
  /** Alias for {@link B2CRequest} — identical wire output. */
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
  /** Alias for {@link DynamicQRRequest} — identical wire output. */
  QRCodeRequest,
  // Response types
  STKPushResponse,
  STKQueryResponse,
  ConversationResponse,
  BillAckResponse,
  C2BAckResponse,
  QRCodeResponse,
  OAuthToken,
  // Callback & metadata helpers
  StkCallbackResult,
  MetadataItem,
  AsyncResult,
  AsyncResultEnvelope,
  AsyncResultParameter,
  ReferenceItem,
  BalanceSegment,
} from "./types.js";

// ── Version ─────────────────────────────────────────────────────────────
/** SDK version — kept in sync with package.json. */
export const VERSION = "1.0.0";
