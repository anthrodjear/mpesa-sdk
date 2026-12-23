/**
 * SDK wire types — request payloads, response envelopes, callback shapes,
 * and async-result structures. Mirrors Go (go/*.go) and Python
 * (python/mpesa/*.py) reference implementations.
 *
 * **Naming rules**:
 * - Request properties use camelCase (TypeScript convention).
 * - Response/callback properties use PascalCase (matching JSON wire keys).
 * - All intentional misspellings are preserved and annotated.
 *
 * **`exactOptionalPropertyTypes`**: When constructing objects with optional
 * fields, use conditional spread to avoid assigning `undefined`:
 * ```ts
 * { ...base, ...(occasion !== undefined && { occasion }) }
 * ```
 *
 * @packageDocumentation
 */

// ─── Section 1: Enums (import + re-export) ───────────────────────────────────
import {
  TransactionType,
  CommandID,
  ResponseType,
  QRTrxCode,
} from "./enums.js";
export { TransactionType, CommandID, ResponseType, QRTrxCode };
import {
  coerceAmount,
  coerceOpaqueWireString,
  coerceWireInt,
  coerceWireString,
} from "./coercion.js";
import { ResultClass, classifyResultCode } from "./classification.js";
import {
  MpesaDecodeError,
  decodeJsonObject,
  scrubRenderText,
} from "./errors.js";
import { bodyTooLargeError } from "./_bounded-read.js";

// ─── Section 1b: opt-in security event sink ──────────────────────────────────
//
// Dependency-free, process-wide observer for a CLOSED set of non-secret
// operational facts. Mirrors python/mpesa/config.py (`SecurityEvent`,
// `_SecurityEventEmitter`, `configure_security_event_sink`) and go/config.go
// (`SecurityEvent`, `SecurityEventSink`). Registration is process-wide so the
// pure helpers in this module (and the shared process-wide TokenManager in
// client.ts) can emit from their real detection sites without threading a
// callback through every function signature. The SDK never writes to disk,
// logs or the network; the application owns delivery and retention.

/** The complete, fixed vocabulary of emitted event names. */
export type SecurityEventName =
  | "callback_parse_rejected"
  | "callback_token_mismatch"
  | "refresh_forced"
  | "refresh_rate_limited"
  | "unauthorized_retry"
  | "daily_limit_rejected"
  | "transaction_limit_rejected"
  | "oversize_rejected"
  | "url_rejected"
  | "tls_pin_failed";

/**
 * A strictly non-secret telemetry record. The field set is CLOSED: no request
 * body, raw URL, bearer/OAuth token, consumer key/secret, passkey, MSISDN,
 * receipt or exact amount can be represented here. `amountBucket` is a power
 * of ten exponent (e.g. `5` means 100000..999999 KES), never a value.
 */
export interface SecurityEvent {
  readonly event: SecurityEventName;
  readonly sdk: "typescript";
  readonly sdkVersion: string;
  readonly timestampUTC: string;
  readonly sequence: number;
  readonly service: string;
  readonly outcome: string;
  readonly statusCode: number;
  readonly gatewayErrorCode: string | null;
  readonly generation: number | null;
  readonly amountBucket: number | null;
}

/** Receives a non-secret security event. Exceptions are swallowed by the SDK. */
export type SecurityEventSink = (event: SecurityEvent) => void;

/** Caller-supplied facts; the SDK fills clock/sdk/sequence fields itself. */
export interface SecurityEventFields {
  readonly service: string;
  readonly outcome: string;
  readonly statusCode?: number | undefined;
  readonly gatewayErrorCode?: string | null | undefined;
  readonly generation?: number | null | undefined;
  readonly amountBucket?: number | null | undefined;
}

// Compile-time guard: adding/removing/renaming a field is a reviewable API
// change. `SecurityEventKeys` is the agreed cross-engine schema; if it ever
// drifts from `keyof SecurityEvent`, assigning `true` below fails typecheck.
type SecurityEventKeys =
  | "event" | "sdk" | "sdkVersion" | "timestampUTC" | "sequence"
  | "service" | "outcome" | "statusCode" | "gatewayErrorCode"
  | "generation" | "amountBucket";
type IsExactly<A, B> =
  (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2)
    ? (<T>() => T extends B ? 1 : 2) extends (<T>() => T extends A ? 1 : 2)
      ? true
      : false
    : false;
export type SecurityEventShapeIsClosed = IsExactly<keyof SecurityEvent, SecurityEventKeys>;
const _securityEventShapeIsClosed: SecurityEventShapeIsClosed = true;
void _securityEventShapeIsClosed;

/** Reported on every event; keep in sync with package.json and src/index.ts VERSION. */
const SECURITY_EVENT_SDK_VERSION = "1.0.0";

let securityEventSequence = 0;
let securityEventSink: SecurityEventSink | null = null;

/**
 * Microtask scheduler used by the telemetry path.
 *
 * `queueMicrotask` is a runtime global, not an ES2022 library name, so under
 * stricter lib/type combinations it can be reported as a missing identifier.
 * Resolving it from `globalThis` with a structural cast keeps the name
 * entirely out of the type graph while preserving the exact ordering
 * guarantee (a sink never runs on the caller's stack). A missing or broken
 * scheduler falls back to a promise microtask.
 */
const scheduleMicrotask: (callback: () => void) => void = (() => {
  const globals = globalThis as { queueMicrotask?: (callback: () => void) => void };
  const native = globals.queueMicrotask;
  if (typeof native === "function") {
    return native.bind(globals);
  }
  return (callback: () => void) => {
    void Promise.resolve().then(callback);
  };
})();

/**
 * Register the process-wide observer, or pass `null` to unregister.
 *
 * Constructing a client WITHOUT `securityEventSink` does not clear another
 * client's registration (same rule as Python). `null` is the default state:
 * {@link emitSecurityEvent} returns before building a timestamp or advancing
 * the counter, so an SDK with no sink pays no telemetry cost.
 */
export function configureSecurityEventSink(sink: SecurityEventSink | null): void {
  securityEventSink = sink;
}

/**
 * Coarse power-of-ten exponent for an amount — `Math.floor(log10(amount))`.
 * Non-positive, non-finite or non-numeric input yields `null`. The exact
 * value is never returned, so two amounts in the same band are
 * indistinguishable to a sink.
 */
export function securityAmountBucket(amount: unknown): number | null {
  if (typeof amount !== "number" || !Number.isFinite(amount) || amount <= 0) return null;
  return Math.floor(Math.log10(amount));
}

/**
 * Emit one fixed-shape event. The sink is invoked in a microtask (never on
 * the caller's stack) and both scheduling and invocation are wrapped in
 * try/catch, so a broken observer can neither block nor fail a payment path.
 * The counter increments synchronously, preserving emission order.
 */
export function emitSecurityEvent(event: SecurityEventName, fields: SecurityEventFields): void {
  const sink = securityEventSink;
  if (sink === null) return; // opt-in fast path: zero work when off
  const record: SecurityEvent = {
    event,
    sdk: "typescript",
    sdkVersion: SECURITY_EVENT_SDK_VERSION,
    timestampUTC: new Date().toISOString(),
    sequence: ++securityEventSequence,
    service: fields.service,
    outcome: fields.outcome,
    statusCode: fields.statusCode ?? 0,
    gatewayErrorCode: fields.gatewayErrorCode ?? null,
    generation: fields.generation ?? null,
    amountBucket: fields.amountBucket ?? null,
  };
  try {
    scheduleMicrotask(() => {
      try {
        const outcome: unknown = sink(record);
        // A sink typed `=> void` may still be an async function. A rejected
        // promise would become an unhandled rejection (fatal on Node >= 15),
        // so attach a no-op rejection handler exactly like ErrorLogger.
        if (
          outcome !== null && outcome !== undefined &&
          typeof (outcome as { then?: unknown }).then === "function"
        ) {
          Promise.resolve(outcome).catch(() => {
            // Telemetry must never change the caller's control flow.
          });
        }
      } catch {
        // Telemetry must never change the caller's control flow.
      }
    });
  } catch {
    // Even a broken microtask scheduler cannot fail the request.
  }
}

// ─── Section 2: Request interfaces ───────────────────────────────────────────

/** STK Push (Lipa Na M-Pesa Online) request body. */
export interface STKPushRequest {
  /**
   * Client-injected — defaults to config shortcode when empty.
   * Callers typically omit this.
   */
  readonly businessShortCode?: string | undefined;
  readonly transactionType: TransactionType;
  readonly amount: number;
  readonly partyA: string;
  /** Defaults to `businessShortCode` when empty. */
  readonly partyB?: string | undefined;
  readonly phoneNumber: string;
  readonly callBackURL: string;
  readonly accountReference: string;
  readonly transactionDesc: string;
}

/** STK Push query status request body. */
export interface STKQueryRequest {
  /**
   * Client-injected — defaults to config shortcode when empty; when set,
   * the injected Password binds to THIS shortcode.
   * Callers typically omit this.
   */
  readonly businessShortCode?: string | undefined;
  readonly checkoutRequestID: string;
}

/** B2C (Business to Customer) payout request body. */
export interface B2CRequest {
  /**
   * Auto-generated when empty — 16 lowercase hex chars (≤20 per Daraja
   * constraint). Serves as the idempotency key for retries.
   */
  readonly originatorConversationID?: string | undefined;
  readonly initiatorName: string;
  readonly securityCredential: string;
  readonly commandID: CommandID;
  readonly amount: number;
  /** Defaults to config shortcode when empty. */
  readonly partyA?: string | undefined;
  readonly partyB: string;
  readonly remarks: string;
  readonly queueTimeOutURL: string;
  readonly resultURL: string;
  readonly occasion?: string | undefined;
}

/**
 * Alias for {@link B2CRequest} — the B2C payout request body.
 *
 * Added for naming consistency (`b2cPayout` ↔ `B2CPayoutRequest`); the
 * canonical name stays {@link B2CRequest}. Wire output is identical —
 * this is a pure type alias, zero runtime footprint.
 */
export type B2CPayoutRequest = B2CRequest;

/**
 * Common fields shared by both XOR variants of {@link TransactionStatusRequest}.
 * `commandID` and `identifierType` are client-defaulted when omitted.
 */
interface TransactionStatusBase {
  readonly initiator: string;
  readonly securityCredential: string;
  readonly commandID?: CommandID | undefined;
  readonly partyA: string;
  readonly identifierType?: string | undefined;
  readonly resultURL: string;
  readonly queueTimeOutURL: string;
  readonly remarks: string;
  readonly occasion?: string | undefined;
}

/**
 * Transaction status query request body — receipt XOR conversation ID,
 * enforced at TYPE level: exactly one of `transactionID` /
 * `originalConversationID` must be present. Passing both (or neither) is a
 * compile error; the runtime check remains as defense for JS callers.
 */
export type TransactionStatusRequest = TransactionStatusBase &
  (
    | { readonly transactionID: string; readonly originalConversationID?: never }
    | { readonly transactionID?: never; readonly originalConversationID: string }
  );

/** Account balance query request body. */
export interface AccountBalanceRequest {
  readonly initiator: string;
  readonly securityCredential: string;
  /** Defaults to AccountBalance when omitted. */
  readonly commandID?: CommandID | undefined;
  readonly partyA: string;
  readonly identifierType?: string | undefined;
  readonly remarks: string;
  readonly queueTimeOutURL: string;
  readonly resultURL: string;
}

/**
 * Transaction reversal request body.
 * @warning `recieverIdentifierType` is a deliberate misspelling matching the
 * Daraja wire key `"RecieverIdentifierType"`. Do not "fix" to
 * `receiverIdentifierType`.
 */
export interface ReversalRequest {
  readonly initiator: string;
  readonly securityCredential: string;
  /** Defaults to TransactionReversal when omitted. */
  readonly commandID?: CommandID | undefined;
  readonly transactionID: string;
  readonly amount: number;
  readonly receiverParty: string;
  readonly recieverIdentifierType?: string | undefined;
  readonly resultURL: string;
  readonly queueTimeOutURL: string;
  readonly remarks: string;
}

/**
 * B2B Express Checkout request body (docs/apis/b2b.md).
 *
 * `Initiator` — NOT B2C's `initiatorName` — is this endpoint's wire key.
 * A B2B request has no `occasion` field and no per-call minimum.
 */
export interface B2BPaymentRequest {
  /**
   * Auto-generated when empty — 16 lowercase hex chars (≤20 per Daraja
   * constraint). Serves as the idempotency key for retries.
   */
  readonly originatorConversationID?: string | undefined;
  readonly initiator: string;
  readonly securityCredential: string;
  /** Exactly `BusinessPayBill` or `BusinessBuyGoods`. */
  readonly commandID: CommandID;
  /** Defaults to `"4"` (organization shortcode) when omitted. */
  readonly senderIdentifierType?: string | undefined;
  /** Defaults to `"4"` (organization shortcode) when omitted. */
  readonly receiverIdentifierType?: string | undefined;
  readonly amount: number;
  /** Sender shortcode (5-10 digits). */
  readonly partyA: string;
  /** Receiver: a paybill shortcode or a Buy Goods till (5-10 digits). */
  readonly partyB: string;
  readonly accountReference: string;
  readonly remarks: string;
  readonly queueTimeOutURL: string;
  readonly resultURL: string;
}

/**
 * Tax Remittance request body (docs/apis/tax-remittance.md) — the B2B
 * core with `CommandID` pinned to `TaxRemittance` plus three
 * tax-specific keys.
 *
 * `taxPayerPIN` is a SECRET: {@link logSafeRequest} masks it like
 * `securityCredential`, so never log the raw request object.
 */
export interface TaxRemittanceRequest extends B2BPaymentRequest {
  /** Accounting period label, e.g. `"2024Q3"`. */
  readonly taxPeriod: string;
  /** Obligation type — free text, NOT a closed enum (VAT, PAYE, Excise, …). */
  readonly taxObligation: string;
  /** Taxpayer PIN — a secret. Masked in every rendered form of the request. */
  readonly taxPayerPIN: string;
}

/** Bill Manager register request body (`POST /mpesa/billmanager/v1/register`). */
export interface BillRegisterRequest {
  readonly shortCode: string;
  readonly billRefNumber: string;
  readonly billName: string;
  readonly amount: number;
  readonly expiryDate: string;
  readonly callBackURL: string;
  /** Optional payer MSISDN (normalized to gateway form when supplied). */
  readonly payerNumber?: string | undefined;
  /** Optional payer display name — PII. */
  readonly payerName?: string | undefined;
}

/** Bill Manager query request body (`POST /mpesa/billmanager/v1/query`). */
export interface BillQueryRequest {
  readonly shortCode: string;
  readonly billRefNumber: string;
}

/**
 * Bill Manager update request body (`POST /mpesa/billmanager/v1/update`).
 *
 * Every field beyond `shortCode`/`billRefNumber` is OPTIONAL and an
 * omitted one is OMITTED from the wire payload — partial updates are the
 * point of the endpoint, and the gateway would otherwise read
 * `"Amount": 0` as "set the amount to nothing".
 */
export interface BillUpdateRequest {
  readonly shortCode: string;
  readonly billRefNumber: string;
  readonly amount?: number | undefined;
  readonly expiryDate?: string | undefined;
  readonly callBackURL?: string | undefined;
  readonly payerNumber?: string | undefined;
  readonly payerName?: string | undefined;
}

/** Bill Manager delete request body (`POST /mpesa/billmanager/v1/delete`). */
export interface BillDeleteRequest {
  readonly shortCode: string;
  readonly billRefNumber: string;
}

/** C2B URL registration request body. */
export interface C2BRegisterRequest {
  readonly shortCode?: string | undefined;
  readonly responseType: ResponseType;
  readonly confirmationURL: string;
  readonly validationURL: string;
}

/** C2B payment simulation request body (test environment). */
export interface C2BSimulateRequest {
  /**
   * Client-injected — defaults to config shortcode when empty/omitted
   * (Go/Py parity). Callers typically omit this.
   */
  readonly shortCode?: string | undefined;
  readonly commandID: CommandID;
  readonly amount: number;
  readonly msisdn: string;
  /**
   * Required for `CustomerPayBillOnline` simulations; omit (or pass
   * `undefined`) for `CustomerBuyGoodsOnline`.
   */
  readonly billRefNumber?: string | undefined;
}

/**
 * Dynamic QR code generation request body.
 * Field names match the QR Spec — do not rename to camelCase.
 */
export interface DynamicQRRequest {
  readonly merchantName: string;
  readonly refNo: string;
  readonly amount: number;
  readonly trxCode: QRTrxCode;
  readonly cpi: string;
  readonly size: string;
}

/**
 * Alias for {@link DynamicQRRequest} — the dynamic QR generation request body.
 *
 * Added for naming consistency (`generateQRCode` ↔ `QRCodeRequest`); the
 * canonical name stays {@link DynamicQRRequest}. Wire output is identical —
 * this is a pure type alias, zero runtime footprint.
 */
export type QRCodeRequest = DynamicQRRequest;

// ─── Section 3: Response interfaces ──────────────────────────────────────────

/** STK Push synchronous response from Daraja. */
export interface STKPushResponse {
  readonly MerchantRequestID: string;
  readonly CheckoutRequestID: string;
  readonly ResponseCode: string;
  readonly ResponseDescription: string;
  readonly CustomerMessage: string;
}

/** STK Push query response envelope. */
export interface STKQueryResponse {
  readonly ResponseCode: string;
  readonly ResponseDescription: string;
  readonly MerchantRequestID: string;
  readonly CheckoutRequestID: string;
  /**
   * STK Query result code — the gateway emits BOTH `"1032"` (string) and
   * `1032` (number) depending on gateway version (same trap as
   * {@link StkCallbackResult.ResultCode}; Go `FlexString` / Python
   * `str`-normalization parity).
   *
   * Normalized to `string` at the client boundary (`MpesaClient.stkQuery` /
   * `decodeSTKQueryResponse` run every present field through
   * `coerceWireString`), so callers always observe a string. When reading raw
   * JSON (fixtures, replays) with your own decoder, normalize before numeric
   * comparison.
   */
  readonly ResultCode: string;
  readonly ResultDesc: string;
}

/** Conversation-based response (B2C, Reversal, Transaction Status). */
export interface ConversationResponse {
  readonly OriginatorConversationID: string;
  readonly ConversationID: string;
  readonly ResponseCode: string;
  readonly ResponseDescription: string;
}

/**
 * C2B URL registration acknowledgement.
 * @warning `OriginatorCoversationID` is a deliberate misspelling matching the
 * Daraja wire key `"OriginatorCoversationID"`. Do not "fix" to
 * `OriginatorConversationID`.
 */
export interface C2BAckResponse {
  /**
   * @warning Misspelled wire key — `"OriginatorCoversationID"` (missing the
   * second 's' in Conversation). Preserved for wire compatibility.
   */
  readonly OriginatorCoversationID: string;
  readonly ResponseCode: string;
  readonly ResponseDescription: string;
}

/**
 * Bill Manager acknowledgement — the synchronous reply of register, query,
 * update and delete (docs/apis/bill-manager.md).
 *
 * `BillRefNumber` is OPTIONAL on the wire: Safaricom's published captures
 * echo it on `register` but NOT on `query`/`update`/`delete`, so its
 * absence is tolerated here (`undefined`) instead of failing the decode.
 * IMPORTANT (and the reason the field is optional rather than required
 * with a `""` default): the TS decoder performs no runtime presence check
 * on response fields — it casts the parsed JSON object — so absence and
 * emptiness are indistinguishable at runtime and only distinguishable at
 * the TYPE level. Callers must therefore test with
 * `ack.BillRefNumber !== undefined` (or a truthiness check) and fall back
 * to the `billRefNumber` they sent when reconciling.
 *
 * `ResponseCode === "0"` means the bill was ACCEPTED, never that money
 * moved — settle exclusively via the OperationResult callback.
 */
export interface BillAckResponse {
  readonly ResponseCode: string;
  readonly ResponseDescription: string;
  readonly ConversationID: string;
  readonly OriginatorConversationID: string;
  readonly BillRefNumber?: string | undefined;
}

/** QR code generation response. */
export interface QRCodeResponse {
  readonly ResponseCode: string;
  readonly RequestID: string;
  readonly ResponseDescription: string;
  readonly QRCode: string;
}

/**
 * Decode a dynamic-QR generation response body.
 *
 * `ResponseCode`, `RequestID` and `ResponseDescription` are ordinary
 * diagnostic text and therefore go through the generic 4096-char-capped
 * {@link coerceWireString}. `QRCode` is an opaque base64/data-URI payload and
 * goes through the shared non-truncating {@link coerceOpaqueWireString} from
 * coercion.ts (Python `coerce_opaque_str` parity), which preserves it in
 * full — never silently truncated at the generic diagnostic cap. The whole
 * response body is already bounded by the 1 MiB ingestion cap, so keeping
 * the field verbatim stays bounded. Missing/hostile fields coerce to the
 * empty string, matching the other response decoders.
 *
 * @param body - Raw JSON response body.
 * @param label - Optional context (endpoint path) for decode errors.
 * @returns The decoded QR response with an intact `QRCode` payload.
 * @throws {MpesaDecodeError} When `body` is not a JSON object.
 */
export function decodeQRCodeResponse(
  body: string,
  label = "QR code response",
): QRCodeResponse {
  const raw = decodeJsonObject<Record<string, unknown>>(body, label);
  return {
    ResponseCode: coerceWireString(raw["ResponseCode"]) ?? "",
    RequestID: coerceWireString(raw["RequestID"]) ?? "",
    ResponseDescription: coerceWireString(raw["ResponseDescription"]) ?? "",
    QRCode: coerceOpaqueWireString(raw["QRCode"]) ?? "",
  };
}

/**
 * Shared ACK decoder (C3): Darwin sends `ResponseCode` as the STRING `"0"`
 * on some endpoints and the bare NUMBER `0` on others, so a cast-through
 * decode left `ack.ResponseCode === 0` (number) and {@link isAccepted}
 * false for an accepted request. Every present field is coerced through
 * {@link coerceWireString} (QR-decoder pattern); a MISSING key stays
 * missing (no key is invented — missing-key semantics unchanged), and a
 * present-but-null/hostile scalar coerces to `""`.
 */
function decodeAckFields<T>(
  body: string,
  label: string,
  fields: readonly string[],
): T {
  const raw = decodeJsonObject<Record<string, unknown>>(body, label);
  const out: Record<string, string> = {};
  for (const field of fields) {
    if (!Object.prototype.hasOwnProperty.call(raw, field)) continue;
    out[field] = coerceWireString(raw[field]) ?? "";
  }
  return out as T;
}

/** Decode an STK Push synchronous ACK (`ResponseCode` coerced to string). */
export function decodeSTKPushResponse(
  body: string,
  label = "STK Push response",
): STKPushResponse {
  return decodeAckFields<STKPushResponse>(body, label, [
    "MerchantRequestID", "CheckoutRequestID", "ResponseCode",
    "ResponseDescription", "CustomerMessage",
  ]);
}

/**
 * Decode an STK Query ACK. `ResultCode` arrives as `"1032"` or `1032`
 * depending on gateway version; coerced to string here so callers always
 * observe `ResultCode: string`.
 */
export function decodeSTKQueryResponse(
  body: string,
  label = "STK Query response",
): STKQueryResponse {
  return decodeAckFields<STKQueryResponse>(body, label, [
    "ResponseCode", "ResponseDescription", "MerchantRequestID",
    "CheckoutRequestID", "ResultCode", "ResultDesc",
  ]);
}

/** Decode a conversation ACK (B2C / B2B / Tax / TxStatus / Reversal / AccountBalance). */
export function decodeConversationResponse(
  body: string,
  label = "conversation response",
): ConversationResponse {
  return decodeAckFields<ConversationResponse>(body, label, [
    "OriginatorConversationID", "ConversationID", "ResponseCode", "ResponseDescription",
  ]);
}

/** Decode a C2B ACK (register / simulate); the misspelled wire key is preserved. */
export function decodeC2BAckResponse(
  body: string,
  label = "C2B acknowledgement",
): C2BAckResponse {
  return decodeAckFields<C2BAckResponse>(body, label, [
    "OriginatorCoversationID", "ResponseCode", "ResponseDescription",
  ]);
}

/**
 * Decode a Bill Manager ACK. `BillRefNumber` stays absent (not `""`) when
 * the gateway omits it — query/update/delete captures do not echo it.
 */
export function decodeBillAckResponse(
  body: string,
  label = "Bill Manager acknowledgement",
): BillAckResponse {
  return decodeAckFields<BillAckResponse>(body, label, [
    "ResponseCode", "ResponseDescription", "ConversationID",
    "OriginatorConversationID", "BillRefNumber",
  ]);
}

/**
 * OAuth access token from Daraja.
 *
 * @warning `expiresIn` arrives as a **string** (`"3599"`) from the wire,
 * NOT a number. Parse with `parseInt()` before using numerically.
 * Both Go and Python document this same trap.
 */
export interface OAuthToken {
  readonly accessToken: string;
  /** Wire type is string (`"3599"`), not number — Safaricom quirk. */
  readonly expiresIn: string;
  readonly tokenType: string;
}

// ─── Section 4: Callback types ───────────────────────────────────────────────

/** A single key-value metadata item within an STK callback. */
export interface MetadataItem {
  readonly Name: string;
  readonly Value: unknown;
}

/**
 * Callback result payload from STK Push async callback.
 *
 * The gateway sends `ResultCode` as BOTH `0` (number) and `"0"`
 * (string) depending on gateway version — same trap as
 * {@link STKQueryResponse.ResultCode}. The type is `string | number`
 * for back-compat; callers MUST normalize with `String()` before
 * comparison (e.g. `String(cb.ResultCode) === "0"`) — never `===`
 * against a single-type literal.
 *
 * @property ResultCode - `0`/`"0"` = success; anything else = failure.
 * @property CallbackMetadata - Present only on success.
 */
export interface StkCallbackResult {
  readonly MerchantRequestID: string;
  readonly CheckoutRequestID: string;
  readonly ResultCode: string | number;
  readonly ResultDesc: string;
  readonly CallbackMetadata?: {
    readonly Item: readonly MetadataItem[];
  };
}

// ─── MetadataMap helper ──────────────────────────────────────────────────────

/**
 * Private storage for {@link MetadataMap}. Held in a module-level WeakMap
 * (the Config secret pattern) rather than as own properties, so
 * `{ ...map }`, `JSON.stringify(map)` and
 * `util.inspect(map, { customInspect: false, showHidden: true })` can never
 * reach the raw metadata (MSISDN, receipt). Prototype accessors below keep
 * the public API unchanged.
 */
interface MetadataMapStore {
  items: MetadataItem[];
  index: Map<string, unknown>;
  duplicates: number;
  /** Frozen after construction: parsed maps are immutable views. */
  frozen: boolean;
}

const METADATA_STORE = new WeakMap<MetadataMap, MetadataMapStore>();

function metadataStoreOf(map: MetadataMap): MetadataMapStore {
  const store = METADATA_STORE.get(map);
  if (store === undefined) {
    throw new Error(
      "mpesa: internal error: MetadataMap storage not initialized",
    );
  }
  return store;
}

/**
 * Map-like wrapper over `MetadataItem[]` with **first-wins** semantics.
 *
 * If the callback contains duplicate keys (malformed or gateway retries),
 * the first occurrence wins — subsequent values are silently dropped.
 * Use {@link MetadataMap.get} for O(1) lookup (backed by a `Map` index,
 * not a scan); for bulk access, iterate with {@link MetadataMap.entries}.
 * Use {@link MetadataMap.duplicateKeys} to detect lossy collisions (Go
 * `DuplicateKeys` / Python `duplicate_keys` parity).
 */
export class MetadataMap {
  /**
   * @param items - Metadata items; first occurrence of a name wins.
   * @param opts.frozen - Internal: mark the map immutable (parsed results).
   */
  constructor(items: readonly MetadataItem[], opts?: { frozen?: boolean }) {
    const index = new Map<string, unknown>();
    let dupes = 0;
    for (const item of items) {
      if (!index.has(item.Name)) {
        index.set(item.Name, item.Value);
      } else {
        dupes++;
      }
    }
    METADATA_STORE.set(this, {
      items: [...items],
      index,
      duplicates: dupes,
      frozen: opts?.frozen === true,
    });
  }

  /** Get a value by key. Returns `undefined` if not present. */
  get(key: string): unknown {
    return metadataStoreOf(this).index.get(key);
  }

  /**
   * Set a key-value pair. **No-op** if the key already exists
   * (first-wins semantics).
   *
   * @deprecated Prefer constructing `new MetadataMap(items)` with the full
   *   item list instead — `set()` exists only for back-compat. First-wins
   *   still applies: existing keys are never overwritten, and `set()` calls
   *   never affect {@link MetadataMap.duplicateKeys} (which counts wire
   *   duplicates fixed at construction). On a map returned by
   *   {@link StkCallback.metadata} / {@link ParsedAsyncResult.parameters}
   *   (parsed-result views) `set()` is always a no-op.
   *
   * @security PII warning — values may contain MSISDN, receipt numbers, or
   * account references. Never log raw MetadataMap contents in production;
   * redact or hash before writing to structured logs.
   */
  set(key: string, value: unknown): void {
    const store = metadataStoreOf(this);
    if (store.frozen) return;
    if (!store.index.has(key)) {
      store.index.set(key, value);
      store.items.push({ Name: key, Value: value });
    }
  }

  /** Check whether a key exists. */
  has(key: string): boolean {
    return metadataStoreOf(this).index.has(key);
  }

  /**
   * Count of metadata items shadowed by an earlier same-named item
   * (Safaricom duplicates have been observed on retries).
   *
   * Counts EXTRA occurrences, not distinct keys: `[A, A, A]` returns `2`,
   * `[A, A, B]` returns `1`, no duplicates returns `0`. Non-zero means the
   * flattened view lost data — surface it for reconciliation instead of
   * silently dropping values.
   *
   * Go `STKCallbackResult.DuplicateKeys` / Python
   * `STKCallbackResult.duplicate_keys` parity.
   *
   * @returns Number of shadowed duplicate items fixed at construction.
   *
   * @example
   * ```ts
   * const map = new MetadataMap([
   *   { Name: "Amount", Value: 1000 },
   *   { Name: "Amount", Value: 9999 },
   * ]);
   * map.get("Amount");      // 1000 (first wins)
   * map.duplicateKeys();    // 1 (one item shadowed)
   * ```
   */
  duplicateKeys(): number {
    return metadataStoreOf(this).duplicates;
  }

  /** Iterate all key-value pairs in insertion order. */
  entries(): IterableIterator<[string, unknown]> {
    return metadataStoreOf(this).index.entries();
  }

  /** Number of metadata items. */
  get size(): number {
    return metadataStoreOf(this).index.size;
  }

  // ── PII-safe rendering ──────────────────────────────────────────────────
  // Values may be MSISDNs, receipts or account references (see the `set()`
  // warning above). A raw walk (`console.log(map)` / `JSON.stringify(map)`)
  // would print all of them, so every renderer is a KEY-ONLY whitelist.
  // Typed `get()`/`entries()` remain the deliberate route to values.

  /** Log-safe, value-free object: names, item count, duplicate count.
   *  Keys themselves are render-scrubbed (controls stripped, MSISDN-shaped
   *  keys masked) — a hostile metadata Name must not smuggle PII or a forged
   *  log line into a rendering merely by being a key. Typed `get()` access
   *  by the real key is unchanged. */
  toJSON(): { keys: string[]; count: number; duplicates: number } {
    const store = metadataStoreOf(this);
    return {
      keys: [...store.index.keys()].map((key) => scrubRenderText(key)),
      count: store.index.size,
      duplicates: store.duplicates,
    };
  }

  /** Alias for {@link MetadataMap.toJSON}. */
  logSafe(): ReturnType<MetadataMap["toJSON"]> {
    return this.toJSON();
  }

  /** Value-free single-line rendering. */
  toString(): string {
    const store = metadataStoreOf(this);
    return `MetadataMap(count=${store.index.size}, duplicates=${store.duplicates})`;
  }
}

// `util.inspect` does not consult toJSON/toString — route it through the
// value-free form so `console.log(map)` cannot leak a metadata value.
Object.defineProperty(MetadataMap.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value(this: MetadataMap): string { return this.toString(); },
  enumerable: false, configurable: true, writable: false,
});

// ─── Section 5: Async result types ───────────────────────────────────────────

/**
 * Simplified async result — the callback contains a lot of nested JSON but
 * callers rarely need every field. This captures the essential envelope.
 *
 * For the full envelope — `ResultType`, `TransactionID`, `ReferenceData`
 * plus a first-wins `parameters()` map — use {@link ParsedAsyncResult}
 * (built by {@link parseAsyncResultBody}), which mirrors Go
 * `AsyncResultBody` / Python `AsyncResult` field-for-field.
 */
export interface AsyncResult {
  readonly ResultType: number;
  readonly ResultCode: string;
  readonly ResultDesc: string;
  readonly OriginatorConversationID: string;
  readonly ConversationID: string;
  /**
   * TransactionID echo — present on transaction-status / reversal
   * results, empty on the rest (Go `AsyncResultBody.TransactionID`
   * parity).
   */
  readonly TransactionID: string;
  /** M-Pesa receipt number when present. */
  readonly TransactionReceipt?: string;
  readonly B2CUtilityAccountAvailableFunds?: string;
  readonly B2CUtilityAccountPaidFunds?: string;
  readonly B2CWorkingAccountAvailableFunds?: string;
  readonly B2CWorkingAccountPaidFunds?: string;
  readonly B2CUtilityAccountTransferredFunds?: string;
  readonly B2CWorkingAccountTransferredFunds?: string;
  readonly B2CFlag?: string;
  readonly TransactionStatus?: string;
  readonly Occassion?: string;
  /**
   * Optional ReferenceData echo some async results carry (e.g. B2C
   * `QueueTimeoutURL`). Single-object and list shapes are both
   * normalized to this array (Go `ReferenceData.UnmarshalJSON` parity).
   */
  readonly ReferenceData?: readonly ReferenceItem[];
}

/** One echoed `{Key, Value}` entry inside an async-result `ReferenceData` section. */
export interface ReferenceItem {
  readonly Key: string;
  readonly Value: string;
}

/** One `{Key, Value}` pair inside `ResultParameters.ResultParameter`. */
export interface AsyncResultParameter {
  readonly Key: string;
  readonly Value: unknown;
}

/** A single balance segment from AccountBalance callback text. */
export interface BalanceSegment {
  readonly accountName: string;
  readonly currency: string;
  readonly available: number;
  readonly uncleared: number;
  readonly reserved: number;
  readonly min: number;
  /** Raw `account|currency|avail|uncleared|reserved|min` row (trimmed). */
  readonly raw: string;
}

/**
 * ASCII-digit gate for balance amounts (Python `_BALANCE_NUM_RE`
 * parity): `^[+-]?[0-9]{1,18}(\.[0-9]{1,6})?$`. Rejects `parseFloat`
 * false-positives such as `"1_000"` (→ 1), `"0x10"` (→ 0), and
 * Unicode-ND digits — allowlist per OWASP Input Validation.
 */
const BALANCE_NUM_RE = /^[+-]?[0-9]{1,18}(\.[0-9]{1,6})?$/;

/** Decimal rendering of 2^53 for exact string comparison (Go `maxSafeBalanceStr` parity). */
const MAX_SAFE_BALANCE_STR = "9007199254740992";

/**
 * Does the ASCII-gated decimal `text` exceed ±2^53 in magnitude — decided
 * WITHOUT rounding through float64 first?
 *
 * Why string comparison (precision trap): float64 cannot represent
 * 9007199254740993 — `parseFloat` rounds it to exactly 2^53, so a
 * post-parse `Math.abs(v) > 2**53` check would pass a hostile value that
 * is textually beyond the safe-integer boundary. Comparing stripped
 * integer digits by length, then lexicographically (numeric compare for
 * equal digit counts), rejects the hostile text exactly. Any non-zero
 * fraction when the integer part equals 2^53 also exceeds it. Call only
 * with {@link BALANCE_NUM_RE}-passing input (Go `exceedsSafeBalance`
 * parity).
 */
function exceedsSafeBalance(text: string): boolean {
  let s = text;
  if (s.startsWith("+") || s.startsWith("-")) s = s.slice(1);
  let intPart = s;
  let fracPart = "";
  const dot = s.indexOf(".");
  if (dot >= 0) {
    intPart = s.slice(0, dot);
    fracPart = s.slice(dot + 1);
  }
  // Strip leading zeros so the length comparison is by magnitude.
  intPart = intPart.replace(/^0+/, "");
  if (intPart === "") intPart = "0";
  if (intPart.length > MAX_SAFE_BALANCE_STR.length) return true;
  if (intPart.length < MAX_SAFE_BALANCE_STR.length) return false;
  if (intPart > MAX_SAFE_BALANCE_STR) return true;
  if (intPart < MAX_SAFE_BALANCE_STR) return false;
  // Integer part is exactly 2^53: any non-zero fraction exceeds it.
  return /[1-9]/.test(fracPart);
}

/**
 * Parse the pipe-delimited AccountBalance callback text into structured
 * segments. Malformed or incomplete rows are silently skipped.
 *
 * Each numeric field must match {@link BALANCE_NUM_RE} (ASCII digits
 * only) before `parseFloat` — this rejects `"1_000"`, `"0x10"`, and
 * Unicode digits that `parseFloat` would otherwise mis-parse or that
 * Python's `_BALANCE_NUM_RE` rejects. Values beyond ±2^53 are rejected
 * TEXTUALLY via {@link exceedsSafeBalance} (Go `results.go` parity):
 * `parseFloat("9007199254740993")` rounds to exactly 2^53, so a
 * post-parse check would let the precision-corrupting magnitude through.
 *
 * **Skipped-count limitation**: malformed rows are dropped without a
 * count in this pass — the return type stays `BalanceSegment[]` for
 * back-compat. A future breaking change will return
 * `{ segments, skipped }` so callers can distinguish "empty balance"
 * from "all rows malformed".
 *
 * @param text - Raw callback text (e.g.
 *   `"Available Account Balance|KES|1234.56|0.00|0.00|0.00"`).
 * @returns Array of parsed balance segments (may be empty).
 *
 * @example
 * ```ts
 * const segments = parseBalanceSegments(
 *   "Available Account Balance|KES|1234.56|0.00|0.00|0.00&" +
 *   "Float Balance|KES|5000.00|0.00|0.00|0.00"
 * );
 * // segments[0].accountName === "Available Account Balance"
 * // segments[0].available === 1234.56
 * ```
 */
export function parseBalanceSegments(text: string): BalanceSegment[] {
  const segments: BalanceSegment[] = [];
  const parts = text.split("&");
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.length === 0) continue;
    const fields = trimmed.split("|");
    if (fields.length < 6) continue;
    const accountName = fields[0];
    const currency = fields[1];
    const availStr = fields[2];
    const unclearedStr = fields[3];
    const reservedStr = fields[4];
    const minStr = fields[5];
    if (
      accountName === undefined || currency === undefined ||
      availStr === undefined || unclearedStr === undefined ||
      reservedStr === undefined || minStr === undefined
    ) continue;
    const availT = availStr.trim();
    const unclearedT = unclearedStr.trim();
    const reservedT = reservedStr.trim();
    const minT = minStr.trim();
    if (
      !BALANCE_NUM_RE.test(availT) || !BALANCE_NUM_RE.test(unclearedT) ||
      !BALANCE_NUM_RE.test(reservedT) || !BALANCE_NUM_RE.test(minT)
    ) continue;
    if (
      exceedsSafeBalance(availT) || exceedsSafeBalance(unclearedT) ||
      exceedsSafeBalance(reservedT) || exceedsSafeBalance(minT)
    ) continue;
    const available = parseFloat(availT);
    const uncleared = parseFloat(unclearedT);
    const reserved = parseFloat(reservedT);
    const min = parseFloat(minT);
    if (
      Number.isFinite(available) && Number.isFinite(uncleared) &&
      Number.isFinite(reserved) && Number.isFinite(min)
    ) {
      segments.push({
        accountName: accountName.trim(),
        currency: currency.trim(),
        available,
        uncleared,
        reserved,
        min,
        raw: trimmed,
      });
    }
  }
  return segments;
}

// ─── Section 6: isAccepted() and parseAsyncResult() ─────────────────────────

/**
 * Returns `true` when the synchronous response was accepted by Daraja
 * (`ResponseCode === "0"`).
 */
export function isAccepted(res: { ResponseCode: string }): boolean {
  // String() so a numeric wire ResponseCode (0) is accepted too — the ACK
  // decoders already coerce to string, this keeps direct/raw objects honest.
  return String(res.ResponseCode) === "0";
}

/**
 * Parsed envelope from a B2C / reversal / transaction-status async result
 * callback. Only the fields common to all async result envelopes are
 * captured here — use {@link AsyncResult} for the full B2C-specific payload.
 */
export interface AsyncResultEnvelope {
  /** ResultType as a number (0 when absent/non-numeric on the wire). */
  readonly ResultType: number;
  readonly ResultCode: string;
  readonly ResultDesc: string;
  readonly OriginatorConversationID: string;
  readonly ConversationID: string;
  readonly TransactionID: string;
  readonly MerchantRequestID?: string;
  readonly CheckoutRequestID?: string;
}

/**
 * The six scalars every async-result envelope must carry (C2, Python
 * `AsyncResult.from_json` parity): presence is required, values are then
 * coerced leniently. Real Daraja bodies carry all six; a body missing any
 * one is forged or truncated and fails closed.
 */
const ASYNC_RESULT_REQUIRED_KEYS = [
  "ResultType", "ResultCode", "ResultDesc",
  "OriginatorConversationID", "ConversationID", "TransactionID",
] as const;

/**
 * Shared 4096-char scalar cap (Python `_MAX_SCALAR_CHARS` / Go `maxScalarLen`
 * parity): string values longer than the cap are truncated; every non-string
 * decoded JSON value passes through unchanged. Exported for callbacks.ts so
 * both callback and async-result parameter values share one rule.
 */
export const MAX_CALLBACK_SCALAR_CHARS = 4096;

export function capScalarValue(value: unknown): unknown {
  return typeof value === "string" && value.length > MAX_CALLBACK_SCALAR_CHARS
    ? value.slice(0, MAX_CALLBACK_SCALAR_CHARS)
    : value;
}

/**
 * Wire scalar accepted for ResultCode/ResultDesc in BOTH async-result
 * parsers: strings and numbers arrive interchangeably depending on gateway
 * version, booleans coerce to their JSON text via `coerceWireString` (Go
 * FlexString parity). Null, arrays and objects are refused consistently by
 * `parseAsyncResult` and `ParsedAsyncResult.parse`.
 */
function isWireScalar(value: unknown): boolean {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean";
}

/**
 * Parse and validate the raw async result callback body.
 *
 * Requires the Daraja wire wrapper:
 * `{ "Result": { ResultCode, ResultDesc, ... } }`.
 *
 * A **flat** two-field body (`{ ResultCode, ResultDesc }`) is REJECTED.
 * Callbacks are unsigned, so a forged two-field JSON must never survive
 * structural validation and reach a settlement decision. For the full
 * envelope (parameters, receipt, bind ID), use {@link ParsedAsyncResult.parse}
 * / {@link parseAsyncResultBody} — it enforces the same wrapper.
 *
 * `ResultCode`/`ResultDesc` accept a wire scalar — `string`, `number`, or
 * `boolean` — and are coerced via `coerceWireString` (numbers/booleans use
 * their JSON text). The gateway emits string and number shapes depending on
 * endpoint/version; boolean tolerance matches Go `FlexString`. `ResultCode`
 * is always `string` after coercion for cross-language parity (Python
 * normalizes to `str`).
 *
 * @throws {MpesaDecodeError} If the body is not an object, the `Result`
 *   wrapper is missing/malformed, or `ResultCode`/`ResultDesc` are absent or
 *   not a scalar (string, number, or boolean; message text unchanged).
 */
export function parseAsyncResult(body: unknown): AsyncResultEnvelope {
  // Same plain-object gate {@link ParsedAsyncResult.parse} uses below (shared
  // helper, no inline re-derivation, no `as` cast). The shared form also
  // refuses an ARRAY body outright, where the previous `typeof` check let one
  // fall through to the missing-`Result` branch.
  if (!isPlainObject(body)) {
    throw new MpesaDecodeError("mpesa: invalid async result envelope");
  }
  const outer: Record<string, unknown> = body;
  const innerRaw = outer["Result"];
  // SECURITY: the wrapper is mandatory. Without it any attacker who learns
  // the callback URL could POST two fields and pass validation (ADR-010).
  if (!isPlainObject(innerRaw)) {
    throw new MpesaDecodeError(
      "mpesa: invalid async result envelope: missing Result wrapper",
    );
  }
  const inner: Record<string, unknown> = innerRaw;
  // C2: all six scalars must be PRESENT (fail-closed). Presence is checked
  // before any coercion so a two-field forged body can never pass.
  const missingScalars = ASYNC_RESULT_REQUIRED_KEYS.filter(
    (k) => !Object.prototype.hasOwnProperty.call(inner, k),
  );
  if (missingScalars.length > 0) {
    throw new MpesaDecodeError("mpesa: invalid async result envelope");
  }
  const rawCode = inner.ResultCode;
  const rawDesc = inner.ResultDesc;
  if (!isWireScalar(rawCode) || !isWireScalar(rawDesc)) {
    throw new MpesaDecodeError("mpesa: invalid async result envelope");
  }
  // Callback scalars are caller-supplied text from an UNSIGNED body. Route
  // them through the shared 4096-char cap (Go `FlexString` / Python
  // `coerce_str` parity) so a multi-megabyte ResultDesc cannot reach a log
  // line or a settlement decision. Wire shape is unchanged: ResultCode and
  // ResultDesc are still strings, and the optional IDs still require strings.
  //
  // The optional IDs are coerced ONCE into a hoisted `string | null`, so the
  // conditional spread carries an already-narrowed value — no non-null
  // assertion on a `coerceWireString` result the compiler cannot prove is
  // non-null (the input is a string here, so the `null` arm is defensive).
  const merchantRequestID = typeof inner.MerchantRequestID === "string"
    ? coerceWireString(inner.MerchantRequestID)
    : null;
  const checkoutRequestID = typeof inner.CheckoutRequestID === "string"
    ? coerceWireString(inner.CheckoutRequestID)
    : null;
  return {
    ResultType: coerceWireInt(inner["ResultType"]) ?? 0,
    ResultCode: coerceWireString(rawCode) ?? "",
    ResultDesc: coerceWireString(rawDesc) ?? "",
    OriginatorConversationID: coerceWireString(inner["OriginatorConversationID"]) ?? "",
    ConversationID: coerceWireString(inner["ConversationID"]) ?? "",
    TransactionID: coerceWireString(inner["TransactionID"]) ?? "",
    ...(merchantRequestID !== null && { MerchantRequestID: merchantRequestID }),
    ...(checkoutRequestID !== null && { CheckoutRequestID: checkoutRequestID }),
  };
}

/**
 * Hard cap (1 MiB) for raw async-result callback bodies accepted by
 * {@link parseAsyncResultJson} — parity with the client/OAuth transport
 * caps (`maxResponseLen` / `MAX_BODY_BYTES`). Measured in UTF-8 bytes,
 * not UTF-16 code units, so multi-byte characters count honestly.
 */
export const MAX_ASYNC_RESULT_BYTES = 1 << 20;

/**
 * Shared bounded raw-body decode for both async-result entries
 * ({@link parseAsyncResultJson} and {@link parseAsyncResultBody}): the
 * 1 MiB byte cap fires BEFORE any parse (oversize → typed HTTP 413 +
 * `oversize_rejected` event), then the decoded object is handed to the
 * caller's envelope parser (decode failure → `callback_parse_rejected`
 * event, typed error rethrown unchanged). Behaviour-identical for both
 * entries — one implementation, no duplicated cap/decode blocks.
 */
function decodeAsyncResultBody<T>(
  raw: string | Uint8Array,
  parse: (body: unknown) => T,
): T {
  const byteLen =
    typeof raw === "string"
      ? Buffer.byteLength(raw, "utf-8")
      : raw.byteLength;
  if (byteLen > MAX_ASYNC_RESULT_BYTES) {
    // Typed (MpesaError, HTTP 413) via the shared oversize helper so
    // `catch (e instanceof MpesaError)` sees the cap like any other
    // failure mode — the same taxonomy as the auth/client transport caps.
    // Label "async result body" preserves the historic message text; the
    // measured byteLen rides along as the `actual` size.
    emitSecurityEvent("oversize_rejected", {
      service: "callback", outcome: "rejected", statusCode: 413,
    });
    throw bodyTooLargeError("async result body", MAX_ASYNC_RESULT_BYTES, byteLen);
  }
  const text =
    typeof raw === "string"
      ? raw
      : new TextDecoder("utf-8", { ignoreBOM: true }).decode(raw);
  // decodeJsonObject strips a SINGLE leading BOM (string and byte paths alike).
  try {
    return parse(decodeJsonObject<Record<string, unknown>>(text, "async result"));
  } catch (err) {
    emitSecurityEvent("callback_parse_rejected", {
      service: "callback", outcome: "rejected",
    });
    throw err;
  }
}

/**
 * Parse a RAW async-result callback body (string or UTF-8 bytes) into an
 * {@link AsyncResultEnvelope} with a bounded size pre-check.
 *
 * Measures the UTF-8 byte length FIRST — `string` via
 * `Buffer.byteLength(raw, "utf-8")` (counts without allocating an encoded
 * copy of the whole body), `Uint8Array` via `byteLength` — and rejects
 * bodies over {@link MAX_ASYNC_RESULT_BYTES} (1 MiB) BEFORE calling
 * `JSON.parse`, then delegates envelope validation to
 * {@link parseAsyncResult}.
 *
 * SECURITY: never `JSON.parse` uncapped callback bodies — an unbounded
 * parse materializes attacker-controlled memory before validation runs.
 * Route every raw callback POST body through this entry instead of
 * `JSON.parse` + {@link parseAsyncResult} by hand.
 *
 * @param raw - Raw callback POST body: JSON text, or the raw request bytes.
 * @returns The validated envelope (`ResultCode` always `string`).
 * @throws {MpesaError} When the body exceeds 1 MiB
 *   (`mpesa: HTTP 413 async result body response exceeds 1048576 bytes
 *   (Content-Length: <byteLen>)`).
 * @throws {MpesaDecodeError} When the body is not valid JSON or not a JSON
 *   object (via {@link decodeJsonObject} — never a raw `SyntaxError`).
 * @throws {MpesaDecodeError} When the parsed JSON is not a valid envelope —
 *   including a flat, unwrapped body (from {@link parseAsyncResult}). Never
 *   treat a parsed envelope alone as proof of payment: see the
 *   pull-verification hierarchy in SECURITY.md.
 *
 * @example
 * ```ts
 * import { parseAsyncResultJson } from "@mpesa-sdk/core";
 *
 * // In an HTTP handler (Express-style). The `Result` wrapper is mandatory:
 * const envelope = parseAsyncResultJson(reqBodyText); // {"Result":{"ResultCode":...}}
 * console.log(`Advisory code: ${envelope.ResultCode}`); // NEVER settle from this
 * ```
 */
export function parseAsyncResultJson(raw: string | Uint8Array): AsyncResultEnvelope {
  return decodeAsyncResultBody(raw, parseAsyncResult);
}

// ─── Section 6b: full async-result envelope (ParsedAsyncResult) ──────────────

/**
 * Is `value` a plain (non-array, non-null) JSON object?
 *
 * Local (not exported): the async-envelope strictness check — Python
 * `isinstance(inner, dict)` parity for the required `Result` wrapper.
 * Shared by {@link parseAsyncResult}, {@link ParsedAsyncResult.parse} and the
 * `ResultParameters` / `ReferenceData` walks, so the same gate decides "is a
 * JSON object" everywhere in the async-result path.
 */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Private parameter-map storage for {@link ParsedAsyncResult}. Module-level
 * WeakMap (Config secret pattern) so `{ ...result }`, `JSON.stringify` and
 * `util.inspect(customInspect: false, showHidden: true)` never see the map
 * holding receipt/MSISDN parameter values.
 */
interface ParsedAsyncStore {
  transactionID: string;
  merchantRequestID: string | undefined;
  checkoutRequestID: string | undefined;
  referenceData: readonly ReferenceItem[] | undefined;
  parameters: MetadataMap;
}

const PARSED_STORE = new WeakMap<ParsedAsyncResult, ParsedAsyncStore>();

function parsedStoreOf(result: ParsedAsyncResult): ParsedAsyncStore {
  const store = PARSED_STORE.get(result);
  if (store === undefined) {
    throw new Error(
      "mpesa: internal error: ParsedAsyncResult storage not initialized",
    );
  }
  return store;
}

function parsedParametersOf(result: ParsedAsyncResult): MetadataMap {
  return parsedStoreOf(result).parameters;
}

/**
 * The full async-result envelope POSTed to `ResultURL` — Go
 * `AsyncResultBody` / Python `AsyncResult` parity: every documented
 * scalar plus the first-wins `ResultParameters` map and the
 * `ReferenceData` echo. Unsigned like every Safaricom push: bind on
 * `OriginatorConversationID` against your own records before acting, and
 * never auto-fail an INCONCLUSIVE result (ADR-010).
 *
 * Built via {@link ParsedAsyncResult.parse} (already-decoded JSON) or
 * {@link parseAsyncResultBody} (raw POST body with the 1 MiB cap).
 *
 * The receipt/parameter fields (`TransactionID`, `MerchantRequestID`,
 * `CheckoutRequestID`, `ReferenceData`, `parameters()`) are prototype getters
 * backed by a module-level WeakMap and are therefore non-enumerable.
 * `structuredClone(result)` copies only own scalar fields and drops them —
 * a deliberate PII trade-off; re-parse the raw body instead of cloning.
 *
 * @example
 * ```ts
 * const result = parseAsyncResultBody(reqBodyText);
 *
 * // UNSIGNED callback — every field is advisory. Bind on the
 * // OriginatorConversationID persisted when WE sent the request:
 * const order = repo.byOriginator(result.OriginatorConversationID);
 * if (!order) return;                               // unknown id ⇒ stop
 * if (!result.amountMatches(order.amount)) return;  // stored-amount gate
 *
 * // `result.classify()` is advisory and NEVER a settlement decision. The
 * // authoritative verdict is the Result of a transactionStatus query WE
 * // initiated (its ACK only QUEUES the query). Settle only from THAT Result,
 * // through a CAS-gated helper that re-runs the bind + amount gate:
 * settleFromAuthoritativeStatus(parseAsyncResultBody(statusResultBodyText), order);
 *
 * // Display-grade accessors on `result` (never settlement inputs):
 * const receipt = result.transactionReceipt();          // typed accessor
 * const params = result.parameters();                   // first-wins map
 * const receipt2 = params.get("TransactionReceipt");
 * ```
 */
export class ParsedAsyncResult {
  /** ResultType as a number (0 when absent/non-numeric). */
  readonly ResultType: number;
  /** ResultCode normalized to string (Python parity). */
  readonly ResultCode: string;
  /** ResultDesc normalized to string. */
  readonly ResultDesc: string;
  readonly OriginatorConversationID: string;
  readonly ConversationID: string;
  /**
   * TransactionID echo — receipt-shaped on many result callbacks. Held in
   * the module-level WeakMap behind a prototype getter (like Config
   * secrets) so a spread / inspect walk of the instance never prints it.
   */
  get TransactionID(): string { return parsedStoreOf(this).transactionID; }
  /** Present when the gateway echoes it (prototype getter, raw API unchanged). */
  get MerchantRequestID(): string | undefined {
    return parsedStoreOf(this).merchantRequestID;
  }
  /** Present when the gateway echoes it (prototype getter, raw API unchanged). */
  get CheckoutRequestID(): string | undefined {
    return parsedStoreOf(this).checkoutRequestID;
  }
  /** Optional ReferenceData echo; both wire shapes normalized to an array. */
  get ReferenceData(): readonly ReferenceItem[] | undefined {
    return parsedStoreOf(this).referenceData;
  }

  /**
   * @param init - Pre-normalized fields (see {@link ParsedAsyncResult.parse}).
   */
  private constructor(init: {
    resultType: number;
    resultCode: string;
    resultDesc: string;
    originatorConversationID: string;
    conversationID: string;
    transactionID: string;
    merchantRequestID: string | undefined;
    checkoutRequestID: string | undefined;
    referenceData: readonly ReferenceItem[] | undefined;
    parameters: MetadataMap;
  }) {
    this.ResultType = init.resultType;
    this.ResultCode = init.resultCode;
    this.ResultDesc = init.resultDesc;
    this.OriginatorConversationID = init.originatorConversationID;
    this.ConversationID = init.conversationID;
    PARSED_STORE.set(this, {
      transactionID: init.transactionID,
      merchantRequestID: init.merchantRequestID,
      checkoutRequestID: init.checkoutRequestID,
      referenceData: init.referenceData,
      parameters: init.parameters,
    });
  }

  /**
   * Parse an already-decoded async-result JSON body. Requires the wire
   * shape `{"Result": {...}}` — a bare inner object is REJECTED; the
   * `Result` wrapper and all SIX wire scalars (`ResultType`, `ResultCode`,
   * `ResultDesc`, `OriginatorConversationID`, `ConversationID`,
   * `TransactionID`) are mandatory (C2 fail-closed), every other field is
   * coerced leniently.
   *
   * @param body - Decoded JSON value (object expected).
   * @returns The parsed envelope.
   * @throws {MpesaDecodeError} When `Result` is missing or not an object,
   *   or any of the six required scalars is absent (named in the message).
   */
  static parse(body: unknown): ParsedAsyncResult {
    const shapeError = (): MpesaDecodeError =>
      new MpesaDecodeError(
        "mpesa: unexpected AsyncResult shape: missing or malformed Result",
      );
    if (!isPlainObject(body)) {
      throw shapeError();
    }
    const outer: Record<string, unknown> = body;
    const innerRaw = outer["Result"];
    // Python parity: the {"Result": {...}} wrapper is REQUIRED — a bare
    // inner object (or no wrapper at all) is a shape failure, not an
    // envelope with empty fields.
    if (!isPlainObject(innerRaw)) {
      throw shapeError();
    }
    const inner: Record<string, unknown> = innerRaw;
    const missing = ASYNC_RESULT_REQUIRED_KEYS.filter(
      (k) => !Object.prototype.hasOwnProperty.call(inner, k),
    );
    if (missing.length > 0) {
      throw new MpesaDecodeError(
        `mpesa: unexpected AsyncResult shape: missing ${missing.join(", ")}`,
      );
    }
    // Parity with parseAsyncResult: scalar ResultCode/ResultDesc only.
    if (!isWireScalar(inner["ResultCode"]) || !isWireScalar(inner["ResultDesc"])) {
      throw new MpesaDecodeError(
        "mpesa: unexpected AsyncResult shape: ResultCode/ResultDesc must be scalar",
      );
    }

    // ResultParameters / ReferenceData walk. Every "is this a JSON object"
    // test below routes through the SAME {@link isPlainObject} guard used for
    // the envelope above, so a shape that is rejected in one place is
    // rejected in all of them (and the value arrives already narrowed).
    const items: MetadataItem[] = [];
    const paramsRaw = inner["ResultParameters"];
    if (isPlainObject(paramsRaw)) {
      const list = paramsRaw["ResultParameter"];
      if (Array.isArray(list)) {
        for (const entry of list) {
          if (!isPlainObject(entry)) continue; // scalars/non-object items dropped
          const e: Record<string, unknown> = entry;
          items.push({
            Name: coerceWireString(e["Key"]) ?? "",
            Value: capScalarValue(e["Value"]),
          });
        }
      }
    }

    const referenceItems: ReferenceItem[] = [];
    const refRaw = inner["ReferenceData"];
    if (isPlainObject(refRaw)) {
      const list = refRaw["ReferenceItem"];
      const entries: unknown[] =
        isPlainObject(list)
          ? [list] // single-object shape (b2c.md sample)
          : Array.isArray(list) ? list : [];
      for (const entry of entries) {
        if (!isPlainObject(entry)) continue;
        const e: Record<string, unknown> = entry;
        referenceItems.push({
          Key: coerceWireString(e["Key"]) ?? "",
          Value: coerceWireString(e["Value"]) ?? "",
        });
      }
    }

    return new ParsedAsyncResult({
      resultType: coerceWireInt(inner["ResultType"]) ?? 0,
      resultCode: coerceWireString(inner["ResultCode"]) ?? "",
      resultDesc: coerceWireString(inner["ResultDesc"]) ?? "",
      originatorConversationID: coerceWireString(inner["OriginatorConversationID"]) ?? "",
      conversationID: coerceWireString(inner["ConversationID"]) ?? "",
      transactionID: coerceWireString(inner["TransactionID"]) ?? "",
      merchantRequestID: coerceWireString(inner["MerchantRequestID"]) ?? undefined,
      checkoutRequestID: coerceWireString(inner["CheckoutRequestID"]) ?? undefined,
      referenceData: referenceItems.length > 0
        ? Object.freeze(referenceItems.map((item) => Object.freeze({ ...item })))
        : undefined,
      parameters: new MetadataMap(items, { frozen: true }),
    });
  }

  /**
   * First-wins `ResultParameters` map (Go `Parameters()` / Python
   * `parameters()` parity). Absent sections yield an empty map; duplicate
   * keys keep the FIRST value — count losses with
   * {@link ParsedAsyncResult.duplicateKeys}.
   *
   * @returns The flattened parameter map.
   */
  parameters(): MetadataMap {
    return parsedParametersOf(this);
  }

  /**
   * @returns Count of parameter items shadowed by an earlier same-key item.
   */
  duplicateKeys(): number {
    return parsedParametersOf(this).duplicateKeys();
  }

  /**
   * @returns The echoed ReferenceItem entries (empty when absent).
   */
  referenceItems(): readonly ReferenceItem[] {
    return this.ReferenceData ?? [];
  }

  /**
   * ADR-010 bucket for {@link ParsedAsyncResult.ResultCode} — never
   * auto-fail unknowns.
   *
   * @returns The classified {@link ResultClass}.
   */
  classify(): ResultClass {
    return classifyResultCode(this.ResultCode);
  }

  /**
   * @returns `TransactionReceipt` parameter, or null when absent.
   */
  transactionReceipt(): string | null {
    const raw = parsedParametersOf(this).get("TransactionReceipt");
    const s = coerceWireString(raw);
    return s !== null && s !== "" ? s : null;
  }

  /**
   * @returns `TransactionStatus` parameter (status APIs), or null.
   */
  transactionStatus(): string | null {
    const raw = parsedParametersOf(this).get("TransactionStatus");
    const s = coerceWireString(raw);
    return s !== null && s !== "" ? s : null;
  }

  /**
   * @returns `TransactionAmount` parameter as a number, or null when
   *   absent/hostile (governed by the shared amount coercion).
   */
  amount(): number | null {
    return coerceAmount(parsedParametersOf(this).get("TransactionAmount"));
  }

  /**
   * Decision-grade check for settlement, mirroring
   * {@link StkCallback.amountMatches}: true ONLY when `TransactionAmount` is
   * present, strictly positive, duplicated-key-free, and exactly equal to
   * the amount stored on YOUR original transaction record (M2).
   *
   * @param expected - The whole-KES amount your records expect for this
   *   conversation (B2C payout, reversal, etc.).
   * @returns `false` on absent/hostile/non-positive/duplicated/mismatched
   *   amounts; `true` only on an exact match.
   */
  amountMatches(expected: number): boolean {
    if (!Number.isSafeInteger(expected) || expected <= 0) return false;
    if (this.duplicateKeys() > 0) return false;
    const actual = this.amount();
    return actual !== null && actual === expected;
  }

  // ── PII-safe rendering (whitelist, never a blacklist) ──────────────────
  //
  // `ResultParameters` may carry a receipt (`TransactionReceipt`) and MSISDN;
  // `ReferenceData` values are echoed caller data. Both live behind the
  // typed accessors above and are deliberately absent from every rendering,
  // so `console.log(result)` / `JSON.stringify(result)` cannot leak them.
  // `TransactionID` is omitted as well: on result callbacks it is often the
  // receipt itself.

  /**
   * Log-safe, PII-free object for structured logging. An UNSIGNED result can
   * echo payer data in free text (or in an ID field), so every whitelisted
   * string goes through {@link scrubRenderText} — the field whitelist
   * alone cannot stop value-level leakage. Ordinary conversation IDs survive
   * unchanged, keeping them usable as join keys.
   */
  toJSON(): {
    ResultType: number; ResultCode: string; ResultDesc: string;
    OriginatorConversationID: string; ConversationID: string;
    MerchantRequestID: string | undefined; CheckoutRequestID: string | undefined;
    duplicateKeys: number;
  } {
    return {
      ResultType: this.ResultType,
      ResultCode: scrubRenderText(this.ResultCode),
      ResultDesc: scrubRenderText(this.ResultDesc),
      OriginatorConversationID: scrubRenderText(this.OriginatorConversationID),
      ConversationID: scrubRenderText(this.ConversationID),
      MerchantRequestID: this.MerchantRequestID === undefined
        ? undefined : scrubRenderText(this.MerchantRequestID),
      CheckoutRequestID: this.CheckoutRequestID === undefined
        ? undefined : scrubRenderText(this.CheckoutRequestID),
      duplicateKeys: this.duplicateKeys(),
    };
  }

  /** Alias for {@link ParsedAsyncResult.toJSON}. */
  logSafe(): ReturnType<ParsedAsyncResult["toJSON"]> {
    return this.toJSON();
  }

  /** PII-free single-line rendering. */
  toString(): string {
    return `ParsedAsyncResult(code=${scrubRenderText(this.ResultCode)}, duplicates=${this.duplicateKeys()})`;
  }
}

// `util.inspect` does not consult toJSON/toString — route it through the
// whitelisted form so a raw console.log cannot reach `_parameters` PII.
Object.defineProperty(ParsedAsyncResult.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value(this: ParsedAsyncResult): string { return this.toString(); },
  enumerable: false, configurable: true, writable: false,
});

/**
 * Parse a RAW async-result callback body (string or UTF-8 bytes) into the
 * full {@link ParsedAsyncResult} envelope with a bounded size pre-check
 * and a TYPED decode failure.
 *
 * Measures the UTF-8 byte length FIRST (`Buffer.byteLength` for strings —
 * no throwaway encode of the whole body, halving peak memory) and rejects
 * bodies over {@link MAX_ASYNC_RESULT_BYTES} (1 MiB) BEFORE
 * `JSON.parse`, then delegates envelope validation to
 * {@link ParsedAsyncResult.parse}.
 *
 * SECURITY: never `JSON.parse` uncapped callback bodies — an unbounded
 * parse materializes attacker-controlled memory before validation runs.
 * Route every raw callback POST body through this entry.
 *
 * @param raw - Raw callback POST body: JSON text, or the raw request bytes.
 * @returns The validated full envelope.
 * @throws {MpesaError} When the body exceeds 1 MiB
 *   (`mpesa: HTTP 413 async result body response exceeds 1048576 bytes
 *   (Content-Length: <byteLen>)`).
 * @throws {MpesaDecodeError} When the body is not a JSON object or the
 *   envelope shape is malformed.
 *
 * @example
 * ```ts
 * const result = parseAsyncResultBody(reqBodyText); // 1 MiB-capped, typed failure
 *
 * // Settlement chain for an UNSIGNED async Result:
 * // 1. BIND its OriginatorConversationID to the order stored on our side.
 * if (result.OriginatorConversationID !== order.originatorConversationID) return;
 * // 2. REQUIRE a strict, duplicate-free match against OUR stored amount.
 * if (!result.amountMatches(order.amount)) return;
 * // 3. SETTLE only from the authoritative transactionStatus Result (a separate
 * //    callback from the query WE initiated — its ACK merely queues it). The
 * //    CAS-gated helper re-checks 1+2, then does a conditional UPDATE that
 * //    settles only if exactly one row changes; never settle from `result`
 * //    or from its advisory classify() code.
 * settleFromAuthoritativeStatus(parseAsyncResultBody(statusResultBodyText), order);
 * ```
 */
export function parseAsyncResultBody(raw: string | Uint8Array): ParsedAsyncResult {
  return decodeAsyncResultBody(raw, (body) => ParsedAsyncResult.parse(body));
}
