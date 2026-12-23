/**
 * MpesaClient — concurrency-safe Daraja transport with generation-guarded
 * token caching, redirect refusal and typed error surfacing. TS mirror of
 * go/client.go and python/mpesa/client.py.
 *
 * **Value semantics**: endpoint methods apply injected defaults to an
 * internal copy — the caller's request object is never mutated.
 *
 * **Retry-once auth**: On HTTP 401 carrying errorCode `401.003.01`
 * (invalid/expired token) the client force-refreshes the token once under
 * the generation guard and retries the business call exactly once.
 *
 * **Response cap**: All response bodies are bounded to 1 MiB
 * (`maxResponseLen`) — oversized payloads are rejected with a typed error
 * before any parsing attempt.
 *
 * @example
 * ```ts
 * import { MpesaClient, Config } from "@mpesa-sdk/core";
 *
 * const client = MpesaClient.fromConfig(new Config({
 *   consumerKey: process.env.MPESA_CONSUMER_KEY!,
 *   consumerSecret: process.env.MPESA_CONSUMER_SECRET!,
 *   shortcode: process.env.MPESA_SHORTCODE!,
 *   passkey: process.env.MPESA_PASSKEY!,
 * }));
 *
 * const resp = await client.stkPush({
 *   transactionType: TransactionType.PayBillOnline,
 *   amount: 100,
 *   partyA: "254722000000",
 *   phoneNumber: "254722111111",
 *   callBackURL: "https://mydomain.com/callback",
 *   accountReference: "Order123",
 *   transactionDesc: "Payment",
 * });
 * ```
 * @see docs/apis/ for endpoint documentation
 * @packageDocumentation
 */

import { createHash } from "node:crypto";

import { Config, ConfigError, Environment, normalizeBaseUrl } from "./config.js";
import {
  MpesaError,
  stripRenderControls,
  tryDecodeJsonObject,
  type ErrorLogger,
} from "./errors.js";
import {
  checkDailyLimit,
  enforcePerTransactionLimit,
  nairobiDayKey,
  type LimitService,
  type TransactionLimits,
} from "./limits.js";
import {
  generatePassword,
  normalizePhone,
  newOriginatorID,
} from "./helpers.js";
import { ClientClosedError, NotDispatchedError, TokenManager, isNotDispatchedError } from "./auth.js";
import { readBodyBounded, bodyTooLargeError } from "./_bounded-read.js";
import { MAX_TIMEOUT_MS, parseStrictContentLength } from "./_http-shared.js";
import { MPESA_ENUM_BRAND } from "./_enum-brand.js";
import { assertTLSVerificationEnabled } from "./tls-guard.js";
import {
  type SecurityEventSink,
  type STKPushRequest,
  type STKQueryRequest,
  type B2CRequest,
  type B2BPaymentRequest,
  type TaxRemittanceRequest,
  type BillRegisterRequest,
  type BillQueryRequest,
  type BillUpdateRequest,
  type BillDeleteRequest,
  type TransactionStatusRequest,
  type AccountBalanceRequest,
  type ReversalRequest,
  type C2BRegisterRequest,
  type C2BSimulateRequest,
  type DynamicQRRequest,
  type STKPushResponse,
  type STKQueryResponse,
  type ConversationResponse,
  type BillAckResponse,
  type C2BAckResponse,
  type QRCodeResponse,
  configureSecurityEventSink,
  emitSecurityEvent,
  securityAmountBucket,
  decodeQRCodeResponse,
  decodeSTKPushResponse,
  decodeSTKQueryResponse,
  decodeConversationResponse,
  decodeC2BAckResponse,
  decodeBillAckResponse,
} from "./types.js";
// Re-exported so consumers of client.js (and the package barrel in index.ts,
// which already re-exports MpesaClientOptions from here) can name the sink
// contract without reaching into an internal module.
export type { SecurityEvent, SecurityEventName, SecurityEventSink } from "./types.js";
import { MAX_AMOUNT } from "./coercion.js";
import { CommandID, TransactionType, QRTrxCode } from "./enums.js";

// ─── Endpoint paths ───────────────────────────────────────────────────────────

/** STK Push (Lipa Na M-Pesa Online) request path. */
const STK_PUSH_PATH = "/mpesa/stkpush/v1/processrequest";

/** STK Push query status path. */
const STK_QUERY_PATH = "/mpesa/stkpushquery/v1/query";

/** B2C (Business to Customer) payout path. */
const B2C_PATH = "/mpesa/b2c/v3/paymentrequest";

/** C2B URL registration path. */
const C2B_REGISTER_PATH = "/mpesa/c2b/v2/registerurl";

/** C2B payment simulation path (sandbox only). */
const C2B_SIMULATE_PATH = "/mpesa/c2b/v2/simulate";

/** Transaction status query path. */
const TX_STATUS_PATH = "/mpesa/transactionstatus/v1/query";

/** Transaction reversal path. */
const REVERSAL_PATH = "/mpesa/reversal/v1/request";

/** Account balance query path. */
const ACCOUNT_BALANCE_PATH = "/mpesa/accountbalance/v1/query";

/** Dynamic QR code generation path. */
const QR_CODE_PATH = "/mpesa/qrcode/v1/generate";

/** B2B Express Checkout payment request path. */
const B2B_PATH = "/mpesa/b2b/v3/paymentrequest";

/** Tax remittance request path. */
const TAX_REMITTANCE_PATH = "/mpesa/b2b/v1/remittax";

/** Bill Manager — register a bill path. */
const BILL_REGISTER_PATH = "/mpesa/billmanager/v1/register";

/** Bill Manager — query a bill path. */
const BILL_QUERY_PATH = "/mpesa/billmanager/v1/query";

/** Bill Manager — amend a bill path. */
const BILL_UPDATE_PATH = "/mpesa/billmanager/v1/update";

/** Bill Manager — retire a bill path. */
const BILL_DELETE_PATH = "/mpesa/billmanager/v1/delete";

/**
 * Service bucket for transport-level security events emitted by `_post`.
 * Only the fixed endpoint path is inspected — never the payload, headers or
 * caller-supplied URLs — so no caller data can reach an event through it.
 */
function serviceForPath(path: string): string {
  switch (path) {
    case STK_PUSH_PATH:
    case STK_QUERY_PATH:
      return "stk";
    case B2C_PATH:
      return "b2c";
    case C2B_REGISTER_PATH:
    case C2B_SIMULATE_PATH:
      return "c2b";
    case TX_STATUS_PATH:
    case REVERSAL_PATH:
    case ACCOUNT_BALANCE_PATH:
      return "query";
    case QR_CODE_PATH:
      return "qr";
    case B2B_PATH:
      return "b2b";
    case TAX_REMITTANCE_PATH:
      return "tax";
    case BILL_REGISTER_PATH:
    case BILL_QUERY_PATH:
    case BILL_UPDATE_PATH:
    case BILL_DELETE_PATH:
      return "bill";
    default:
      return "gateway";
  }
}

// ─── Constants ────────────────────────────────────────────────────────────────

/** Daraja invalid-token error code — triggers retry-once. */
const ERR_CODE_INVALID_TOKEN = "401.003.01";

/** Max response body size (1 MiB, parity: go `maxResponseLen`). */
const MAX_RESPONSE_LEN = 1 << 20;

/** Default request timeout (30s). */
const DEFAULT_TIMEOUT_MS = 30_000;

/**
 * Max accepted length of any endpoint URL, in UTF-8 bytes (parity with the
 * 1 MiB body caps and Go's byte-based slice bounds). Shared by
 * {@link requireURL} so every URL-bearing endpoint rejects oversized
 * values uniformly — before parsing, with a length-only message that
 * never echoes the caller-supplied URL.
 */
const MAX_URL_LEN = 8192;

/**
 * Identify an OAuth token-leg TRANSPORT failure by its TYPE, not by a
 * cross-file message prefix. `TokenManager._fetchToken` throws a branded
 * {@link NotDispatchedError} — the TS analogue of Go's `notDispatchedError`
 * on the OAuth leg and Python's `RequestException`. Typed failures
 * (non-2xx `MpesaError`, 429 rate limit, 408 body timeout, 413 oversize,
 * decode errors, missing token) mean the gateway answered or a local gate
 * refused: they are NOT transport failures and never trigger a refund.
 */
function isOAuthTransportFailure(err: unknown): boolean {
  // Typed-identity check: ONLY a `NotDispatchedError` counts. A plain
  // `Error`, a typed `MpesaError`, or a wrapped `{ cause }` carrier is
  // NOT misclassified as an OAuth transport failure.
  return isNotDispatchedError(err);
}

/**
 * Normalize an OAuth-leg failure. A `NotDispatchedError` from
 * {@link TokenManager} is rethrown AS-IS. A typed `MpesaError` (gateway
 * non-2xx, 413 oversize, 408 body-timeout, 429 rate-limit, decode) is
 * NOT transport and passes through. A NON-NotDispatchedError OAuth
 * TRANSPORT failure (e.g. an aborted/raw rejection reaching us unwrapped)
 * is wrapped in `NotDispatchedError` with `{ cause }`, `message` kept
 * `mpesa: oauth request: <cause>`. Anything else (local `mpesa:` error)
 * passes through unchanged.
 */
function wrapOAuthTransport(err: unknown): unknown {
  if (isNotDispatchedError(err)) return err;   // already typed — rethrown as-is
  if (err instanceof MpesaError) return err;   // typed OAuth failure — not transport
  if (isAbortFailure(err)) {
    // OAuth round-trip aborted and reached us unwrapped → not-dispatched.
    const msg = err instanceof Error ? err.message : String(err);
    return new NotDispatchedError(`mpesa: oauth request: ${msg}`, { cause: err });
  }
  return err;
}

/** Names a runtime uses for an abort/timeout rejection. */
const ABORT_ERROR_NAMES = new Set(["AbortError", "TimeoutError"]);

/** Is `value` an abort-shaped error (DOMException/Error named AbortError|TimeoutError)? */
function isAbortShaped(value: unknown): boolean {
  if (value === null || typeof value !== "object") return false;
  const name = (value as { name?: unknown }).name;
  return typeof name === "string" && ABORT_ERROR_NAMES.has(name);
}

/**
 * Classify a transport failure as an ABORT: an internal-timeout
 * `controller.abort()`, a `close()`-triggered abort, or a caller
 * `signal` abort. Walks the `{ cause }` chain (a transport wrapper such
 * as {@link NotDispatchedError} may carry an abort `cause`). Aborts are
 * NOT quota-refundable — only genuine transport failures of a dispatched
 * request are.
 */
function isAbortFailure(err: unknown): boolean {
  let cur: unknown = err;
  // Bounded walk so a self-referential `cause` can never loop forever.
  for (let depth = 0; cur !== null && cur !== undefined && depth < 16; depth++) {
    if (isAbortShaped(cur)) return true;
    cur = (cur as { cause?: unknown }).cause;
  }
  return false;
}

/**
 * Combine a request's internal-timeout signal with an optional caller
 * `AbortSignal` into one signal. Uses `AbortSignal.any([...])` (Node >=
 * 20.3); falls back to a tiny manual merge if the runtime/type lacks it
 * (no new dependency). An already-aborted input yields an already-aborted
 * result.
 *
 * For the manual fallback, `registerCleanup` receives an idempotent
 * cleanup that removes listeners from every input signal. The caller MUST
 * invoke it in a `finally` on normal completion too: otherwise listeners
 * registered on a long-lived caller signal outlive the request (until the
 * caller aborts or the signal is GC'd).
 */
function combineAbortSignals(
  signals: readonly AbortSignal[],
  registerCleanup?: (cleanup: () => void) => void,
): AbortSignal {
  const list = signals.filter((s): s is AbortSignal => s !== null && s !== undefined);
  // `AbortSignal.any([...])` — present on Node >= 20.3 and in current
  // type defs; checked at runtime so an older engine falls back cleanly.
  if (typeof AbortSignal.any === "function") return AbortSignal.any(list);
  // Fallback with listener cleanup: each listener is removed when the
  // combined signal aborts OR when the request finishes without aborting.
  const controller = new AbortController();
  const listeners: Array<{ signal: AbortSignal; handler: () => void }> = [];
  const cleanup = (): void => {
    for (const { signal, handler } of listeners) {
      signal.removeEventListener("abort", handler);
    }
    listeners.length = 0;
  };
  const onAbort = (signal: AbortSignal): void => {
    cleanup();
    if (!controller.signal.aborted) controller.abort(signal.reason);
  };
  for (const signal of list) {
    if (signal.aborted) { onAbort(signal); break; }
    const handler = (): void => onAbort(signal);
    listeners.push({ signal, handler });
    signal.addEventListener("abort", handler, { once: true });
  }
  registerCleanup?.(cleanup);
  return controller.signal;
}

/**
 * Restore the effective async idempotency key into an ACK that omitted it.
 *
 * The key is minted on an internal value copy of the request, so a timeout
 * after Daraja dispatched the money used to leave the caller with no key to
 * persist; a retry then minted a NEW key and could pay twice. Return the key
 * actually sent (SDK-minted OR caller-supplied) on every ACK. A non-empty
 * gateway echo is authoritative and is never overwritten.
 */
function ackWithOriginator(
  ack: ConversationResponse,
  effective: string | undefined,
): ConversationResponse {
  if (effective && !ack.OriginatorConversationID) {
    return { ...ack, OriginatorConversationID: effective };
  }
  return ack;
}

// ─── B2C command whitelist ────────────────────────────────────────────────────

/** Commands accepted by the B2C endpoint (docs/apis/b2c.md). */
const B2C_COMMANDS = new Set<string>([
  CommandID.SalaryPayment.value,
  CommandID.BusinessPayment.value,
  CommandID.PromotionPayment.value,
]);

// ─── Dynamic QR TrxCode whitelist ─────────────────────────────────────────────

/** TrxCode values accepted by the QR endpoint (docs/apis/dynamic-qr.md). */
const QR_TRX_CODES = new Set<string>(QRTrxCode.ALL.map((c) => c.value));

// ─── B2B command whitelist ────────────────────────────────────────────────────

/** Commands accepted by the B2B endpoint (docs/apis/b2b.md). */
const B2B_COMMANDS = new Set<string>([
  CommandID.BusinessPayBill.value,
  CommandID.BusinessBuyGoods.value,
]);

// ─── Validation helpers ───────────────────────────────────────────────────────

function requireNonEmpty(field: string, value: string): void {
  // typeof guard: an untyped-JS missing field must raise this field-named
  // error, not a raw TypeError from `.trim()` on undefined.
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`mpesa: ${field} is required`);
  }
}

/**
 * Printable-character gate (Python `str.isprintable` parity): every code
 * point must be printable, where "printable" excludes Unicode Other
 * (`C*`) and Separator (`Z*`) categories EXCEPT the ASCII space (0x20) —
 * exactly CPython's `isprintable` definition. Used for identifier fields
 * where a control character could forge log lines or confuse the gateway.
 */
function isPrintableUnicode(value: string): boolean {
  for (const ch of value) {
    if (/\p{C}/u.test(ch)) return false;
    if (ch !== " " && /\p{Z}/u.test(ch)) return false;
  }
  return true;
}

/** Printable, length-capped identifier (Python `_printable` parity). */
function requirePrintableMaxLen(field: string, value: string, max: number): void {
  if (typeof value !== "string") {
    throw new Error(`mpesa: ${field} is required`);
  }
  if (!isPrintableUnicode(value)) {
    throw new Error(`mpesa: ${field} contains non-printable characters`);
  }
  if ([...value].length > max) {
    throw new Error(
      `mpesa: ${field} exceeds ${max} characters (got ${[...value].length})`,
    );
  }
}

/**
 * Normalize `BillRefNumber` (C2B Simulate + all four Bill Manager
 * endpoints): trim first, then apply the printable gate and the 32-char cap
 * to the trimmed value. Mirrors Python `_free_text(..., 32, minimum=0)` and
 * Go's trim-first validation. Returns the trimmed value, or `undefined` when
 * the trimmed value is empty and the field is optional (C2B Buy Goods).
 * A non-string is a field-named Error (never a raw TypeError from `.trim()`);
 * an empty required value raises `mpesa: ${field} is required`.
 */
function normalizeBillRefNumber(
  field: string,
  value: unknown,
  required: boolean,
): string | undefined {
  if (value === undefined) {
    if (required) throw new Error(`mpesa: ${field} is required`);
    return undefined;
  }
  if (typeof value !== "string") {
    throw new Error(`mpesa: ${field} must be a string`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    if (required) throw new Error(`mpesa: ${field} is required`);
    return undefined;
  }
  requirePrintableMaxLen(field, trimmed, 32);
  return trimmed;
}

/**
 * Printable, length-capped identifier that is only checked WHEN SET —
 * Go `requireMaxLenIfSet` semantics. A value the caller did not supply
 * (undefined / empty / whitespace) is not an error: the client defaults it,
 * so only a SUPPLIED value has to fit.
 */
function requirePrintableMaxLenIfSet(
  field: string,
  value: string | undefined,
  max: number,
): void {
  if (value === undefined || (typeof value === "string" && value.trim().length === 0)) return;
  requirePrintableMaxLen(field, value, max);
}

/**
 * `inet_aton`-style dotted/numeric IPv4 literal parser (decimal, octal,
 * hex and short-hand forms). Returns the address as a 32-bit unsigned
 * integer, or null when `host` is not a numeric literal at all.
 *
 * Accepted spellings (glibc/Berkeley `inet_aton` semantics):
 * - full dotted quad: `127.0.0.1`
 * - short-hand: `127.1` → 127.0.0.1 (the trailing part fills the
 *   REMAINING bytes, so it may exceed 255)
 * - bare 32-bit number: `2130706433`
 * - octal (leading zero REQUIRED — `0177` is 127, but `177` is decimal
 *   177, never 0o177; this is inet_aton's rule, and omitting it would
 *   reject public addresses like `177.1.1.1` as loopback)
 * - hex (`0x` prefix): `0x7f000001`
 *
 * Rationale: the dotted-quad blocklist regex misses every one of these
 * numeric forms — all four spellings resolve to 127.0.0.1/10.0.0.1 and
 * must be rejected identically.
 */
function parseNumericIPv4(host: string): number | null {
  if (/^0[xX][0-9a-fA-F]+$/.test(host)) {
    const v = Number.parseInt(host.slice(2), 16);
    return Number.isFinite(v) && v >= 0 && v <= 0xffffffff ? v >>> 0 : null;
  }
  const parts = host.split(".");
  if (parts.length === 0 || parts.length > 4) return null;
  let addr = 0;
  for (let i = 0; i < parts.length - 1; i++) {
    const part = parts[i] ?? "";
    let v: number;
    if (/^0[xX][0-9a-fA-F]+$/.test(part)) v = Number.parseInt(part.slice(2), 16);
    else if (/^0[0-7]+$/.test(part)) v = Number.parseInt(part, 8);
    else if (/^\d+$/.test(part)) v = Number.parseInt(part, 10);
    else return null;
    if (!Number.isFinite(v) || v < 0 || v > 255) return null;
    addr = (addr << 8) | v;
  }
  const last = parts[parts.length - 1] ?? "";
  let lastV: number;
  if (/^0[xX][0-9a-fA-F]+$/.test(last)) lastV = Number.parseInt(last.slice(2), 16);
  else if (/^0[0-7]+$/.test(last)) lastV = Number.parseInt(last, 8);
  else if (/^\d+$/.test(last)) lastV = Number.parseInt(last, 10);
  else return null;
  const bytesForLast = 4 - (parts.length - 1);
  const maxLast = Math.pow(256, bytesForLast) - 1;
  if (!Number.isFinite(lastV) || lastV < 0 || lastV > maxLast) return null;
  return (addr * Math.pow(256, bytesForLast) + lastV) >>> 0;
}

/** Is this host spelled like a numeric (dotted/numeric) IPv4 literal? */
function looksNumericIPv4(host: string): boolean {
  return /^(\d+)(\.\d+){0,3}$/.test(host) || /^0[xX][0-9a-fA-F]+$/.test(host)
    // Fail-closed shapes: a SIGNED decimal and a 0x-prefixed token that is
    // not a pure hex run are unmistakable attempts to name an IP by value
    // (Go's numericHostShapeRe + normalizeNumericHost; Python's
    // _BadNumericHost). Letting them through hands them to the resolver as
    // DNS names — "http://0xzz/" used to reach fetch. Only no-dot hosts are
    // caught, so ordinary DNS names are untouched.
    || /^[+-]\d+$/.test(host)
    || /^0[xX][^.:/@]*$/.test(host);
}

function isBlockedIPv4(host: string): boolean {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const octets = m.slice(1).map(Number);
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b, c, d] = octets;
  if (a === undefined || b === undefined || c === undefined || d === undefined) return false;
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT (RFC 6598)
  if (a === 0) return true; // 0.0.0.0/8 this-network (whole range, not just 0.0.0.0)
  if (a >= 224 && a <= 239) return true; // 224.0.0.0/4 multicast
  if (a >= 240) return true; // 240.0.0.0/4 reserved (incl. 255.255.255.255 broadcast)
  return false;
}

/** Expand a compressed IPv6 literal into eight 16-bit hextets. No new dependency. */
function expandIPv6(host: string): number[] | null {
  const halves = host.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string): number[] | null => {
    if (part === "") return [];
    const groups: number[] = [];
    for (const token of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
      groups.push(Number.parseInt(token, 16));
    }
    return groups;
  };
  const left = parse(halves[0] ?? "");
  const right = halves.length === 2 ? parse(halves[1] ?? "") : [];
  if (left === null || right === null) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

function isBlockedIP(host: string): boolean {
  let h = host.toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  const pct = h.indexOf("%");
  if (pct !== -1) h = h.slice(0, pct); // strip IPv6 zone id (fe80::1%eth0)
  if (h === "::" || h === "::1") return true; // unspecified / loopback
  // IPv4-mapped form: judge the EMBEDDED IPv4 address on its own merits,
  // exactly like Go (net.IP.To4()) and Python (_ip_literals unwraps the
  // mapped address) — a PUBLIC mapped address is allowed, a private or
  // loopback one blocked.
  //
  // WHATWG's URL normalises "[::ffff:8.8.8.8]" to "::ffff:808:808" (the
  // dotted quad is hex-compressed), so the host reaching here is always
  // the hex form; the dotted shape is kept for callers that build the host
  // string themselves. The old code sliced at the last ":" ("8" for
  // ::ffff:8.8.8.8, never a dotted-quad match) and then classified the
  // whole string by its first hextet — "ffff" reads as ff00::/8 multicast,
  // so EVERY mapped address was refused, public ones included (a
  // strictness divergence from Go/Python, and false versus SECURITY.md's
  // "identical blocked set" claim).
  const mappedDotted = h.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (mappedDotted?.[1] !== undefined) return isBlockedIPv4(mappedDotted[1]);
  const mappedHex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    // Destructured with an undefined guard (noUncheckedIndexedAccess) instead
    // of asserting the capture groups away: the anchored pattern makes both
    // groups mandatory, so the guard is defensive only and never changes the
    // classification below.
    const [, hiHex, loHex] = mappedHex;
    if (hiHex !== undefined && loHex !== undefined) {
      const hi = Number.parseInt(hiHex, 16);
      const lo = Number.parseInt(loHex, 16);
      const embedded = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isBlockedIPv4(embedded);
    }
  }
  if (h.includes(":")) {
    // Any ":" means an IP literal (DNS names never contain ":").
    // Embedded IPv4 tail (e.g. ::ffff:127.0.0.1) — check the tail.
    const tail = h.slice(h.lastIndexOf(":") + 1);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(tail) && isBlockedIPv4(tail)) return true;
    // First hextet numeric checks for ULA / link-local / multicast.
    const firstGroup = h.split(":").find((g) => g.length > 0) ?? "";
    const v = Number.parseInt(firstGroup, 16);
    if (Number.isInteger(v)) {
      if ((v & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
      if ((v & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
      if ((v & 0xffc0) === 0xfec0) return true; // fec0::/10 legacy site-local
      if ((v & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    } else if (h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80") || h.startsWith("fe") || h.startsWith("ff")) {
      return true; // conservative fallback for non-standard forms
    }
    // NAT64 translation prefixes embed an IPv4 destination and are a direct
    // SSRF tunnel into that destination: 64:ff9b::/96 (RFC 6052, well-known)
    // and 64:ff9b:1::/48 (RFC 8215, local-use). Match the CIDRs exactly —
    // a string prefix would also block unrelated 64:ff9b:2::/32 addresses.
    const groups = expandIPv6(h);
    if (groups !== null) {
      const [a, b, c, d, e, f] = groups;
      if (a === 0x64 && b === 0xff9b && c === 0x00 && d === 0x00 && e === 0x00 && f === 0x00) {
        return true; // 64:ff9b::/96
      }
      if (a === 0x64 && b === 0xff9b && c === 0x01) {
        return true; // 64:ff9b:1::/48
      }
    }
    return false;
  }
  return isBlockedIPv4(h);
}

/**
 * Thin observer wrapper around {@link requireURLInner}. Every rejection is
 * a real URL-detection site; the event carries only the fixed fact that a
 * URL was rejected — never the value, its path, query or capability token.
 */
function requireURL(field: string, value: string, requireHttps = false): void {
  try {
    requireURLInner(field, value, requireHttps);
  } catch (err) {
    emitSecurityEvent("url_rejected", {
      service: "callback", outcome: "rejected",
    });
    throw err;
  }
}

function requireURLInner(field: string, value: string, requireHttps = false): void {
  requireNonEmpty(field, value);
  // UTF-8 bytes, NOT UTF-16 code units — a multibyte URL must be measured
  // the same way as the 1 MiB body caps (Go `len([]byte)` parity).
  const byteLen = Buffer.byteLength(value, "utf8");
  if (byteLen > MAX_URL_LEN) {
    // Length-only: an overlong URL is caller-supplied and may embed a
    // capability token, so neither the value nor a prefix of it is echoed.
    throw new Error(`mpesa: ${field} exceeds ${MAX_URL_LEN} bytes (got ${byteLen})`);
  }
  // Unicode Cf gate (Go/Python parity): a zero-width-space/BOM/soft-hyphen
  // rune is invisible to the whitespace gate and to URL parsing, so it
  // survives everything below and lets a decorated host reach the
  // resolver. Rejected here, BEFORE the parser, with a value-free
  // message — a callback URL can carry a signed token.
  if (/\p{Cf}/u.test(value)) {
    throw new Error(`mpesa: ${field} must not contain Unicode format characters`);
  }
  if (/\s/.test(value)) {
    throw new Error(`mpesa: ${field} must not contain whitespace`);
  }
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    throw new Error(`mpesa: ${field} is not a valid URL`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(
      `mpesa: ${field} must use http or https scheme, got ${JSON.stringify(u.protocol.slice(0, -1))}`,
    );
  }
  // PRODUCTION callbacks carry money-movement outcomes and capability
  // tokens: plaintext http:// would expose both on the wire. Sandbox keeps
  // http:// for local mock servers. This is a CALLBACK-URL rule only — the
  // base-URL allowlist (TRUSTED_BASE_URLS) is untouched.
  if (requireHttps && u.protocol !== "https:") {
    throw new Error(`mpesa: ${field} must use https in production`);
  }
  // Port 0 is unusable as a dial target — Go/Python parity: Go rejects it
  // in `requireURL` (go/requests.go), Python in requests_sync._url.
  if (u.port === "0") {
    throw new Error(`mpesa: ${field} has an invalid port "0" (want 1-65535)`);
  }
  // Reject embedded credentials — mirrors Go `u.User != nil` (any "@" in authority).
  const schemeEnd = value.indexOf("://");
  const authority = (schemeEnd !== -1 ? value.slice(schemeEnd + 3) : value).split(/[/?#]/, 1)[0] ?? "";
  // WHATWG collapses `https:///cb` AND `https:/cb` to `https://cb/`, so
  // `u.hostname` alone cannot distinguish an empty authority from a real
  // host. Require an explicit non-empty raw authority (Go/Python reject an
  // empty host before parsing).
  const afterScheme = value.slice(value.indexOf(":") + 1);
  if (!afterScheme.startsWith("//") || afterScheme.startsWith("///")) {
    throw new Error(`mpesa: ${field} must have a non-empty host`);
  }
  if (authority.includes("@") || u.username !== "" || u.password !== "") {
    throw new Error(`mpesa: ${field} must not contain embedded credentials`);
  }
  // C12: a %-encoded dot (%2e) inside the RAW host — "example.com%2e",
  // "example%2ecom" — is a disguised host spelling: WHATWG percent-decodes
  // it to a dot and the result reduces to an ordinary valid (or blocked)
  // host, so judging only the decoded hostname lets the disguise through.
  // Reject it at the raw-authority layer (path/query percents unaffected).
  if (!authority.startsWith("[")) {
    const rawHostOnly = authority.split(":")[0] ?? "";
    if (/%2e/i.test(rawHostOnly)) {
      throw new Error(`mpesa: ${field} must have a valid host`);
    }
  }
  const rawHost = u.hostname;
  if (!rawHost) {
    throw new Error(`mpesa: ${field} must have a non-empty host`);
  }
  let host = rawHost.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    // Zone-ids exist only on IPv6 literals ("fe80::1%eth0"). On any other
    // host a "%" can only be a disguise that the slice below would reduce
    // to a valid-looking host (the example.com%2e class) — fail closed.
    if (!host.includes(":")) {
      throw new Error(`mpesa: ${field} must have a valid host`);
    }
    host = host.slice(0, zoneIdx);
  }
  // Strip the DNS root label ONCE, before EVERY check below. The root
  // label is optional in DNS ("localhost." IS "localhost"), so a host is
  // judged by its VALUE, never by its spelling. Doing this only inside
  // the localhost NAME check (the old shape) left every OTHER guard
  // blind: "127.0.0.1.." failed looksNumericIPv4's regex AND
  // isBlockedIPv4's dotted-quad regex (trailing dots are not octets),
  // so a loopback/metadata literal reached fetch with one extra dot
  // appended. Go (strings.TrimRight(host, ".")) and Python
  // (host.rstrip(".")) both strip before all checks — this restores
  // that ordering. Go/Python parity.
  let hostEnd = host.length;
  while (hostEnd > 0 && host.charCodeAt(hostEnd - 1) === 46 /* '.' */) hostEnd--;
  host = host.slice(0, hostEnd);
  if (host === "") {
    throw new Error(`mpesa: ${field} must have a valid host`);
  }
  if (host === "localhost" || host.endsWith(".localhost")) {
    // C12: *.localhost resolves to loopback on common resolvers (RFC 6761
    // safe-halting aside, browsers/OS resolvers map it locally) — same
    // refusal as the bare name, at any depth.
    throw new Error(`mpesa: ${field} must not point to localhost`);
  }
  // Numeric-host normalization (inet_aton parity with the Go/Python fixes):
  // the dotted-quad regex above misses `2852039166`, `0x7f000001`,
  // `2130706433`, `017700000001` and `127.1` — all resolve to blocked
  // addresses. A numeric-looking host that FAILS to parse is REJECTED
  // (fail closed: an unparseable numeric literal is either hostile or
  // misconfigured, and either way it must never reach the gateway).
  if (looksNumericIPv4(host)) {
    const numeric = parseNumericIPv4(host);
    if (numeric === null) {
      // Length ONLY — a hostile numeric host may embed a capability token
      // or control runes. "bytes" matches the MAX_URL_LEN cap wording above.
      throw new Error(
        `mpesa: ${field} is not a valid IPv4 literal (got ${Buffer.byteLength(host, "utf8")} bytes)`,
      );
    }
    const octets = [
      (numeric >>> 24) & 0xff,
      (numeric >>> 16) & 0xff,
      (numeric >>> 8) & 0xff,
      numeric & 0xff,
    ].join(".");
    if (isBlockedIPv4(octets)) {
      throw new Error(`mpesa: ${field} must not point to an internal or private IP address`);
    }
  }
  if (isBlockedIP(host)) {
    throw new Error(`mpesa: ${field} must not point to an internal or private IP address`);
  }
  // DNS-name branch fails closed (Go/Python parity): a host that is
  // neither an IP literal (judged above) nor a well-formed DNS name must
  // never reach the resolver — that fall-through is how a malformed name
  // "-bad.example" / "bad..example.com" / "exa_mple.example.com" used to
  // reach fetch. WHATWG `new URL()` punycodes a raw non-ASCII IDN host
  // before `u.hostname` is read, so TypeScript accepts raw IDN input as
  // the punycoded LDH name; Go rejects raw non-ASCII outright (no stdlib
  // IDNA dependency). The helper itself still rejects a raw non-ASCII
  // label if one ever reached it.
  const isIPv4Literal = looksNumericIPv4(host) && parseNumericIPv4(host) !== null;
  const isIPv6Literal = host.includes(":");
  if (!isIPv4Literal && !isIPv6Literal && !isValidDNSHostname(host)) {
    throw new Error(`mpesa: ${field} must have a valid host`);
  }
}

/**
 * Strict ASCII DNS-name check (Go/Python parity): host length 0 or >253
 * rejected; every dot-separated label non-empty and <=63; strict ASCII
 * letters/digits/hyphens (`^[A-Za-z0-9-]+$`); no leading or trailing
 * hyphen. Already-punycoded `xn--` labels are ordinary LDH and pass.
 */
function isValidDNSHostname(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  for (const label of host.split(".")) {
    if (label === "" || label.length > 63) return false;
    if (!/^[A-Za-z0-9-]+$/.test(label)) return false;
    if (label.startsWith("-") || label.endsWith("-")) return false;
  }
  return true;
}

/**
 * Require a positive whole-KES amount (OWASP Input Validation: allowlist
 * positive integers; Daraja amounts are whole shillings — Go/Python +
 * docs/apis/stk-push.md require ints, never decimals).
 *
 * `Number.isInteger` is NOT sufficient for money: `Number.isInteger(1e21)`
 * is `true`, and `2 ** 53` passes while `2 ** 53 + 1 === 2 ** 53` (silent
 * corruption). Both gates therefore require {@link Number.isSafeInteger}
 * AND the shared {@link MAX_AMOUNT} absolute bound, so an amount outside
 * the exactly-representable whole-KES range is refused BEFORE any fetch.
 */
function requirePositiveInt(field: string, value: number): void {
  if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_AMOUNT) {
    throw new Error(`mpesa: ${field} must be a positive whole number, got ${value}`);
  }
}

/**
 * Lower-bound-only amount gate (B2C's MINIMUM is a gateway contract, its
 * MAXIMUM is configurable): the historical `requireMinMax(..., 10,
 * 250_000)` hardcoded a ceiling Safaricom raised per-merchant, so only the
 * minimum stays here; the maximum now flows from {@link Config.limits}
 * via {@link MpesaClient._enforceLimits}. It still shares the safe-integer
 * and {@link MAX_AMOUNT} shape gate with {@link requirePositiveInt}, so an
 * unrepresentable amount can never slip past the minimum check.
 *
 * @throws {Error} When `value` is not a safe whole number ≥ `min` and
 *   ≤ {@link MAX_AMOUNT}.
 */
function requireMinInt(field: string, value: number, min: number): void {
  if (!Number.isSafeInteger(value) || value < min || value > MAX_AMOUNT) {
    throw new Error(`mpesa: ${field} must be a whole number of at least ${min}, got ${value}`);
  }
}

/**
 * Canonical wire form of an outbound Daraja amount: ASCII plain decimal,
 * optional cents, NO sign and NO exponent. Magnitude is enforced separately
 * by {@link MAX_AMOUNT} in the amount gates; this guard only checks notation
 * so JS can never emit `1e+21` (its exponent threshold) on the wire. The
 * amount gates reject such values first; this check at the JSON boundary is
 * defense in depth so no future endpoint can serialize one by accident.
 */
const PLAIN_DECIMAL_AMOUNT_RE = /^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,2})?$/;

function assertCanonicalAmountPayload(payload: unknown): void {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) return;
  const amount = (payload as Record<string, unknown>)["Amount"];
  if (amount === undefined || amount === null) return;
  const text = String(amount);
  if (!PLAIN_DECIMAL_AMOUNT_RE.test(text)) {
    throw new Error(
      `mpesa: Amount must serialize as a plain decimal, got ${text.slice(0, 64)}`,
    );
  }
}

function requireLengthRange(field: string, value: string, min: number, max: number): void {
  if (typeof value !== "string") {
    throw new Error(`mpesa: ${field} must be a string`);
  }
  const n = [...value.trim()].length;
  if (n < min || n > max) {
    throw new Error(`mpesa: ${field} must be ${min}-${max} characters, got ${n}`);
  }
}

/**
 * Printable, trimmed, length-capped idempotency key (B2C/B2B/Tax
 * OriginatorConversationID). Returns the TRIMMED value so the wire payload
 * carries exactly the value that was validated (Remarks pattern).
 */
function requireOriginatorConversationID(field: string, value: unknown): string {
  if (typeof value !== "string") {
    throw new Error(`mpesa: ${field} is required`);
  }
  const trimmed = value.trim();
  if (!isPrintableUnicode(trimmed)) {
    throw new Error(`mpesa: ${field} contains non-printable characters`);
  }
  requireLengthRange(field, trimmed, 1, 19);
  return trimmed;
}

/**
 * Validate an optional string field supplied by an untyped-JS caller: absent
 * passes, a non-string raises a field-named Error instead of a raw TypeError
 * from `.trim()`. Returns the string or undefined.
 */
function optionalStringField(field: string, value: unknown): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string") {
    throw new Error(`mpesa: ${field} must be a string`);
  }
  return value;
}

/** Read a frozen own data property as a string, or null when absent/getter/non-string. */
function ownStringDataProperty(obj: object, key: string): string | null {
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  if (desc === undefined || !("value" in desc) || typeof desc.value !== "string") return null;
  return desc.value;
}

/**
 * Validate an enum argument structurally (cross-build safe):
 *  - frozen instance carrying the constructor-written own brand (rejects
 *    plain `{value}` and `Object.create(instance)` forgeries, whose brand is
 *    only inherited),
 *  - a prototype carrying the `Symbol.for` brand (ESM/CJS builds share the
 *    global symbol registry, so an enum from either build is accepted
 *    without `instanceof` against a build-local class object),
 *  - own data-property `value` and `wireKey` strings that agree
 *    (`value === wireKey`): rejects crafted `new CommandID("BusinessPayment",
 *    "WIRE-INJECTED")` wireKey injection.
 */
function isCanonicalMpesaEnum(
  value: unknown,
): value is { readonly value: string; readonly wireKey: string } {
  if (typeof value !== "object" || value === null || !Object.isFrozen(value)) return false;
  if (Object.getOwnPropertyDescriptor(value, MPESA_ENUM_BRAND)?.value !== true) return false;
  let proto: object | null = Object.getPrototypeOf(value) as object | null;
  let protoBranded = false;
  for (let depth = 0; proto !== null && proto !== Object.prototype && depth < 8; depth++) {
    if (Object.getOwnPropertyDescriptor(proto, MPESA_ENUM_BRAND)?.value === true) {
      protoBranded = true;
      break;
    }
    proto = Object.getPrototypeOf(proto) as object | null;
  }
  if (!protoBranded) return false;
  const semantic = ownStringDataProperty(value, "value");
  const wire = ownStringDataProperty(value, "wireKey");
  return semantic !== null && wire !== null && semantic === wire;
}

/** Validate and return the validated wire string for an enum argument. */
function requireEnumInstance(field: string, value: unknown): string {
  if (!isCanonicalMpesaEnum(value)) {
    throw new Error(`mpesa: ${field} must be a MpesaEnum instance with matching value and wireKey`);
  }
  // Guard ensured value === wireKey; return the canonical string so payloads
  // never hand the enum object to JSON.stringify/toJSON.
  return value.wireKey;
}

/**
 * Shortcode SHAPE gate — the same rule `stkPush` applies inline to
 * `BusinessShortCode`/`PartyB`, extracted because the B2B and Bill Manager
 * endpoints each carry several shortcode fields (B2B `PartyA`/`PartyB`,
 * Bill Manager `ShortCode`). `"abc"`, `"12"` and an 11-digit run are
 * rejected locally instead of surfacing as a gateway `500.001.1001`; the
 * LENGTH is reported, never the value, so an oversized input cannot
 * balloon the error string.
 *
 * @returns The trimmed wire value (what actually goes on the request).
 */
function requireShortcode(field: string, value: string): string {
  const v = typeof value === "string" ? value.trim() : "";
  if (!/^\d{5,10}$/.test(v)) {
    throw v === ""
      ? new Error(`mpesa: ${field} is required`)
      : new Error(
          `mpesa: ${field} must be 5-10 ASCII digits (got ${v.length} characters)`,
        );
  }
  return v;
}

/**
 * Bounded response-body reader lives in `./_bounded-read.js` (shared with
 * auth.ts — single implementation, tree-shake friendly).
 */

// ─── MpesaClient ──────────────────────────────────────────────────────────────

// The TLS-downgrade guard lives in `./tls-guard.js` (shared with auth.ts —
// single implementation, cycle-free). It runs both at construction and
// immediately before each credential-bearing dispatch: Node re-reads
// `NODE_TLS_REJECT_UNAUTHORIZED` per connection, so a value flipped after
// construction must still fail closed (see _post and TokenManager).

// ─── Shared token-cache registry ─────────────────────────────────────────────

/**
 * Process-wide {@link TokenManager} registry keyed by a DIGEST of the
 * credential tuple (see {@link sharedTokenCacheKey}).
 *
 * Rationale: a fresh TokenManager per client instance means every
 * `fromEnv()` call performs its own OAuth round-trip, and because Daraja
 * INVALIDATES all outstanding tokens on each mint, sibling instances
 * cycle-invalidate each other into 401.003.01 storms. Sharing one cache
 * per credential set collapses that to a single process-wide single-flight
 * refresh.
 *
 * Scope discipline: ONLY clients constructed with pure defaults (no
 * injected `fetch`/`now`/`timeoutMs`) share, so an injected dependency can
 * never leak across instances or outlive its test. The map is bounded
 * (oldest entry evicted past {@link SHARED_TOKEN_CACHE_MAX}) so repeated
 * credential rotation cannot grow it without limit — the cache holds no
 * secret material beyond what the caller already passes in.
 */
const SHARED_TOKEN_CACHE_MAX = 8;
const sharedTokenManagers = new Map<string, TokenManager>();

/**
 * Cache key for the process-wide {@link TokenManager} registry: a SHA-256
 * digest of the credential tuple.
 *
 * The registry is a module-level `Map` that lives for the PROCESS
 * lifetime, so a key holding the consumer secret in cleartext would keep
 * that secret in the heap (heap dumps, `--inspect`, secret scanners) long
 * after the client was discarded. A digest is deterministic — the same
 * credentials must map to the same cache entry — and reveals nothing about
 * the secret.
 *
 * The tuple is LENGTH-PREFIXED rather than joined with a separator: with a
 * `|` join, ("a|b", "c") and ("a", "b|c") produced the same key, so two
 * different credential sets could share one cache entry.
 *
 * INTERNAL — not public API: exported from this module for the test suite
 * only. The package barrel (`src/index.ts`) does not re-export it, so it is
 * not part of the published `@mpesa-sdk/core` surface and may change or
 * disappear without a major-version bump.
 *
 * @param baseUrl - The client's API base URL.
 * @param consumerKey - The OAuth consumer key.
 * @param consumerSecret - The OAuth consumer secret (hashed, never stored).
 * @returns The hex SHA-256 digest of the tuple.
 */
export function sharedTokenCacheKey(
  baseUrl: string,
  consumerKey: string,
  consumerSecret: string,
): string {
  const material = `${baseUrl.length}:${baseUrl}` +
    `${consumerKey.length}:${consumerKey}` +
    `${consumerSecret.length}:${consumerSecret}`;
  return createHash("sha256").update(material, "utf8").digest("hex");
}

function sharedTokenManager(
  baseUrl: string,
  consumerKey: string,
  consumerSecret: string,
): TokenManager {
  const key = sharedTokenCacheKey(baseUrl, consumerKey, consumerSecret);
  const existing = sharedTokenManagers.get(key);
  if (existing !== undefined) return existing;
  const manager = new TokenManager({ baseUrl, consumerKey, consumerSecret });
  if (sharedTokenManagers.size >= SHARED_TOKEN_CACHE_MAX) {
    const oldest = sharedTokenManagers.keys().next();
    if (!oldest.done) sharedTokenManagers.delete(oldest.value);
  }
  sharedTokenManagers.set(key, manager);
  return manager;
}

/**
 * Shared base for every public endpoint's per-call options object.
 *
 * `signal` is an OPTIONAL `AbortSignal`, combined with the per-request
 * internal timeout via `AbortSignal.any([...])`. A pre-aborted caller
 * signal fails fast with `NotDispatchedError` and refunds the daily
 * reservation (no fetch); a caller abort mid-flight is classified as an
 * abort (no quota refund) and wrapped `NotDispatchedError` with `{ cause }`.
 * Never serialized onto the wire.
 */
export interface CallOptions {
  readonly signal?: AbortSignal | undefined;
}

/**
 * Options for constructing a {@link MpesaClient}.
 *
 * @property config      - Validated configuration with credentials.
 * @property timeoutMs   - Per-request timeout in milliseconds (default 30s).
 * @property now         - Injectable clock for testing (default `Date.now`).
 * @property fetch       - Injectable fetch for proxies, tracing, or custom
 *   transports. TRANSPORT BOUNDARY: a custom `fetch` MUST honor
 *   `RequestInit.redirect` — the client passes `redirect: "error"` on every
 *   business POST and OAuth GET (Node undici default is `follow`, and
 *   cross-origin redirects strip `Authorization` while same-origin 307/308s
 *   would replay the Bearer token to the redirect target). A wrapper that
 *   drops or overrides `redirect` re-opens credential replay on 307/308.
 *   The injected `fetch` MUST ALSO PRESERVE TLS CERTIFICATE VERIFICATION:
 *   do not set `rejectUnauthorized: false` on its Agent and do not disable
 *   verification via `NODE_TLS_REJECT_UNAUTHORIZED`. Construction fails
 *   closed when the process is in a TLS-downgraded state.
 * @property retryOnUnauthorized - Retry-once on HTTP 401 carrying
 *   `401.003.01` (force-refresh + one re-attempt). Default `true`; set
 *   `false` to surface the 401 immediately with NO second fetch and NO
 *   forced token refresh (callers that mint their own credentials per
 *   request, or that must not invalidate sibling tokens, opt out).
 * @property errorLogger - OPT-IN diagnostic sink for a SANITIZED, byte-capped and
 *   PII-scrubbed snippet of a non-2xx response whose body is NOT a Daraja error
 *   envelope (a WAF page,
 *   an HTML error page, a truncated body). The exception text itself stays
 *   generic — "unexpected error response from gateway" — because an
 *   exception object is logged by every logger on the call path and must
 *   never carry a raw gateway payload (customer MSISDNs, WAF internals)
   *   off-box. A sink that THROWS (synchronously) or whose returned PROMISE
   *   REJECTS is swallowed: it can never mask the gateway error.
   *
   *   Sink parity is NOT uniform across the three engines — the real matrix:
   *   - **Go** — `Config.ErrorLogger` (go/errors.go) is passed on BOTH legs:
   *     the business leg (`go/client.go` `post`) and the OAuth leg
   *     (`go/client.go` `refresh`), so a non-envelope OAuth failure also
   *     reaches the sink.
   *   - **Python** — there is NO client-level sink at all: only
   *     `MpesaError.from_response(..., error_logger=...)` accepts one
   *     (python/mpesa/exceptions.py), and `MpesaClient` never wires it.
   *   - **TypeScript** — the OAuth leg is minted by `TokenManager`
   *     (src/auth.ts), which has no sink, so ONLY the business leg reaches
   *     this option.
   */
export interface MpesaClientOptions {
  readonly config: Config;
  readonly timeoutMs?: number;
  readonly now?: () => number;
  readonly fetch?: typeof globalThis.fetch;
  readonly retryOnUnauthorized?: boolean;
  readonly errorLogger?: ErrorLogger;
  /**
   * OPT-IN observer for fixed, non-secret security events (refusals and
   * recoveries). Absent — the default — means no event is built and no
   * microtask is scheduled: zero telemetry cost. The sink receives a
   * {@link SecurityEvent} whose field set is CLOSED; it never carries a raw
   * body, URL, token, key, MSISDN, receipt or exact amount. Invoked outside
   * the request path in a microtask; a thrown exception is swallowed so a
   * broken sink cannot fail a payment. Registration is process-wide (same
   * rule as Python): constructing a client without a sink does not clear a
   * sink registered by another client. Call
   * `configureSecurityEventSink(null)` to unregister explicitly.
   */
  readonly securityEventSink?: SecurityEventSink | undefined;
}

/**
 * Concurrency-safe Daraja API engine. Create one per environment and
 * share it; the OAuth token cache is guarded internally.
 *
 * Token refresh is single-flight via the shared in-flight Promise in
 * {@link TokenManager} (no explicit lock): the first stale caller performs
 * the OAuth round-trip and concurrent stale callers await that same
 * Promise, so exactly one mint happens per refresh window. Requesting a
 * token invalidates every previously issued one.
 *
 * @example
 * ```ts
 * const client = MpesaClient.fromConfig(cfg);
 * const resp = await client.stkPush({ ... });
 * ```
 */
export class MpesaClient {
  /** Immutable configuration. */
  private readonly _config: Config;
  /** Base URL for all API requests. */
  private readonly _baseUrl: string;
  /** Per-request timeout in milliseconds. */
  private readonly _timeoutMs: number;
  /** Injectable clock for testing. */
  private readonly _now: () => number;
  /** Injectable fetch for proxies, tracing, or custom transports. */
  private readonly _fetch: typeof globalThis.fetch;
  /** Whether a 401.003.01 triggers the retry-once + forced refresh. */
  private readonly _retryOnUnauthorized: boolean;
  /** Opt-in diagnostic sink for raw non-envelope error bodies (never secrets). */
  private readonly _errorLogger: ErrorLogger | undefined;
  /** Token manager with generation-guarded caching. */
  private readonly _tokens: TokenManager;
  /**
   * Effective per-service transaction limits (normalized merge of
   * `config.limits` over {@link DEFAULT_TRANSACTION_LIMITS}).
   */
  private readonly _limits: TransactionLimits;
  /** Daily accumulation opt-in (mirrors `config.trackDaily`). */
  private readonly _trackDaily: boolean;
  /**
   * Per-service whole-KES accumulated for the CURRENT Africa/Nairobi day.
   * Only mutated when `_trackDaily` is on; reset wholesale at the day
   * rollover. JS single-threading makes the synchronous
   * check-then-increment in {@link MpesaClient._enforceLimits} atomic with
   * respect to concurrent async callers — each caller's gate runs to
   * completion before any other caller's continuation can interleave.
   */
  private readonly _dailyUsed = new Map<LimitService, number>();
  /** Current Nairobi day key (`YYYY-MM-DD`); `""` until first tracked call. */
  private _dailyDay = "";
  /**
   * Set by {@link MpesaClient.close}. Once true, `_post` fails fast so a
   * closed client can never dispatch another request.
   */
  private _closed = false;
  /**
   * Abort controllers for in-flight requests dispatched by THIS client.
   * Tracked so {@link MpesaClient.close} can release them; a controller is
   * removed on its own exit path, so this set only holds live requests.
   */
  private readonly _activeControllers = new Set<AbortController>();
  /**
   * Whether `_fetch` was explicitly injected (`MpesaClientOptions.fetch`).
   * An injected transport's rejection is treated as an **injected-fetch
   * error** (request provably not dispatched / not-dispatched): the daily
   * quota is NOT refunded. A default `globalThis.fetch` transport failure
   * of a dispatched request IS refundable. Non-enumerable.
   */
  private readonly _fetchIsInjected: boolean;
  /**
   * Whether THIS client owns its {@link TokenManager} PRIVATELY. `true`
   * when any of `fetch`/`now`/`timeoutMs` was injected (private manager
   * constructed); `false` for pure-default clients that share the
   * process-wide `sharedTokenManager`. No externally-supplied token
   * manager is injectable. {@link MpesaClient.close} clears the cached
   * token ONLY when `_ownsTokens`. Non-enumerable.
   */
  private readonly _ownsTokens: boolean;

  /**
   * Build a MpesaClient.
   *
   * @throws {Error} When credentials are missing or malformed.
   */
  constructor(opts: MpesaClientOptions) {
    // Fail closed BEFORE any credential is bound or any transport is
    // selected — covers default AND injected-fetch clients alike.
    assertTLSVerificationEnabled();
    this._config = opts.config;
    this._baseUrl = normalizeBaseUrl(opts.config.environment.baseUrl);
    // Explicit narrowing instead of a non-null assertion on the SAME optional
    // in the branch condition: absent / non-finite / non-positive values fall
    // back to DEFAULT_TIMEOUT_MS exactly as before. A finite value above the
    // Node setTimeout 32-bit ceiling would silently clamp to 1ms and abort
    // immediately, so reject it.
    const timeoutMs = opts.timeoutMs;
    if (timeoutMs !== undefined && Number.isFinite(timeoutMs) && timeoutMs > MAX_TIMEOUT_MS) {
      throw new Error(
        `mpesa: timeoutMs must not exceed ${MAX_TIMEOUT_MS} (got ${timeoutMs})`,
      );
    }
    this._timeoutMs = timeoutMs !== undefined && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? timeoutMs
      : DEFAULT_TIMEOUT_MS;
    this._now = opts.now ?? (() => Date.now());
    this._fetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this._retryOnUnauthorized = opts.retryOnUnauthorized ?? true;
    this._errorLogger = opts.errorLogger;
    // Opt-in only: a client WITHOUT a sink leaves any process-wide
    // registration untouched (Python parity). The emitter itself returns
    // before building a timestamp when no sink is registered.
    if (opts.securityEventSink !== undefined) {
      configureSecurityEventSink(opts.securityEventSink);
    }
    this._limits = opts.config.limits;
    this._trackDaily = opts.config.trackDaily;
    // Pure-default clients share one process-wide TokenManager per
    // credential set (Daraja invalidates prior tokens on every mint, so
    // per-instance caches self-amplify into 401.003.01 storms). Clients
    // with ANY injected dependency (fetch/now/timeoutMs) keep a private
    // manager so the injection stays instance-scoped.
    this._fetchIsInjected = opts.fetch !== undefined;
    const pureDefaults =
      opts.fetch === undefined &&
      opts.now === undefined &&
      opts.timeoutMs === undefined;
    // `_ownsTokens` is true ONLY when a PRIVATE manager is constructed
    // (not the shared process-wide cache, not any externally supplied
    // manager — none is injectable). close() clears the cached token
    // only in that case.
    this._ownsTokens = !pureDefaults;
    this._tokens = pureDefaults
      ? sharedTokenManager(this._baseUrl, opts.config.consumerKey, opts.config.consumerSecret)
      : new TokenManager({
          baseUrl: this._baseUrl,
          consumerKey: opts.config.consumerKey,
          consumerSecret: opts.config.consumerSecret,
          timeoutMs: this._timeoutMs,
          now: this._now,
          fetch: this._fetch,
        });
    // `_config` and `_tokens` are the two holders of live credential
    // material (key/secret/passkey/bearer). Their own classes keep those
    // values in module-level WeakMaps — never own properties — so even a
    // `showHidden:true` walk finds no secret. Marking the HOLDERS
    // non-enumerable too keeps `{ ...client }` from even reaching the
    // nested objects. Values stay readable on the client; public API is unchanged.
    Object.defineProperty(this, "_config", { enumerable: false });
    Object.defineProperty(this, "_tokens", { enumerable: false });
    Object.defineProperty(this, "_fetchIsInjected", { enumerable: false });
    Object.defineProperty(this, "_ownsTokens", { enumerable: false });
  }

  /**
   * Create a MpesaClient from a validated Config.
   *
   * @example
   * ```ts
   * const client = MpesaClient.fromConfig(new Config({
   *   consumerKey: "key", consumerSecret: "secret",
   *   shortcode: "174379", passkey: "pk",
   * }));
   * ```
   */
  static fromConfig(config: Config): MpesaClient {
    return new MpesaClient({ config });
  }

  /**
   * Create a MpesaClient from environment variables.
   *
   * `MPESA_CONSUMER_KEY` and `MPESA_CONSUMER_SECRET` are the ONLY hard
   * requirements; `MPESA_SHORTCODE` and `MPESA_PASSKEY` are OPTIONAL and
   * `MPESA_ENVIRONMENT` is optional. All values are trimmed
   * (env normalization kept); a blank/whitespace-only optional value is
   * OMITTED. `MPESA_CONSUMER_KEY`/`MPESA_CONSUMER_SECRET` missing-or-blank
   * throws a FIELD-SPECIFIC `ConfigError`. `MPESA_PASSKEY` is LAZILY
   * required by STK Push/Query (bound into the request Password) and
   * `MPESA_SHORTCODE` is optional (a shortcode-free client works; any
   * endpoint needing one rejects a missing one where it is required).
   *
   * The environment is normalized ONCE (trimmed and lowercased) from either
   * the explicit `env` argument or `MPESA_ENVIRONMENT`. Accepted spellings:
   * `"sandbox"`, `"production"` and `"prod"`. An unset or blank variable
   * defaults to sandbox; an explicit argument is never silently defaulted —
   * an unrecognised value throws a {@link ConfigError} naming the value.
   *
   * **Token cache is process-wide**: default-constructed clients (this
   * factory included) share one {@link TokenManager} per credential set.
   * Daraja invalidates ALL outstanding tokens whenever any client mints a
   * new one, so a per-instance cache would make sibling clients
   * cycle-invalidate each other into 401.003.01 storms — one OAuth
   * round-trip per process is the correct behavior. Inject a custom
   * `fetch`/`now`/`timeoutMs` to opt a client into a private cache.
   *
   * @param env - Optional environment: `"sandbox"`, `"production"` or
   *   `"prod"`. When provided, overrides `MPESA_ENVIRONMENT`.
   *
   * @throws {ConfigError} When a required MPESA_* variable is missing or
   *   blank, or when the resolved environment is unrecognised.
   *
   * @example
   * ```ts
   * const client = MpesaClient.fromEnv();            // sandbox (default)
   * const prod = MpesaClient.fromEnv("prod");        // production
   * const live = MpesaClient.fromEnv("production");  // production
   * ```
   */
  static fromEnv(env?: "sandbox" | "production" | "prod"): MpesaClient {
    // Credentials: the consumer key and secret are the ONLY hard env
    // requirements (Go/Python parity — Config.Validate enforces nothing
    // beyond them). Each missing/blank one throws a FIELD-SPECIFIC error
    // naming the exact variable the operator must set.
    const key = (process.env.MPESA_CONSUMER_KEY ?? "").trim();
    const secret = (process.env.MPESA_CONSUMER_SECRET ?? "").trim();
    if (key === "") {
      throw new ConfigError("mpesa: missing required env var: MPESA_CONSUMER_KEY");
    }
    if (secret === "") {
      throw new ConfigError("mpesa: missing required env var: MPESA_CONSUMER_SECRET");
    }
    // Shortcode and passkey are OPTIONAL: a blank/whitespace-only value is
    // OMITTED entirely (Config defaults them to "" — Go/Python parity), and
    // each endpoint that needs one enforces it LAZILY: STK Push/Query reject
    // a blank passkey, and shortcode-bearing endpoints reject a missing one
    // where it is actually required. A key/secret-only client therefore
    // works for B2C/B2B/C2B and other flows that carry their own shortcode.
    const shortcode = (process.env.MPESA_SHORTCODE ?? "").trim();
    const passkey = (process.env.MPESA_PASSKEY ?? "").trim();

    const raw = (env ?? process.env.MPESA_ENVIRONMENT ?? "sandbox").trim().toLowerCase();
    let environment: Environment;
    switch (raw) {
      case "":
        // An unset (or blank) MPESA_ENVIRONMENT means "sandbox". An explicit
        // argument is NEVER silently defaulted: it must name a real env.
        if (env !== undefined) {
          throw new ConfigError(
            `mpesa: MPESA_ENVIRONMENT must be "sandbox", "production" or "prod", got ${JSON.stringify(raw)}`,
          );
        }
        environment = Environment.SANDBOX;
        break;
      case "sandbox":
        environment = Environment.SANDBOX;
        break;
      case "production":
      case "prod":
        environment = Environment.PRODUCTION;
        break;
      default:
        throw new ConfigError(
          `mpesa: MPESA_ENVIRONMENT must be "sandbox", "production" or "prod", got ${JSON.stringify(raw)}`,
        );
    }

    return new MpesaClient({
      config: new Config({
        consumerKey: key,
        consumerSecret: secret,
        ...(shortcode !== "" && { shortcode }),
        ...(passkey !== "" && { passkey }),
        environment,
      }),
    });
  }

  // ── Token access ──────────────────────────────────────────────────────────

  /**
   * Cached bearer token, refreshing single-flight when stale.
   *
   * Fails closed after {@link MpesaClient.close}: a closed client mints no
   * new bearer and dispatches no OAuth round-trip — it throws a
   * `ClientClosedError` (a `NotDispatchedError` subclass) with the same
   * message the endpoint `_post` guard uses, so the Basic credential never
   * goes back on the wire. Go parity (`ErrClientClosed` on every path
   * after `Close()`).
   *
   * @throws {ClientClosedError} When the client has been closed.
   *
   * @example
   * ```ts
   * const token = await client.token();
   * ```
   */
  async token(): Promise<string> {
    // Fail closed BEFORE the token manager is touched: on a pure-default
    // client the shared process-wide manager is left intact by `close()`,
    // and on an injected client the private cache was cleared — either way
    // falling through would mint a fresh bearer and put the Basic
    // credential back on the wire.
    if (this._closed) {
      throw new ClientClosedError("mpesa: MpesaClient is closed; no further requests are accepted");
    }
    return this._tokens.getToken();
  }

  /**
   * Release resources owned by THIS client. Idempotent.
   *
   * - Marks the client closed (`_closed`): every subsequent endpoint call
   *   fails fast in `_post` with a `ClientClosedError` (a `NotDispatchedError`
   *   subclass, so existing `instanceof NotDispatchedError` checks hold)
   *   instead of dispatching a request; a closed client dispatches nothing.
   * - Aborts all in-flight requests dispatched by this client (their
   *   timeout timers are cleared on the normal exit path as before);
   *   `_activeControllers` is emptied. Aborted in-flight calls are
   *   classified as aborts (no quota refund).
   * - Clears the cached token ONLY when THIS client OWNS its
   *   {@link TokenManager} PRIVATELY (`_ownsTokens` — any injected
   *   `fetch`/`now`/`timeoutMs` constructs a private manager). The
   *   process-wide SHARED token manager is left intact for sibling
   *   clients, and no externally supplied manager is cleared (none is
   *   injectable). After a private clear, a subsequent use would mint a
   *   fresh bearer — but a closed client dispatches nothing.
   *
   * **In-flight OAuth guard:** `close()` does NOT cancel an OAuth refresh
   * already in flight, but `clear()` bumps the manager's clear epoch, so
   * that refresh's commit is refused (no cache write, no generation bump).
   * Its pre-close awaiters still receive their snapshot, which the
   * pre-dispatch guards above then refuse — the closed client dispatches
   * nothing further and no re-mint is issued after close.
   *
   * `close()` is idempotent: a second call is a no-op.
   */
  close(): void {
    if (this._closed) return;
    this._closed = true;
    for (const controller of this._activeControllers) {
      try {
        controller.abort();
      } catch {
        // An abort listener throwing must not prevent the remaining
        // controllers from being released.
      }
    }
    this._activeControllers.clear();
    // Clear the cached bearer ONLY for a privately-owned manager. The
    // shared process-wide manager is left intact for sibling clients;
    // generation + failure counters are untouched by `clear()`.
    if (this._ownsTokens) {
      this._tokens.clear();
    }
  }

  /**
   * Redacted object for structured logging (never secrets).
   *
   * @example
   * ```ts
   * logger.info(client.toJSON());
   * // { environment: "sandbox", timeout: 30000 }
   * ```
   */
  toJSON(): { environment: string; timeout: number } {
    return {
      environment: stripRenderControls(this._config.environment.name),
      timeout: this._timeoutMs,
    };
  }

  /**
   * Credential-safe string rendering.
   *
   * @example
   * ```ts
   * console.log(client.toString());
   * // MpesaClient(sandbox, timeout=30000)
   * ```
   */
  toString(): string {
    return stripRenderControls(
      `MpesaClient(${this._config.environment.name}, timeout=${this._timeoutMs})`,
    );
  }

  /**
   * Instance-scoped callback URL gate. Production requires HTTPS; sandbox
   * keeps http:// for local mock receivers. Every other rule (byte cap,
   * whitespace, scheme allowlist, port 0, embedded credentials, host,
   * localhost and the IP blocklists) lives in the shared `requireURL` and is
   * unchanged. The trusted base-URL allowlist is NOT touched by this rule.
   */
  private _requireURL(field: string, value: string): void {
    // VALUE comparison, not object identity: a caller may construct a fresh
    // `new Environment("production", ...)` (or use the production base URL
    // under a different name) and still gets the production HTTPS rule. The
    // singleton identity check would silently skip it.
    const env = this._config.environment;
    // normalizeBaseUrl so a trailing-slash production base URL (e.g.
    // "https://api.safaricom.co.ke/") still triggers the HTTPS rule.
    const isProduction = env.name === Environment.PRODUCTION.name
      || normalizeBaseUrl(env.baseUrl) === Environment.PRODUCTION.baseUrl;
    requireURL(field, value, isProduction);
  }

  // ── Transaction limits ───────────────────────────────────────────────────

  /**
   * Fail-fast limits gate, called synchronously as the LAST step before
   * dispatch (so a request rejected by an earlier validator never consumes
   * quota): per-transaction ceiling first, then — only when
   * `trackDaily` is on — the Nairobi-day check-and-increment.
   *
   * The check+increment is a synchronous block with no `await`, which
   * makes it atomic for concurrent async callers: one caller's gate cannot
   * interleave with another's, so each in-flight request is counted
   * exactly once.
   *
   * @param service - Service bucket the amount is spent under
   *   (`stk`/`c2b`/`b2c`/`reversal`/`qr`/`default`).
   * @param amount - Whole-KES amount about to be dispatched.
   * @returns A rollback thunk: refunds the daily accrual when the
   *   TRANSPORT fails (fetch throws/aborts — the request may never have
   *   reached the gateway). Gateway rejections (`MpesaError`) keep the
   *   reservation — a request that left the process was an attempt.
   *   The thunk no-ops if the Nairobi day rolled over since accrual.
   * @throws {MpesaError} 400 when a configured ceiling is exceeded (the
   *   request is never sent).
   */
  private _enforceLimits(service: LimitService, amount: number): () => void {
    const bucket = securityAmountBucket(amount);
    try {
      enforcePerTransactionLimit(service, amount, this._limits);
    } catch (err) {
      emitSecurityEvent("transaction_limit_rejected", {
        service, outcome: "rejected", statusCode: 400, amountBucket: bucket,
      });
      throw err;
    }
    if (!this._trackDaily) return () => {};
    const day = nairobiDayKey(this._now());
    // Forward-only day compare: a backward clock step (NTP correction,
    // VM restore) must never WIPE accumulated budget — only crossing into
    // a NEWER Nairobi day resets. (`""` before the first tracked call
    // sorts below every real day key, so the first call still resets.)
    if (day > this._dailyDay) {
      this._dailyUsed.clear();
      this._dailyDay = day;
    }
    const used = this._dailyUsed.get(service) ?? 0;
    try {
      checkDailyLimit(service, amount, this._limits, used);
    } catch (err) {
      emitSecurityEvent("daily_limit_rejected", {
        service, outcome: "rejected", statusCode: 400, amountBucket: bucket,
      });
      throw err;
    }
    this._dailyUsed.set(service, used + amount);
    return () => {
      if (this._dailyDay !== day) return; // day rolled — nothing to credit back
      const current = this._dailyUsed.get(service);
      if (current === undefined) return;
      const next = current - amount;
      if (next > 0) this._dailyUsed.set(service, next);
      else this._dailyUsed.delete(service);
    };
  }

  /**
   * Whether a transport failure refunds the daily quota. Applies to the
   * first-attempt business-leg fetch and the cold-start OAuth token leg
   * (`getTokenWithGen`). The 401 retry path (forced refresh + retry
   * attempt) is post-dispatch and NEVER refunds, regardless of this rule.
   *
   * Transport-only rollback is preserved EXCEPT: an **abort** (internal
   * timeout `controller.abort()`, `close()` abort, caller `signal`
   * abort) or an **injected-fetch error** (`this._fetch` rejects before
   * dispatch / not-dispatched) is NOT refunded. Only a genuine transport
   * failure of a dispatched request refunds.
   */
  private _shouldRefundOnTransport(err: unknown): boolean {
    if (isAbortFailure(err)) return false;   // abort: not refundable
    if (this._fetchIsInjected) return false; // injected-fetch error: not refundable
    return true;                             // genuine transport failure of a dispatched request
  }

  /**
   * Refund a daily reservation for a request that PROVABLY never left this
   * process. Called only on pre-dispatch fast paths — a closed client, a
   * caller signal already aborted before the fetch, or a close/abort that
   * landed while the token was pending. `docs/apis/limits.md`: "a request
   * rejected before dispatch consumes nothing".
   *
   * Deliberately NOT called on any failure AFTER `this._fetch` was entered
   * (internal timeout, `close()` abort of an in-flight fetch, mid-flight
   * caller abort, body-read abort): the gateway may already have seen the
   * request, so those reservations stick (see {@link _shouldRefundOnTransport}).
   *
   * The guards inside the `attempt()` closure additionally require
   * `!businessAttemptDispatched`: once the FIRST business attempt has run,
   * that attempt may have reached the gateway (the 401 that triggers the
   * retry), so an abort during the forced-refresh window is post-dispatch
   * and never refundable. Only the first attempt's pre-dispatch guards and
   * the cold-start entry paths use the unconditional call.
   */
  private _refundNotDispatched(opts?: { onTransportError?: () => void }): void {
    opts?.onTransportError?.();
  }

  // ── Shared POST helper ────────────────────────────────────────────────────

  /**
   * Perform an authenticated business call. On HTTP 401 carrying
   * errorCode `401.003.01` (invalid/expired token) it force-refreshes
   * the token once under the generation guard and retries the business
   * call exactly once before surfacing errors (unless
   * `retryOnUnauthorized: false` was configured).
   *
   * Response bodies are capped at 1 MiB — oversized payloads are
   * rejected with a typed error before any parsing attempt.
   *
   * DAILY-LEDGER REFUND RULE: the refund hook fires when a request
   * provably never got a gateway answer. That covers (a) a transport
   * failure in the business-leg fetch of the FIRST attempt, and (b) a
   * transport failure in the OAuth token leg when NO business attempt has
   * been dispatched yet in this call (a cold start). The 401 retry leg is
   * POST-DISPATCH by construction — the first business attempt already
   * reached the gateway — so a forced-refresh failure OR a retry-attempt
   * transport failure NEVER refunds. Typed failures (gateway non-2xx,
   * oversize, decode, rate limit) always keep the reservation.
   *
   * PRE-DISPATCH REFUND (docs/apis/limits.md — "a request rejected before
   * dispatch consumes nothing"): the endpoint reserves the daily quota
   * BEFORE calling `_post`. Every fast path that throws before `fetch` is
   * entered (closed client, caller signal already aborted — at entry OR
   * re-checked after the token await, `close()` racing the dispatch)
   * refunds that reservation. After `fetch` is entered, the rule is
   * unchanged: only a GENUINE transport failure refunds; an ABORT
   * (internal timeout, `close()` abort, caller `signal` abort, body-read
   * abort) and an injected-fetch rejection never do. Both OAuth legs
   * apply the same typed rule via `_shouldRefundOnTransport`.
   *
   * The retry leg is POST-DISPATCH by construction: the first business
   * attempt already answered 401.003.01, so a `close()` or caller abort
   * during the forced refresh must NOT refund the reservation. The
   * `attempt()` guards therefore refund only while
   * `businessAttemptDispatched === false` (the first attempt).
   *
   * @param opts.onTransportError - Refund hook, invoked under the rules above
   *   — never for gateway responses, including 413 oversize and non-2xx
   *   `MpesaError`.
   * @param opts.signal - Optional caller `AbortSignal`, combined with the
   *   per-request internal timeout via `AbortSignal.any`. A pre-aborted
   *   caller signal fails fast with `NotDispatchedError` (no fetch; the
   *   reservation IS refunded because nothing was dispatched); a caller
   *   abort mid-flight is classified as an abort (no quota refund) and
   *   wrapped `NotDispatchedError` with `{ cause }`.
   */
  private async _post<T>(
    path: string,
    payload: unknown,
    out: (body: string) => T,
    opts?: { onTransportError?: () => void; signal?: AbortSignal },
  ): Promise<T> {
    // Fail fast for a closed client — no token read, no fetch. The daily
    // reservation taken by the endpoint BEFORE `_post` is refunded here:
    // nothing was dispatched, so nothing may be charged.
    if (this._closed) {
      this._refundNotDispatched(opts);
      throw new ClientClosedError("mpesa: MpesaClient is closed; no further requests are accepted");
    }

    // A pre-aborted CALLER signal fails fast: no fetch, no OAuth. Nothing is
    // dispatched, so the pre-reserved daily quota is refunded (typed
    // `NotDispatchedError`). An abort AFTER dispatch follows the transport
    // catch below and is NOT refunded.
    const callerSignal = opts?.signal;
    if (callerSignal?.aborted) {
      this._refundNotDispatched(opts);
      throw new NotDispatchedError(
        `mpesa: POST ${path}: request aborted before dispatch`,
        { cause: callerSignal.reason },
      );
    }

    // Wire-format gate: refuse any amount that JSON.stringify would emit in
    // exponent notation (or with a sign) BEFORE any token fetch. The
    // endpoint-level amount gates are the primary guard; this is the last
    // line of defense at the serialization boundary.
    assertCanonicalAmountPayload(payload);

    // Whether a business attempt has been dispatched in THIS call. The
    // daily-ledger rule (see the _post doc comment) refunds an OAuth-leg
    // transport failure ONLY while this is still false — once a business
    // attempt has run, the gateway may have answered (e.g. the 401 that
    // triggers the retry), so the reservation sticks. Set to true AFTER the
    // first `attempt()` resolves so that attempt's own pre-dispatch guards
    // (close/abort after the cold-start token await) still refund; every
    // later attempt is post-dispatch and never refunds.
    let businessAttemptDispatched = false;

    let tok: string;
    let gen: number;
    try {
      [tok, gen] = await this._tokens.getTokenWithGen();
    } catch (err) {
      // Cold start: no business request has left this process yet, so an
      // OAuth transport failure means nothing was dispatched and the daily
      // reservation is refunded (unless `businessAttemptDispatched`, which
      // is always false here on the first token leg). Typed failures
      // (gateway answer / local gate) keep it. A `NotDispatchedError`
      // from TokenManager is rethrown AS-IS; any non-NotDispatchedError
      // OAuth transport failure is wrapped with `{ cause }`. ABORTS are
      // not refundable. OAuth-leg refund is keyed on `isOAuthTransportFailure`
      // AND the same `_shouldRefundOnTransport` rule the business leg uses,
      // so an aborted OAuth round-trip and an injected-fetch rejection
      // behave identically on both legs.
      const normalizedFailure = wrapOAuthTransport(err);
      // `isOAuthTransportFailure` is a TYPED check (NotDispatchedError only).
      // `_shouldRefundOnTransport` then skips injected-fetch / not-dispatched
      // and abort failures exactly as the business-leg catch does — no `out`
      // local shadows `_post`'s `out` parameter here.
      if (!businessAttemptDispatched
          && isOAuthTransportFailure(normalizedFailure)
          && this._shouldRefundOnTransport(normalizedFailure)) {
        // Cold-start OAuth transport failure (no business attempt yet):
        // refund the reservation.
        opts?.onTransportError?.();
      }
      throw normalizedFailure;
    }

    const attempt = async (token: string): Promise<{ status: number; contentType: string; body: string }> => {
      // `close()` may have run while the token promise was pending — never
      // dispatch after close even if the post-guard check passed earlier.
      // Still pre-dispatch ON THE FIRST ATTEMPT: refund the reservation.
      // On the 401 retry a business attempt already reached the gateway, so
      // the reservation sticks (see `businessAttemptDispatched` above).
      if (this._closed) {
        if (!businessAttemptDispatched) this._refundNotDispatched(opts);
        throw new ClientClosedError("mpesa: MpesaClient is closed; request aborted before dispatch");
      }
      // Caller signal may have aborted while awaiting the token — re-check
      // before dispatching. On the first attempt nothing is sent, so the
      // reservation is refunded; on the retry the gateway already saw the
      // first attempt, so no refund. A caller abort AFTER `this._fetch` is
      // entered is handled by the transport catch below and is NOT refunded.
      if (callerSignal?.aborted) {
        if (!businessAttemptDispatched) this._refundNotDispatched(opts);
        throw new NotDispatchedError(
          `mpesa: POST ${path}: request aborted before dispatch`,
          { cause: callerSignal.reason },
        );
      }
      const controller = new AbortController();
      this._activeControllers.add(controller);
      if (this._closed) {
        // `close()` raced us between the check above and registration:
        // never dispatch after close; abort + release + throw typed. The
        // first attempt refunds (nothing was sent); a retry does not.
        controller.abort();
        this._activeControllers.delete(controller);
        if (!businessAttemptDispatched) this._refundNotDispatched(opts);
        throw new ClientClosedError("mpesa: MpesaClient is closed; request aborted before dispatch");
      }
      const timer = setTimeout(() => controller.abort(), this._timeoutMs);
      // Combine caller signal + internal timeout. `AbortSignal.any([...])`.
      // The fallback registers a cleanup that MUST run on every exit path
      // (normal completion included) so a long-lived caller signal is not
      // left holding this request's abort listener.
      let cleanupCombined: (() => void) | undefined;
      const signal = callerSignal !== undefined
        ? combineAbortSignals(
            [controller.signal, callerSignal],
            (cleanup) => { cleanupCombined = cleanup; },
          )
        : controller.signal;

      // One clear, on EVERY exit path: the timeout must cover the BODY read
      // too (a server that trickles the body after the headers would
      // otherwise leave this promise pending forever), and it must be
      // released when the fetch itself fails so no timer outlives the call.
      try {
        let resp: Response;
        try {
          // Node re-reads NODE_TLS_REJECT_UNAUTHORIZED for every connection:
          // a value flipped since construction must never reach a Bearer
          // dispatch (same guard as the OAuth leg in auth.ts).
          assertTLSVerificationEnabled();
          resp = await this._fetch(this._baseUrl + path, {
            method: "POST",
            redirect: "error",
            headers: {
              "Content-Type": "application/json",
              "Authorization": `Bearer ${token}`,
            },
            body: JSON.stringify(payload),
            signal,
          });
        } catch (err) {
          // Transport-level failure: wrapped in a typed `NotDispatchedError`
          // with `{ cause }`. The daily accrual taken at the gate is
          // refunded (transport-only rollback — gateway responses below
          // keep the reservation) ONLY for a GENUINE transport failure of
          // a dispatched request: NOT for an ABORT (internal timeout,
          // `close()` abort, caller `signal` abort) and NOT for an
          // INJECTED-FETCH error (`this._fetch` rejects before dispatch /
          // not-dispatched). NEVER on the 401 retry leg: the first business
          // attempt already reached the gateway, so the reservation sticks.
          if (!businessAttemptDispatched && this._shouldRefundOnTransport(err)) {
            opts?.onTransportError?.();
          }
          const msg = err instanceof Error ? err.message : String(err);
          throw new NotDispatchedError(`mpesa: POST ${path}: ${msg}`, { cause: err });
        }

        const ct = resp.headers.get("content-type") ?? "";

        // First guard: if Content-Length is present and exceeds the cap,
        // cancel immediately without consuming the body (decompression bomb
        // mitigation). The bounded reader below stays as the second guard for
        // missing/dishonest Content-Length headers.
        const contentLength = resp.headers.get("content-length");
        if (contentLength !== null) {
          const claimed = parseStrictContentLength(contentLength);
          if (claimed !== null && claimed > MAX_RESPONSE_LEN) {
            // A body whose stream already errored rejects cancel(); that
            // rejection must not become an unhandled rejection after the
            // typed 413 is delivered (same guard as _bounded-read.ts).
            void resp.body?.cancel().catch(() => { /* already errored/closed */ });
            emitSecurityEvent("oversize_rejected", {
              service: serviceForPath(path), outcome: "rejected", statusCode: 413,
            });
            throw bodyTooLargeError(path, MAX_RESPONSE_LEN, claimed);
          }
        }

        // Second guard: bounded stream read — aborts once the accumulated
        // chunk total passes the cap (never materializes an oversized body).
        // Abort-aware: a mid-body stall rejects with the typed timeout error.
        let text: string;
        try {
          text = await readBodyBounded(resp.body, path, MAX_RESPONSE_LEN, signal);
        } catch (err) {
          if (err instanceof MpesaError && err.statusCode === 413) {
            emitSecurityEvent("oversize_rejected", {
              service: serviceForPath(path), outcome: "rejected", statusCode: 413,
            });
          }
          throw err;
        }

        return { status: resp.status, contentType: ct, body: text };
      } finally {
        cleanupCombined?.();
        clearTimeout(timer);
        this._activeControllers.delete(controller);
      }
    };

    let result = await attempt(tok);
    // The first attempt either dispatched to the gateway or failed before
    // dispatch. From here on, any further guard failure (e.g. close/abort
    // during the forced refresh) is POST-DISPATCH: no refund.
    businessAttemptDispatched = true;

    // Retry-once on 401.003.01 (generation guard). The probe decodes
    // leniently: `JSON.parse("null")` succeeds but a `TypeError` on the
    // property read would escape the typed error contract, so a
    // non-object body simply means "no envelope, do not retry".
    if (result.status === 401 && this._retryOnUnauthorized) {
      const probe = tryDecodeJsonObject(result.body);
      if (probe?.["errorCode"] === ERR_CODE_INVALID_TOKEN) {
        emitSecurityEvent("unauthorized_retry", {
          service: serviceForPath(path),
          outcome: "retried",
          statusCode: 401,
          gatewayErrorCode: ERR_CODE_INVALID_TOKEN,
        });
        let freshTok: string;
        try {
          freshTok = await this._tokens.refreshAfterInvalidToken(gen);
        } catch (err) {
          // 401 RETRY PATH: the first business attempt already reached the
          // gateway (401.003.01), so the daily reservation STICKS even when
          // the forced-refresh leg itself fails in transport. Refunding here
          // would hand free daily budget to a request that was dispatched.
          // `NotDispatchedError` rethrown as-is / wrapped with `{ cause }`.
          const normalizedFailure = wrapOAuthTransport(err);
          throw normalizedFailure;
        }
        result = await attempt(freshTok);
      }
    }

    if (result.status < 200 || result.status > 299) {
      // The raw body reaches the caller ONLY through the opt-in sink — the
      // exception text stays generic (D7 / go `parseError` parity).
      throw MpesaError.fromResponse(
        result.status, result.body, result.contentType, this._errorLogger,
      );
    }

    return out(result.body);
  }

  // ── Endpoints ─────────────────────────────────────────────────────────────

  /**
   * Send a payment prompt to the customer's phone (Lipa Na M-Pesa
   * Online). Password and Timestamp derive from ONE shared EAT instant
   * bound to the shortcode ACTUALLY sent.
   *
   * Injected defaults: `businessShortCode` ← config shortcode, `partyB`
   * ← `businessShortCode` when empty. `transactionType` has NO default
   * and must be set explicitly.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const resp = await client.stkPush({
   *   transactionType: TransactionType.PayBillOnline,
   *   amount: 100, partyA: "254722000000",
   *   phoneNumber: "254722111111",
   *   callBackURL: "https://mydomain.com/callback",
   *   accountReference: "Order123", transactionDesc: "Payment",
   * });
   * ```
   */
  async stkPush(req: STKPushRequest & CallOptions): Promise<STKPushResponse> {
    // Value copy — caller's object is never mutated
    const r = { ...req };

    // The STK Password is base64(shortcode + passkey + timestamp), so an
    // empty passkey still derives a perfectly well-formed blob — the only
    // place the mistake is detectable is here, BEFORE the round-trip (not
    // in Config.Validate): non-STK users without a passkey are unaffected,
    // and the caller gets a client-side error instead of a 500.001.1001
    // gateway rejection. Go STKPush parity (go/client.go).
    if (this._config.passkey.trim().length === 0) {
      throw new Error(
        "mpesa: Config.passkey is required for STK Push (it is bound into the request Password)",
      );
    }

    // Inject defaults
    if (!r.businessShortCode) r.businessShortCode = this._config.shortcode;
    if (!r.partyB) r.partyB = r.businessShortCode;

    // Shortcode SHAPE on the effective (post-default) values — stkQuery's
    // block below is the same rule, and STK Push is where Go and Python
    // enforce it (go/requests.go requireShortcode; Python _shortcode): a
    // typo'd or over-long shortcode is a local error here instead of a
    // gateway 500.001.1001. PartyB is the numeric receiving shortcode
    // (stk-push.md), so it takes the same shape, not the MSISDN shape.
    // `requireShortcode` returns the TRIMMED value — keep it (Python parity,
    // stkQuery already does this) so the password AND the payload bind to
    // the same shortcode that actually goes on the wire.
    r.businessShortCode = requireShortcode("BusinessShortCode", r.businessShortCode);
    r.partyB = requireShortcode("PartyB", r.partyB);

    // Validate
    requireNonEmpty("BusinessShortCode", r.businessShortCode);
    if (!r.transactionType) {
      throw new Error("mpesa: TransactionType is required (CustomerPayBillOnline | CustomerBuyGoodsOnline)");
    }
    const transactionType = requireEnumInstance("TransactionType", r.transactionType);
    if (
      transactionType !== TransactionType.BillPayGoods.value &&
      transactionType !== TransactionType.BillPayGoodsGoods.value
    ) {
      throw new Error(
        `mpesa: TransactionType ${JSON.stringify(transactionType)} not in {CustomerPayBillOnline, CustomerBuyGoodsOnline}`,
      );
    }
    requirePositiveInt("Amount", r.amount);
    // Field-named guards before the phone normalizer: an untyped-JS caller
    // omitting either phone field gets "PartyA/PhoneNumber is required",
    // never a raw TypeError from inside normalizePhone.
    if (typeof r.partyA !== "string" || r.partyA.trim().length === 0) {
      throw new Error("mpesa: PartyA is required");
    }
    if (typeof r.phoneNumber !== "string" || r.phoneNumber.trim().length === 0) {
      throw new Error("mpesa: PhoneNumber is required");
    }
    r.partyA = normalizePhone(r.partyA);
    r.phoneNumber = normalizePhone(r.phoneNumber);
    this._requireURL("CallBackURL", r.callBackURL);
    // These two fields are echoed into Daraja logs, so apply the same
    // printable-character gate Python uses here (Python _free_text): a
    // newline/NUL injected by a caller must never forge a log line.
    // requireNonEmpty stays for the separate blank-value rule.
    requireNonEmpty("AccountReference", r.accountReference);
    requirePrintableMaxLen("AccountReference", r.accountReference, 12);
    requireNonEmpty("TransactionDesc", r.transactionDesc);
    requirePrintableMaxLen("TransactionDesc", r.transactionDesc, 13);

    // Password binds to the ACTUAL shortcode sent — divergent values
    // cause 500.001.1001 credential mismatches.
    const { password, timestamp } = generatePassword(
      r.businessShortCode,
      this._config.passkey,
      new Date(this._now()),
    );

    // Configurable limits gate — fail fast before any network I/O
    // (per-transaction always; daily only when trackDaily is on).
    const rollbackDaily = this._enforceLimits("stk", r.amount);

    // Build payload with injected Password/Timestamp.
    // NOTE: no Occassion here — Go/Py never send it on STK Push; the
    // double-s `Occassion` wire key belongs to B2C only (docs/apis/b2c.md).
    const payload: Record<string, unknown> = {
      BusinessShortCode: r.businessShortCode,
      Password: password,
      Timestamp: timestamp,
      TransactionType: transactionType,
      Amount: r.amount,
      PartyA: r.partyA,
      PartyB: r.partyB,
      PhoneNumber: r.phoneNumber,
      CallBackURL: r.callBackURL,
      AccountReference: r.accountReference,
      TransactionDesc: r.transactionDesc,
    };

    return this._post(
      STK_PUSH_PATH,
      payload,
      (body) => decodeSTKPushResponse(body, STK_PUSH_PATH),
      { onTransportError: rollbackDaily, ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Check the outcome of a push; the fallback when callbacks are late.
   * Password binds to the EFFECTIVE shortcode — override or default.
   *
   * `ResultCode` is normalized to `string` via `String()` before returning
   * (same pattern as `parseAsyncResult` — the gateway emits both `0` and
   * `"0"` depending on gateway version; Go `FlexString` / Python
   * `str`-normalization parity). Compare with `String(...) === "0"` semantics
   * in mind — never `===` a raw wire value against a single-type literal.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const resp = await client.stkQuery({
   *   checkoutRequestID: "ws_CO_191220191020363925",
   * });
   * ```
   */
  async stkQuery(req: STKQueryRequest & CallOptions): Promise<STKQueryResponse> {
    // Value copy
    const r = { ...req };

    // Same contract as stkPush: the request Password is derived from the
    // passkey, so an empty one can only fail server-side. Validated at the
    // request level (not in Config.Validate) to keep non-STK users
    // unaffected. Go STKQuery parity (go/client.go).
    if (this._config.passkey.trim().length === 0) {
      throw new Error(
        "mpesa: Config.passkey is required for STK Query (it is bound into the request Password)",
      );
    }

    // Validate — documented contract: non-empty (Go
    // requireNonEmpty) AND <= 64 printable characters (Python
    // `_printable`); the stricter rule wins so control characters and
    // overlong ids fail before the gateway sees them.
    requireNonEmpty("CheckoutRequestID", r.checkoutRequestID);
    requirePrintableMaxLen("CheckoutRequestID", r.checkoutRequestID, 64);

    // Determine effective shortcode for password derivation
    // (request value, else config). Python `_shortcode` parity
    // (python/mpesa/requests_sync.py): the EFFECTIVE value must be 5–10
    // ASCII digits — an empty/garbage shortcode fails HERE as a local
    // error, never as a gateway 500. Trim first (Python strips before
    // validating); the trimmed value is what reaches the wire.
    const rawShortcode = r.businessShortCode || this._config.shortcode;
    if (typeof rawShortcode !== "string") {
      throw new Error("mpesa: BusinessShortCode must be a string");
    }
    const effectiveShortcode = rawShortcode.trim();
    if (!/^\d{5,10}$/.test(effectiveShortcode)) {
      throw effectiveShortcode === ""
        ? new Error("mpesa: BusinessShortCode is required")
        : new Error(
            `mpesa: BusinessShortCode must be 5-10 ASCII digits (got ${effectiveShortcode.length} characters)`,
          );
    }

    const { password, timestamp } = generatePassword(
      effectiveShortcode,
      this._config.passkey,
      new Date(this._now()),
    );

    // Hand-built flat payload — BusinessShortCode participates in
    // password derivation alongside the injected fields (always
    // non-empty here: the `_shortcode` gate above already rejected "").
    const payload: Record<string, unknown> = {
      Password: password,
      Timestamp: timestamp,
      CheckoutRequestID: r.checkoutRequestID,
      BusinessShortCode: effectiveShortcode,
    };

    // decodeSTKQueryResponse coerces every present scalar (ResultCode
    // included) through coerceWireString, so callers always observe
    // `ResultCode: string` regardless of the wire spelling.
    return this._post(STK_QUERY_PATH, payload, (body) =>
      decodeSTKQueryResponse(body, STK_QUERY_PATH),
    { ...(r.signal !== undefined && { signal: r.signal }) });
  }

  /**
   * Pay a registered shortcode out to a customer MSISDN (async).
   * Injected defaults: `originatorConversationID` ← auto-generated
   * (16 lowercase hex chars, ≤20 per Daraja constraint), `partyA` ←
   * config shortcode when empty. The ACK always carries the effective
   * OriginatorConversationID: persist it and reuse it on every retry.
   *
   * SecurityCredential must come from {@link securityCredential}.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.b2cPayout({
   *   initiatorName: "testapi",
   *   securityCredential: cred,
   *   commandID: CommandID.BusinessPayment,
   *   amount: 100, partyA: "600992",
   *   partyB: "254705912645",
   *   remarks: "refund order 42",
   *   queueTimeOutURL: "https://mydomain.com/timeout",
   *   resultURL: "https://mydomain.com/result",
   * });
   * ```
   */
  async b2cPayout(req: B2CRequest & CallOptions): Promise<ConversationResponse> {
    // Value copy
    const r = { ...req };

    // Inject defaults
    if (!r.originatorConversationID) {
      r.originatorConversationID = newOriginatorID();
    }
    if (!r.partyA) r.partyA = this._config.shortcode;

    // Validate
    requireNonEmpty("InitiatorName", r.initiatorName);
    requireNonEmpty("SecurityCredential", r.securityCredential);
    // OriginatorConversationID is the async idempotency key. Contract:
    // 1..19 chars (Go requireMaxLen 19 / Python `_printable(..., 19)`
    // parity) — overlong ids are rejected by the gateway with
    // 500.002.1001, so fail fast here instead.
    r.originatorConversationID = requireOriginatorConversationID(
      "OriginatorConversationID", r.originatorConversationID,
    );
    if (!r.commandID) {
      throw new Error("mpesa: CommandID is required");
    }
    const commandID = requireEnumInstance("CommandID", r.commandID);
    if (!B2C_COMMANDS.has(commandID)) {
      throw new Error(
        `mpesa: B2C CommandID ${JSON.stringify(commandID)} not in {SalaryPayment, BusinessPayment, PromotionPayment}`,
      );
    }
    requirePositiveInt("Amount", r.amount);
    // Minimum stays a gateway contract (10 KES); the maximum now comes
    // from Config.limits.b2c (standard Safaricom default 250_000 per
    // transaction / 500_000 per day; approved-tier merchants raise via
    // Config limits).
    requireMinInt("B2C Amount", r.amount, 10);
    // C6: PartyA is the paying shortcode — same 5–10 digit shape gate as
    // B2B/Bill (returns the trimmed wire value).
    r.partyA = requireShortcode("PartyA", r.partyA);
    r.partyB = normalizePhone(r.partyB);
    // C6+C7: trim first (the trimmed value is what is validated AND sent),
    // printable gate, then the trimmed-length range.
    r.remarks = (typeof r.remarks === "string" ? r.remarks : "").trim();
    requirePrintableMaxLen("Remarks", r.remarks, 100);
    requireLengthRange("Remarks", r.remarks, 2, 100);
    this._requireURL("QueueTimeOutURL", r.queueTimeOutURL);
    this._requireURL("ResultURL", r.resultURL);

    // Configurable limits gate — fail fast before any network I/O
    // (per-transaction always; daily only when trackDaily is on).
    const rollbackDaily = this._enforceLimits("b2c", r.amount);

    // Build payload — only include Occassion when defined
    const payload: Record<string, unknown> = {
      OriginatorConversationID: r.originatorConversationID,
      InitiatorName: r.initiatorName,
      SecurityCredential: r.securityCredential,
      CommandID: commandID,
      Amount: r.amount,
      PartyA: r.partyA,
      PartyB: r.partyB,
      Remarks: r.remarks,
      QueueTimeOutURL: r.queueTimeOutURL,
      ResultURL: r.resultURL,
    };
    if (r.occasion) {
      payload["Occassion"] = r.occasion;
    }

    return this._post(
      B2C_PATH,
      payload,
      (body) =>
        ackWithOriginator(
          decodeConversationResponse(body, B2C_PATH),
          r.originatorConversationID,
        ),
      { onTransportError: rollbackDaily, ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Pay another business (B2B Express Checkout) — async. Injected
   * defaults: `originatorConversationID` ← auto-generated (16 lowercase
   * hex chars, ≤20 per Daraja constraint), `senderIdentifierType` /
   * `receiverIdentifierType` ← `"4"` (organization shortcode). The ACK
   * always carries the effective key: persist it and reuse it on retry.
   *
   * Wire-key trap: the initiator field is `Initiator` here, NOT B2C's
   * `InitiatorName` (docs/apis/b2b.md).
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.b2bPayment({
   *   initiator: "testapi",
   *   securityCredential: cred,
   *   commandID: CommandID.BusinessPayBill,
   *   amount: 1000, partyA: "600000", partyB: "600123",
   *   accountReference: "INV-001", remarks: "services",
   *   queueTimeOutURL: "https://mydomain.com/timeout",
   *   resultURL: "https://mydomain.com/result",
   * });
   * ```
   */
  async b2bPayment(req: B2BPaymentRequest & CallOptions): Promise<ConversationResponse> {
    // Value copy — caller's object is never mutated
    const r = { ...req };

    // Inject defaults
    if (!r.originatorConversationID) {
      r.originatorConversationID = newOriginatorID();
    }
    if (!r.senderIdentifierType) r.senderIdentifierType = "4";
    if (!r.receiverIdentifierType) r.receiverIdentifierType = "4";

    // Validate
    requireNonEmpty("Initiator", r.initiator);
    requireNonEmpty("SecurityCredential", r.securityCredential);
    // OriginatorConversationID is the async idempotency key — same
    // 1..19-char contract as b2cPayout (overlong ids draw a gateway
    // 500.002.1001, so fail fast here instead).
    r.originatorConversationID = requireOriginatorConversationID(
      "OriginatorConversationID", r.originatorConversationID,
    );
    // Identifier types are capped at 12 ONLY when set: the injection above
    // means an unset one is defaulted, never an error (Go
    // `requireMaxLenIfSet` / Python `_printable(..., 12)` parity).
    requirePrintableMaxLenIfSet("SenderIdentifierType", r.senderIdentifierType, 12);
    requirePrintableMaxLenIfSet("ReceiverIdentifierType", r.receiverIdentifierType, 12);
    if (!r.commandID) {
      throw new Error("mpesa: CommandID is required");
    }
    const commandID = requireEnumInstance("CommandID", r.commandID);
    if (!B2B_COMMANDS.has(commandID)) {
      throw new Error(
        `mpesa: B2B CommandID ${JSON.stringify(commandID)} not in {BusinessPayBill, BusinessBuyGoods}`,
      );
    }
    requirePositiveInt("Amount", r.amount);
    // Shortcode SHAPE on both parties: the receiver is a paybill shortcode
    // or a Buy Goods till, never an MSISDN (docs/apis/b2b.md).
    r.partyA = requireShortcode("PartyA", r.partyA);
    r.partyB = requireShortcode("PartyB", r.partyB);
    requireNonEmpty("AccountReference", r.accountReference);
    requirePrintableMaxLen("AccountReference", r.accountReference, 64);
    requireNonEmpty("Remarks", r.remarks);
    requirePrintableMaxLen("Remarks", r.remarks, 100);
    this._requireURL("QueueTimeOutURL", r.queueTimeOutURL);
    this._requireURL("ResultURL", r.resultURL);

    // Configurable limits gate — dedicated `b2b` bucket. Fail fast before
    // any network I/O (per-transaction always; daily only when trackDaily
    // is on).
    const rollbackDaily = this._enforceLimits("b2b", r.amount);

    // Build payload — `Initiator` (NOT `InitiatorName`) is B2B's wire key.
    const payload: Record<string, unknown> = {
      OriginatorConversationID: r.originatorConversationID,
      Initiator: r.initiator,
      SecurityCredential: r.securityCredential,
      CommandID: commandID,
      SenderIdentifierType: r.senderIdentifierType,
      ReceiverIdentifierType: r.receiverIdentifierType,
      Amount: r.amount,
      PartyA: r.partyA,
      PartyB: r.partyB,
      AccountReference: r.accountReference,
      Remarks: r.remarks,
      QueueTimeOutURL: r.queueTimeOutURL,
      ResultURL: r.resultURL,
    };

    return this._post(
      B2B_PATH,
      payload,
      (body) =>
        ackWithOriginator(
          decodeConversationResponse(body, B2B_PATH),
          r.originatorConversationID,
        ),
      { onTransportError: rollbackDaily, ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Remit tax (KRA and other obligations) to a revenue authority
   * shortcode — async. The B2B core plus `TaxPeriod` / `TaxObligation` /
   * `TaxPayerPIN`, with `CommandID` pinned to `TaxRemittance`. The ACK
   * always carries the effective OriginatorConversationID: persist it and
   * reuse it on every retry.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.taxRemittance({
   *   initiator: "testapi",
   *   securityCredential: cred,
   *   commandID: CommandID.TaxRemittance,
   *   amount: 5000, partyA: "600000", partyB: "572700",
   *   accountReference: "TAX-2024-Q3", remarks: "VAT Q3 2024",
   *   taxPeriod: "2024Q3", taxObligation: "VAT", taxPayerPIN: "A001234567X",
   *   queueTimeOutURL: "https://mydomain.com/timeout",
   *   resultURL: "https://mydomain.com/result",
   * });
   * ```
   */
  async taxRemittance(req: TaxRemittanceRequest & CallOptions): Promise<ConversationResponse> {
    // Value copy — caller's object is never mutated
    const r = { ...req };

    // Inject defaults (same rule as b2bPayment)
    if (!r.originatorConversationID) {
      r.originatorConversationID = newOriginatorID();
    }
    if (!r.senderIdentifierType) r.senderIdentifierType = "4";
    if (!r.receiverIdentifierType) r.receiverIdentifierType = "4";

    // Validate — the B2B core with CommandID pinned
    requireNonEmpty("Initiator", r.initiator);
    requireNonEmpty("SecurityCredential", r.securityCredential);
    r.originatorConversationID = requireOriginatorConversationID(
      "OriginatorConversationID", r.originatorConversationID,
    );
    // Identifier types: same "capped only when set" rule as b2bPayment.
    requirePrintableMaxLenIfSet("SenderIdentifierType", r.senderIdentifierType, 12);
    requirePrintableMaxLenIfSet("ReceiverIdentifierType", r.receiverIdentifierType, 12);
    if (!r.commandID) {
      throw new Error("mpesa: CommandID is required");
    }
    const commandID = requireEnumInstance("CommandID", r.commandID);
    if (commandID !== CommandID.TaxRemittance.value) {
      throw new Error("mpesa: TaxRemittance CommandID must be TaxRemittance");
    }
    requirePositiveInt("Amount", r.amount);
    r.partyA = requireShortcode("PartyA", r.partyA);
    r.partyB = requireShortcode("PartyB", r.partyB);
    requireNonEmpty("AccountReference", r.accountReference);
    requirePrintableMaxLen("AccountReference", r.accountReference, 64);
    requireNonEmpty("Remarks", r.remarks);
    requirePrintableMaxLen("Remarks", r.remarks, 100);
    // Tax-specific fields
    requireNonEmpty("TaxPeriod", r.taxPeriod);
    requirePrintableMaxLen("TaxPeriod", r.taxPeriod, 16);
    requireNonEmpty("TaxObligation", r.taxObligation);
    // Free text, NOT an enum: Safaricom's obligation set (VAT, PAYE,
    // Excise, …) is not closed and a bespoke allow-list would reject a
    // valid new obligation.
    requirePrintableMaxLen("TaxObligation", r.taxObligation, 32);
    // TaxPayerPIN is a SECRET — masked by logSafeRequest like
    // securityCredential; only shape/length is checked here, never echoed.
    requireNonEmpty("TaxPayerPIN", r.taxPayerPIN);
    requirePrintableMaxLen("TaxPayerPIN", r.taxPayerPIN, 64);
    this._requireURL("QueueTimeOutURL", r.queueTimeOutURL);
    this._requireURL("ResultURL", r.resultURL);

    // Configurable limits gate — dedicated `tax` bucket. Fail fast before
    // any network I/O (per-transaction always; daily only when trackDaily
    // is on).
    const rollbackDaily = this._enforceLimits("tax", r.amount);

    const payload: Record<string, unknown> = {
      OriginatorConversationID: r.originatorConversationID,
      Initiator: r.initiator,
      SecurityCredential: r.securityCredential,
      CommandID: commandID,
      SenderIdentifierType: r.senderIdentifierType,
      ReceiverIdentifierType: r.receiverIdentifierType,
      Amount: r.amount,
      PartyA: r.partyA,
      PartyB: r.partyB,
      AccountReference: r.accountReference,
      Remarks: r.remarks,
      TaxPeriod: r.taxPeriod,
      TaxObligation: r.taxObligation,
      TaxPayerPIN: r.taxPayerPIN,
      QueueTimeOutURL: r.queueTimeOutURL,
      ResultURL: r.resultURL,
    };

    return this._post(
      TAX_REMITTANCE_PATH,
      payload,
      (body) =>
        ackWithOriginator(
          decodeConversationResponse(body, TAX_REMITTANCE_PATH),
          r.originatorConversationID,
        ),
      { onTransportError: rollbackDaily, ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Query any transaction by receipt XOR conversation ID. Injected
   * defaults: `commandID` ← TransactionStatusQuery, `identifierType`
   * ← "4" (organization shortcode).
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.transactionStatus({
   *   initiator: "testapi",
   *   securityCredential: "cred",
   *   transactionID: "NLJ7RT61SV",
   *   partyA: "600992",
   *   remarks: "reconcile",
   *   resultURL: "https://mydomain.com/result",
   *   queueTimeOutURL: "https://mydomain.com/timeout",
   * });
   * ```
   */
  async transactionStatus(req: TransactionStatusRequest & CallOptions): Promise<ConversationResponse> {
    // Value copy (spread of the XOR union stays non-mutating)
    const r = { ...req };

    // Injected defaults via locals — never mutate the caller's view.
    // Falsy checks (not `??`): Go/Python default on EMPTY (`== ""`), so an
    // explicit `""` must fall back to TransactionStatusQuery/"4" — same as
    // accountBalance/reversal in this file, which already use falsy checks.
    const commandID = r.commandID || CommandID.TransactionStatusQuery;
    const identifierType = r.identifierType || "4";

    // Validate — exactly one of TransactionID or OriginalConversationID
    // (ALSO enforced at the type level; these checks guard JS callers)
    if (!r.transactionID && !r.originalConversationID) {
      throw new Error("mpesa: exactly one of TransactionID or OriginalConversationID is required");
    }
    if (r.transactionID && r.originalConversationID) {
      throw new Error("mpesa: exactly one of TransactionID or OriginalConversationID must be set, got both");
    }
    const commandIDWire = requireEnumInstance("CommandID", commandID);
    if (commandIDWire !== CommandID.TransactionStatusQuery.value) {
      throw new Error("mpesa: TransactionStatus CommandID must be TransactionStatusQuery");
    }
    requireNonEmpty("Initiator", r.initiator);
    requireNonEmpty("SecurityCredential", r.securityCredential);
    // C6: PartyA is an organization shortcode — 5–10 digit shape gate.
    const partyA = requireShortcode("PartyA", r.partyA);
    // C6+C7: trimmed remarks are validated (printable + range) and sent.
    r.remarks = (typeof r.remarks === "string" ? r.remarks : "").trim();
    requirePrintableMaxLen("Remarks", r.remarks, 100);
    requireLengthRange("Remarks", r.remarks, 1, 100);
    this._requireURL("ResultURL", r.resultURL);
    this._requireURL("QueueTimeOutURL", r.queueTimeOutURL);

    // No limits gate: the TransactionStatus wire contract carries NO
    // amount, so there is nothing to spend under the `default` bucket.

    // Build payload — only include optional fields when defined
    const payload: Record<string, unknown> = {
      Initiator: r.initiator,
      SecurityCredential: r.securityCredential,
      CommandID: commandIDWire,
      PartyA: partyA,
      IdentifierType: identifierType,
      ResultURL: r.resultURL,
      QueueTimeOutURL: r.queueTimeOutURL,
      Remarks: r.remarks,
    };
    // Truthiness gates, NOT `!== undefined`: the XOR check above is a
    // truthiness check, so an untyped JS caller passing `transactionID: ""`
    // must not emit BOTH keys (Go `omitempty` / Python `_clean` parity).
    if (r.transactionID) {
      payload["TransactionID"] = r.transactionID;
    }
    if (r.originalConversationID) {
      payload["OriginalConversationID"] = r.originalConversationID;
    }
    if (r.occasion) {
      payload["Occasion"] = r.occasion;
    }

    return this._post(TX_STATUS_PATH, payload, (body) =>
      decodeConversationResponse(body, TX_STATUS_PATH),
      { ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Reverse a recent C2B transaction — C2B ONLY: B2C payouts cannot be
   * reversed through this API. Injected defaults: `commandID` ←
   * ReverseTransaction, `recieverIdentifierType` ← "11" (wire key
   * stays Safaricom's misspelled `RecieverIdentifierType`).
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.reversal({
   *   initiator: "testapi",
   *   securityCredential: "cred",
   *   transactionID: "NLJ7RT61SV",
   *   amount: 100,
   *   receiverParty: "600992",
   *   remarks: "wrong deposit",
   *   resultURL: "https://mydomain.com/result",
   *   queueTimeOutURL: "https://mydomain.com/timeout",
   * });
   * ```
   */
  async reversal(req: ReversalRequest & CallOptions): Promise<ConversationResponse> {
    // Value copy
    const r = { ...req };

    // Inject defaults
    if (!r.commandID) r.commandID = CommandID.ReverseTransaction;
    if (!r.recieverIdentifierType) r.recieverIdentifierType = "11";

    // Validate
    const commandID = requireEnumInstance("CommandID", r.commandID);
    if (commandID !== CommandID.ReverseTransaction.value) {
      throw new Error("mpesa: Reversal CommandID must be TransactionReversal");
    }
    requireNonEmpty("Initiator", r.initiator);
    requireNonEmpty("SecurityCredential", r.securityCredential);
    requireNonEmpty("TransactionID", r.transactionID);
    requirePositiveInt("Amount", r.amount);
    requireNonEmpty("ReceiverParty", r.receiverParty);
    // C6+C7: trimmed remarks are validated (printable + range) and sent.
    r.remarks = (typeof r.remarks === "string" ? r.remarks : "").trim();
    requirePrintableMaxLen("Remarks", r.remarks, 100);
    requireLengthRange("Remarks", r.remarks, 2, 100);
    this._requireURL("ResultURL", r.resultURL);
    this._requireURL("QueueTimeOutURL", r.queueTimeOutURL);

    // Configurable limits gate — dedicated `reversal` bucket (split from
    // the shared `default` bucket). Fail fast before any network I/O.
    const rollbackDaily = this._enforceLimits("reversal", r.amount);

    // Build payload — include RecieverIdentifierType (misspelled wire key)
    const payload: Record<string, unknown> = {
      Initiator: r.initiator,
      SecurityCredential: r.securityCredential,
      CommandID: commandID,
      TransactionID: r.transactionID,
      Amount: r.amount,
      ReceiverParty: r.receiverParty,
      RecieverIdentifierType: r.recieverIdentifierType,
      ResultURL: r.resultURL,
      QueueTimeOutURL: r.queueTimeOutURL,
      Remarks: r.remarks,
    };

    return this._post(
      REVERSAL_PATH,
      payload,
      (body) => decodeConversationResponse(body, REVERSAL_PATH),
      { onTransportError: rollbackDaily, ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Query organization shortcode balances (async). Injected defaults:
   * `commandID` ← AccountBalance, `identifierType` ← "4".
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.accountBalance({
   *   initiator: "testapi",
   *   securityCredential: "cred",
   *   partyA: "600992",
   *   remarks: "eod balance",
   *   resultURL: "https://mydomain.com/result",
   *   queueTimeOutURL: "https://mydomain.com/timeout",
   * });
   * ```
   */
  async accountBalance(req: AccountBalanceRequest & CallOptions): Promise<ConversationResponse> {
    // Value copy
    const r = { ...req };

    // Inject defaults
    if (!r.commandID) r.commandID = CommandID.AccountBalance;
    if (!r.identifierType) r.identifierType = "4";

    // Validate
    const commandID = requireEnumInstance("CommandID", r.commandID);
    if (commandID !== CommandID.AccountBalance.value) {
      throw new Error("mpesa: AccountBalance CommandID must be AccountBalance");
    }
    requireNonEmpty("Initiator", r.initiator);
    requireNonEmpty("SecurityCredential", r.securityCredential);
    // C6: PartyA is an organization shortcode — 5–10 digit shape gate.
    r.partyA = requireShortcode("PartyA", r.partyA);
    // C6+C7: trimmed remarks are validated (printable + range) and sent.
    r.remarks = (typeof r.remarks === "string" ? r.remarks : "").trim();
    requirePrintableMaxLen("Remarks", r.remarks, 100);
    requireLengthRange("Remarks", r.remarks, 1, 100);
    this._requireURL("QueueTimeOutURL", r.queueTimeOutURL);
    this._requireURL("ResultURL", r.resultURL);

    // No limits gate: the AccountBalance wire contract carries NO amount,
    // so there is nothing to spend under the `default` bucket.

    // Build payload — only include optional fields when defined
    const payload: Record<string, unknown> = {
      Initiator: r.initiator,
      SecurityCredential: r.securityCredential,
      CommandID: commandID,
      PartyA: r.partyA,
      IdentifierType: r.identifierType,
      Remarks: r.remarks,
      QueueTimeOutURL: r.queueTimeOutURL,
      ResultURL: r.resultURL,
    };

    return this._post(ACCOUNT_BALANCE_PATH, payload, (body) =>
      decodeConversationResponse(body, ACCOUNT_BALANCE_PATH),
      { ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Register validation/confirmation callback URLs (v2). `shortCode`
   * ← config shortcode when empty. Production registration is
   * effectively one-shot.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.c2bRegisterURL({
   *   responseType: ResponseType.Completed,
   *   confirmationURL: "https://mydomain.com/c2b/confirm",
   *   validationURL: "https://mydomain.com/c2b/validate",
   * });
   * ```
   */
  async c2bRegisterURL(req: C2BRegisterRequest & CallOptions): Promise<C2BAckResponse> {
    // Value copy
    const r = { ...req };

    // Inject default
    if (!r.shortCode) r.shortCode = this._config.shortcode;

    // Validate — ONLY the wire-correct values survive. The deprecated
    // `Success`/`Fail` aliases are hard-rejected (Go
    // `c2bResponseTypes` / Python `rt not in (Completed, Cancelled)`
    // parity): silently remapping them sent a wire value the caller never
    // asked for, so the alias is now a loud local failure instead.
    if (!r.responseType) {
      throw new Error("mpesa: ResponseType is required");
    }
    const responseType = requireEnumInstance("ResponseType", r.responseType);
    if (responseType !== "Completed" && responseType !== "Cancelled") {
      throw new Error(
        `mpesa: ResponseType ${JSON.stringify(responseType)} must be Completed or Cancelled`,
      );
    }
    this._requireURL("ConfirmationURL", r.confirmationURL);
    this._requireURL("ValidationURL", r.validationURL);

    // Build payload — the validated wire string IS the wire value.
    const payload: Record<string, unknown> = {
      ShortCode: r.shortCode,
      ResponseType: responseType,
      ConfirmationURL: r.confirmationURL,
      ValidationURL: r.validationURL,
    };

    return this._post(C2B_REGISTER_PATH, payload, (body) =>
      decodeC2BAckResponse(body, C2B_REGISTER_PATH),
      { ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Fake an inbound payment (sandbox only). `shortCode` ← config
   * shortcode when empty.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.c2bSimulate({
   *   commandID: CommandID.PayBill,
   *   amount: 10, msisdn: "0712345678",
   *   billRefNumber: "account-1",
   * });
   * ```
   */
  async c2bSimulate(req: C2BSimulateRequest & CallOptions): Promise<C2BAckResponse> {
    // Value copy
    const r = { ...req };

    // Inject default
    if (!r.shortCode) r.shortCode = this._config.shortcode;

    // Validate
    if (!r.commandID) {
      throw new Error("mpesa: CommandID is required");
    }
    const commandID = requireEnumInstance("CommandID", r.commandID);
    if (
      commandID !== TransactionType.BillPayGoods.value &&
      commandID !== TransactionType.BillPayGoodsGoods.value
    ) {
      throw new Error(
        `mpesa: simulate CommandID ${JSON.stringify(commandID)} not in {CustomerPayBillOnline, CustomerBuyGoodsOnline}`,
      );
    }
    requirePositiveInt("Amount", r.amount);
    r.msisdn = normalizePhone(r.msisdn);
    const billRefNumber = normalizeBillRefNumber("BillRefNumber", r.billRefNumber, false);
    if (commandID === TransactionType.BillPayGoods.value && billRefNumber === undefined) {
      throw new Error("mpesa: BillRefNumber is required for CustomerPayBillOnline simulation");
    }

    // Configurable limits gate — fail fast before any network I/O
    // (per-transaction always; daily only when trackDaily is on).
    const rollbackDaily = this._enforceLimits("c2b", r.amount);

    // Build payload
    const payload: Record<string, unknown> = {
      ShortCode: r.shortCode,
      CommandID: commandID,
      Amount: r.amount,
      Msisdn: r.msisdn,
    };
    if (billRefNumber) {
      payload["BillRefNumber"] = billRefNumber;
    }

    return this._post(
      C2B_SIMULATE_PATH,
      payload,
      (body) => decodeC2BAckResponse(body, C2B_SIMULATE_PATH),
      { onTransportError: rollbackDaily, ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Register a bill on Bill Manager (docs/apis/bill-manager.md). No
   * credential — the shortcode owns the bill. `shortCode` ← config
   * shortcode when empty.
   *
   * `payerNumber`/`payerName` are OPTIONAL PII: only a SUPPLIED number is
   * normalized to gateway form, and an omitted one is omitted from the
   * wire. `billRefNumber` stays visible in logs — it is the caller's join
   * key, not a secret.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.billRegister({
   *   shortCode: "600000",
   *   billRefNumber: "INV-001",
   *   billName: "Invoice 001",
   *   amount: 1000,
   *   expiryDate: "2024-12-31",
   *   callBackURL: "https://mydomain.com/bill",
   * });
   * ```
   */
  async billRegister(req: BillRegisterRequest & CallOptions): Promise<BillAckResponse> {
    // Value copy — caller's object is never mutated
    const r = { ...req };

    // Inject default — shortCode ← config shortcode when empty (c2bRegisterURL parity)
    if (!r.shortCode) r.shortCode = this._config.shortcode;

    // Validate
    r.shortCode = requireShortcode("ShortCode", r.shortCode);
    const billRefNumber = normalizeBillRefNumber("BillRefNumber", r.billRefNumber, true)!;
    requireNonEmpty("BillName", r.billName);
    requirePrintableMaxLen("BillName", r.billName, 64);
    requirePositiveInt("Amount", r.amount);
    requireNonEmpty("ExpiryDate", r.expiryDate);
    // Shape only (printable, length-capped): a strict YYYY-MM-DD parse is
    // deliberately NOT here — the gateway owns the date format, and
    // rejecting a valid-but-unusual spelling would be a local guess.
    requirePrintableMaxLen("ExpiryDate", r.expiryDate, 10);
    this._requireURL("CallBackURL", r.callBackURL);
    // Optional payer identity — an empty value means "not supplied", so
    // only a NON-empty one is validated (and normalized). Non-string values
    // raise field-named Errors, not raw TypeErrors from `.trim()`.
    const payerNumberIn = optionalStringField("PayerNumber", r.payerNumber);
    const payerNameIn = optionalStringField("PayerName", r.payerName);
    if (payerNumberIn !== undefined && payerNumberIn.trim().length > 0) {
      r.payerNumber = normalizePhone(payerNumberIn);
    }
    if (payerNameIn !== undefined && payerNameIn.trim().length > 0) {
      requirePrintableMaxLen("PayerName", payerNameIn, 64);
    }

    // Configurable limits gate — dedicated `bill` bucket. Fail fast before
    // any network I/O (per-transaction always; daily only when trackDaily
    // is on).
    const rollbackDaily = this._enforceLimits("bill", r.amount);

    // Build payload — optional PII fields are omitted when unset
    const payload: Record<string, unknown> = {
      ShortCode: r.shortCode,
      BillRefNumber: billRefNumber,
      BillName: r.billName,
      Amount: r.amount,
      ExpiryDate: r.expiryDate,
      CallBackURL: r.callBackURL,
    };
    // A whitespace-only value counts as "not supplied": omit the key rather
    // than sending spaces (Go/Python drop it too).
    if (r.payerNumber?.trim()) {
      payload["PayerNumber"] = r.payerNumber;
    }
    if (payerNameIn?.trim()) {
      payload["PayerName"] = payerNameIn;
    }

    return this._post(
      BILL_REGISTER_PATH,
      payload,
      (body) => decodeBillAckResponse(body, BILL_REGISTER_PATH),
      { onTransportError: rollbackDaily, ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Look up one bill — POST /mpesa/billmanager/v1/query. Two keys, no
   * amount, no URL, so no limits gate (a query REPORTS an amount, it
   * never sends one). `shortCode` ← config shortcode when empty.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.billQuery({
   *   shortCode: "600000", billRefNumber: "INV-001",
   * });
   * ```
   */
  async billQuery(req: BillQueryRequest & CallOptions): Promise<BillAckResponse> {
    // Value copy — caller's object is never mutated
    const r = { ...req };

    // Inject default — shortCode ← config shortcode when empty
    if (!r.shortCode) r.shortCode = this._config.shortcode;

    // Validate
    r.shortCode = requireShortcode("ShortCode", r.shortCode);
    const billRefNumber = normalizeBillRefNumber("BillRefNumber", r.billRefNumber, true)!;

    const payload: Record<string, unknown> = {
      ShortCode: r.shortCode,
      BillRefNumber: billRefNumber,
    };

    return this._post(
      BILL_QUERY_PATH,
      payload,
      (body) => decodeBillAckResponse(body, BILL_QUERY_PATH),
      { ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Amend one bill — POST /mpesa/billmanager/v1/update.
   *
   * Every field beyond `shortCode`/`billRefNumber` is OPTIONAL and an
   * omitted one is OMITTED from the wire payload, not sent as
   * zero/empty — partial updates are the point of the endpoint. An
   * `amount` of `0` counts as unset exactly like an omitted one (Go/Py
   * parity, C8): it is neither validated, charged to limits, nor sent. A
   * WHITESPACE-ONLY `expiryDate`/`callBackURL` counts as unset (Go/Python
   * blank-and-omit parity): no validation error and no wire key.
   * `shortCode` ← config shortcode when empty.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.billUpdate({
   *   shortCode: "600000", billRefNumber: "INV-001", amount: 1500,
   * });
   * ```
   */
  async billUpdate(req: BillUpdateRequest & CallOptions): Promise<BillAckResponse> {
    // Value copy — caller's object is never mutated
    const r = { ...req };

    // Inject default — shortCode ← config shortcode when empty
    if (!r.shortCode) r.shortCode = this._config.shortcode;

    // Validate
    r.shortCode = requireShortcode("ShortCode", r.shortCode);
    const billRefNumber = normalizeBillRefNumber("BillRefNumber", r.billRefNumber, true)!;
    // C8: amount 0 = unset (omitted below), never a validation failure.
    if (r.amount !== undefined && r.amount !== 0) requirePositiveInt("Amount", r.amount);
    // Go/Python BLANK-AND-OMIT parity: a whitespace-only optional counts as
    // UNSET, not as a malformed value — skip validation and leave it out of
    // the wire payload below. A genuinely supplied value still gets the
    // full printable/length or URL validation.
    const expiryDateIn = optionalStringField("ExpiryDate", r.expiryDate);
    const callBackURLIn = optionalStringField("CallBackURL", r.callBackURL);
    const payerNumberIn = optionalStringField("PayerNumber", r.payerNumber);
    const payerNameIn = optionalStringField("PayerName", r.payerName);
    if (expiryDateIn !== undefined && expiryDateIn.trim().length > 0) {
      requirePrintableMaxLen("ExpiryDate", expiryDateIn, 10);
    }
    if (callBackURLIn !== undefined && callBackURLIn.trim().length > 0) {
      this._requireURL("CallBackURL", callBackURLIn);
    }
    if (payerNumberIn !== undefined && payerNumberIn.trim().length > 0) {
      r.payerNumber = normalizePhone(payerNumberIn);
    }
    if (payerNameIn !== undefined && payerNameIn.trim().length > 0) {
      requirePrintableMaxLen("PayerName", payerNameIn, 64);
    }

    // Configurable limits gate — dedicated `bill` bucket, taken ONLY when
    // the caller actually sends an amount: an amount-free partial update
    // has nothing to spend, and the daily accumulator cannot add
    // `undefined`.
    let rollbackDaily: () => void = () => {};
    if (r.amount !== undefined && r.amount !== 0) {
      rollbackDaily = this._enforceLimits("bill", r.amount);
    }

    // Build payload — optional fields omitted when unset (partial update)
    const payload: Record<string, unknown> = {
      ShortCode: r.shortCode,
      BillRefNumber: billRefNumber,
    };
    if (r.amount !== undefined && r.amount !== 0) {
      payload["Amount"] = r.amount;
    }
    if (expiryDateIn?.trim()) {
      payload["ExpiryDate"] = expiryDateIn;
    }
    if (callBackURLIn?.trim()) {
      payload["CallBackURL"] = callBackURLIn;
    }
    // A whitespace-only value counts as "not supplied": omit the key rather
    // than sending spaces.
    if (r.payerNumber?.trim()) {
      payload["PayerNumber"] = r.payerNumber;
    }
    if (payerNameIn?.trim()) {
      payload["PayerName"] = payerNameIn;
    }

    return this._post(
      BILL_UPDATE_PATH,
      payload,
      (body) => decodeBillAckResponse(body, BILL_UPDATE_PATH),
      { onTransportError: rollbackDaily, ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Retire one bill — POST /mpesa/billmanager/v1/delete. Two keys,
   * nothing optional, no amount, so no limits gate. `shortCode` ←
   * config shortcode when empty.
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const ack = await client.billDelete({
   *   shortCode: "600000", billRefNumber: "INV-001",
   * });
   * ```
   */
  async billDelete(req: BillDeleteRequest & CallOptions): Promise<BillAckResponse> {
    // Value copy — caller's object is never mutated
    const r = { ...req };

    // Inject default — shortCode ← config shortcode when empty
    if (!r.shortCode) r.shortCode = this._config.shortcode;

    // Validate
    r.shortCode = requireShortcode("ShortCode", r.shortCode);
    const billRefNumber = normalizeBillRefNumber("BillRefNumber", r.billRefNumber, true)!;

    const payload: Record<string, unknown> = {
      ShortCode: r.shortCode,
      BillRefNumber: billRefNumber,
    };

    return this._post(
      BILL_DELETE_PATH,
      payload,
      (body) => decodeBillAckResponse(body, BILL_DELETE_PATH),
      { ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }

  /**
   * Create a dynamic M-PESA QR image payload (fully synchronous).
   *
   * @throws {Error} On validation failure (before any network I/O).
   *
   * @example
   * ```ts
   * const qr = await client.generateQRCode({
   *   merchantName: "TEST SUPERMARKET",
   *   refNo: "Invoice Test",
   *   amount: 1, trxCode: QRTrxCode.BuyGoods, // wire "BG"
   *   cpi: "174379", size: "300",
   * });
   * ```
   */
  async generateQRCode(req: DynamicQRRequest & CallOptions): Promise<QRCodeResponse> {
    // Value copy
    const r = { ...req };

    // Validate
    requireNonEmpty("MerchantName", r.merchantName);
    requireNonEmpty("RefNo", r.refNo);
    // Free text echoed into gateway logs: printable gate + length caps
    // (Go/Python parity — MerchantName <= 100, RefNo <= 64 code points).
    requirePrintableMaxLen("MerchantName", r.merchantName, 100);
    requirePrintableMaxLen("RefNo", r.refNo, 64);
    requirePositiveInt("Amount", r.amount);
    if (!r.trxCode) {
      throw new Error("mpesa: TrxCode is required");
    }
    const trxCode = requireEnumInstance("TrxCode", r.trxCode);
    if (!QR_TRX_CODES.has(trxCode)) {
      throw new Error(
        `mpesa: TrxCode ${JSON.stringify(trxCode)} not in {BG, WA, PB, SM, SB}`,
      );
    }
    const cpi = typeof r.cpi === "string" ? r.cpi.trim() : "";
    if (cpi.length < 5 || cpi.length > 12) {
      throw new Error(`mpesa: CPI ${JSON.stringify(cpi)} must be 5-12 digits`);
    }
    if (!/^\d+$/.test(cpi)) {
      throw new Error(`mpesa: CPI ${JSON.stringify(cpi)} must be digits only`);
    }
    const size = typeof r.size === "string" ? r.size.trim() : "";
    // STRICT canonical gate: `parseInt("300px", 10)` is 300 and
    // `parseInt("3.5", 10)` is 3, so a numeric parse alone let malformed
    // strings reach the gateway (which echoes Size into logs). Allow an
    // all-ASCII-digits run only, then check it is positive. The payload
    // carries this VALIDATED value, never the caller's raw input.
    if (!/^\d+$/.test(size) || Number(size) <= 0) {
      throw new Error(`mpesa: Size ${JSON.stringify(size)} must be a positive integer`);
    }
    // C6: cap the digit run at 12 — a longer run is a malformed Size no
    // QR payload can carry, rejected locally with a length-only message.
    if (size.length > 12) {
      throw new Error(`mpesa: Size must be 1-12 digits (got ${size.length} digits)`);
    }
    r.cpi = cpi;
    r.size = size;

    // Configurable limits gate — dedicated `qr` bucket (split from the
    // shared `default` bucket). Fail fast before any network I/O.
    const rollbackDaily = this._enforceLimits("qr", r.amount);

    // Build payload
    const payload: Record<string, unknown> = {
      MerchantName: r.merchantName,
      RefNo: r.refNo,
      Amount: r.amount,
      TrxCode: trxCode,
      CPI: r.cpi,
      Size: r.size,
    };

    return this._post(
      QR_CODE_PATH,
      payload,
      // QRCode is an opaque base64/data-URI payload: decode it with the
      // non-truncating QR decoder, unlike the generic 4096-capped coercion.
      (body) => decodeQRCodeResponse(body, QR_CODE_PATH),
      { onTransportError: rollbackDaily, ...(r.signal !== undefined && { signal: r.signal }) },
    );
  }
}

// ─── Factory functions ────────────────────────────────────────────────────────

/**
 * `util.inspect` hook — the TypeScript equivalent of Python's
 * `MpesaClient.__repr__` (python/mpesa/client.py) and Go's
 * `Client.Format` (go/client.go).
 *
 * `util.inspect` does NOT consult `toString()`/`toJSON()`: left to its own
 * devices it walks the own enumerable properties and prints the nested
 * `_config`/`_tokens` objects. Their credentials now live in module-level
 * WeakMaps, but the hook keeps the whole rendering concise and safe.
 * SECURITY.md forbids cleartext credentials in logs, so it routes `inspect`
 * (and therefore `console.log`) through the credential-safe
 * {@link MpesaClient.toString} form.
 *
 * As with TokenManager/Config, the hook does NOT cover `console.dir` or an
 * object spread. The constructor makes the two credential holders
 * (`_config`, `_tokens`) NON-ENUMERABLE so a spread cannot reach them, and
 * those classes keep their own secret values in WeakMaps, so even a
 * `showHidden:true` walk finds no secret value.
 *
 * Installed with `Symbol.for("nodejs.util.inspect.custom")` rather than an
 * import of `node:util`, so this module keeps no Node-only import. The
 * hook is NOT writable: a redaction hook must not be replaceable at
 * runtime.
 */
Object.defineProperty(MpesaClient.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value(this: MpesaClient): string { return this.toString(); },
  enumerable: false, configurable: true, writable: false,
});

/**
 * Create a MpesaClient from a validated Config.
 *
 * @example
 * ```ts
 * const client = createClient(new Config({
 *   consumerKey: "key", consumerSecret: "secret",
 *   shortcode: "174379", passkey: "pk",
 * }));
 * ```
 */
export function createClient(config: Config): MpesaClient {
  return MpesaClient.fromConfig(config);
}

/**
 * Create a MpesaClient from environment variables.
 *
 * @example
 * ```ts
 * const client = createClientFromEnv();
 * ```
 */
export function createClientFromEnv(): MpesaClient {
  return MpesaClient.fromEnv();
}
