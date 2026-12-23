/**
 * STK Push callback ingestion — the body Safaricom POSTs to your
 * `CallBackURL` (mirrors go/callbacks.go `ParseSTKCallback` and
 * python/mpesa/callbacks.py `StkCallbackResult.from_json`).
 *
 * SECURITY POSTURE (parity with Go/Python): the payload carries NO HMAC
 * signature — anyone who can reach your endpoint can forge one. Ranked
 * controls: settle ONLY via {@link MpesaClient.stkQuery} bound to YOUR
 * original request record with `ResultCode === "0"` (a body that parses is
 * never proof of payment); cap request bodies upstream at ≥1 MiB
 * (`parseSTKCallback` enforces the same 1 MiB cap itself); gate the
 * endpoint with the bearer-capability URL tokens from
 * {@link newCallbackToken}; `CheckoutRequestID` binding is a
 * DEDUP/IDEMPOTENCY control, NOT origin authentication; treat every
 * metadata value as ADVISORY; classify per ADR-010 — an INDETERMINATE
 * outcome may still settle minutes later, so never auto-fail or refund on
 * one.
 *
 * Acceptance shape (Go parity): the full envelope
 * `{"Body":{"stkCallback":{…}}}` OR a bare `stkCallback` result object
 * (fixtures, replayed captures). When the `Body` key is present it must be
 * an object carrying an object `stkCallback`; a body whose `Body` is an
 * array/scalar is a loud typed failure, never a silent empty result.
 *
 * @example
 * ```ts
 * // In an HTTP handler:
 * const result = parseSTKCallback(reqBodyRaw);
 * const order = repo.byCheckout(result.CheckoutRequestID); // dedup FIRST
 * if (order === undefined) return ack();                   // unknown: ACK, ignore
 * if (result.classify() === ResultClass.SUCCESS) {         // HINT only —
 *   // Stored-amount gate BEFORE trusting any advisory receipt/amount: a
 *   // duplicated or forged amount must never reach settlement.
 *   if (!result.amountMatches(order.amount)) return markPendingReconcile(order);
 *   const resp = await client.stkQuery({ checkoutRequestID: result.CheckoutRequestID });
 *   if (resp.ResultCode === "0") {
 *     // The QUERY ResultCode is the authoritative verdict; STK Query echoes
 *     // no receipt, so the typed callback accessor supplies it (the
 *     // amountMatches gate above already checked the stored amount).
 *     settle(order, result.mpesaReceiptNumber(), order.amount);
 *   }
 * } else {
 *   markPendingReconcile(order); // stkQuery decides; never refund on a hit
 * }
 * ```
 * @packageDocumentation
 */

import { MetadataMap, capScalarValue, emitSecurityEvent } from "./types.js";
import { coerceAmount, coerceWireInt, coerceWireString } from "./coercion.js";
import { ResultClass, classifyResultCode } from "./classification.js";
import { MpesaDecodeError, scrubRenderText, stripLeadingBom } from "./errors.js";
import { bodyTooLargeError } from "./_bounded-read.js";
import type { MetadataItem } from "./types.js";

/** Callback ingestion cap (1 MiB) — Go `maxCallbackBodyBytes` parity. */
const MAX_CALLBACK_BODY_BYTES = 1 << 20;

/** Required wire scalars, in the order Go/Python report them missing. */
const REQUIRED_SCALAR_KEYS = [
  "MerchantRequestID",
  "CheckoutRequestID",
  "ResultCode",
  "ResultDesc",
] as const;

/** Keys whose presence identifies a bare (unwrapped) stkCallback object. */
const BARE_IDENTIFYING_KEYS = ["MerchantRequestID", "CheckoutRequestID", "ResultCode"] as const;

/** Is `value` a plain (non-array, non-null) JSON object? */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Extract a metadata item's `Name` surviving hostile values
 * (unnameable → `""`; Python `_item_name` parity). Non-string names that
 * are non-finite numbers (`1e999` → Infinity from JSON) also yield `""`,
 * mirroring Python's `parse_int` hook turning such magnitudes into
 * absence before the name coercion runs.
 */
function itemName(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return capScalarValue(value) as string;
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "";
  if (typeof value === "boolean") return value ? "true" : "false";
  return "";
}

/**
 * Payer MSISDN as an ASCII-digit string (Python `phone_number` parity):
 * numeric encodings are stringified (safe-integer magnitudes only —
 * JSON `1e999` → Infinity and beyond-2^53 magnitudes cannot round-trip in
 * JS, so they surface as null rather than precision-corrupted digits);
 * hostile magnitudes and non-digit strings yield null.
 */
function phoneNumberFrom(value: unknown): string | null {
  if (typeof value === "boolean") return null;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isSafeInteger(value)) return null;
    const text = String(value);
    return /^[0-9]+$/.test(text) ? text : null;
  }
  if (typeof value === "string") {
    const text = value.trim();
    return /^[0-9]+$/.test(text) ? text : null;
  }
  return null;
}

/**
 * Private callback storage held in a module-level WeakMap (Config secret
 * pattern) — never as own properties. `{ ...cb }`, `JSON.stringify(cb)` and
 * `util.inspect(cb, { customInspect: false, showHidden: true })` therefore
 * reveal no `_items` / `_metadata` carrying the payer MSISDN or receipt.
 */
interface StkCallbackStore {
  items: readonly MetadataItem[];
  metadata: MetadataMap | null;
}

const STK_CALLBACK_STORE = new WeakMap<StkCallback, StkCallbackStore>();

function callbackStoreOf(cb: StkCallback): StkCallbackStore {
  const store = STK_CALLBACK_STORE.get(cb);
  if (store === undefined) {
    throw new Error("mpesa: internal error: StkCallback storage not initialized");
  }
  return store;
}

/**
 * A parsed STK Push callback outcome: the four wire scalars (normalized to
 * strings) plus first-wins metadata accessors. Immutable — construct via
 * {@link StkCallback.parse} or {@link parseSTKCallback}.
 *
 * The accessors tolerate the ABSENT `CallbackMetadata` Safaricom sends on
 * failures: every getter returns null/empty rather than throwing, and
 * {@link StkCallback.classify} is the only decision-grade signal.
 *
 * WeakMap-backed metadata/items (and the prototype accessors over them) are
 * non-enumerable and are not own properties. `structuredClone(cb)` copies
 * only the own scalar fields and drops the metadata store (the payer MSISDN
 * and receipt) — a deliberate PII trade-off, not a bug; re-parse the raw body
 * instead of cloning if a full copy is needed.
 */
export class StkCallback {
  /** Gateway merchant request id (echo of the push request). */
  readonly MerchantRequestID: string;
  /** Idempotency/dedup key — bind against YOUR request record. */
  readonly CheckoutRequestID: string;
  /** ResultCode normalized to string (`0`, `"0"`, `"0.0"` → `"0"`). */
  readonly ResultCode: string;
  /** Gateway result description. */
  readonly ResultDesc: string;

  /**
   * @param init - Pre-normalized fields (see {@link StkCallback.parse}).
   */
  private constructor(init: {
    merchantRequestID: string;
    checkoutRequestID: string;
    resultCode: string;
    resultDesc: string;
    items: readonly MetadataItem[];
  }) {
    this.MerchantRequestID = init.merchantRequestID;
    this.CheckoutRequestID = init.checkoutRequestID;
    this.ResultCode = init.resultCode;
    this.ResultDesc = init.resultDesc;
    // Raw metadata items live in the module-level WeakMap, NOT as own props.
    // Each item and the array are copied/frozen so items()/metadata() cannot
    // mutate the parsed result.
    STK_CALLBACK_STORE.set(this, {
      items: Object.freeze(init.items.map((item) => Object.freeze({ ...item }))),
      metadata: null,
    });
  }

  /**
   * Parse an already-decoded callback body. Accepts the full
   * `{"Body":{"stkCallback":{…}}}` envelope OR a bare stkCallback result
   * object; shape problems are loud typed errors, missing
   * `CallbackMetadata` stays tolerated.
   *
   * @param body - Decoded JSON value (object expected).
   * @returns The parsed callback.
   * @throws {MpesaDecodeError} When the shape is malformed or required
   *   wire scalars are absent.
   */
  static parse(body: unknown): StkCallback {
    if (!isPlainObject(body)) {
      throw new MpesaDecodeError(
        "mpesa: unexpected STK callback shape: missing or malformed Body.stkCallback",
      );
    }
    let inner: Record<string, unknown>;
    if (Object.prototype.hasOwnProperty.call(body, "Body")) {
      const bodyObj = body["Body"];
      const stk = isPlainObject(bodyObj) ? bodyObj["stkCallback"] : undefined;
      if (!isPlainObject(stk)) {
        throw new MpesaDecodeError(
          "mpesa: unexpected STK callback shape: missing or malformed Body.stkCallback",
        );
      }
      inner = stk;
    } else {
      // Bare result object (Go parity): accepted only when it carries at
      // least one identifying wire key.
      const hasIdentity = BARE_IDENTIFYING_KEYS.some((k) =>
        Object.prototype.hasOwnProperty.call(body, k),
      );
      if (!hasIdentity) {
        throw new MpesaDecodeError(
          "mpesa: unexpected STK callback shape: missing or malformed Body.stkCallback",
        );
      }
      inner = body;
    }

    const missing = REQUIRED_SCALAR_KEYS.filter(
      (k) => !Object.prototype.hasOwnProperty.call(inner, k),
    );
    if (missing.length > 0) {
      throw new MpesaDecodeError(
        `mpesa: unexpected STK callback shape: missing ${missing.join(", ")}`,
      );
    }

    const items: MetadataItem[] = [];
    const meta = inner["CallbackMetadata"];
    const list = isPlainObject(meta) ? meta["Item"] : undefined;
    if (Array.isArray(list)) {
      for (const entry of list) {
        if (!isPlainObject(entry)) continue; // scalars/nondict items dropped
        items.push({
          Name: itemName(entry["Name"]),
          // A missing Value is explicit absence (null), never a fake
          // zero — Python `entry.get("Value")` parity. String values join
          // the shared 4096-char scalar cap (Go/Python parity).
          Value: Object.prototype.hasOwnProperty.call(entry, "Value")
            ? capScalarValue(entry["Value"])
            : null,
        });
      }
    }

    return new StkCallback({
      merchantRequestID: coerceWireString(inner["MerchantRequestID"]) ?? "",
      checkoutRequestID: coerceWireString(inner["CheckoutRequestID"]) ?? "",
      resultCode: coerceWireString(inner["ResultCode"]) ?? "",
      resultDesc: coerceWireString(inner["ResultDesc"]) ?? "",
      items,
    });
  }

  /**
   * @returns The raw metadata items (duplicates included, order preserved).
   */
  items(): readonly MetadataItem[] {
    return callbackStoreOf(this).items;
  }

  /**
   * First-wins metadata map (Go `MetadataMap()` / Python `metadata()`
   * parity). Absent metadata yields an empty map; duplicate names keep
   * the FIRST value — count losses with {@link StkCallback.duplicateKeys}.
   * The returned map is an immutable view (mutating it cannot alter
   * {@link StkCallback.amount} / {@link StkCallback.amountMatches}).
   *
   * @returns The flattened metadata map.
   */
  metadata(): MetadataMap {
    const store = callbackStoreOf(this);
    if (store.metadata === null) {
      store.metadata = new MetadataMap(store.items, { frozen: true });
    }
    return store.metadata;
  }

  /**
   * @returns Count of metadata items shadowed by an earlier same-named item.
   */
  duplicateKeys(): number {
    return this.metadata().duplicateKeys();
  }

  /**
   * ADR-010 bucket for {@link StkCallback.ResultCode} — only wire 0 is
   * success; unknown/non-terminal codes stay INDETERMINATE.
   *
   * @returns The classified {@link ResultClass}.
   */
  classify(): ResultClass {
    return classifyResultCode(this.ResultCode);
  }

  /**
   * @returns `Amount` metadata as a number, or null when absent or hostile
   *   (booleans, values above 10^12, non-finite floats, non-zero fractions,
   *   surrounding whitespace and non-decimal strings all yield null).
   */
  amount(): number | null {
    return coerceAmount(this.metadata().get("Amount"));
  }

  /**
   * Decision-grade check for settlement: true ONLY when the callback amount
   * is present, strictly positive, duplicated-key-free, and exactly equal
   * to the amount stored on YOUR original order (M2).
   *
   * `amount()` alone is advisory: it is first-wins, so a duplicated `Amount`
   * metadata item can shadow the real value, and a forged callback can carry
   * any plausible number. Refusing duplicates here lets the caller gate
   * settlement on this helper without reading the raw metadata map. This is
   * NOT origin authentication — still reconcile via `stkQuery` bound to
   * your stored CheckoutRequestID before settling.
   *
   * @param expected - The whole-KES amount your order recorded when the
   *   STK Push was created (a safe integer > 0; anything else returns false).
   * @returns `false` on absent/hostile/non-positive/duplicated/mismatched
   *   amounts or an unusable `expected`; `true` only on an exact match.
   */
  amountMatches(expected: number): boolean {
    if (!Number.isSafeInteger(expected) || expected <= 0) return false;
    if (this.duplicateKeys() > 0) return false;
    const actual = this.amount();
    return actual !== null && actual === expected;
  }

  /**
   * @returns `MpesaReceiptNumber` metadata, or null when absent.
   */
  mpesaReceiptNumber(): string | null {
    const value = coerceWireString(this.metadata().get("MpesaReceiptNumber"));
    return value !== null && value !== "" ? value : null;
  }

  /**
   * @returns `TransactionDate` (YYYYMMDDHHMMSS) as a number, or null when
   *   absent/hostile. String-encoded values are accepted; booleans are
   *   rejected.
   */
  transactionDate(): number | null {
    return coerceWireInt(this.metadata().get("TransactionDate"));
  }

  /**
   * @returns `PhoneNumber` (payer MSISDN) as an ASCII-digit string, or
   *   null when absent/hostile.
   */
  phoneNumber(): string | null {
    return phoneNumberFrom(this.metadata().get("PhoneNumber"));
  }

  // ── PII-safe rendering (whitelist, never a blacklist) ──────────────────
  //
  // Callback metadata carries the payer MSISDN (`PhoneNumber`) and the
  // M-Pesa receipt (`MpesaReceiptNumber`). Raw items now live in a
  // module-level WeakMap (see STK_CALLBACK_STORE), so spread /
  // JSON.stringify / inspect(customInspect:false) cannot reach them; only
  // non-PII wire scalars are exposed in renderings. The typed accessors
  // above remain the only route to advisory PII.

  /**
   * Log-safe, PII-free object for structured logging. Every whitelisted
   * string passes through {@link scrubRenderText}: an UNSIGNED callback
   * can put a payer MSISDN or a receipt token in free text such as
   * `ResultDesc`, so field-name whitelisting alone is not enough. Join keys
   * (`MerchantRequestID` / `CheckoutRequestID`) stay verbatim unless they
   * themselves contain a PII-shaped value, so correlation still works.
   */
  toJSON(): {
    MerchantRequestID: string; CheckoutRequestID: string;
    ResultCode: string; ResultDesc: string; duplicateKeys: number;
  } {
    return {
      MerchantRequestID: scrubRenderText(this.MerchantRequestID),
      CheckoutRequestID: scrubRenderText(this.CheckoutRequestID),
      ResultCode: scrubRenderText(this.ResultCode),
      ResultDesc: scrubRenderText(this.ResultDesc),
      duplicateKeys: this.duplicateKeys(),
    };
  }

  /** Alias for {@link StkCallback.toJSON}. */
  logSafe(): ReturnType<StkCallback["toJSON"]> {
    return this.toJSON();
  }

  /** Credential/PII-safe single-line rendering. */
  toString(): string {
    return `StkCallback(code=${scrubRenderText(this.ResultCode)}, duplicates=${this.duplicateKeys()})`;
  }
}

// `util.inspect` does NOT consult `toString()`/`toJSON()`: without this hook
// `console.log(result)` would print the raw instance (including `_items` with
// the payer MSISDN and receipt). Route every inspect verb through the
// whitelisted form. `Symbol.for` keeps this module free of a Node-only import.
// The hook is non-writable but CONFIGURABLE: a test harness can replace it, so
// treat it as a convenience guard, not an unbreakable security boundary. The
// authoritative protections are toJSON()/logSafe() and the typed accessors.
Object.defineProperty(StkCallback.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value(this: StkCallback): string { return this.toString(); },
  enumerable: false, configurable: true, writable: false,
});

/**
 * Parse a RAW STK callback POST body (string or UTF-8 bytes) into a
 * {@link StkCallback}. Bodies over 1 MiB are rejected BEFORE parsing, and
 * every malformed shape raises the typed {@link MpesaDecodeError} — never
 * a raw `SyntaxError`/`TypeError`.
 *
 * @param raw - Raw callback POST body: JSON text or the raw request bytes
 *   (invalid UTF-8 is decoded lossily; the body then fails shape
 *   validation rather than crashing the decoder).
 * @returns The parsed callback.
 * @throws {MpesaError} When the body exceeds 1 MiB
 *   (`mpesa: HTTP 413 callback body response exceeds 1048576 bytes`).
 * @throws {MpesaDecodeError} When the body is unparseable
 *   (`mpesa: unparseable callback body (…)`) or the STK callback shape is
 *   malformed.
 *
 * @example
 * ```ts
 * const result = parseSTKCallback(rawBody);
 * if (result.classify() === ResultClass.SUCCESS) {
 *   // HINT only — settle via stkQuery bound to YOUR record.
 * }
 * ```
 */
export function parseSTKCallback(raw: string | Uint8Array): StkCallback {
  const byteLen =
    typeof raw === "string"
      ? Buffer.byteLength(raw, "utf-8")
      : raw.byteLength;
  if (byteLen > MAX_CALLBACK_BODY_BYTES) {
    // Typed (MpesaError, HTTP 413) via the shared oversize helper so
    // `catch (e instanceof MpesaError)` sees the cap like any other
    // failure mode — the same taxonomy as the auth/client transport caps.
    // Label "callback body" preserves the historic message text.
    emitSecurityEvent("oversize_rejected", {
      service: "callback", outcome: "rejected", statusCode: 413,
    });
    throw bodyTooLargeError("callback body", MAX_CALLBACK_BODY_BYTES, byteLen);
  }
  // ignoreBOM: true keeps the BOM in the decoded text so string and bytes
  // paths share the same single-leading-BOM strip below (consistent rule).
  const text = stripLeadingBom(
    typeof raw === "string"
      ? raw
      : new TextDecoder("utf-8", { fatal: false, ignoreBOM: true }).decode(raw),
  );
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    const reason = err instanceof Error ? err.name : "SyntaxError";
    emitSecurityEvent("callback_parse_rejected", {
      service: "callback", outcome: "rejected",
    });
    throw new MpesaDecodeError(
      `mpesa: unparseable callback body (${reason})`,
    );
  }
  try {
    // Arrays/scalars fail the plain-object guard inside parse() as shape
    // errors — never a TypeError on a property read.
    return StkCallback.parse(parsed);
  } catch (err) {
    emitSecurityEvent("callback_parse_rejected", {
      service: "callback", outcome: "rejected",
    });
    throw err;
  }
}
