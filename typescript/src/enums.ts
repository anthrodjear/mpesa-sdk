/**
 * Wire-safe enumerations for the Daraja API — mirrors go/enums.go and
 * python/mpesa/enums.py. Each enum wraps a bare wire string Safaricom matches
 * exactly (case-sensitive): wrong case → silent rejection; dropped letter →
 * silent rejection. Use the static instances instead of bare strings.
 *
 * @see {@link TransactionType} — STK Push / C2B Simulate (docs/apis/stk-push.md, c2b.md)
 * @see {@link CommandID} — B2C, Transaction Status, Reversal, Account Balance
 * @see {@link ResponseType} — C2B URL-registration fallback (docs/apis/c2b.md)
 * @see {@link QRTrxCode} — Dynamic QR transaction types (docs/apis/dynamic-qr.md)
 * @packageDocumentation
 */

import { stripRenderControls } from "./errors.js";
import { MPESA_ENUM_BRAND } from "./_enum-brand.js";

/**
 * `JSON.stringify` that cannot itself throw: `JSON.stringify(BigInt)` and
 * circular structures throw while BUILDING the `coerce` error message —
 * the `TypeError` for a bad enum value must never itself be a crash.
 */
function safeStringify(value: unknown): string {
  try {
    const s = JSON.stringify(value);
    if (s !== undefined) return s;
  } catch {
    // fall through to String(value)
  }
  try {
    return String(value);
  } catch {
    return typeof value; // Symbols throw on String()
  }
}

/**
 * Base class for wire-safe string enums. Each instance carries a semantic
 * `value` and a `wireKey` emitted on the wire. `toString()`, `toJSON()` and
 * `Symbol.toPrimitive` all return `wireKey` so template literals, logging and
 * `JSON.stringify` emit the exact gateway string — matches Go/Python convention.
 *
 * Instances are deeply immutable: the constructor `Object.freeze(this)`es
 * each instance, and every subclass exposes its members via a frozen
 * `static readonly ALL` array (memoized — a single array per class, not a
 * fresh allocation per access).
 */
export class MpesaEnum<T extends string> {
  /** The semantic value (matches the wire key for standard enums). */
  readonly value: T;
  /** The exact string emitted on the wire; `toString()`/`toJSON()` return this. */
  readonly wireKey: string;

  constructor(value: T, wireKey: string = value) {
    this.value = value;
    this.wireKey = wireKey;
    // Own non-enumerable brand + prototype brand (installed below) let any
    // build validate canonical instances without `instanceof`, while
    // Object.create(instance) forgeries lack the own marker.
    Object.defineProperty(this, MPESA_ENUM_BRAND, { value: true });
    Object.freeze(this);
  }

  /** Returns `wireKey` for URL encoding and template-literal interpolation.
   *  Control/format runes are stripped at this render boundary (standard
   *  wire keys contain none, so the gateway string is unchanged). */
  toString(): string { return stripRenderControls(this.wireKey); }
  /** Returns `wireKey` so `JSON.stringify()` emits the exact gateway string. */
  toJSON(): string { return stripRenderControls(this.wireKey); }
  /** Returns `wireKey` for implicit coercion in template literals and string ops. */
  [Symbol.toPrimitive](_hint: string): string { return stripRenderControls(this.wireKey); }

  /**
   * Strict exact-match lookup — never trimmed, case-folded or fuzzy.
   * Throws a descriptive `TypeError` on invalid input; never returns undefined.
   *
   * Membership is resolved with a `find` type predicate, so the accepted
   * member is returned already typed `T` — no `as` cast on the raw
   * caller-supplied string that the type system cannot prove.
   *
   * @example
   * ```ts
   * const cmd = MpesaEnum.coerce(rawInput, CommandID.ALL.map(e => e.value));
   * ```
   */
  static coerce<T extends string>(value: unknown, validSet: readonly T[]): T {
    if (typeof value === "string") {
      const match = validSet.find((candidate): candidate is T => candidate === value);
      if (match !== undefined) return match;
    }
    throw new TypeError(
      `invalid enum value: expected one of ${JSON.stringify(validSet)}, got ${stripRenderControls(safeStringify(value))}`,
    );
  }
}

/**
 * Cross-build prototype marker: both ESM and CJS copies install the same
 * `Symbol.for` key on their own `MpesaEnum.prototype`, so a structural guard
 * can recognise enum prototypes from either build.
 */
Object.defineProperty(MpesaEnum.prototype, MPESA_ENUM_BRAND, {
  value: true,
  enumerable: false,
  writable: false,
  configurable: false,
});

/**
 * STK Push `TransactionType` — REQUIRED, no default. Caller must pick
 * explicitly: wrong merchant type → authorization failure.
 *
 * @example
 * ```ts
 * const body = { TransactionType: TransactionType.PayBillOnline.wireKey };
 * ```
 * @see docs/apis/stk-push.md
 */
export class TransactionType extends MpesaEnum<'CustomerPayBillOnline' | 'CustomerBuyGoodsOnline'> {
  /**
   * Paybill accounts (shortcode + account number).
   *
   * @deprecated Use {@link TransactionType.PayBillOnline} — same wire value
   *   (`"CustomerPayBillOnline"`), clearer name. Kept as an alias for
   *   back-compat.
   */
  static readonly BillPayGoods = new TransactionType('CustomerPayBillOnline');
  /**
   * Buy Goods tills (till number, no account reference).
   *
   * @deprecated Use {@link TransactionType.BuyGoodsOnline} — same wire value
   *   (`"CustomerBuyGoodsOnline"`), clearer name. Kept as an alias for
   *   back-compat.
   */
  static readonly BillPayGoodsGoods = new TransactionType('CustomerBuyGoodsOnline');
  /**
   * Paybill accounts — canonical name for wire `"CustomerPayBillOnline"`.
   * Same instance as {@link TransactionType.BillPayGoods} (identity-equal),
   * so `ALL` containment holds for both names.
   */
  static readonly PayBillOnline: TransactionType = TransactionType.BillPayGoods;
  /**
   * Buy Goods tills — canonical name for wire `"CustomerBuyGoodsOnline"`.
   * Same instance as {@link TransactionType.BillPayGoodsGoods}
   * (identity-equal), so `ALL` containment holds for both names.
   */
  static readonly BuyGoodsOnline: TransactionType = TransactionType.BillPayGoodsGoods;
  /**
   * All `TransactionType` wire variants — memoized frozen array (a single
   * shared instance, not rebuilt per access). Aliases share identity with
   * the listed members, so both old and new names are contained.
   */
  static readonly ALL: readonly TransactionType[] = Object.freeze([
    TransactionType.BillPayGoods, TransactionType.BillPayGoodsGoods,
  ]);
}

/**
 * `CommandID` strings shared by B2C, B2B, Tax Remittance, Transaction
 * Status, Reversal, Account Balance and C2B Simulate — each endpoint
 * accepts a subset.
 *
 * @example
 * ```ts
 * const body = { CommandID: CommandID.BusinessPayment.wireKey };
 * ```
 * @see docs/apis/b2c.md, b2b.md, tax-remittance.md, transaction-status.md, reversal.md, account-balance.md, c2b.md
 */
export class CommandID extends MpesaEnum<
  | 'CustomerPayBillOnline' | 'CustomerBuyGoodsOnline'
  | 'SalaryPayment' | 'BusinessPayment' | 'PromotionPayment'
  | 'TransactionStatusQuery' | 'AccountBalance' | 'TransactionReversal'
  | 'BusinessPayBill' | 'BusinessBuyGoods' | 'TaxRemittance'
> {
  /** C2B Simulate — paybill direction. */
  static readonly PayBill = new CommandID('CustomerPayBillOnline');
  /** C2B Simulate — buy-goods/till direction. */
  static readonly PayGoods = new CommandID('CustomerBuyGoodsOnline');
  /** B2C — recipient must be M-Pesa registered (unregistered numbers fail). */
  static readonly SalaryPayment = new CommandID('SalaryPayment');
  /** B2C — works for registered and unregistered recipients. */
  static readonly BusinessPayment = new CommandID('BusinessPayment');
  /** B2C — promotional payouts; registered recipients; pair with Occasion. */
  static readonly PromotionPayment = new CommandID('PromotionPayment');
  /** Transaction Status — only valid CommandID for that endpoint. */
  static readonly TransactionStatusQuery = new CommandID('TransactionStatusQuery');
  /** Account Balance — only valid CommandID for that endpoint. */
  static readonly AccountBalance = new CommandID('AccountBalance');
  /**
   * Reversal — only valid CommandID for that endpoint. Member named after
   * the operation; wire value is Safaricom's `"TransactionReversal"`
   * (docs/apis/reversal.md; Go `CommandTransactionReversal`).
   *
   * @deprecated Use {@link CommandID.TransactionReversal} — same wire value
   *   (`"TransactionReversal"`), matching the gateway string. Kept as an
   *   alias for back-compat.
   */
  static readonly ReverseTransaction = new CommandID('TransactionReversal');
  /**
   * Reversal — canonical name matching the wire value `"TransactionReversal"`.
   * Same instance as {@link CommandID.ReverseTransaction} (identity-equal),
   * so `ALL` containment holds for both names.
   */
  static readonly TransactionReversal: CommandID = CommandID.ReverseTransaction;
  /**
   * B2B Express Checkout — paybill direction: `PartyB` is a paybill
   * shortcode and `AccountReference` its account.
   */
  static readonly BusinessPayBill = new CommandID('BusinessPayBill');
  /**
   * B2B Express Checkout — Buy Goods direction: `PartyB` is a till number.
   */
  static readonly BusinessBuyGoods = new CommandID('BusinessBuyGoods');
  /** Tax Remittance — the only valid CommandID for that endpoint. */
  static readonly TaxRemittance = new CommandID('TaxRemittance');
  /**
   * All `CommandID` instances — memoized frozen array (a single shared
   * instance, not rebuilt per access). The `TransactionReversal` alias
   * shares identity with `ReverseTransaction`, so both names are contained.
   */
  static readonly ALL: readonly CommandID[] = Object.freeze([
    CommandID.PayBill, CommandID.PayGoods, CommandID.SalaryPayment,
    CommandID.BusinessPayment, CommandID.PromotionPayment,
    CommandID.TransactionStatusQuery, CommandID.AccountBalance,
    CommandID.ReverseTransaction, CommandID.BusinessPayBill,
    CommandID.BusinessBuyGoods, CommandID.TaxRemittance,
  ]);
}

/**
 * C2B URL-registration fallback when ValidationURL is unreachable.
 * Wire values are sentence-case — NOT SCREAMING_CASE.
 *
 * The wire-correct members are `Completed` / `Cancelled` (Go/Py
 * parity — these are the exact strings Safaricom matches on the
 * wire). `Success` / `Fail` are deprecated aliases kept for
 * back-compat; {@link MpesaClient.c2bRegisterURL} REJECTS them (Go
 * `c2bResponseTypes` / Python whitelist parity) — remapping them
 * silently sent a wire value the caller never asked for.
 *
 * @example
 * ```ts
 * const body = { ResponseType: ResponseType.Completed.wireKey }; // "Completed"
 * ```
 * @see docs/apis/c2b.md
 */
export class ResponseType extends MpesaEnum<'Success' | 'Fail' | 'Completed' | 'Cancelled'> {
  /**
   * @deprecated Use {@link ResponseType.Completed} — wire-correct value.
   * Kept as an alias for back-compat.
   */
  static readonly Success = new ResponseType('Success');
  /**
   * @deprecated Use {@link ResponseType.Cancelled} — wire-correct value.
   * Kept as an alias for back-compat.
   */
  static readonly Fail = new ResponseType('Fail');
  /** Validation succeeded or was unreachable — accept the payment (wire-correct). */
  static readonly Completed = new ResponseType('Completed');
  /** Validation explicitly rejected the payment (wire-correct). */
  static readonly Cancelled = new ResponseType('Cancelled');
  /**
   * All `ResponseType` instances — memoized frozen array (a single shared
   * instance, not rebuilt per access).
   */
  static readonly ALL: readonly ResponseType[] = Object.freeze([
    ResponseType.Success, ResponseType.Fail, ResponseType.Completed, ResponseType.Cancelled,
  ]);
}

/**
 * Dynamic QR transaction type — five documented wire codes
 * (docs/apis/dynamic-qr.md): `BG` Pay Merchant (Buy Goods), `WA` Withdraw
 * Cash at Agent Till, `PB` Paybill/Business number, `SM` Send Money (mobile),
 * `SB` Sent to Business (CPI in MSISDN format).
 *
 * @example
 * ```ts
 * const qr = { TrxCode: QRTrxCode.BuyGoods.wireKey }; // "BG"
 * ```
 * @see docs/apis/dynamic-qr.md
 */
export class QRTrxCode extends MpesaEnum<'BG' | 'WA' | 'PB' | 'SM' | 'SB'> {
  /** `"BG"` — pay merchant (Buy Goods till). */
  static readonly BuyGoods = new QRTrxCode('BG');
  /** `"WA"` — withdraw cash at an agent till. */
  static readonly WithdrawAtAgentTill = new QRTrxCode('WA');
  /** `"PB"` — pay a paybill/business number. */
  static readonly Paybill = new QRTrxCode('PB');
  /** `"SM"` — send money to a mobile MSISDN (P2P). */
  static readonly SendMoney = new QRTrxCode('SM');
  /** `"SB"` — sent to business; CPI supplied in MSISDN format. */
  static readonly SendToBusiness = new QRTrxCode('SB');
  /**
   * All `QRTrxCode` instances — memoized frozen array (a single shared
   * instance, not rebuilt per access).
   */
  static readonly ALL: readonly QRTrxCode[] = Object.freeze([
    QRTrxCode.BuyGoods, QRTrxCode.WithdrawAtAgentTill, QRTrxCode.Paybill,
    QRTrxCode.SendMoney, QRTrxCode.SendToBusiness,
  ]);
}
