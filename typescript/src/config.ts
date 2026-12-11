/**
 * Configuration and credential management for the Daraja API — mirrors
 * go/config.go and python/mpesa/config.py. {@link Config} carries live
 * credentials so its text form can never leak them: {@link Config.toString}
 * shows `consumerKey` MASKED (first-4/last-4) while `consumerSecret` and
 * `passkey` are omitted ENTIRELY; {@link Config.toJSON} /
 * {@link Config.logSafe} return the same secret-free dict for structured
 * logging (Python `log_safe` parity). SECURITY.md forbids cleartext
 * credentials in logs, so no rendering — human-readable or structured —
 * ever exposes the key.
 *
 * `JSON.stringify(config)` invokes `toJSON()` and returns the redacted
 * form, so it is safe for structured logging. `util.inspect` — and
 * therefore `console.log` — is intercepted by the
 * `nodejs.util.inspect.custom` hook installed below the class, so
 * `console.log(config)` never prints the raw object.
 *
 * `console.dir(config, { showHidden: true })` walks ALL own properties,
 * including non-enumerable ones, so hiding a secret merely by marking it
 * non-enumerable is not enough. The three credential values therefore live
 * in a module-level `WeakMap`, NOT on the instance at all; prototype getters
 * keep them readable through the unchanged public API
 * (`config.consumerKey`, `config.consumerSecret`, `config.passkey`). No
 * inspect mode or object spread can surface a value that is not an own
 * property. The masked key remains available for diagnostics via
 * {@link Config.maskedConsumerKey} / {@link Config.toString} /
 * {@link Config.toJSON}.
 *
 * Residual: `util.inspect(x, { getters: true })` explicitly invokes getters
 * and would print their values — that opt-in mode is outside the default
 * `console.dir` walk this hardening addresses.
 *
 * Environment-variable wiring belongs to the Client layer. Safaricom
 * requires IP whitelisting for production credentials.
 *
 * @example
 * ```ts
 * import { Config, Environment } from "@mpesa-sdk/core";
 * const cfg = new Config({
 *   consumerKey: process.env.MPESA_CONSUMER_KEY!,
 *   consumerSecret: process.env.MPESA_CONSUMER_SECRET!,
 *   shortcode: process.env.MPESA_SHORTCODE!,
 *   passkey: process.env.MPESA_PASSKEY!,
 * });
 * ```
 * @packageDocumentation
 */

import {
  DEFAULT_TRANSACTION_LIMITS,
  LIMIT_SERVICE_KEYS,
  isValidCeiling,
  resolveTransactionLimits,
  type PartialTransactionLimits,
  type TransactionLimits,
} from "./limits.js";
import { stripRenderControls } from "./errors.js";

/**
 * Daraja platform environment — sandbox or production.
 *
 * @example
 * ```ts
 * console.log(Environment.SANDBOX.baseUrl); // https://sandbox.safaricom.co.ke
 * ```
 */
export class Environment {
  /** Canonical short name. */
  readonly name: string;
  /** API base URL for the platform. */
  readonly baseUrl: string;

  constructor(name: string, baseUrl: string) {
    this.name = name;
    this.baseUrl = baseUrl;
    Object.freeze(this);
  }

  /** Safe for development and testing. */
  static readonly SANDBOX = new Environment("sandbox", "https://sandbox.safaricom.co.ke");
  /** Live credentials only. */
  static readonly PRODUCTION = new Environment("production", "https://api.safaricom.co.ke");
  /** All defined environments. */
  static readonly ALL: readonly Environment[] = Object.freeze([
    Environment.SANDBOX, Environment.PRODUCTION,
  ]);

  toString(): string { return stripRenderControls(this.name); }
  toJSON(): string { return stripRenderControls(this.name); }
}

/**
 * Thrown when {@link Config} construction or validation fails. Message
 * includes the offending field name and the reason.
 *
 * @example
 * ```ts
 * try { new Config({ consumerKey: "", consumerSecret: "s", shortcode: "123", passkey: "pk" }); }
 * catch (e) { if (e instanceof ConfigError) console.error(e.message); }
 * ```
 */
export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
    Object.setPrototypeOf(this, ConfigError.prototype);
  }
}

/** Validate a field or throw {@link ConfigError}. */
function validateField(value: unknown, name: string, check: (v: string) => boolean, reason: string): void {
  if (typeof value !== "string" || !check(value)) throw new ConfigError(`mpesa: ${name}: ${reason}`);
}

/**
 * Daraja platform base URLs this SDK is willing to mint tokens against.
 * The base URL MUST arrive from trusted config (Environment.SANDBOX or
 * Environment.PRODUCTION) — never from user input — so an attacker host
 * can neither harvest the Basic-auth credential nor receive it via
 * redirect. Trailing slashes are stripped before the membership test.
 * Mirrors python/mpesa/auth.py `_TRUSTED_BASE_URLS` and go/config.go
 * `trustedBaseURLs`.
 */
export const TRUSTED_BASE_URLS: ReadonlySet<string> = new Set([
  "https://sandbox.safaricom.co.ke",
  "https://api.safaricom.co.ke",
]);

/**
 * ASCII gate for credential fields (Go `Config.Validate` parity — the
 * Basic-auth `key:secret` pair is base64'd verbatim, so non-ASCII bytes
 * would sign a different credential than the dashboard shows).
 *
 * @param s - Candidate credential string.
 * @returns `true` when every code unit is ≤ 0x7F.
 */
function isAscii(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 0x7f) return false;
  }
  return true;
}

/**
 * Mask a credential for human-readable logs: first 4 + last 4 characters
 * with an ASCII ellipsis between (`abcd…wxyz` → stored as `abcd...wxyz`).
 * Values of 8 characters or fewer collapse to `"****"` — with that little
 * material, any reveal is a full reveal.
 *
 * Parity target with the Go/Python redaction fixes (same first-4/last-4
 * shape); masks the `consumerKey` everywhere it is rendered for logging.
 * SECURITY.md forbids cleartext credentials in logs, so the historical
 * "key in cleartext (Go GoString parity)" behavior is retired here.
 *
 * @param value - Raw credential string.
 * @returns The masked, log-safe form.
 */
function maskCredential(value: string): string {
  if (value.length <= 8) return "****";
  return stripRenderControls(`${value.slice(0, 4)}...${value.slice(-4)}`);
}

/**
 * Credential values live HERE, never on a Config instance. `console.dir(cfg,
 * { showHidden: true })` walks own properties INCLUDING non-enumerable ones,
 * so the only reliable hiding place is a key held outside the object. The
 * public read API is preserved by prototype getters on the class below.
 */
type ConfigSecrets = {
  consumerKey: string;
  consumerSecret: string;
  passkey: string;
};

const CONFIG_SECRETS = new WeakMap<Config, ConfigSecrets>();

/**
 * WeakMap read that fails CLOSED instead of asserting.
 *
 * The constructor installs the entry before `validate()` runs (and before the
 * instance is frozen), so a miss means a prototype getter was invoked on an
 * object that never came through that constructor — a broken internal
 * invariant, never a caller-reachable {@link ConfigError}. Throwing here keeps
 * the getters honest without a non-null assertion on a lookup whose type is
 * `T | undefined`.
 */
function secretsOf(cfg: Config): ConfigSecrets {
  const entry = CONFIG_SECRETS.get(cfg);
  if (entry === undefined) {
    throw new Error(
      "mpesa: internal error: Config credentials not initialized (constructed outside this module?)",
    );
  }
  return entry;
}

/**
 * Strip trailing slashes from a base URL in linear time. The previous
 * /\/+$/ regex could backtrack on attacker-influenced Environment values;
 * this is also used by TokenManager and MpesaClient.
 */
export function normalizeBaseUrl(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47 /* '/' */) end--;
  return value.slice(0, end);
}

/**
 * Immutable, credential-safe configuration. Validates on construction and
 * never exposes `consumerSecret` or `passkey` in any text form.
 * `consumerKey` is rendered MASKED (first-4/last-4) in every log
 * rendering — see {@link maskCredential}. `environment` defaults to
 * {@link Environment.SANDBOX}; `limits` defaults to
 * {@link DEFAULT_TRANSACTION_LIMITS} (see {@link resolveTransactionLimits}
 * for why ceilings come from config, not constants).
 *
 * @example
 * ```ts
 * const cfg = new Config({
 *   consumerKey: "abcdefxy", consumerSecret: "mnopqrst",
 *   shortcode: "174379", passkey: "xyz789",
 *   // Upgraded B2C tier — raise the ceiling, no SDK upgrade needed:
 *   limits: { b2c: { maxPerTransaction: 700_000 } },
 *   trackDaily: false,
 * });
 * console.log(cfg.toString());
 * // Config(sandbox, shortcode=174379, key=abcd...efxy)
 * ```
 */
export class Config {
  /**
   * OAuth consumer key — non-empty string. WeakMap-backed via a prototype
   * getter, so it is never an own property and no inspect mode or spread can
   * surface it. The value stays readable as `cfg.consumerKey`; use
   * {@link Config.maskedConsumerKey} for a log-safe rendering.
   */
  get consumerKey(): string { return secretsOf(this).consumerKey; }
  /**
   * OAuth consumer secret — non-empty string. WeakMap-backed via a prototype
   * getter, so it is never an own property and cannot leak through any
   * inspect walk or `{ ...cfg }`. Readable as `cfg.consumerSecret`.
   */
  get consumerSecret(): string { return secretsOf(this).consumerSecret; }
  /**
   * M-Pesa shortcode — digits-only, 5 to 10 characters, OR empty.
   * Empty is allowed (Go/Py parity) for callers that pass the shortcode
   * per-request instead of via config; validated only when non-empty.
   */
  readonly shortcode: string;
  /**
   * Daraja passkey — string, EMPTY allowed (Go/Python parity).
   *
   * Empty is allowed so a B2C-only merchant that never calls STK
   * Push/Query can build a client without a passkey; the non-empty
   * requirement is enforced lazily where the passkey is actually used —
   * STK Push/Query, which bind it into the request Password.
   *
   * WeakMap-backed via a prototype getter, like {@link Config.consumerSecret}:
   * never an own property, so it cannot leak through `console.dir(cfg,
   * { showHidden: true })` or `{ ...cfg }`.
   */
  get passkey(): string { return secretsOf(this).passkey; }
  /** Target environment (defaults to SANDBOX). */
  readonly environment: Environment;
  /**
   * Effective per-service transaction limits (never null). Always the
   * full merge of the caller's partial over
   * {@link DEFAULT_TRANSACTION_LIMITS} — omitted/partial input is safe
   * because the merge fills every service and field.
   */
  readonly limits: TransactionLimits;
  /**
   * Daily accumulation opt-in. OFF by default: one process cannot see
   * other replicas sharing the shortcode, so a local accumulator
   * under-counts and would falsely reject in-ceiling traffic.
   */
  readonly trackDaily: boolean;
  /** Raw (pre-merge) limits argument, kept only for shape validation. */
  private readonly _rawLimits: PartialTransactionLimits | undefined;

  /**
   * Build a validated Config.
   *
   * `shortcode` is optional and defaults to `""` (Go/Python parity — an
   * empty shortcode means "supply it per-request"; endpoints that need one
   * inject `config.shortcode` only when the caller omits it). When
   * non-empty it must be 5–10 ASCII digits; `consumerKey` must be
   * non-empty ASCII with no `":"` (Basic-auth `key:secret` separator —
   * a colon would split credentials ambiguously at the gateway or a
   * forward proxy); `consumerSecret` must be non-empty ASCII.
   *
   * @param opts.limits - Optional partial per-service limits, merged over
   *   {@link DEFAULT_TRANSACTION_LIMITS} (any subset is safe; omitted
   *   fields inherit the default, explicit `0` means UNLIMITED, and
   *   fractional / unsafe ceilings are rejected).
   * @param opts.trackDaily - Opt into local per-day (Africa/Nairobi)
   *   accumulation. OFF by default — see {@link Config.trackDaily}.
   *
   * @throws {ConfigError} When any field is missing or invalid.
   *
   * @example
   * ```ts
   * // Per-request shortcode callers may omit it entirely:
   * const cfg = new Config({ consumerKey: "k", consumerSecret: "s", passkey: "p" });
   * cfg.shortcode; // ""
   * ```
   */
  constructor(opts: {
    consumerKey: string;
    consumerSecret: string;
    shortcode?: string;
    passkey?: string;
    environment?: Environment;
    limits?: PartialTransactionLimits;
    trackDaily?: boolean;
  }) {
    // Credentials live in the module-level WeakMap, NOT as own properties:
    // `console.dir(cfg, { showHidden:true })` walks ALL own properties —
    // non-enumerable ones included — and would otherwise print them. The
    // prototype getters above keep the public read API unchanged.
    CONFIG_SECRETS.set(this, {
      consumerKey: opts.consumerKey,
      consumerSecret: opts.consumerSecret,
      passkey: opts.passkey ?? "",
    });
    this.shortcode = opts.shortcode ?? "";
    this.environment = opts.environment ?? Environment.SANDBOX;
    this.limits = resolveTransactionLimits(opts.limits);
    // Deep-freeze the resolved limits (and each nested service bucket):
    // Object.freeze(this) below alone leaves cfg.limits.stk untouched, so
    // cfg.limits.stk.maxPerTransaction = 1 would silently succeed and break
    // the immutable/resolve-once contract. Freezing in place preserves the
    // resolution identity (already-resolved objects keep their marker).
    for (const key of LIMIT_SERVICE_KEYS) {
      Object.freeze(this.limits[key]);
    }
    Object.freeze(this.limits);
    this._rawLimits = opts.limits;
    this.trackDaily = opts.trackDaily ?? false;
    this.validate();
    Object.freeze(this);
  }

  /**
   * Validate the OPTIONAL raw limits shape (pre-merge): every present
   * ceiling must be a NUMBER, and any POSITIVE FINITE ceiling must also pass
   * {@link isValidCeiling} (a whole KES safe integer or `0`). Type and
   * representability errors are loud here: a typo'd string or a fractional
   * / unsafe ceiling becomes a {@link ConfigError} instead of a silent
   * fallback or a ledger that loses precision. An ABSENT field stays absent
   * so the documented Safaricom default is inherited by
   * `resolveTransactionLimits`; legacy non-positive / non-finite values keep
   * normalizing to UNLIMITED there (cross-language parity), so
   * `undefined`/absent semantics are preserved.
   *
   * @throws {ConfigError} When a supplied ceiling is not a number, or is a
   *   positive finite value that is not a representable whole-KES amount.
   */
  private validateLimits(): void {
    // The raw (pre-merge) argument is re-derived here rather than stored:
    // Config keeps the normalized merge, and this guard only rejects
    // malformed TYPES and unrepresentable VALUES before normalization would
    // quietly repair them.
    for (const key of LIMIT_SERVICE_KEYS) {
      const svc = this._rawLimits?.[key];
      if (svc === undefined) continue;
      for (const field of ["maxPerTransaction", "maxPerDay"] as const) {
        const value = svc[field];
        if (value === undefined) continue; // absent → Safaricom default
        if (typeof value !== "number") {
          throw new ConfigError(
            `mpesa: limits.${key}.${field} must be a number (0 = unlimited), got ${JSON.stringify(value)}`,
          );
        }
        // Legacy normalization of non-positive / non-finite ceilings to
        // UNLIMITED belongs to `resolveTransactionLimits` and is pinned by
        // the cross-language parity matrix — it is preserved here. What MUST
        // be refused is a POSITIVE FINITE ceiling whose value cannot be
        // represented exactly (a fraction or an integer beyond 2^53): it
        // would corrupt the daily ledger's arithmetic.
        if (Number.isFinite(value) && value > 0 && !isValidCeiling(value)) {
          throw new ConfigError(
            `mpesa: limits.${key}.${field} must be a finite positive whole number of KES ` +
              `(0 = unlimited), got ${value}`,
          );
        }
      }
    }
  }

  /**
   * Validate all fields — throws {@link ConfigError} on the first invalid.
   *
   * Rules (Go `Config.Validate` parity, plus the ASCII gate the TS
   * `TokenManager` already enforces so misconfiguration fails here and
   * not at first network I/O):
   * - `consumerKey`: non-empty string, ASCII-only, must not contain `":"`.
   * - `consumerSecret`: non-empty string, ASCII-only.
   * - `shortcode`: `""` (per-request mode) or 5–10 ASCII digits.
   * - `passkey`: any string — empty is allowed (Go/Python parity); the
   *   non-empty requirement is enforced lazily on the STK Push/Query
   *   path, where the passkey is bound into the request Password.
   * - `limits` (when supplied): every present ceiling must be a NUMBER, and
   *   positive finite ceilings must be whole-KES safe integers (`0` =
   *   UNLIMITED). Non-numeric, fractional and unsafe positive values are
   *   rejected loudly here; absent fields inherit the Safaricom default and
   *   legacy non-positive / non-finite values still normalize to UNLIMITED.
   */
  validate(): void {
    this.validateLimits();
    validateField(this.consumerKey, "consumerKey", (v) => v.length > 0, "must be a non-empty string");
    validateField(
      this.consumerKey,
      "consumerKey",
      (v) => !v.includes(":"),
      "must not contain ':' (Basic-auth key:secret separator)",
    );
    validateField(
      this.consumerKey,
      "consumerKey",
      (v) => isAscii(v),
      "must be ASCII-only",
    );
    validateField(this.consumerSecret, "consumerSecret", (v) => v.length > 0, "must be a non-empty string");
    validateField(
      this.consumerSecret,
      "consumerSecret",
      (v) => isAscii(v),
      "must be ASCII-only",
    );
    // Empty shortcode allowed (Go/Py parity) — callers may supply the
    // shortcode per-request; validate the shape only when non-empty.
    validateField(this.shortcode, "shortcode", (v) => v.length === 0 || /^\d{5,10}$/.test(v),
      "must be a digits-only string of 5 to 10 characters (or empty when passed per-request)");
    // Trusted-URL allowlist: the OAuth leg sends the Basic-auth credential
    // to environment.baseUrl — reject any non-allowlisted host before any
    // network use. Trailing slashes are stripped before the membership test
    // (Python auth.py parity). Environment.baseUrl is derived from the
    // Environment class, so this is a defense-in-depth guard against future
    // Environment modifications.
    const baseURL = normalizeBaseUrl(this.environment.baseUrl);
    if (!TRUSTED_BASE_URLS.has(baseURL)) {
      throw new ConfigError(
        `mpesa: refusing untrusted base_url ${JSON.stringify(baseURL)} ` +
        `(want https://sandbox.safaricom.co.ke or https://api.safaricom.co.ke)`,
      );
    }
  }

  /**
   * Log-safe rendering of the consumer key (first-4/last-4, e.g.
   * `abcd...wxyz`). A prototype getter, so it is NOT an own enumerable
   * property — a spread or `console.dir` walk never sees it — yet the
   * masked value stays directly available for diagnostics even though
   * {@link Config.consumerKey} itself is not an own property.
   */
  get maskedConsumerKey(): string {
    return maskCredential(this.consumerKey);
  }

  /**
   * Credential-safe string: `Config(env, shortcode=XXXXXX, key=abcd...wxyz)`.
   * `consumerKey` is MASKED to first-4/last-4 (SECURITY.md: never log
   * credentials); `consumerSecret` and `passkey` are omitted entirely.
   * @example
   * ```ts
   * log.info(cfg.toString()); // safe for human-readable logs
   * ```
   */
  toString(): string {
    return stripRenderControls(
      `Config(${this.environment.name}, shortcode=${this.shortcode}, key=${this.maskedConsumerKey})`,
    );
  }

  /**
   * Secret-free object for structured logging: shortcode/environment/masked key.
   * `consumerSecret` and `passkey` are omitted entirely (Python
   * `log_safe()` parity); the key is first-4/last-4 masked.
   * @example
   * ```ts
   * logger.info(cfg.toJSON());
   * // { shortcode: "174379", environment: "sandbox", key: "abcd...efxy" }
   * ```
   */
  toJSON(): { shortcode: string; environment: string; key: string } {
    return {
      shortcode: stripRenderControls(this.shortcode),
      environment: stripRenderControls(this.environment.name),
      key: stripRenderControls(this.maskedConsumerKey),
    };
  }

  /**
   * Alias for {@link Config.toJSON} — log-safe dict with no secrets.
   */
  logSafe(): { shortcode: string; environment: string; key: string } {
    return this.toJSON();
  }
}

/**
 * `util.inspect` hook — the TypeScript equivalent of Go's `Config.Format`
 * (go/config.go) and Python's `__repr__` (python/mpesa/config.py).
 *
 * `util.inspect` does NOT consult `toString()`/`toJSON()`: without this hook
 * it would print the raw instance (whose credentials are held in a WeakMap,
 * so no secret value can appear in any walk), which is exactly what
 * `console.log(cfg)` would otherwise do.
 * SECURITY.md forbids cleartext credentials in logs, so the hook routes
 * `inspect` (and therefore `console.log`) through the redacted
 * {@link Config.toString} form.
 *
 * Installed with `Symbol.for("nodejs.util.inspect.custom")` rather than an
 * import of `node:util`, so this module keeps no Node-only import. The
 * hook is NOT writable: a redaction hook must not be replaceable at
 * runtime.
 */
Object.defineProperty(Config.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value(this: Config): string { return this.toString(); },
  enumerable: false, configurable: true, writable: false,
});
