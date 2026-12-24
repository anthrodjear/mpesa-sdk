/**
 * Runtime verification helpers — mirrors go/helpers.go and
 * python/mpesa/helpers.py, hardening included.
 *
 * * {@link generatePassword} — STK Push/Query Password + Timestamp from a
 *   SINGLE instant; split clocks trigger intermittent `500.001.1001`
 *   (two-clock bug, docs/apis/stk-push.md). EAT per getting-started.md.
 * * {@link normalizePhone} — Kenyan MSISDN shorthand to gateway form.
 * * {@link securityCredential} — RSA PKCS#1 v1.5 of the initiator
 *   password with the M-Pesa cert (docs/apis/getting-started.md);
 *   validity dates NEVER checked (official certs ship long-expired by
 *   design). **Security note**: uses PKCS#1 v1.5, NOT OAEP — required
 *   by Safaricom's Daraja gateway.
 * * {@link newOriginatorID} — idempotency key for async APIs (<20 chars).
 * * {@link logSafeRequest} — redacted copy of a request object for logging
 *   (Go `LogSafe()` / Python `repr()` parity; TS request objects are plain
 *   interfaces, so `JSON.stringify` would otherwise print the live
 *   `securityCredential`).
 *
 * **WARNING**: The EAT timezone is UTC+3 (no DST). Timestamps MUST be
 * rendered in EAT for Safaricom — UTC or any other offset causes silent
 * `500.001.1001` rejections.
 *
 * @see {@link https://github.com/anthrodjear/mpesa-sdk/blob/main/docs/apis/getting-started.md#security-credentials | Security Credentials}
 * @see {@link https://github.com/anthrodjear/mpesa-sdk/blob/main/docs/apis/getting-started.md#password | Password Section}
 * @packageDocumentation
 */

import { constants, publicEncrypt, randomBytes, X509Certificate } from "node:crypto";
// Acyclic: errors.ts imports nothing from this module.
import { scrubRenderText } from "./errors.js";

// ---------------------------------------------------------------------------
// EAT timezone constants
// ---------------------------------------------------------------------------

/** EAT offset in milliseconds (UTC+3, no DST). */
const EAT_OFFSET_MS = 3 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------
// generatePassword
// ---------------------------------------------------------------------------

/**
 * Build the STK Push/Query Password and Timestamp pair from a single
 * instant. The returned timestamp MUST be sent verbatim in the request
 * body alongside the password — deriving them from different clocks
 * causes intermittent `500.001.1001` errors (the two-clock bug).
 *
 * A zero-ish Date (NaN epoch, or a calendar-minimum year <= 1) is rejected
 * instead of emitting well-formed garbage.
 *
 * **Timezone**: Timestamp is rendered in EAT (UTC+3). The input `Date`
 * is converted to EAT before formatting.
 *
 * @param shortcode - M-Pesa shortcode (digits only).
 * @param passkey   - Daraja passkey for the shortcode.
 * @param timestamp - The instant to derive the EAT timestamp from.
 *                    Defaults to `new Date()` (single-clock safe).
 * @returns Object with `password` (base64) and `timestamp` (EAT string).
 * @throws {Error} If the timestamp is invalid (NaN epoch, or a
 *   calendar-minimum year <= 1 -- Go's zero `time.Time`) or the passkey is
 *   not a non-blank string.
 *
 * @example Golden vector (2021-06-28T09:24:08Z → EAT "20210628122408"):
 * ```ts
 * const { password, timestamp } = generatePassword(
 *   "174379",
 *   "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919",
 *   new Date("2021-06-28T09:24:08Z"),
 * );
 * // timestamp === "20210628122408"
 * // password === "MTc0Mzc5YmZi..."
 * ```
 * @see docs/apis/stk-push.md — "Password and Timestamp" section
 */
export function generatePassword(
  shortcode: string,
  passkey: string,
  timestamp?: Date,
): { password: string; timestamp: string } {
  // Fail before ANY derivation: a blank passkey would otherwise mint a
  // predictable, well-formed-looking password that the gateway rejects with
  // an opaque 500.001.1001 (Go/Python parity).
  if (typeof passkey !== "string" || passkey.trim() === "") {
    throw new Error("mpesa: passkey must not be empty");
  }
  // Bind the TRIMMED passkey. The blank gate above accepts " pk ", and the
  // padding would otherwise be concatenated into the base64 plaintext — the
  // Password then exchanges fine while embedding whitespace nobody can see,
  // and two engines (Go, Python) that bind the trimmed key would derive a
  // different credential from the same input.
  passkey = passkey.trim();
  const at = timestamp ?? new Date();
  if (Number.isNaN(at.getTime())) {
    throw new Error("mpesa: invalid Date cannot produce an EAT timestamp");
  }
  // Go parity: a zero time.Time is rejected (go/helpers.go) so the calendar
  // minimum never renders as well-formed garbage. JS has no zero Date --
  // new Date(0) is the Unix epoch, a legitimate instant -- so year <= 1
  // stands in for it. new Date(-62135596800001) and earlier (year 0 and
  // below) are rejected too.
  if (at.getUTCFullYear() <= 1) {
    throw new Error("mpesa: zero time cannot produce an EAT timestamp");
  }

  // Derive EAT timestamp once — single clock source
  const eatMs = at.getTime() + EAT_OFFSET_MS;
  // A Date beyond ±8.64e15 ms round-trips to an Invalid Date, so the fields
  // below would read NaN and the timestamp would render as "NaNNaNNaN...".
  // Reject the un-representable instant instead of minting a well-formed
  // looking credential from it.
  if (!Number.isFinite(eatMs) || Math.abs(eatMs) > 8.64e15) {
    throw new Error("mpesa: timestamp out of representable EAT range");
  }
  const eatDate = new Date(eatMs);

  const y = eatDate.getUTCFullYear();
  const mo = String(eatDate.getUTCMonth() + 1).padStart(2, "0");
  const d = String(eatDate.getUTCDate()).padStart(2, "0");
  const h = String(eatDate.getUTCHours()).padStart(2, "0");
  const mi = String(eatDate.getUTCMinutes()).padStart(2, "0");
  const s = String(eatDate.getUTCSeconds()).padStart(2, "0");

  const ts = `${y}${mo}${d}${h}${mi}${s}`;

  const plaintext = shortcode + passkey + ts;
  const password = Buffer.from(plaintext, "utf-8").toString("base64");

  return { password, timestamp: ts };
}

// ---------------------------------------------------------------------------
// normalizePhone
// ---------------------------------------------------------------------------

/** Max input length before any stripping (matches Go/Python). */
const MAX_MSISDN_INPUT = 32;

/** Gateway form regex: 254 + (1|7) + 8 digits. */
const PHONE_RE = /^254[17]\d{8}$/;

/**
 * Convert Kenyan MSISDN shorthand to gateway form `254XXXXXXXXX`.
 *
 * Accepts `07XXXXXXXX`, `+2547...`, `2547...`/`2541...`. Edge
 * whitespace trimmed; spaces/dashes/parentheses stripped MID-STRING
 * too (`"0723 456 789"` normalizes). Inputs over 32 chars fail fast
 * first. Non-ASCII digit lookalikes (e.g. `"٠٧١٢٣٤٥٦٧٨"`) are rejected
 * like Go RE2.
 *
 * @param raw - Raw phone input from user.
 * @returns Normalized MSISDN starting with `254`.
 * @throws {Error} Overlong input or non-matching final shape.
 *
 * @example
 * ```ts
 * normalizePhone("+254 712-345-678"); // → "254712345678"
 * normalizePhone("0723 456 789");     // → "254723456789"
 * normalizePhone("254712345678");     // → "254712345678"
 * ```
 * @see docs/apis/getting-started.md — "Phone Number Format"
 */
export function normalizePhone(raw: string): string {
  // Untyped-JS guard: a missing/non-string phone must surface as the typed
  // MSISDN error (length-only, never the value), not a raw TypeError.
  if (typeof raw !== "string") {
    throw new Error(
      "mpesa: input is not a valid Kenyan MSISDN " +
        `(got 0 characters, want 07XX/+2547XX/2547XX)`,
    );
  }
  if (raw.length > MAX_MSISDN_INPUT) {
    throw new Error("mpesa: input too long for a Kenyan MSISDN");
  }

  // Trim edges, then strip junk mid-string
  let stripped = raw.trim();
  for (const ch of [" ", "-", "(", ")"]) {
    stripped = stripped.replaceAll(ch, "");
  }

  // Normalize prefix
  if (stripped.startsWith("+254")) {
    stripped = stripped.slice(1); // +254... → 254...
  } else if (stripped.startsWith("0")) {
    stripped = "254" + stripped.slice(1); // 0712... → 254712...
  }

  if (!PHONE_RE.test(stripped)) {
    // Length, never the value: a phone number is caller-supplied PII and the
    // caller logs whatever this throws, so the malformed number must not
    // travel inside the message (Go/Python report the same way).
    throw new Error(
      `mpesa: input is not a valid Kenyan MSISDN ` +
        `(got ${raw.length} characters, want 07XX/+2547XX/2547XX)`,
    );
  }

  return stripped;
}

// ---------------------------------------------------------------------------
// securityCredential
// ---------------------------------------------------------------------------

/**
 * Minimum RSA key size (bits) for the M-Pesa certificate.
 *
 * That public key encrypts the initiator password on the wire, so a key
 * below 2048 bits protects the credential less than the gateway credential
 * is meant to be protected. The official M-Pesa certificates ship 2048-bit
 * keys (`assets/certs/*`), so the floor refuses only a misconfigured or
 * tampered certificate — never a legitimate one. Go and Python enforce the
 * same floor.
 */
const MIN_RSA_KEY_BITS = 2048;

/**
 * Maximum initiator-password size in UTF-8 bytes for RSA-2048 PKCS#1 v1.5:
 * `keySize - 11 = 245` (Go `rsa.EncryptPKCS1v15` parity — longer
 * plaintexts fail inside the primitive with an opaque error, so reject
 * early with an actionable message instead).
 */
const MAX_RSA_PLAINTEXT_BYTES = 245;

/**
 * Encrypt the initiator password with the M-Pesa public key certificate
 * using RSA PKCS#1 v1.5 and base64-encode the ciphertext.
 *
 * **Security note**: Uses PKCS#1 v1.5 padding (NOT OAEP) as required
 * by Safaricom's Daraja gateway. This is a legacy padding scheme with
 * known weaknesses, but it is the mandated wire format.
 *
 * The certificate may be PEM or DER; validity dates and chains are
 * deliberately NOT verified because official certs ship long-expired
 * by design.
 *
 * Hardening (Go `*rsa.PublicKey` / Python `RSAPublicKey` parity):
 * - The certificate's public key MUST be RSA (`asymmetricKeyType === "rsa"`)
 *   — EC/EdDSA certs are rejected before any crypto runs.
 * - The RSA key MUST be at least 2048 bits — a weaker key is refused, and
 *   the error names the size actually found.
 * - The UTF-8-encoded password MUST fit the RSA-2048 PKCS#1 v1.5 limit
 *   (≤ 245 bytes) — longer inputs are rejected with a length-only message
 *   that never echoes the password.
 *
 * **Argument order**: `(certificatePem, initiatorPassword)` — certificate
 * first, password second. This matches the Go and Python implementations.
 *
 * @param certificatePem    - PEM or DER encoded M-Pesa certificate
 *   carrying an RSA public key.
 * @param initiatorPassword - Raw UTF-8 initiator password to encrypt.
 *   Must be non-blank and encode to ≤ 245 UTF-8 bytes.
 * @returns Base64-encoded ciphertext.
 * @throws {Error} Unparseable cert, non-RSA key, an RSA key below 2048
 *   bits, empty password, or oversize password (> 245 UTF-8 bytes —
 *   message carries the byte count only, never the password).
 *
 * @example
 * ```ts
 * const cred = securityCredential(
 *   certBuffer, // Buffer from fs.readFileSync
 *   "my-initiator-password",
 * );
 * // cred is base64 string, ~344 chars for RSA-2048
 * ```
 * @see docs/apis/getting-started.md — "Security Credentials" section
 */
export function securityCredential(
  certificatePem: string | Buffer,
  initiatorPassword: string,
): string {
  const certInput = typeof certificatePem === "string"
    ? Buffer.from(certificatePem, "utf-8")
    : certificatePem;

  let cert: X509Certificate;
  try {
    cert = new X509Certificate(certInput);
  } catch {
    throw new Error("mpesa: parse M-Pesa certificate");
  }

  const publicKey = cert.publicKey;
  if (!publicKey || publicKey.asymmetricKeyType !== "rsa") {
    throw new Error("mpesa: M-Pesa certificate carries non-RSA public key");
  }

  if (typeof initiatorPassword !== "string") {
    throw new Error(
      "mpesa: securityCredential(cert, password) — arg order swapped? certificate first, password second",
    );
  }
  if (!initiatorPassword.trim()) {
    throw new Error("mpesa: initiator_password is required");
  }

  // The key-size floor is checked AFTER the password validation, so all
  // three engines report the SAME first error for the same bad input.
  //
  // Go (go/helpers.go) and Python (python/mpesa/helpers.py) both validate
  // the initiator password FIRST and only then parse the certificate and
  // apply the 2048-bit floor. TypeScript used to apply the floor FIRST,
  // so a call with BOTH an empty password and a weak certificate reported
  // the key size here but the password in Go and Python. The floor is
  // still enforced before any encryption runs — a 1024-bit key would
  // happily encrypt the password, and the weak ciphertext would only be
  // discovered to be weak later — it is simply reported in the same
  // order as the sibling engines.
  const keyBits = publicKey.asymmetricKeyDetails?.modulusLength;
  if (typeof keyBits !== "number") {
    // Fail closed: a key whose size cannot be read cannot be shown to meet
    // the floor, so it is refused rather than waved through.
    throw new Error(
      "mpesa: cannot determine the RSA key size of the M-Pesa certificate",
    );
  }
  if (keyBits < MIN_RSA_KEY_BITS) {
    throw new Error(
      `mpesa: M-Pesa certificate RSA key is ${keyBits} bits, want at least ${MIN_RSA_KEY_BITS}`,
    );
  }

  const passwordBytes = Buffer.from(initiatorPassword, "utf-8");
  let ciphertext: Buffer;
  try {
    if (passwordBytes.byteLength > MAX_RSA_PLAINTEXT_BYTES) {
      throw new Error(
        `mpesa: initiator password too long for RSA-2048 PKCS#1 v1.5 ` +
          `(${passwordBytes.byteLength} bytes, max ${MAX_RSA_PLAINTEXT_BYTES})`,
      );
    }

    try {
      ciphertext = publicEncrypt(
        { key: publicKey, padding: constants.RSA_PKCS1_PADDING },
        passwordBytes,
      );
    } catch {
      throw new Error("mpesa: encrypt security credential");
    }
  } finally {
    // Go parity: go/helpers.go zeroes pwBytes in a defer after encryption
    // (go/helpers.go:129-136). Python cannot (str is immutable); TypeScript's
    // Buffer is mutable, so the plaintext copy can be scrubbed the same way
    // on every path after the buffer exists.
    passwordBytes.fill(0);
  }

  return ciphertext.toString("base64");
}

// ---------------------------------------------------------------------------
// newOriginatorID
// ---------------------------------------------------------------------------

/**
 * Mint a 16-hex-char idempotency key for async APIs (Daraja limit
 * <20 chars). Uses `crypto.randomBytes` with NO predictable fallback.
 *
 * @returns 16 lowercase hex characters.
 * @throws {Error} On entropy failure (never falls back to predictable IDs).
 *
 * @example
 * ```ts
 * const id = newOriginatorID(); // e.g. "a1b2c3d4e5f6a7b8"
 * payload["OriginatorConversationID"] = id;
 * ```
 * @see docs/apis/getting-started.md — "Originator Conversation ID"
 */
export function newOriginatorID(): string {
  return randomBytes(8).toString("hex");
}

// ---------------------------------------------------------------------------
// logSafeRequest
// ---------------------------------------------------------------------------

/**
 * Field names whose values are secrets or capability tokens and must never
 * reach a log line, an APM trace, or a crash dump.
 *
 * - `securityCredential` is the RSA ciphertext of an initiator password —
 *   a live credential, masked exactly like Go's `LogSafe()` renders it.
 * - `passkey` derives the STK Password on the wire.
 * - `taxPayerPIN` is a taxpayer PIN — personally identifiable financial
 *   data on the Tax Remittance wire (docs/apis/tax-remittance.md); masked
 *   like `securityCredential` in all three engines.
 * - `payerName` / `payerNumber` are Bill Manager payer PII
 *   (docs/apis/bill-manager.md). Masked for the same reason. NOTE that
 *   `billRefNumber` is deliberately ABSENT: it is the join key a caller
 *   reconciles on, not a secret, and masking it would break log-based
 *   debugging.
 * - MSISDN / phone fields (`PartyA`, `PartyB`, `PhoneNumber`, `Msisdn` and
 *   their common aliases) are caller-supplied PII. A raw `2547…` number in
 *   a log line is a customer identifier, so every spelling renders as
 *   `"[REDACTED]"` regardless of the value type. Matching is
 *   case-insensitive, so the PascalCase wire keys and the camelCase request
 *   keys share one rule.
 * - The five URL fields can carry an unguessable callback capability token
 *   ANYWHERE in the value — SECURITY.md recommends the token in the URL
 *   PATH, not only the query string (see callback-token.ts: a token "leaks
 *   wherever URLs are logged"). The WHOLE value is therefore redacted to
 *   `"[REDACTED]"`, matching Go's LogSafe — no host/path survives.
 *
 * Both sets are matched case-insensitively: the SDK's own wire payloads use
 * PascalCase (`SecurityCredential`, `CallBackURL`, `TaxPayerPIN`, ...), so a
 * lowercased lookup covers that style and the camelCase request style with
 * one rule.
 */
const REDACTED_FIELDS: ReadonlySet<string> = new Set([
  "securityCredential",
  "passkey",
  "taxPayerPIN",
  "payerName",
  "payerNumber",
  // Generic credential spellings (C9): any of these field names, in any
  // casing or snake_case folding, carries a live secret by definition.
  "password",
  "consumerSecret",
  "accessToken",
  "token",
  "authorization",
  "apiKey",
  "secret",
  // MSISDN / phone PII — wire spellings first, then caller aliases.
  "partyA",
  "partyB",
  "phoneNumber",
  "msisdn",
  "phone",
  "phoneNo",
  "mobileNumber",
  "subscriberNumber",
  "customerNumber",
  "recipientNumber",
  "senderNumber",
]);

const URL_FIELDS: ReadonlySet<string> = new Set([
  "callBackURL",
  "queueTimeOutURL",
  "resultURL",
  "validationURL",
  "confirmationURL",
]);

/**
 * Key folding for redaction matching (C9): lowercase + strip underscores,
 * so `accessToken`, `AccessToken`, `access_token` and `ACCESS_TOKEN` all
 * fold to `accesstoken` and share one rule. Folding only ever ADDS matches
 * for underscore spellings of listed names — `token_type` folds to
 * `tokentype`, which is not a listed secret name and stays visible.
 */
function foldKey(key: string): string {
  return key.toLowerCase().replace(/_/g, "");
}

const REDACTED_FIELDS_FOLDED: ReadonlySet<string> = new Set(
  Array.from(REDACTED_FIELDS, foldKey),
);
const URL_FIELDS_FOLDED: ReadonlySet<string> = new Set(
  Array.from(URL_FIELDS, foldKey),
);

/** MSISDN shapes as bare numbers (C9 numeric-leaf scrub). */
const NUMERIC_MSISDN_RE = /^(?:0[17][0-9]{8}|254[17][0-9]{8})$/;

/**
 * A redacted COPY of a request object, safe to `console.log` /
 * `JSON.stringify` — the TypeScript counterpart of Go's `LogSafe()` and
 * Python's redacting `repr()`.
 *
 * WHY THIS EXISTS: request objects are plain interfaces (they are the wire
 * payload the caller builds), so unlike `Config` they have no
 * `toString`/`toJSON`/`inspect` hook to intercept — `console.log(req)`
 * would print the live `SecurityCredential` in cleartext, and the SDK's
 * value-semantics copy (`{ ...req }`) cannot mask it for the caller. The
 * caller's original object is NEVER mutated.
 *
 * Secrets AND URL fields render as the literal `"[REDACTED]"` (Go's
 * LogSafe spelling). A callback token may sit in the URL PATH, not just the
 * query, so the whole value is dropped — no host/path survives. Keys are
 * matched case-insensitively so camelCase requests and PascalCase wire
 * payloads are redacted identically.
 *
 * Redaction is RECURSIVE over plain objects and arrays: a secret hidden in a
 * nested request object or an array element is just as live as a top-level
 * one. A field whose folded name (lowercase, underscores stripped — so
 * snake_case spellings match too) is a secret or URL field is redacted
 * REGARDLESS of its value type — a `{ href: "https://h/cb/TOKEN" }` object
 * under `callBackURL` must not survive because it is not a string. Cycles
 * are broken with an ancestor set. Non-plain containers (URL, Map, Set,
 * Buffer/typed arrays) are redacted to the marker — their string/JSON forms
 * can carry the very secrets this copy exists to hide — while other objects
 * with a meaningful `String()` form (enums, dates) render as their scrubbed
 * string form. String leaves, numeric MSISDN-shaped leaves and object KEYS
 * are all render-scrubbed (controls stripped, PII masked).
 *
 * @param req - Any request object (a deep redacted copy is returned).
 * @returns A new object with the fields above redacted at every depth.
 *
 * @example
 * ```ts
 * console.log(logSafeRequest(req)); // SecurityCredential: "[REDACTED]"
 * ```
 */
export function logSafeRequest<T extends Record<string, unknown>>(
  req: T,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  // `req` is an ancestor of every nested value; a back-reference to it is a cycle.
  const ancestors = new Set<object>([req]);
  for (const key of Object.keys(req)) {
    // Output keys are render-scrubbed too: an MSISDN-shaped or
    // control-bearing key must not ride into a log line as a key.
    setOwnDataProperty(
      out,
      scrubRenderText(key),
      redactField(key, readOwnProperty(req, key), ancestors),
    );
  }
  return out;
}

/**
 * Define an OWN data property without invoking the `__proto__` setter (or any
 * inherited setter): `out[key] = value` with `key === "__proto__"` mutates the
 * prototype chain, and a duplicate scrubbed key must overwrite the previous
 * value rather than fail. Always creates a plain own enumerable/writable/
 * configurable property, preserving ordinary Object semantics for tests.
 */
function setOwnDataProperty(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

/**
 * Read one own property safely: a throwing getter must never crash log
 * redaction. Unreadable values render as "[unreadable]" (never a thrown
 * error, never the raw exception text which could carry the secret).
 */
function readOwnProperty(obj: object, key: string): unknown {
  try {
    return (obj as Record<string, unknown>)[key];
  } catch {
    return "[unreadable]";
  }
}

/** Redact a named field by NAME (regardless of value type), else deep-copy its value. */
function redactField(key: string, value: unknown, ancestors: Set<object>): unknown {
  const folded = foldKey(key);
  if (REDACTED_FIELDS_FOLDED.has(folded) || URL_FIELDS_FOLDED.has(folded)) {
    return "[REDACTED]";
  }
  return redactValue(value, ancestors);
}

/**
 * Render a non-plain container safely (C9). URL/Map/Set/ArrayBuffer views
 * (incl. Buffer) collapse to the marker — a URL's href can carry a callback
 * capability token under an innocuous field name, a Map's entries are
 * invisible to the name walk, and a Buffer's JSON form is its raw bytes.
 * Dates render as ISO text; any other object renders as its scrubbed
 * `String()` form (this is what lets enum instances ride along as their
 * wire key), falling back to the marker when the default object tag is all
 * `String()` can say.
 */
function redactNonPlain(value: object): unknown {
  if (
    value instanceof URL ||
    value instanceof Map ||
    value instanceof Set ||
    value instanceof ArrayBuffer ||
    ArrayBuffer.isView(value)
  ) {
    return "[REDACTED]";
  }
  if (value instanceof Date) {
    return scrubRenderText(
      Number.isNaN(value.getTime()) ? "Invalid Date" : value.toISOString(),
    );
  }
  let text: string;
  try {
    text = String(value);
  } catch {
    return "[REDACTED]";
  }
  if (text.startsWith("[object ")) return "[REDACTED]";
  return scrubRenderText(text);
}

/**
 * Deep redacting copy over plain objects and arrays; other values pass through.
 *
 * The FINAL value scrub runs here, at the leaf: a field the name sets above do
 * not list (a free-text `remarks`, an `accountReference`, a caller-built
 * wrapper object) can still carry an MSISDN or a receipt, and the value-based
 * scrubber is what catches it — Go's `LogSafe` and Python's `safe_repr` both
 * do exactly this, so a leaf here is the last place a raw identifier could
 * survive into a log line.
 */
function redactValue(value: unknown, ancestors: Set<object>): unknown {
  if (Array.isArray(value)) {
    if (ancestors.has(value)) return "[CIRCULAR]";
    ancestors.add(value);
    try {
      // Index reads are guarded too: a getter on an array index must not
      // crash log redaction (same rule as object property reads).
      const out: unknown[] = [];
      const length = value.length;
      for (let i = 0; i < length; i++) {
        let item: unknown;
        try {
          item = value[i];
        } catch {
          item = "[unreadable]";
        }
        out.push(redactValue(item, ancestors));
      }
      return out;
    } finally {
      ancestors.delete(value);
    }
  }
  if (value !== null && typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return redactNonPlain(value);
    if (ancestors.has(value)) return "[CIRCULAR]";
    ancestors.add(value);
    try {
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(value)) {
        setOwnDataProperty(
          out,
          scrubRenderText(key),
          redactField(key, readOwnProperty(value, key), ancestors),
        );
      }
      return out;
    } finally {
      ancestors.delete(value);
    }
  }
  if (typeof value === "number" || typeof value === "bigint") {
    // A bare numeric MSISDN leaf (2547… as a JSON number) is PII exactly
    // like its string spelling — the name sets cannot see it, so the leaf
    // shape decides. Ordinary amounts/ids are untouched.
    return NUMERIC_MSISDN_RE.test(String(value)) ? "[REDACTED]" : value;
  }
  if (typeof value === "string") {
    return scrubRenderText(value);
  }
  return value;
}
