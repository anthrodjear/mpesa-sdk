/**
 * Typed errors for Daraja's standard error envelope — mirror of go/errors.go
 * and python/mpesa/exceptions.py. Every non-2xx response becomes one
 * {@link MpesaError}: the `{requestId, errorCode, errorMessage}` envelope when
 * present (docs/apis/getting-started.md, "Standard Error Envelope"), else the
 * generic "unexpected error response from gateway"; members are always
 * sanitized (Unicode Cc/Cf controls AND Zl/Zp line/paragraph separators
 * stripped, each field capped at 512 code points) so hostile gateway output
 * can never inject newlines or ANSI escapes into logs.
 *
 * **ERROR-BODY ISOLATION** (go/errors.go `parseError` parity): a body that
 * is not the envelope at all yields a GENERIC `errorMessage`. The upstream
 * body is handed to the OPT-IN {@link ErrorLogger} as a SANITIZED, byte-capped
 * and PII-scrubbed diagnostic snippet (see the sink body sanitizer below) and
 * DISCARDED otherwise. Rationale: an exception object is logged by every
 * logger on the call path, so embedding upstream body text here would ship
 * raw gateway payloads off-box (customer MSISDNs, WAF internals) to whatever
 * log sink happens to be configured — and an opt-in sink is still a sink, so
 * even that bounded path strips controls, scrubs PII and caps the bytes.
 * Diagnostics are opt-in, never ambient.
 *
 * @packageDocumentation
 */

/** Per-field cap, in code points (parity: `_MAX_FIELD_CHARS`). */
const MAX_FIELD_CHARS = 512;

/**
 * Strip a SINGLE leading U+FEFF (UTF-8 BOM) from decoded text. Applied
 * uniformly to string and byte inputs in every JSON decoder so a BOM-prefixed
 * body is accepted consistently (double BOM remains a parse failure).
 */
export function stripLeadingBom(text: string): string {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/**
 * Byte cap for the body handed to the OPT-IN {@link ErrorLogger}, in UTF-8
 * BYTES (parity: go `maxSnippetBytes` = 200, py `_MAX_SNIPPET_CHARS` = 200).
 *
 * The sink exists so a WAF page or HTML error page can be diagnosed without
 * riding along inside the exception. Without a cap it is a firehose instead:
 * a hostile/broken gateway can answer a 502 with a 1 MiB body, and whatever
 * sink the caller wired up (usually the same log pipeline as everything
 * else) receives all of it. 200 bytes is the snippet size the three engines
 * already agreed on when this body used to be interpolated into the error
 * message, so the diagnostic value is unchanged — the blast radius is not.
 */
const MAX_SNIPPET_BYTES = 200;

/** Shared encoder for the byte cap — constructed once, not per field. */
const SNIPPET_ENCODER = new TextEncoder();

/**
 * Caller-facing text for a non-envelope body — verbatim the go/py wording
 * (go/errors.go `parseError`, python/mpesa/exceptions.py
 * `_UNPARSEABLE_MESSAGE`), because the corpus asserts this exact string.
 */
const UNPARSEABLE_MESSAGE = "unexpected error response from gateway";

/**
 * Opt-in diagnostic sink for a NON-ENVELOPE error body — the TypeScript
 * mirror of Go's `ErrorLogger` interface (go/errors.go) and Python's
 * `error_logger` callable (python/mpesa/exceptions.py).
 *
 * Receives `(statusCode, contentType, body)`. It is invoked ONLY when the
 * body was not a Daraja error envelope, so this sink is the single place
 * upstream content can surface — and the body it receives is a SANITIZED
 * diagnostic rendering, not the raw bytes: Cc/Cf/Zl/Zp runes stripped (no
 * forged log lines), MSISDN/receipt PII scrubbed, capped at
 * {@link MAX_SNIPPET_BYTES} UTF-8 bytes. Callers that need the untouched
 * payload (e.g. to persist a WAF page for forensics) must read it at the
 * transport layer; this sink deliberately trades completeness for safety.
 *
 * A sink that THROWS (synchronously) or whose returned PROMISE REJECTS is
 * swallowed: it must never mask the gateway error the caller has to handle.
 * The promise case matters as much as the throw case — an `async` sink is
 * assignable to this type, and an unhandled rejection TERMINATES the Node
 * process (Node >= 15), so a rejected sink promise is caught and discarded
 * rather than left to the runtime.
 *
 * @example
 * ```ts
 * const client = new MpesaClient({
 *   config,
 *   errorLogger: (status, contentType, body) => {
 *     metrics.increment("mpesa.gateway_error", { status, contentType });
 *   },
 * });
 * ```
 */
export type ErrorLogger = (
  statusCode: number,
  contentType: string,
  body: string | Uint8Array,
) => void | Promise<void>;

/**
 * Log-line forgery detector: Unicode General_Category `Cc` (control), `Cf`
 * (format) AND `Zl`/`Zp` (LINE SEPARATOR U+2028 / PARAGRAPH SEPARATOR U+2029)
 * — e.g. `\x1b`, `\n`, `\x07`, zero-width spaces, U+2028/U+2029. `Zl`/`Zp`
 * are NOT controls, but line-based log processors treat them as line breaks
 * (`\s`-based splitters match them, and JSON.stringify does not escape them),
 * so gateway text carrying them could forge extra log lines even though
 * `\n` itself was stripped. Uses Unicode property
 * escapes, which REQUIRE the `u` flag (`/[\p{Cc}]/u` without it is a
 * SyntaxError) — see MDN "Unicode character class escape: `\p{...}`,
 * `\P{...}`" (the `u`/`v` flag section). Single source of truth replacing the
 * previous 11-clause code-point OR-chain (same strip set: every Cc/Cf/Zl/Zp
 * point, astral-safe since `for..of` walks code points).
 */
const CONTROL_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

/** Is this code point Cc (control), Cf (format), Zl or Zp (line/para separator)? */
function isControlCodePoint(cp: number): boolean {
  return CONTROL_RE.test(String.fromCodePoint(cp));
}

/**
 * Strip Cc/Cf/Zl/Zp code points with NO length cap — the render-boundary
 * form of {@link sanitizeWireString}. Every `toString`/`toJSON`/`logSafe`
 * path that interpolates caller- or gateway-supplied text routes through
 * here so a newline, ANSI escape or zero-width format rune can never forge
 * a log line in a rendered representation (signature fields validated
 * elsewhere are unaffected: safe values contain none of these points).
 */
export function stripRenderControls(value: string): string {
  let out = "";
  for (const ch of value) {
    if (!isControlCodePoint(ch.codePointAt(0)!)) out += ch;
  }
  return out;
}

/** Strip Cc/Cf/Zl/Zp code points, then cap at `limit` kept code points.
 *  Astral-safe: iteration walks code points (not UTF-16 units), cap counts
 *  kept ones. */
function sanitizeWireString(value: string, limit: number = MAX_FIELD_CHARS): string {
  let out = "";
  let kept = 0;
  for (const ch of value) {
    if (kept >= limit) break;
    if (!isControlCodePoint(ch.codePointAt(0)!)) { out += ch; kept += 1; }
  }
  return out;
}

/**
 * Sanitize one raw upstream body for the OPT-IN {@link ErrorLogger}. The
 * signature stays `(statusCode, contentType, body)`, but the body argument
 * is no longer the raw bytes — it is a bounded diagnostic rendering:
 *
 * 1. **Control/format runes stripped** (Cc/Cf/Zl/Zp) via the same detector
 *    the envelope fields use — a `\n`, CR, ANSI escape or U+2028 in a body
 *    otherwise forges extra log lines in whatever sink rendered it.
 * 2. **MSISDN / receipt PII scrubbed** via the existing
 *    {@link scrubPiiFromMessage}. It runs BEFORE the byte cap so a
 *    complete identifier straddling the cap is redacted, not truncated
 *    into an 11-digit fragment that no longer matches the pattern.
 *    Stripping first also matters on its own: a body that smuggles
 *    `2547\u000712345678` yields `254712345678` once controls are gone,
 *    and only then is the scrub able to see and mask it.
 * 3. **UTF-8 bytes capped** at {@link MAX_SNIPPET_BYTES}. The cap counts
 *    BYTES, not code points, so a body of 4-byte emoji cannot overshoot
 *    the log budget the way a code-point cap would, and the walk breaks
 *    before splitting a code point (never a half character at the edge).
 *
 * The raw bytes still never reach the returned {@link MpesaError} — this
 * bounded string is the ONLY upstream content that can leave the process
 * through the error path, and only when the caller opted in.
 */
function sanitizeLoggerBody(body: string | Uint8Array): string {
  const text = stripLeadingBom(typeof body === "string"
    ? body : new TextDecoder("utf-8", { ignoreBOM: true }).decode(body));
  let stripped = "";
  for (const ch of text) {
    if (!isControlCodePoint(ch.codePointAt(0)!)) stripped += ch;
  }
  const scrubbed = scrubPiiFromMessage(stripped);
  let out = "";
  let bytes = 0;
  for (const ch of scrubbed) {
    const size = SNIPPET_ENCODER.encode(ch).length;
    if (bytes + size > MAX_SNIPPET_BYTES) break;
    out += ch;
    bytes += size;
  }
  return out;
}

/**
 * Lenient envelope-field coercion: strings pass through, numbers become
 * decimal strings, booleans become their JSON text ("true"/"false"), and
 * everything else (null, arrays, objects) counts as absent.
 *
 * The boolean branch is Go `FlexString` / Python `_envelope_value` parity:
 * go/coercion.go falls through to the raw JSON text, so `true` is the wire
 * text "true". A boolean is a value the gateway SENT — dropping it as if it
 * were absent would lose, say, the requestId the 401 retry probe keys on.
 */
function coerceEnvelopeField(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "true" : "false";
  return typeof value === "number" ? String(value) : "";
}

/**
 * The separator set a malformed, log-formatted or lossy-decoded gateway
 * echo can insert INSIDE an identifier — character-for-character the set
 * inside Python's `_SEPARATORS` class and Go's `piiSeparatorClass`
 * (go/pii.go): whitespace (including the C1 NEL, the \x1c-\x1f information
 * separators, NBSP, the U+2000–U+200A and U+3000 space runs and the
 * U+2028/U+2029 line and paragraph separators), soft hyphen (U+00AD),
 * zero-width characters (ZWSP/ZWNJ/ZWJ), the Unicode replacement character
 * (U+FFFD — what a lossy UTF-8 decode emits for invalid bytes), hyphen
 * variants (U+2010/U+2011 plus ASCII `-`), en/em dashes (U+2013/U+2014 —
 * what word processors and log formatters substitute for `-`), the word
 * joiner (U+2060) and the BOM/zero-width no-break space (U+FEFF).
 *
 * A separator is never PII itself — an MSISDN or receipt SPLIT by one is
 * still one identifier — but it is not part of the identifier either: the
 * compacted token must still satisfy the digit, letter and length rules
 * below, so "254 379", a 14-digit timestamp, a service name or an opaque
 * lowercase key never masks.
 */
const PII_SEPARATOR_CLASS =
  "[\\t\\n\\v\\f\\r \\x1c-\\x1f\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\u00ad\\ufffd\\u200b\\u200c\\u200d\\u2010\\u2011\\u2013\\u2014\\u2060\\ufeff-]";

/**
 * Gateway `errorMessage` text sometimes echoes caller PII — a payer MSISDN
 * (`2547…` / `2541…` / `07…` / `01…`) or an M-Pesa receipt token, possibly
 * SPLIT by a separator on its way through a log-formatting or broken-UTF-8
 * hop (`2547 05912645`, `NLJ7-RT61SV`). An exception object is logged by
 * every logger on the call path, so those identifiers must never reach
 * `MpesaError.message` (or the `errorMessage` property callers log).
 *
 * ONLY `errorMessage` is scrubbed: the HTTP status, gateway error code and
 * requestId are trace handles and stay byte-for-byte untouched; the upstream
 * body surfaces only as a scrubbed, capped snippet through the opt-in
 * `ErrorLogger`.
 *
 * Separator tolerance (Go `pii.go` and Python `_redaction.py` parity): an
 * optional {@link PII_SEPARATOR_CLASS} character may sit between any two
 * characters of an identifier. The compacted MSISDN is still exactly TEN
 * ASCII digits, so "254 379" and 14-digit timestamps never mask; every
 * digit class is ASCII, so a full-width MSISDN stays unredacted by design
 * (the same rejection Go and Python implement).
 *
 * The leading `(^|[^0-9])` group is a DIGIT boundary, not a word boundary:
 * embedded numbers (`ref254712345678end`) are still PII and must be masked,
 * but a 10-digit slice must not be cut out of a longer digit run such as a
 * 14-digit `YYYYMMDDHHMMSS` timestamp. The boundary character is preserved
 * in the replacement (Go `pii.go` `${1}[REDACTED]` parity).
 */
const MSISDN_IN_TEXT_RE = new RegExp(
  "(^|[^0-9])(" +
    // C11: sep* (zero or more) between ANY two digits — including inside
    // the 0 / 254 / +254 prefixes themselves ("25 47…", "+ 2547…",
    // "0––7…"). The separator class and [0-9] are disjoint, so the sep*
    // quantifiers stay deterministic (no nested-quantifier backtracking).
    `0${PII_SEPARATOR_CLASS}*[17](?:${PII_SEPARATOR_CLASS}*[0-9]){8}` +
    `|2${PII_SEPARATOR_CLASS}*5${PII_SEPARATOR_CLASS}*4${PII_SEPARATOR_CLASS}*[17](?:${PII_SEPARATOR_CLASS}*[0-9]){8}` +
    `|\\+${PII_SEPARATOR_CLASS}*2${PII_SEPARATOR_CLASS}*5${PII_SEPARATOR_CLASS}*4${PII_SEPARATOR_CLASS}*[17](?:${PII_SEPARATOR_CLASS}*[0-9]){8}` +
  ")",
  "g",
);

/**
 * Wide receipt-shaped CANDIDATE (Python `_RECEIPT_RE` parity): an
 * uppercase-alphanumeric run of 6-20 characters with an optional
 * {@link PII_SEPARATOR_CLASS} character between any two characters
 * (`NLJ7RT61SV`, `NLJ7-RT61SV`, `NLJ7\u200bRT61SV`), delimited by
 * NON-alphanumeric boundaries so a run inside a longer word is not a
 * candidate. This net alone redacts nothing: {@link maskReceiptCandidates}
 * compacts the match and applies the real rule, so plain uppercase words,
 * short service names, quarter values (`2024Q3`), all-digit runs
 * (shortcodes, amounts, timestamps), dotted error codes (401.003.01) and
 * lowercase opaque keys (`AG_20191219_000043f`) are all returned verbatim.
 */
const RECEIPT_CANDIDATE_RE = new RegExp(
  `(?<![A-Za-z0-9])[A-Z0-9](?:${PII_SEPARATOR_CLASS}*[A-Z0-9]){5,19}(?![A-Za-z0-9])`,
  "g",
);

/** The separator class alone, for compacting a candidate before checking it. */
const RECEIPT_SEPARATOR_RE = new RegExp(PII_SEPARATOR_CLASS, "g");

/**
 * Mask receipt-shaped runs out of `value`, tolerating a separator join.
 *
 * A candidate is masked only when it COMPACTS to a real M-Pesa receipt
 * token: 7-20 characters carrying at least two ASCII letters AND one ASCII
 * digit, and LETTER-DOMINANT (more letters than digits). The compacted
 * token is uppercase-alnum only, so length and the letter/digit census are
 * plain code-point counts.
 *
 * The letter dominance mirrors what Python's `_mask_receipt` does plus one
 * guard it does not (yet) apply: it keeps an amount with a currency word
 * glued on by a separator (`250000 KES` → 3 letters, 6 digits) out of the
 * redactor. This engine routes hand-raised limit diagnostics through
 * `MpesaError` (unlike Python, whose limit errors bypass `scrub_text`), and
 * the ceilings are the diagnostic value of those messages. Letter-dominant
 * is also what every historical rule in the three engines enforced
 * (TypeScript's 2-6 leading letters, Go's 2-4): a receipt is a letter-led
 * token, never a bare digit run.
 */
function maskReceiptCandidates(value: string): string {
  return value.replace(RECEIPT_CANDIDATE_RE, (candidate: string) => {
    const compact = candidate.replace(RECEIPT_SEPARATOR_RE, "");
    if (compact.length < 7 || compact.length > 20) return candidate;
    let letters = 0;
    let digits = 0;
    for (let i = 0; i < compact.length; i++) {
      const code = compact.charCodeAt(i);
      if (code >= 0x41 && code <= 0x5a) letters += 1;
      else if (code >= 0x30 && code <= 0x39) digits += 1;
      else return candidate; // not uppercase-alnum once compacted
    }
    return letters >= 2 && digits >= 1 && letters > digits ? "[REDACTED]" : candidate;
  });
}

export function scrubPiiFromMessage(value: string): string {
  return maskReceiptCandidates(
    value.replace(MSISDN_IN_TEXT_RE, (_match, boundary: string) => `${boundary}[REDACTED]`),
  );
}

/**
 * Render-boundary scrub for every `toString`/`toJSON`/`logSafe` path:
 * strip Cc/Cf/Zl/Zp controls FIRST (so a smuggled separator cannot hide an
 * MSISDN from the pattern — `2547\u000712345678` compacts to the canonical
 * digits and only then masks), then apply the PII scrub. Safe values
 * (gateway codes, timestamps, shortcodes) contain neither controls nor PII
 * shapes and pass through byte-for-byte.
 */
export function scrubRenderText(value: string): string {
  return scrubPiiFromMessage(stripRenderControls(value));
}

/** Render the shared single-line form (go/py parity): `mpesa: HTTP n <msg> [<code>] requestId=<id>`. */
function renderMessage(
  statusCode: number, requestId: string | null,
  errorCode: string | null, errorMessage: string | null,
): string {
  const parts = [`HTTP ${statusCode}`];
  // Scrub at the interpolation boundary, on EVERY interpolated field: the
  // status code is numeric, but requestId/errorCode are gateway text — a
  // hand-raised (direct-constructor) error can smuggle an MSISDN or a
  // control character into them just as a wire envelope can, and the
  // rendered message is what reaches log lines. Ordinary wire diagnostics
  // (dotted codes, request ids) are untouched by the scrub.
  const safeMessage = errorMessage === null ? null : scrubRenderText(errorMessage);
  if (safeMessage) parts.push(safeMessage);
  if (errorCode) parts.push(`[${scrubRenderText(errorCode)}]`);
  if (requestId) parts.push(`requestId=${scrubRenderText(requestId)}`);
  return `mpesa: ${parts.join(" ")}`;
}

/**
 * Decode a JSON body into a plain object, or `null` when it is not one —
 * NEVER throws. Used on the 401.003.01 retry probe where a malformed body
 * simply means "no Daraja error envelope, do not retry".
 *
 * @param body - Raw response body text.
 * @returns The decoded object, or null for invalid JSON / non-object JSON
 *   (`null`, arrays, scalars).
 */
export function tryDecodeJsonObject(body: string): Record<string, unknown> | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripLeadingBom(body));
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  return parsed as Record<string, unknown>;
}

/**
 * Single guarded JSON-object decoder for every SDK response/callback parse
 * path. Replaces the `JSON.parse(body) as T` pattern that let
 * `TypeError`/`SyntaxError` escape the typed {@link MpesaError} contract.
 *
 * Guards (in order):
 * 1. `JSON.parse` failure → {@link MpesaDecodeError} (a captive-portal HTML
 *    page or an empty body lands here, not in a raw SyntaxError).
 * 2. Non-object JSON (`"null"`, `"42"`, `"[]"`) → {@link MpesaDecodeError}
 *    (previously `JSON.parse("null")` succeeded and the subsequent property
 *    read threw `TypeError: Cannot read properties of null`).
 *
 * @typeParam T - Expected response shape; the guard proves "plain object",
 *   individual field shapes remain the caller's responsibility (same trust
 *   level as the previous hand-written cast, minus the crash class).
 * @param body - Raw response body text.
 * @param label - Optional context (endpoint path / corpus name) for the message.
 * @returns The decoded object cast to `T`.
 * @throws {MpesaDecodeError} When the body is not a JSON object.
 *
 * @example
 * ```ts
 * const resp = decodeJsonObject<STKPushResponse>(body, STK_PUSH_PATH);
 * ```
 */
export function decodeJsonObject<T>(body: string, label?: string): T {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripLeadingBom(body));
  } catch (err) {
    const reason = err instanceof Error ? err.name : "SyntaxError";
    throw new MpesaDecodeError(
      `mpesa: decode ${label ? `${label} ` : ""}body: invalid JSON (${reason})`,
    );
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new MpesaDecodeError(
      `mpesa: decode ${label ? `${label} ` : ""}body: expected a JSON object, got ${Array.isArray(parsed) ? "array" : parsed === null ? "null" : typeof parsed}`,
    );
  }
  return parsed as T;
}

/**
 * The typed surface for non-2xx Daraja responses (go `Error`, py `MpesaError`):
 * `statusCode` is always set; `requestId`, `errorCode`, `errorMessage` are null
 * when absent or hostile. `message` renders Go-style via {@link renderMessage}.
 *
 * @example Raise/catch around a client call:
 * ```ts
 * try { await client.stkPush(req); }
 * catch (exc) {
 *   if (exc instanceof MpesaError) {
 *     console.error(exc.statusCode, exc.requestId, exc.errorCode, exc.errorMessage);
 *   } else {
 *     throw exc;
 *   }
 * }
 * ```
 */
export class MpesaError extends Error {
  /** HTTP status of the failed response (always set). */ readonly statusCode: number;
  /** Daraja `requestId` trace handle, or null when absent/hostile. */ requestId: string | null;
  /** Dotted gateway code such as "500.001.1001", or null. */ errorCode: string | null;
  /**
   * Gateway text, the generic non-envelope message
   * ("unexpected error response from gateway"), or null. NEVER a fragment of
   * the upstream body — see the module docstring on error-body isolation.
   */
  errorMessage: string | null;

  /**
   * Build from known, pre-sanitized values — hand-raised callers pass literals;
   * anything wire-touched goes through {@link MpesaError.fromResponse}. Pins the
   * prototype chain so `instanceof` holds under down-level emits (ES5 pitfall).
   */
  constructor(statusCode: number, requestId: string | null = null,
    errorCode: string | null = null, errorMessage: string | null = null) {
    super(renderMessage(statusCode, requestId, errorCode, errorMessage));
    this.statusCode = statusCode;
    // Hand-raised callers pass literals, but the same PII/control rule
    // applies to every loggable field: a customer MSISDN, a receipt, or a
    // smuggled control rune must not survive in a stored field either
    // (fromResponse already sanitizes at parse; this keeps the direct
    // constructor at the same bar). Empty strings stay empty (absent).
    this.requestId = requestId === null ? null : scrubRenderText(requestId);
    this.errorCode = errorCode === null ? null : scrubRenderText(errorCode);
    this.errorMessage = errorMessage === null ? null : scrubRenderText(errorMessage);
    this.name = "MpesaError";
    Object.setPrototypeOf(this, MpesaError.prototype);
  }


/**
 * Build an {@link MpesaError} from a raw non-2xx body. Never throws: malformed
 * JSON, wrong shapes and binary garbage fall through to an instance whose
 * `errorMessage` is the generic "unexpected error response from gateway" — the
 * upstream bytes are DISCARDED, because an exception object is logged by
 * every logger on the call path and must never carry a raw gateway payload
 * (customer MSISDNs, WAF internals) off-box.
 *
 * Envelope fields accept strings, numbers and booleans (go `FlexString` /
 * py `_envelope_value` parity: a boolean renders as its JSON text); null,
 * arrays and objects count as absent. Decoding is lossy UTF-8 with BOM
 * preserved (py `errors="replace"` parity).
 *
 * @param statusCode - HTTP status of the failed response.
 * @param body - Raw response body; NEVER interpolated into the error.
 * @param contentType - Response `Content-Type` (diagnostics only).
 * @param errorLogger - OPT-IN sink for upstream diagnostics, invoked ONLY
 *   when the body was not a Daraja error envelope. It receives a sanitized,
 *   byte-capped, PII-scrubbed rendering of the body — never the raw bytes.
 *   A sink that THROWS (synchronously) or whose returned PROMISE REJECTS is
 *   swallowed — it must never mask the gateway error.
 * @returns The typed error; never throws.
 *
 * @example Hostile gateway body → generic message, body only via the sink:
 * ```ts
 * const err = MpesaError.fromResponse(502, rawBytes, "text/html", sink);
 * log.warn(err.message); // mpesa: HTTP 502 unexpected error response from gateway
 * ```
 */
  static fromResponse(
    statusCode: number,
    body: string | Uint8Array,
    contentType = "",
    errorLogger?: ErrorLogger,
  ): MpesaError {
    const text = stripLeadingBom(typeof body === "string"
      ? body : new TextDecoder("utf-8", { ignoreBOM: true }).decode(body));
    let parsed: unknown = null;
    try { parsed = JSON.parse(text); } catch { parsed = null; } // deliberate fail-safe
    const env = parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed as Record<string, unknown> : {};
    const ridRaw = coerceEnvelopeField(env["requestId"]);
    const codeRaw = coerceEnvelopeField(env["errorCode"]);
    const msgRaw = coerceEnvelopeField(env["errorMessage"]);
    const gotAny = ridRaw !== "" || codeRaw !== "" || msgRaw !== "";
    if (gotAny) {
      // Controls are stripped FIRST and the PII scrub runs second, the same
      // order as sanitizeLoggerBody: a gateway echo of `2547\u000712345678` is
      // only maskable once the injected separator is gone. `requestId` and
      // `errorCode` reach the rendered message as `requestId=<value>`, so a PII
      // value smuggled into them travelled into every log line the error
      // produced — Go scrubs the same fields at parse time (go/errors.go).
      const rid = scrubPiiFromMessage(sanitizeWireString(ridRaw)) || null;
      const code = scrubPiiFromMessage(sanitizeWireString(codeRaw)) || null;
      return new MpesaError(statusCode, rid, code, sanitizeWireString(msgRaw) || null);
    }
    // Not an envelope: the upstream bytes leave ONLY through the opt-in sink.
    if (errorLogger !== undefined) {
      // Sanitized BEFORE the sink sees it: control/format runes stripped,
      // MSISDN/receipt PII scrubbed, capped at MAX_SNIPPET_BYTES UTF-8
      // bytes. The returned error still carries none of the body.
      try {
        const outcome: unknown = errorLogger(statusCode, sanitizeWireString(contentType), sanitizeLoggerBody(body));
        // An ASYNC sink returns a promise. The try/catch above only catches
        // a SYNCHRONOUS throw, so a rejected sink promise would otherwise
        // become an unhandled rejection -- which TERMINATES the Node
        // process (Node >= 15). Attach a rejection handler so the promise
        // is swallowed exactly like a synchronous throw is.
        if (
          outcome !== null && outcome !== undefined &&
          typeof (outcome as { then?: unknown }).then === "function"
        ) {
          Promise.resolve(outcome).catch(() => {
            // A rejected sink promise must never mask the gateway error the
            // caller has to handle.
          });
        }
      } catch {
        // A broken sink must never mask the error the caller has to handle.
      }
    }
    return new MpesaError(statusCode, null, null, UNPARSEABLE_MESSAGE);
  }
}

/**
 * Typed marker for an OAuth-leg request that never left this process — the
 * TypeScript counterpart of Go's `notDispatchedError` and Python's
 * `RequestException`. The transport failure is identified by this CLASS
 * (via `instanceof`), not by matching a cross-file message prefix.
 *
 * The message text is unchanged (`mpesa: oauth request: <cause>`) so every
 * caller, log assertion and refund semantic stays identical; only the type
 * now carries the meaning the client's cold-start refund decision needs.
 */
export class NotDispatchedError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    // `{ cause }` is forwarded to `Error`, preserving the underlying
    // transport error on `err.cause` while `message` stays stable.
    // `undefined` options and an absent `cause` key are both fine.
    super(message, options);
    this.name = "NotDispatchedError";
    // Restore the prototype chain when downlevelled to ES5 targets so
    // `err instanceof NotDispatchedError` stays reliable.
    Object.setPrototypeOf(this, NotDispatchedError.prototype);
  }
}

/**
 * Raised by client guards when a closed `MpesaClient` refuses to dispatch
 * (Go `ErrClientClosed` / Python `ClientClosedError` analogue). Subclasses
 * {@link NotDispatchedError} so every existing `instanceof NotDispatchedError`
 * check and quota-refund classification keeps working; the specific type lets
 * callers distinguish "client closed" from a transport failure.
 */
export class ClientClosedError extends NotDispatchedError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "ClientClosedError";
    Object.setPrototypeOf(this, ClientClosedError.prototype);
  }
}

/**
 * Type guard for {@link NotDispatchedError}. The transport-failure marker
 * used by `MpesaClient`'s daily-quota refund classification. Returns
 * `true` ONLY for a `NotDispatchedError` instance — a plain `Error`
 * carrying the same message, or any typed `MpesaError`, is NOT
 * not-dispatched. `ClientClosedError` instances match via inheritance.
 */
export function isNotDispatchedError(err: unknown): boolean {
  return err instanceof NotDispatchedError;
}

/**
 * Raised when a 2xx (or otherwise parseable) response/callback body cannot
 * be decoded into the expected JSON object shape. Subclasses
 * {@link MpesaError} so existing `catch (e) { if (e instanceof MpesaError) }`
 * handlers keep working — the failure mode this replaces was a raw
 * `TypeError`/`SyntaxError` escaping that contract (e.g. `JSON.parse("null")`
 * succeeds and then `probe["errorCode"]` throws, or a 2xx HTML error page
 * from a captive portal throws `SyntaxError`).
 *
 * `statusCode` carries the HTTP status when the body came from a response
 * (0 for locally-decoded bodies such as callback POSTs).
 *
 * Declared AFTER {@link MpesaError}: a subclassing `extends` clause evaluates
 * its parent at class-definition time, so the parent must already be
 * initialized (class-declaration TDZ otherwise throws at module load).
 *
 * @example
 * ```ts
 * try { await client.stkPush(req); }
 * catch (e) {
 *   if (e instanceof MpesaDecodeError) log.warn("bad gateway body", e.statusCode);
 * }
 * ```
 */
export class MpesaDecodeError extends MpesaError {
  /**
   * @param message - Full diagnostic; the `mpesa: ` prefix is enforced here so
   *   every SDK error message keeps one canonical prefix.
   * @param statusCode - HTTP status of the offending response (0 when unknown).
   */
  constructor(message: string, statusCode = 0) {
    super(statusCode);
    // Override the HTTP-style rendering: decode failures are local parse
    // problems, not gateway envelopes. Controls are stripped so a hostile
    // label/body fragment can never forge a log line through the message.
    this.message = stripRenderControls(
      message.startsWith("mpesa: ") ? message : `mpesa: ${message}`,
    );
    this.name = "MpesaDecodeError";
    Object.setPrototypeOf(this, MpesaDecodeError.prototype);
  }
}
