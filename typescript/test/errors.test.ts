/**
 * Tests for src/errors.ts — hostile-input safety and envelope parsing.
 *
 * Mirrors python/tests/test_exceptions.py (and the intent of go/errors_test.go):
 * the wire envelope parses cleanly, hostile bodies sanitize to single capped
 * lines, HTML pages yield a diagnostic, and fromResponse never throws on
 * garbage bytes.
 */
import { describe, expect, it } from "vitest";
import {
  MpesaDecodeError,
  MpesaError,
  decodeJsonObject,
  scrubPiiFromMessage,
  tryDecodeJsonObject,
} from "../src/errors.js";

const ENVELOPE =
  '{"requestId":"43169-3253970-1","errorCode":"500.001.1001",' +
  '"errorMessage":"[MerchantValidate] - Wrong credentials"}';

describe("MpesaError.fromResponse — envelope parsing", () => {
  it("parses the standard envelope and renders the go/py-parity message", () => {
    const err = MpesaError.fromResponse(500, ENVELOPE, "application/json");
    expect(err.statusCode).toBe(500);
    expect(err.requestId).toBe("43169-3253970-1");
    expect(err.errorCode).toBe("500.001.1001");
    expect(err.errorMessage).toBe("[MerchantValidate] - Wrong credentials");
    const rendered = err.message;
    expect(rendered.startsWith("mpesa: HTTP 500 ")).toBe(true);
    expect(rendered).toContain(
      "[MerchantValidate] - Wrong credentials [500.001.1001] requestId=43169-3253970-1",
    );
  });

  it("coerces numeric envelope fields to strings; other non-strings stay absent", () => {
    // Wire rule (go FlexString / py `_envelope_value` parity): a string or a
    // number is coerced; null, arrays and objects count as absent.
    const err = MpesaError.fromResponse(400, '{"requestId": 123, "errorCode": null}');
    expect(err.requestId).toBe("123");
    expect(err.errorCode).toBeNull();
    expect(err.errorMessage).toBeNull();
    expect(err.message).not.toContain("unexpected error response from gateway");
  });

  it("renders a BOOLEAN envelope member as its JSON text (go/py parity)", () => {
    // Go `FlexString` (go/coercion.go) falls through to the raw JSON text, so
    // `true` becomes "true"; Python `_envelope_value` does the same. A
    // boolean is a value the gateway SENT, not an absent member — dropping
    // it would lose the requestId the 401 retry probe keys on.
    const err = MpesaError.fromResponse(400, '{"requestId": true, "errorCode": false}');
    expect(err.requestId).toBe("true");
    expect(err.errorCode).toBe("false");
    expect(err.errorMessage).toBeNull();
    // A boolean member IS an envelope member, so the body is not treated as
    // a non-envelope diagnostic.
    expect(err.errorMessage).not.toBe("unexpected error response from gateway");
  });

  it("still counts an ARRAY or OBJECT member as absent while the others survive", () => {
    const err = MpesaError.fromResponse(400, '{"requestId": "rid-1", "errorCode": {"a": 1}}');
    expect(err.requestId).toBe("rid-1");
    expect(err.errorCode).toBeNull();
    expect(err.errorMessage).toBeNull();
  });
});

describe("MpesaError.fromResponse — hostile inputs", () => {
  it("sanitizes a hostile field to one line capped at exactly 512 chars", () => {
    const evil = "\x1b[31mred\x1b[0m\nsecond\x07line\u200b(zwsp)" + "A".repeat(600);
    const body = new TextEncoder().encode(JSON.stringify({ requestId: evil }));
    const err = MpesaError.fromResponse(400, body);
    expect(err.errorCode).toBeNull();
    expect(err.errorMessage).toBeNull();
    const rid = err.requestId;
    expect(rid).not.toBeNull();
    expect(rid!.length).toBe(512); // code-point cap, not UTF-16 units
    for (const forbidden of ["\x1b", "\n", "\r", "\x07", "\u200b"]) {
      expect(rid!).not.toContain(forbidden);
    }
  });

  it("HTML page yields the generic message and leaks NO part of the body", () => {
    const page = "<html><body>Request blocked by WAF</body></html>";
    const err = MpesaError.fromResponse(502, page, "text/html; charset=utf-8");
    expect(err.requestId).toBeNull();
    expect(err.errorCode).toBeNull();
    expect(err.errorMessage).toBe("unexpected error response from gateway");
    // The upstream body must not survive anywhere in the rendered message:
    // an exception object is logged by every logger on the call path.
    expect(err.message).not.toContain("Request blocked by WAF");
    expect(err.message).not.toContain("html");
    expect(err.message).toBe("mpesa: HTTP 502 unexpected error response from gateway");
  });
});

// ---------------------------------------------------------------------------
// Non-envelope body isolation (D7) — go `ErrorLogger` / py `error_logger`
// ---------------------------------------------------------------------------

describe("MpesaError.fromResponse — non-envelope body isolation", () => {
  const WAF_PAGE = "<html><body>WAF block page mentioning 254712345678</body></html>";
  /**
   * What the sink is allowed to SEE: control/format runes stripped, the
   * echoed MSISDN scrubbed, bytes capped at 200. NOT the raw body — the
   * sink is opt-in diagnostics, not a raw-payload firehose.
   */
  const WAF_PAGE_SAFE = "<html><body>WAF block page mentioning [REDACTED]</body></html>";

  it("hands a SANITIZED, capped, PII-scrubbed body to the opt-in sink", () => {
    const seen: Array<{ status: number; contentType: string; body: string | Uint8Array }> = [];
    MpesaError.fromResponse(502, WAF_PAGE, "text/html", (status, contentType, body) => {
      seen.push({ status, contentType, body });
    });
    expect(seen).toHaveLength(1);
    expect(seen[0]!.status).toBe(502);
    expect(seen[0]!.contentType).toBe("text/html");
    expect(seen[0]!.body).toBe(WAF_PAGE_SAFE);
  });

  it("never hands the sink the RAW bytes — binary garbage becomes a safe string", () => {
    const bytes = new Uint8Array([0xff, 0xfe, 0x00, 0x67, 0x61, 0x72, 0x62]);
    let seenBody: string | Uint8Array | undefined;
    MpesaError.fromResponse(400, bytes, "application/octet-stream", (_s, _c, body) => {
      seenBody = body;
    });
    // 0xff/0xfe decode to U+FFFD, the 0x00 is a C0 control and is stripped.
    expect(typeof seenBody).toBe("string");
    expect(seenBody).toBe("\uFFFD\uFFFDgarb");
    expect(new TextEncoder().encode(seenBody as string).length).toBeLessThanOrEqual(200);
  });

  it("swallows a sink that throws — a broken sink must never mask the error", () => {
    const err = MpesaError.fromResponse(502, WAF_PAGE, "text/html", () => {
      throw new Error("sink exploded");
    });
    expect(err).toBeInstanceOf(MpesaError);
    expect(err.statusCode).toBe(502);
    expect(err.errorMessage).toBe("unexpected error response from gateway");
  });

  it("does NOT invoke the sink for a parseable envelope", () => {
    let called = false;
    const err = MpesaError.fromResponse(400, ENVELOPE, "application/json", () => {
      called = true;
    });
    expect(called).toBe(false);
    expect(err.errorCode).toBe("500.001.1001");
    expect(err.errorMessage).toBe("[MerchantValidate] - Wrong credentials");
  });

  it("invokes the sink exactly once, and only for the non-envelope branch", () => {
    let calls = 0;
    MpesaError.fromResponse(500, ENVELOPE, "application/json", () => { calls += 1; });
    expect(calls).toBe(0);
    MpesaError.fromResponse(500, '{"other": "field"}', "application/json", () => { calls += 1; });
    expect(calls).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// The opt-in sink must not become a log-injection or PII blast radius: the
// body it receives is sanitized BEFORE the sink sees it — Cc/Cf/Zl/Zp
// stripped (no forged log lines / ANSI escapes), MSISDNs and receipt tokens
// scrubbed, and the whole thing capped at 200 UTF-8 bytes so a 1 MiB WAF
// dump cannot flood whatever sink the caller wired up.
// ---------------------------------------------------------------------------

describe("MpesaError.fromResponse — the sink body is sanitized, capped and scrubbed", () => {
  const MSISDN = "254712345678";
  const RECEIPT = "NLJ7RT61SV";

  /** UTF-8 byte length of a string. */
  function utf8Bytes(text: string): number {
    return new TextEncoder().encode(text).length;
  }

  /** Feed one NON-ENVELOPE body through fromResponse; return the sink body. */
  function sinkBodyFor(body: string | Uint8Array): string {
    let seen: string | Uint8Array | undefined;
    MpesaError.fromResponse(502, body, "text/html", (_s, _c, b) => { seen = b; });
    expect(typeof seen).toBe("string");
    return seen as string;
  }

  it("strips control and format characters — no log-line forgery reaches the sink", () => {
    // Newlines, CR, ANSI escapes, Zl/Zp separators and ZWSP (Cf).
    const hostile = "line1\nline2\r\x1b[31mred\x1b[0m\u2028para\u200bzwsp\x07bell";
    const seen = sinkBodyFor(hostile);
    for (const forbidden of ["\n", "\r", "\x1b", "\u2028", "\u200b", "\x07"]) {
      expect(seen).not.toContain(forbidden);
    }
    expect(seen).toBe("line1line2[31mred[0mparazwspbell");
  });

  it("caps the sink body at 200 UTF-8 bytes, never splitting a code point", () => {
    const ascii = sinkBodyFor("A".repeat(1000));
    expect(ascii).toHaveLength(200);
    expect(utf8Bytes(ascii)).toBe(200);

    // Two-byte code points: exactly 100 of them fill the 200-byte budget.
    const twoByte = sinkBodyFor("\u00e9".repeat(300));
    expect(twoByte).toHaveLength(100);
    expect(utf8Bytes(twoByte)).toBe(200);
    expect(twoByte.endsWith("\u00e9")).toBe(true);

    // Four-byte code points: 50 of them, and no half an emoji at the edge.
    // `[...str]` counts CODE POINTS (`.length` would count 100 UTF-16 units).
    const fourByte = sinkBodyFor("\u{1F389}".repeat(400));
    expect([...fourByte]).toHaveLength(50);
    expect(utf8Bytes(fourByte)).toBe(200);
  });

  it("scrubs MSISDNs and receipt tokens out of the sink body", () => {
    const hostile = `payer ${MSISDN} receipt ${RECEIPT} failed; local 0712345678 intl +254712345678`;
    const seen = sinkBodyFor(hostile);
    for (const pii of [MSISDN, RECEIPT, "0712345678", "+254712345678"]) {
      expect(seen).not.toContain(pii);
    }
    expect(seen).toContain("[REDACTED]");
    // Ordinary diagnostic text survives the scrub.
    expect(seen).toContain("payer");
    expect(seen).toContain("failed");
  });

  it("keeps a long PII-bearing body under the byte cap after scrubbing", () => {
    const seen = sinkBodyFor(`payer ${MSISDN} receipt ${RECEIPT} ` + "x".repeat(500));
    expect(utf8Bytes(seen)).toBeLessThanOrEqual(200);
    expect(seen).not.toContain(MSISDN);
    expect(seen).not.toContain(RECEIPT);
  });

  it("sanitizes BEFORE the sink runs — a throwing sink still saw the safe body", () => {
    let seen: string | Uint8Array | undefined;
    const err = MpesaError.fromResponse(502, "line1\npayer 254712345678", "text/html", (_s, _c, b) => {
      seen = b;
      throw new Error("sink exploded after sanitizing");
    });
    expect(seen).toBe("line1payer [REDACTED]");
    expect(err).toBeInstanceOf(MpesaError);
    expect(err.statusCode).toBe(502);
    expect(err.errorMessage).toBe("unexpected error response from gateway");
  });

  it("an omitted logger stays silent — same typed error, nothing thrown", () => {
    const err = MpesaError.fromResponse(502, `payer ${MSISDN}`, "text/html");
    expect(err).toBeInstanceOf(MpesaError);
    expect(err.statusCode).toBe(502);
    expect(err.requestId).toBeNull();
    expect(err.errorCode).toBeNull();
    expect(err.errorMessage).toBe("unexpected error response from gateway");
    expect(err.message).toBe("mpesa: HTTP 502 unexpected error response from gateway");
    expect(err.message).not.toContain(MSISDN);
  });

  it("preserves statusCode / errorCode / requestId / message on the non-envelope branch", () => {
    const err = MpesaError.fromResponse(503, "upstream down\n\x1b[31m", "text/plain");
    expect(err.statusCode).toBe(503);
    expect(err.requestId).toBeNull();
    expect(err.errorCode).toBeNull();
    expect(err.errorMessage).toBe("unexpected error response from gateway");
    expect(err.message).toBe("mpesa: HTTP 503 unexpected error response from gateway");
  });
});

// ---------------------------------------------------------------------------
// A sink that REJECTS must not become an unhandled rejection.
//
// `ErrorLogger` is assignable from an `async` function, so a sink may return
// a promise. The try/catch around the sink call only catches a SYNCHRONOUS
// throw — a rejected promise used to escape as an unhandled rejection, which
// TERMINATES the Node process (Node >= 15). That broke the documented
// guarantee that a broken sink can never mask the gateway error.
// ---------------------------------------------------------------------------

describe("MpesaError.fromResponse — a rejecting sink is swallowed", () => {
  const WAF_PAGE = "<html><body>WAF block page mentioning 254712345678</body></html>";

  it("swallows a REJECTED sink promise: no unhandled rejection, same error", async () => {
    const rejections: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      rejections.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      let sinkCalls = 0;
      const err = MpesaError.fromResponse(502, WAF_PAGE, "text/html", async () => {
        sinkCalls += 1;
        throw new Error("sink exploded asynchronously");
      });
      expect(sinkCalls).toBe(1);

      // The caller still receives the generic gateway error — the sink's
      // failure never masks it.
      expect(err).toBeInstanceOf(MpesaError);
      expect(err.statusCode).toBe(502);
      expect(err.errorMessage).toBe("unexpected error response from gateway");
      expect(err.message).not.toContain("sink exploded");

      // Give the event loop a tick (and a second one): an unhandled
      // rejection is reported after the microtask queue drains, so a sink
      // that was NOT guarded would have fired the listener by now.
      await new Promise((resolve) => setTimeout(resolve, 0));
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(rejections).toHaveLength(0);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("still swallows a sink that throws SYNCHRONOUSLY", () => {
    const err = MpesaError.fromResponse(502, WAF_PAGE, "text/html", () => {
      throw new Error("sink exploded");
    });
    expect(err).toBeInstanceOf(MpesaError);
    expect(err.statusCode).toBe(502);
    expect(err.errorMessage).toBe("unexpected error response from gateway");
    expect(err.message).not.toContain("sink exploded");
  });

  it("swallows a sink that RESOLVES normally — the promise is not left dangling", async () => {
    let seen: string | undefined;
    const err = MpesaError.fromResponse(502, WAF_PAGE, "text/html", async () => {
      seen = "called";
    });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(seen).toBe("called");
    expect(err.errorMessage).toBe("unexpected error response from gateway");
  });
});

describe("MpesaError.fromResponse — never throws on garbage", () => {
  it("returns an MpesaError with a string message for every garbage shape", () => {
    const enc = new TextEncoder();
    const cases: Array<string | Uint8Array> = [
      "", // empty string body
      new Uint8Array(0), // empty byte body
      new Uint8Array([0xff, 0xfe, 0x00, 0x67, 0x61, 0x72, 0x62]), // invalid UTF-8
      enc.encode("{not json at all"),
      enc.encode("[1, 2, 3]"), // array top level
      enc.encode('"plain string"'), // scalar top level
      enc.encode('{"requestId": 123, "errorCode": null}'),
      enc.encode('\ufeff{"requestId":"bom-prefixed"}'), // BOM prefix (py parity)
      new Uint8Array(Array.from({ length: 256 }, (_, i) => i)), // all byte values
    ];
    cases.forEach((blob, i) => {
      const err = MpesaError.fromResponse(400 + i, blob);
      expect(err instanceof MpesaError).toBe(true);
      expect(err instanceof Error).toBe(true);
      expect(typeof err.message).toBe("string");
    });
  });

  it("strips a single leading BOM consistently for string and bytes bodies", () => {
    const json = '{"requestId":"bom-prefixed","errorCode":"400.000.01","errorMessage":"bad"}';
    for (const body of [
      "\ufeff" + json,
      new TextEncoder().encode("\ufeff" + json),
    ]) {
      const err = MpesaError.fromResponse(418, body);
      expect(err.requestId).toBe("bom-prefixed");
      expect(err.errorCode).toBe("400.000.01");
      expect(err.errorMessage).toBe("bad");
    }
    // Only a SINGLE leading BOM is stripped; a second one still fails JSON.parse.
    const doubled = MpesaError.fromResponse(418, "\ufeff\ufeff" + json);
    expect(doubled.requestId).toBeNull();
    expect(doubled.errorMessage).toBe("unexpected error response from gateway");
  });
});

describe("MpesaError instance semantics", () => {
  it("hand-raised and factory instances satisfy the full prototype chain", () => {
    const raised = new MpesaError(404, "rid-1", "404.001.03", "gone");
    const parsed = MpesaError.fromResponse(500, ENVELOPE);
    for (const err of [raised, parsed]) {
      expect(err instanceof MpesaError).toBe(true);
      expect(Object.getPrototypeOf(err)).toBe(MpesaError.prototype);
      expect(err.name).toBe("MpesaError");
    }
    expect(raised.message).toBe("mpesa: HTTP 404 gone [404.001.03] requestId=rid-1");
  });

  it("omits empty segments from the rendered message", () => {
    expect(new MpesaError(429).message).toBe("mpesa: HTTP 429");
    expect(new MpesaError(429, null, "500.003.02").message).toBe("mpesa: HTTP 429 [500.003.02]");
  });
});

describe("sanitizer Unicode property escapes (Cc/Cf)", () => {
  it("strips Cf tag characters (U+E0020) and ZWSP while preserving emoji", () => {
    const body = JSON.stringify({ requestId: "ok\u{E0020}\u200B\u{1F389}" });
    const err = MpesaError.fromResponse(400, body);
    expect(err.requestId).toBe("ok\u{1F389}");
  });

  it("strips C0 controls and DEL but keeps printable ASCII", () => {
    const body = JSON.stringify({ errorCode: "A\x01\x7FB" });
    const err = MpesaError.fromResponse(400, body);
    expect(err.errorCode).toBe("AB");
  });
});


// ---------------------------------------------------------------------------
// MpesaDecodeError + the guarded decoders
// ---------------------------------------------------------------------------

describe("MpesaDecodeError", () => {
  it("is a MpesaError subclass (existing catch blocks keep working)", () => {
    const err = new MpesaDecodeError("mpesa: decode test body");
    expect(err).toBeInstanceOf(MpesaDecodeError);
    expect(err).toBeInstanceOf(MpesaError);
    expect(err.name).toBe("MpesaDecodeError");
    expect(err.statusCode).toBe(0);
  });

  it("enforces the mpesa: prefix", () => {
    expect(new MpesaDecodeError("decode failed").message).toBe("mpesa: decode failed");
    expect(new MpesaDecodeError("mpesa: already prefixed").message).toBe("mpesa: already prefixed");
  });

  it("carries the HTTP status when the body came from a response", () => {
    expect(new MpesaDecodeError("mpesa: x", 200).statusCode).toBe(200);
  });
});

describe("decodeJsonObject", () => {
  it("returns the decoded object", () => {
    expect(decodeJsonObject<{ a: number }>('{"a":1}')).toEqual({ a: 1 });
  });

  it("rejects invalid JSON with a typed decode error", () => {
    expect(() => decodeJsonObject("<html>")).toThrow(MpesaDecodeError);
    expect(() => decodeJsonObject("")).toThrow(/invalid JSON/);
  });

  it("rejects non-object JSON (null/array/scalar) with a typed decode error", () => {
    expect(() => decodeJsonObject("null")).toThrow(/expected a JSON object, got null/);
    expect(() => decodeJsonObject("[]")).toThrow(/expected a JSON object, got array/);
    expect(() => decodeJsonObject("42")).toThrow(/expected a JSON object, got number/);
  });

  it("includes the label when provided", () => {
    expect(() => decodeJsonObject("", "/mpesa/stkpush/v1/processrequest")).toThrow(
      /decode \/mpesa\/stkpush\/v1\/processrequest body/,
    );
  });
});

describe("tryDecodeJsonObject", () => {
  it("never throws — null for anything that is not a plain object", () => {
    expect(tryDecodeJsonObject("<html>")).toBeNull();
    expect(tryDecodeJsonObject("null")).toBeNull();
    expect(tryDecodeJsonObject("[]")).toBeNull();
    expect(tryDecodeJsonObject('{"errorCode":"401.003.01"}')).toEqual({ errorCode: "401.003.01" });
  });
});
// ---------------------------------------------------------------------------
// Separator-tolerant scrubbing — go/pii.go and python/mpesa/_redaction.py
// parity.
//
// A gateway echo can split an identifier on its way through a log-formatting
// or broken-UTF-8 hop: whitespace, hyphen variants, soft hyphen, zero-width
// characters, or the U+FFFD replacement a lossy decode leaves behind. A
// censored identifier must be masked as ONE token, and the diagnostics that
// merely LOOK like identifiers (timestamps, shortcodes, amounts with a
// currency word, error codes) must survive byte-for-byte.
// ---------------------------------------------------------------------------

describe("scrubPiiFromMessage — MSISDN separator tolerance", () => {
  it("masks MSISDNs split by whitespace, hyphens, soft hyphen, zero-width and replacement characters", () => {
    for (const token of [
      "2547\u200b05912645", // zero-width space (Cf)
      "2547 05912645", // plain space
      "2547-05912645", // ASCII hyphen
      "2547\u201005912645", // Unicode hyphen U+2010
      "2547\u201105912645", // Unicode hyphen U+2011
      "+254712\u200a345678",
      "071234\u00ad5678", // soft hyphen (Cf)
      "2547\ufffd05912645", // replacement char (invalid byte)
    ]) {
      const scrubbed = scrubPiiFromMessage(`payer ${token} end`);
      expect(scrubbed, token).toContain("[REDACTED]");
      // Neither the split spelling nor its compacted form survives.
      expect(scrubbed, token).not.toContain(token);
      expect(scrubbed, token).not.toContain("254705912645");
      expect(scrubbed, token).not.toContain("0706410159");
      // The surrounding diagnostic text is preserved.
      expect(scrubbed.startsWith("payer "), token).toBe(true);
      expect(scrubbed.endsWith(" end"), token).toBe(true);
    }
  });

  it("keeps every canonical spelling redacted (the tolerance must not narrow the rule)", () => {
    for (const value of [
      "254712345678",
      "254112345678",
      "0712345678",
      "0112345678",
      "+254712345678",
      "ref254712345678end",
    ]) {
      const scrubbed = scrubPiiFromMessage(`payer ${value} end`);
      expect(scrubbed, value).toContain("[REDACTED]");
      expect(scrubbed, value).not.toContain(value);
    }
  });

  it("pins the exact renders, so replacement semantics cannot regress", () => {
    expect(scrubPiiFromMessage("2547 05912645")).toBe("[REDACTED]");
    expect(scrubPiiFromMessage("payer 2547\u200b05912645 end")).toBe("payer [REDACTED] end");
    expect(scrubPiiFromMessage("ref254712345678end")).toBe("ref[REDACTED]end");
    expect(scrubPiiFromMessage("x0712345678 y")).toBe("x[REDACTED] y");
    expect(scrubPiiFromMessage("two 254712345678 and 0712345678 here")).toBe(
      "two [REDACTED] and [REDACTED] here",
    );
  });

  it("does NOT redact full-width digits (ASCII-digit rejection, Go/Python parity)", () => {
    const fullWidth = "\uFF12\uFF15\uFF14\uFF17\uFF10\uFF15\uFF19\uFF11\uFF12\uFF16\uFF14\uFF15";
    expect(scrubPiiFromMessage(fullWidth)).toBe(fullWidth);
    expect(scrubPiiFromMessage(`payer ${fullWidth} end`)).toBe(`payer ${fullWidth} end`);
  });
});

describe("scrubPiiFromMessage — receipt separator tolerance", () => {
  it("masks receipt tokens split by a separator", () => {
    expect(scrubPiiFromMessage("NLJ7-RT61SV")).toBe("[REDACTED]");
    expect(scrubPiiFromMessage("NLJ7\u200bRT61SV")).toBe("[REDACTED]");
    expect(scrubPiiFromMessage("NLJ7RT61SV")).toBe("[REDACTED]");
    expect(scrubPiiFromMessage("receipt NLJ7-RT61SV")).toBe("receipt [REDACTED]");
    expect(scrubPiiFromMessage("SG632NMUAB")).toBe("[REDACTED]");
    expect(scrubPiiFromMessage("QJG7X2K0QI")).toBe("[REDACTED]");
  });

  it("applies the compacted shape rules: short, digit-free and digit-dominant runs survive", () => {
    for (const value of [
      "2024Q3", // quarter value: compacted too short
      "AAA111", // compacted too short
      "TAILMARKER", // letters only, no digit
      "20241231123059", // all-digit run (timestamp)
      "250000 KES", // amount + currency word: digit-dominant
      "1000 KES",
      "AG_20191219_000043f", // opaque lowercase key
      "401.003.01", // dotted error code
    ]) {
      expect(scrubPiiFromMessage(value), value).toBe(value);
    }
    // A letter-dominant token with a separator IS a receipt (Python parity).
    expect(scrubPiiFromMessage("ACCOUNT-42")).toBe("[REDACTED]");
  });

  it("leaves ordinary diagnostic text byte-for-byte unchanged", () => {
    for (const value of [
      "The service request is processed successfully.",
      "gateway timeout",
      "Bad Request - Invalid BusinessShortCode",
      "[MerchantValidate] - Wrong credentials",
      "254 379", // split shortcode — never an MSISDN
      "20241231235959", // 14-digit timestamp
      "Order42", // mixed-case identifier
      "ts 20241231235959 code 401.003.01 order Order123 ref AG_20191219_000043f",
      "payer 250000 KES exceeds the configured per-transaction limit of 250000 KES (raise limits.stk.maxPerTransaction in Config; 0 = unlimited)",
      "daily limit reached: 300000 KES already spent today, + 1000 KES would exceed the configured maxPerDay of 500000 KES (raise limits.stk.maxPerDay in Config; 0 = unlimited)",
    ]) {
      expect(scrubPiiFromMessage(value), value).toBe(value);
    }
  });

  it("is idempotent: the marker cannot be re-rendered", () => {
    const once = scrubPiiFromMessage("payer 2547 05912645 receipt NLJ7-RT61SV failed");
    expect(once).toBe("payer [REDACTED] receipt [REDACTED] failed");
    expect(scrubPiiFromMessage(once)).toBe(once);
  });
});

describe("MpesaError — separator tolerance on the caller-facing surfaces", () => {
  it("scrubs split tokens out of envelope fields while wire diagnostics survive", () => {
    const err = MpesaError.fromResponse(
      400,
      JSON.stringify({
        requestId: "req-1",
        errorCode: "400.002.02",
        errorMessage: "payer 2547 05912645 receipt NLJ7-RT61SV rejected",
      }),
    );
    expect(err.errorMessage).toBe("payer [REDACTED] receipt [REDACTED] rejected");
    expect(err.errorCode).toBe("400.002.02");
    expect(err.requestId).toBe("req-1");
    expect(err.statusCode).toBe(400);
    for (const secret of ["254705912645", "NLJ7RT61SV", "NLJ7-RT61SV"]) {
      expect(err.message).not.toContain(secret);
    }
  });

  it("hands the sink a snippet with split tokens masked, controls stripped, bytes capped", () => {
    let seen: string | Uint8Array | undefined;
    MpesaError.fromResponse(
      502,
      "<html>error for 2547 05912645 receipt NLJ7-RT61SV payer 2547\ufffd05912646 and " +
        "x".repeat(400) +
        " tail</html>",
      "text/html",
      (_s, _c, body) => {
        seen = body;
      },
    );
    const got = seen as string;
    for (const secret of [
      "254705912645",
      "254705912646",
      "NLJ7RT61SV",
      "NLJ7-RT61SV",
      "2547 05912645",
    ]) {
      expect(got).not.toContain(secret);
    }
    // The separators never reached the log: they rode inside masked tokens
    // (or were stripped by the control pass before the scrub ran).
    expect(got).not.toContain("\ufffd");
    expect(got).toContain("[REDACTED]");
    expect(new TextEncoder().encode(got).length).toBeLessThanOrEqual(200);
    expect(got.startsWith("<html>error for ")).toBe(true);
  });

  it("scrubs split tokens out of hand-raised error messages too", () => {
    const err = new MpesaError(402, null, null, "payer 2547 05912645 receipt NLJ7-RT61SV failed");
    expect(err.errorMessage).toBe("payer [REDACTED] receipt [REDACTED] failed");
    expect(err.message).toBe("mpesa: HTTP 402 payer [REDACTED] receipt [REDACTED] failed");
  });
});

// ---------------------------------------------------------------------------
// C11 separator grammar: sep* (zero or more) between ANY digits — including
// inside the 254/+254/0 prefixes — plus U+2013/U+2014/U+2060/U+FEFF in the
// separator class. Safe values (timestamps, shortcodes, dotted error codes)
// must still survive byte-for-byte.
// ---------------------------------------------------------------------------

describe("scrubPiiFromMessage — C11 sep* grammar and extended separators", () => {
  const MSISDN = "254712345678";

  it("masks MSISDNs split by en/em dashes, word joiner and BOM", () => {
    for (const token of [
      "2547\u201305912645", // en dash U+2013
      "2547\u201405912645", // em dash U+2014
      "2547\u206005912645", // word joiner U+2060
      "2547\ufeff05912645", // BOM / zero-width no-break space U+FEFF
    ]) {
      const scrubbed = scrubPiiFromMessage(`payer ${token} end`);
      expect(scrubbed, token).toBe("payer [REDACTED] end");
      expect(scrubbed, token).not.toContain(MSISDN);
    }
  });

  it("masks MSISDNs split inside the prefix and by runs of separators", () => {
    for (const token of [
      "25 47 05912645", // split inside 254
      "2 5 4 7 05912645", // every prefix digit separated
      "25--4705912645", // sep* run inside the prefix
      "+ 2547 05912645", // separator after +
      "0\u2014\u2014712345678", // sep* run between 0 and the 7
      "2547  05912645", // double space inside the subscriber part
    ]) {
      const scrubbed = scrubPiiFromMessage(`payer ${token} end`);
      expect(scrubbed, token).toContain("[REDACTED]");
      expect(scrubbed, token).not.toContain("254705912645");
      expect(scrubbed, token).not.toContain("0712345678");
    }
  });

  it("masks receipts split by the extended separators", () => {
    expect(scrubPiiFromMessage("NLJ7\u2014RT61SV")).toBe("[REDACTED]");
    expect(scrubPiiFromMessage("NLJ7\u2013RT61SV")).toBe("[REDACTED]");
    expect(scrubPiiFromMessage("NLJ7\ufeffRT61SV")).toBe("[REDACTED]");
  });

  it("does not over-redact safe values under the widened grammar", () => {
    for (const value of [
      "20241231235959", // 14-digit timestamp
      "254 379", // split shortcode — never a full MSISDN
      "401.003.01", // dotted error code
      "600992", // shortcode
      "250000 KES", // amount + currency
      "ts 20241231235959 code 401.003.01 order Order123 ref AG_20191219_000043f",
      "The service request is processed successfully.",
    ]) {
      expect(scrubPiiFromMessage(value), value).toBe(value);
    }
  });
});

// ---------------------------------------------------------------------------
// C9 direct-constructor render scrubbing: a hand-raised MpesaError must not
// render a smuggled MSISDN or a control character through requestId /
// errorCode / errorMessage — renderMessage scrubs every interpolated field.
// ---------------------------------------------------------------------------

describe("MpesaError direct constructor — render scrubbing", () => {
  it("scrubs PII and strips controls from requestId/errorCode in the render", () => {
    const err = new MpesaError(
      400,
      "req-254712345678\n\x1b[31m",
      "400.000.254712345678",
      "payer 254712345678 failed",
    );
    expect(err.message).not.toContain("254712345678");
    expect(err.message).not.toContain("\n");
    expect(err.message).not.toContain("\x1b");
    expect(err.message).toContain("[REDACTED]");
    expect(err.requestId).not.toContain("254712345678");
    expect(err.errorCode).not.toContain("254712345678");
  });

  it("strips controls smuggled into a hand-raised errorMessage render", () => {
    const err = new MpesaError(400, null, null, "line1\nline2\x07bell\u200bzwsp");
    expect(err.message).not.toContain("\n");
    expect(err.message).not.toContain("\x07");
    expect(err.message).not.toContain("\u200b");
    expect(err.message).toBe("mpesa: HTTP 400 line1line2bellzwsp");
  });
});

// ---------------------------------------------------------------------------
// MpesaDecodeError + the guarded decoders
// ---------------------------------------------------------------------------
