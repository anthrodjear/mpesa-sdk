/**
 * Tests for src/helpers.ts — password generation, phone normalization,
 * RSA security credential, and originator ID.
 *
 * Mirrors go/helpers.go and python/mpesa/helpers.py with exact golden
 * vectors and identical edge-case coverage.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  constants,
  generateKeyPairSync,
  privateDecrypt,
  sign,
  type KeyObject,
} from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  generatePassword,
  logSafeRequest,
  normalizePhone,
  securityCredential,
  newOriginatorID,
} from "../src/helpers.js";

// ---------------------------------------------------------------------------
// Fixture: sandbox certificate (PEM)
// ---------------------------------------------------------------------------

const SANDBOX_CERT_PATH = join(
  import.meta.dirname,
  "..",
  "..",
  "assets",
  "certs",
  "SandboxCertificate.cer",
);
const SANDBOX_CERT_PEM = readFileSync(SANDBOX_CERT_PATH);

// ---------------------------------------------------------------------------
// generatePassword
// ---------------------------------------------------------------------------

describe("generatePassword", () => {
  const SHORTCODE = "174379";
  const PASSKEY =
    "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919";
  const EXPECTED_TIMESTAMP = "20210628122408";
  const EXPECTED_PASSWORD =
    "MTc0Mzc5YmZiMjc5ZjlhYTliZGJjZjE1OGU5N2RkNzFhNDY3Y2QyZTBjODkzMDU5" +
    "YjEwZjc4ZTZiNzJhZGExZWQyYzkxOTIwMjEwNjI4MTIyNDA4";

  it("golden vector: exact timestamp + password match", () => {
    const { password, timestamp } = generatePassword(
      SHORTCODE,
      PASSKEY,
      new Date("2021-06-28T09:24:08Z"),
    );
    expect(timestamp).toBe(EXPECTED_TIMESTAMP);
    expect(password).toBe(EXPECTED_PASSWORD);
  });

  it("EAT offset: UTC+3 confirmed", () => {
    // 2021-06-28T09:24:08Z → EAT should be 12:24:08 → "20210628122408"
    const { timestamp } = generatePassword(
      SHORTCODE,
      PASSKEY,
      new Date("2021-06-28T09:24:08Z"),
    );
    // Hour in timestamp should be 12 (09 UTC + 3)
    expect(timestamp.slice(8, 10)).toBe("12");
  });

  it("EAT midnight rollover: 21:00 UTC → 00:00 EAT next day", () => {
    const { timestamp } = generatePassword(
      SHORTCODE,
      PASSKEY,
      new Date("2021-06-28T21:00:00Z"),
    );
    // 21:00 UTC + 3h = 00:00 EAT next day
    expect(timestamp).toBe("20210629000000");
  });

  it("two-clock bug: timestamp in result matches password", () => {
    const { password, timestamp } = generatePassword(
      SHORTCODE,
      PASSKEY,
      new Date("2021-06-28T09:24:08Z"),
    );
    // The password must be base64(shortcode + passkey + timestamp)
    // where timestamp is EXACTLY the same string returned
    const expected = Buffer.from(
      SHORTCODE + PASSKEY + timestamp,
      "utf-8",
    ).toString("base64");
    expect(password).toBe(expected);
  });

  it("defaults to current time when timestamp omitted", () => {
    const before = Date.now();
    const { password, timestamp } = generatePassword(SHORTCODE, PASSKEY);
    const after = Date.now();

    // Timestamp should be a 14-digit EAT string
    expect(timestamp).toMatch(/^\d{14}$/);

    // Verify the password is derived from the same timestamp
    const expected = Buffer.from(
      SHORTCODE + PASSKEY + timestamp,
      "utf-8",
    ).toString("base64");
    expect(password).toBe(expected);

    // Timestamp should be within the test window (EAT = UTC+3)
    const tsMs =
      Date.UTC(
        Number(timestamp.slice(0, 4)),
        Number(timestamp.slice(4, 6)) - 1,
        Number(timestamp.slice(6, 8)),
        Number(timestamp.slice(8, 10)),
        Number(timestamp.slice(10, 12)),
        Number(timestamp.slice(12, 14)),
      ) -
      3 * 3600_000; // back to UTC
    expect(tsMs).toBeGreaterThanOrEqual(before - 1000);
    expect(tsMs).toBeLessThanOrEqual(after + 1000);
  });

  it("rejects NaN date", () => {
    expect(() =>
      generatePassword(SHORTCODE, PASSKEY, new Date("not-a-date")),
    ).toThrow("mpesa: invalid Date");
  });

  it("rejects the calendar-minimum (zero) time", () => {
    // Go refuses a zero time.Time (helpers_test.go:73-84); without the same
    // rejection here the instant renders as well-formed "00010101030000".
    expect(() =>
      generatePassword(SHORTCODE, PASSKEY, new Date("0001-01-01T00:00:00Z")),
    ).toThrow(/zero time/);
    expect(() =>
      generatePassword(SHORTCODE, PASSKEY, new Date(-62135596800001)),
    ).toThrow(/zero time/);
  });

  it("rejects empty, whitespace-only and non-string passkeys before derivation", () => {
    for (const passkey of ["", " ", "\t", "\n", "   "]) {
      expect(() =>
        generatePassword(SHORTCODE, passkey, new Date("2021-06-28T09:24:08Z")),
      ).toThrow("mpesa: passkey must not be empty");
    }
    expect(() =>
      generatePassword(
        SHORTCODE,
        42 as unknown as string,
        new Date("2021-06-28T09:24:08Z"),
      ),
    ).toThrow("mpesa: passkey must not be empty");
  });

  it("binds the TRIMMED passkey (padding never reaches the plaintext)", () => {
    // " pk " passes the blank gate above; the derived credential must be the
    // one the trimmed passkey produces (Go/Python parity), not a second,
    // incompatible Password carrying invisible whitespace.
    const want = generatePassword(
      SHORTCODE,
      PASSKEY,
      new Date("2021-06-28T09:24:08Z"),
    );
    const got = generatePassword(
      SHORTCODE,
      ` ${PASSKEY} `,
      new Date("2021-06-28T09:24:08Z"),
    );
    expect(got).toEqual(want);
    expect(Buffer.from(got.password, "base64").toString("utf-8")).toBe(
      SHORTCODE + PASSKEY + got.timestamp,
    );
  });

  it("rejects an instant outside the representable Date range after the EAT shift", () => {
    // +3h past the epoch ceiling round-trips to an Invalid Date, so the fields
    // below would read NaN and the timestamp would render as "NaNNaNNaN...".
    expect(() =>
      generatePassword(SHORTCODE, PASSKEY, new Date(8.64e15)),
    ).toThrow("mpesa: timestamp out of representable EAT range");
  });

  it("password is valid base64", () => {
    const { password } = generatePassword(
      SHORTCODE,
      PASSKEY,
      new Date("2021-06-28T09:24:08Z"),
    );
    // Should not throw when decoding
    const decoded = Buffer.from(password, "base64").toString("utf-8");
    expect(decoded).toContain(SHORTCODE);
    expect(decoded).toContain(PASSKEY);
    expect(decoded).toContain(EXPECTED_TIMESTAMP);
  });
});

// ---------------------------------------------------------------------------
// normalizePhone
// ---------------------------------------------------------------------------

describe("normalizePhone", () => {
  it("0712345678 → 254712345678", () => {
    expect(normalizePhone("0712345678")).toBe("254712345678");
  });

  it("+254712345678 → 254712345678", () => {
    expect(normalizePhone("+254712345678")).toBe("254712345678");
  });

  it("254712345678 → 254712345678 (passthrough)", () => {
    expect(normalizePhone("254712345678")).toBe("254712345678");
  });

  it("0712345678 with mid-string spaces", () => {
    expect(normalizePhone("0712 345 678")).toBe("254712345678");
  });

  it("+254 with dashes", () => {
    expect(normalizePhone("+254-712-345-678")).toBe("254712345678");
  });

  it("with parentheses", () => {
    expect(normalizePhone("(071)234-5678")).toBe("254712345678");
  });

  it("leading/trailing whitespace", () => {
    expect(normalizePhone("  0712345678  ")).toBe("254712345678");
  });

  it("2541 prefix (Safaricom 01XX range)", () => {
    expect(normalizePhone("0112345678")).toBe("254112345678");
  });

  it("bare 254112345678 passes through unchanged; +254110123456 normalizes", () => {
    expect(normalizePhone("254112345678")).toBe("254112345678");
    expect(normalizePhone("+254110123456")).toBe("254110123456");
  });

  it("rejects >32 char input", () => {
    const long = "0".repeat(33);
    expect(() => normalizePhone(long)).toThrow("mpesa: input too long");
  });

  it("rejects non-ASCII digit lookalikes (Arabic-Indic)", () => {
    // U+0660 ARABIC-INDIC DIGIT ZERO etc.
    expect(() => normalizePhone("\u0660\u0667\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668")).toThrow(
      "mpesa:",
    );
  });

  it("rejects too-short number after normalization", () => {
    expect(() => normalizePhone("071234")).toThrow("mpesa:");
  });

  it("rejects number not starting with 1 or 7 after 254", () => {
    // 0812345678 → 254812345678 → fails regex (8 not in [17])
    expect(() => normalizePhone("0812345678")).toThrow("mpesa:");
  });

  it("rejects empty string", () => {
    expect(() => normalizePhone("")).toThrow("mpesa:");
  });
});

// ---------------------------------------------------------------------------
// securityCredential
// ---------------------------------------------------------------------------

describe("securityCredential", () => {
  const PASSWORD = "test-initiator-password";

  it("encrypts and returns valid base64 of expected length", () => {
    const cred = securityCredential(SANDBOX_CERT_PEM, PASSWORD);
    // RSA-2048 PKCS#1 v1.5 → 256 bytes → 344 base64 chars
    expect(typeof cred).toBe("string");
    expect(cred.length).toBeGreaterThan(300);
    expect(cred.length).toBeLessThanOrEqual(400);

    // Verify it's valid base64
    const decoded = Buffer.from(cred, "base64");
    expect(decoded.byteLength).toBe(256); // RSA-2048
  });

  it("accepts PEM string input", () => {
    const pemStr = SANDBOX_CERT_PEM.toString("utf-8");
    const cred = securityCredential(pemStr, PASSWORD);
    expect(cred).toMatch(/^[A-Za-z0-9+/]+=*$/);
  });

  it("accepts Buffer input", () => {
    const cred = securityCredential(SANDBOX_CERT_PEM, PASSWORD);
    expect(typeof cred).toBe("string");
  });

  it("produces same-length ciphertext for same input (PKCS#1 v1.5 uses random padding)", () => {
    const cred1 = securityCredential(SANDBOX_CERT_PEM, PASSWORD);
    const cred2 = securityCredential(SANDBOX_CERT_PEM, PASSWORD);
    // Different ciphertexts (random padding), but same byte length
    expect(Buffer.from(cred1, "base64").byteLength).toBe(
      Buffer.from(cred2, "base64").byteLength,
    );
  });

  it("rejects empty password", () => {
    expect(() => securityCredential(SANDBOX_CERT_PEM, "")).toThrow(
      "mpesa: initiator_password is required",
    );
  });

  it("rejects whitespace-only password", () => {
    expect(() => securityCredential(SANDBOX_CERT_PEM, "   ")).toThrow(
      "mpesa: initiator_password is required",
    );
  });

  it("rejects invalid certificate", () => {
    expect(() => securityCredential("not-a-cert", PASSWORD)).toThrow(
      "mpesa: parse M-Pesa certificate",
    );
  });
});

// ---------------------------------------------------------------------------
// securityCredential hardening — RSA gate + 245-byte PKCS#1 v1.5 limit
// ---------------------------------------------------------------------------

describe("securityCredential hardening", () => {
  // Self-signed ECDSA P-256 fixture (public cert only — no private key
  // material). Generated for this test; parsing never checks dates/chains.
  const EC_CERT_PEM = [
    "-----BEGIN CERTIFICATE-----",
    "MIIBhjCCASygAwIBAgIQGqNIXcJuCbNO+LkDj+13ejAKBggqhkjOPQQDAjAcMRow",
    "GAYDVQQDDBFtcGVzYS1zZGstdGVzdC1lYzAeFw0yNjA5MTcwMzU1MjlaFw0zNjA5",
    "MTcwNDA1MjhaMBwxGjAYBgNVBAMMEW1wZXNhLXNkay10ZXN0LWVjMFkwEwYHKoZI",
    "zj0CAQYIKoZIzj0DAQcDQgAE4NdiMQ6OmZ04CJRiyqUJpDdu7TUAkP+5eGEMUACN",
    "RB6HoB50vEtcQQzF/95ms4zWH9HbW4LExtILSBs2l/cwdqNQME4wDgYDVR0PAQH/",
    "BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUFBwMCBggrBgEFBQcDATAdBgNVHQ4EFgQU",
    "qmX08aRRVhst8qcPTqx/3YsEodEwCgYIKoZIzj0EAwIDSAAwRQIhALLrIQd2UV+W",
    "ZUIgkVm04ZmhyvzKig4B+hzndN/fmWbVAiAJU2NHj2IJWEHds/JaCWrVCm7OKh9p",
    "pwB0TZikvT6x+A==",
    "-----END CERTIFICATE-----",
  ].join("\n");

  it("rejects EC certificates (Go *rsa.PublicKey / Python RSAPublicKey parity)", () => {
    expect(() => securityCredential(EC_CERT_PEM, "password")).toThrow(
      "mpesa: M-Pesa certificate carries non-RSA public key",
    );
  });

  it("rejects passwords over 245 UTF-8 bytes without echoing the secret", () => {
    const secret = `s3cr3t-${"x".repeat(300)}`; // 307 ASCII bytes
    expect(Buffer.from(secret, "utf-8").byteLength).toBeGreaterThan(245);
    let message = "";
    try {
      securityCredential(SANDBOX_CERT_PEM, secret);
      expect.fail("should have thrown");
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toMatch(/too long/);
    expect(message).toContain("245");
    expect(message).not.toContain("s3cr3t");
  });

  it("counts bytes, not chars: 123 × U+00E9 (246 bytes) throws", () => {
    const pw = "é".repeat(123); // 123 chars, 246 UTF-8 bytes
    expect(pw.length).toBe(123);
    expect(Buffer.from(pw, "utf-8").byteLength).toBe(246);
    expect(() => securityCredential(SANDBOX_CERT_PEM, pw)).toThrow(/246 bytes/);
  });

  it("accepts exactly 245-byte passwords (RSA-2048 PKCS#1 v1.5 boundary)", () => {
    const pw = "a".repeat(245);
    const cred = securityCredential(SANDBOX_CERT_PEM, pw);
    expect(Buffer.from(cred, "base64").byteLength).toBe(256);
  });
});

// ---------------------------------------------------------------------------
// securityCredential hardening — RSA key-size floor
// ---------------------------------------------------------------------------

/**
 * Minimal ASN.1 DER writer.
 *
 * Node's `crypto` generates an RSA key pair but exposes NO API for building
 * an X.509 certificate — `X509Certificate` parses, it cannot create — so a
 * weak-key fixture cannot be assembled from the public API alone. This
 * writes just enough DER to wrap a generated public key in a self-signed
 * certificate, which is all the SDK ever reads: it never checks the chain
 * or the validity dates.
 */
function der(tag: number, content: Buffer): Buffer {
  const len = content.length;
  let header: Buffer;
  if (len < 0x80) {
    header = Buffer.from([tag, len]);
  } else {
    const size: number[] = [];
    for (let n = len; n > 0; n = Math.floor(n / 256)) size.unshift(n & 0xff);
    header = Buffer.from([tag, 0x80 | size.length, ...size]);
  }
  return Buffer.concat([header, content]);
}

const derSeq = (...parts: Buffer[]): Buffer => der(0x30, Buffer.concat(parts));
const derSet = (...parts: Buffer[]): Buffer => der(0x31, Buffer.concat(parts));

function derInt(value: number): Buffer {
  const bytes: number[] = [];
  for (let n = value; n > 0; n = Math.floor(n / 256)) bytes.unshift(n & 0xff);
  if ((bytes[0] ?? 0) & 0x80) bytes.unshift(0); // keep it positive
  return der(0x02, Buffer.from(bytes));
}

function derOID(oid: string): Buffer {
  const parts = oid.split(".").map(Number);
  const bytes: number[] = [(parts[0] ?? 0) * 40 + (parts[1] ?? 0)];
  for (const part of parts.slice(2)) {
    const chunk: number[] = [];
    for (let n = part; n > 0; n = Math.floor(n / 7)) chunk.unshift(n & 0x7f);
    // Every byte but the last carries the "more bytes follow" bit.
    for (let i = 0; i < chunk.length - 1; i++) chunk[i] = (chunk[i] ?? 0) | 0x80;
    bytes.push(...chunk);
  }
  return der(0x06, Buffer.from(bytes));
}

const derNull = (): Buffer => der(0x05, Buffer.alloc(0));
const derPrintableString = (s: string): Buffer => der(0x13, Buffer.from(s, "ascii"));
const derUTCTime = (s: string): Buffer => der(0x17, Buffer.from(s, "ascii"));
const derBitString = (content: Buffer): Buffer =>
  der(0x03, Buffer.concat([Buffer.from([0x00]), content]));

/**
 * Build a self-signed X.509 certificate around a freshly generated RSA key
 * of `bits` size, and return the matching private key alongside it.
 *
 * The key is generated HERE, in the test, so no key material is ever
 * committed to the repository. The decrypt round-trip test needs the private
 * key to decrypt what securityCredential encrypted, which the cert-only
 * helper discards.
 */
function selfSignedRSACertWithKey(bits: number): {
  cert: Buffer;
  privateKey: KeyObject;
} {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: bits,
  });
  const sha256WithRSA = derSeq(derOID("1.2.840.113549.1.1.11"), derNull());
  const name = derSeq(
    derSet(derSeq(derOID("2.5.4.3"), derPrintableString("mpesa-key-size-test"))),
  );
  const validity = derSeq(
    derUTCTime("200101000000Z"),
    derUTCTime("300101000000Z"),
  );
  const tbs = derSeq(
    der(0xa0, derInt(2)), // version v3
    derInt(1), // serial number
    sha256WithRSA, // signature algorithm
    name, // issuer
    validity,
    name, // subject
    publicKey.export({ type: "spki", format: "der" }),
  );
  const signature = sign("sha256", tbs, privateKey);
  const cert = derSeq(tbs, sha256WithRSA, derBitString(signature));
  return { cert, privateKey };
}

function selfSignedRSACert(bits: number): Buffer {
  return selfSignedRSACertWithKey(bits).cert;
}

describe("securityCredential RSA key-size floor", () => {
  it("rejects a 1024-bit RSA key and names the actual size", () => {
    // That key encrypts the initiator password on the wire, so a key this
    // weak is exactly what the 2048-bit floor exists to keep out.
    expect(() =>
      securityCredential(selfSignedRSACert(1024), "password"),
    ).toThrow("mpesa: M-Pesa certificate RSA key is 1024 bits, want at least 2048");
  });

  it("accepts a 2048-bit RSA key (the size the official certs ship)", () => {
    const cred = securityCredential(selfSignedRSACert(2048), "password");
    expect(Buffer.from(cred, "base64").byteLength).toBe(256);
  });

  it("reports the PASSWORD error first, not the weak-key error (go/py parity)", () => {
    // Go (go/helpers.go) and Python (python/mpesa/helpers.py) validate the
    // initiator password BEFORE the RSA key-size floor, so for the SAME bad
    // input — an empty password AND a weak certificate — all three engines
    // report the password error first. TypeScript used to apply the floor
    // first and named the key size instead.
    expect(() => securityCredential(selfSignedRSACert(1024), "")).toThrow(
      "mpesa: initiator_password is required",
    );
    expect(() => securityCredential(selfSignedRSACert(1024), "   ")).toThrow(
      "mpesa: initiator_password is required",
    );
  });
});

// ---------------------------------------------------------------------------
// securityCredential hardening - PKCS#1 v1.5 decrypt round-trip
// ---------------------------------------------------------------------------

describe("securityCredential PKCS#1 v1.5 decrypt round-trip", () => {
  it("decrypts the credential back to the password with RSA_PKCS1_PADDING (pins the scheme on the Node floor)", () => {
    // The padding scheme must be pinned by DECRYPTING the credential, not by
    // its length: PKCS#1 v1.5 and OAEP ciphertexts are indistinguishable by
    // size (256 B for RSA-2048 either way), so a length check cannot catch a
    // future "modernize to OAEP" refactor. Daraja mandates PKCS#1 v1.5 on the
    // wire, so the scheme is pinned in BOTH directions (review finding T-4;
    // Go/Python parity).
    //
    // Node 20 (the CI floor) disabled direct private decryption with
    // RSA_PKCS1_PADDING (CVE-2023-46809), so the round-trip cannot call
    // `privateDecrypt(..., RSA_PKCS1_PADDING)`. Instead the ciphertext is
    // decrypted raw (RSA_NO_PADDING) to recover the modulus-sized block, and
    // that block is asserted to be a well-formed PKCS#1 v1.5 Type-2
    // encryption block — which is exactly the check the removed padding-aware
    // call performed, just at one layer lower.
    const password = "hunter2";
    const { cert, privateKey } = selfSignedRSACertWithKey(2048);
    const cred = securityCredential(cert, password);

    const ciphertext = Buffer.from(cred, "base64");
    expect(ciphertext.byteLength).toBe(256); // RSA-2048 block

    // Raw RSA: EM = c^d mod n, zero-padded to the modulus size.
    const em = privateDecrypt(
      { key: privateKey, padding: constants.RSA_NO_PADDING },
      ciphertext,
    );

    const fail = (reason: string): never => {
      throw new Error(
        `securityCredential is not PKCS#1 v1.5: ${reason} (block=${em.toString("hex")})`,
      );
    };

    // RFC 8017 §7.2.2 EME-PKCS1-v1_5: 0x00 || 0x02 || PS (≥8 nonzero bytes)
    // || 0x00 || M.
    if (em[0] !== 0x00) fail("first byte of the block is not 0x00");
    if (em[1] !== 0x02) fail("second byte is not 0x02 (Type-2 block)");

    let separator = -1;
    const padStart = 2;
    for (let i = padStart; i < em.byteLength; i++) {
      if (em[i] === 0x00) {
        separator = i;
        break;
      }
    }
    if (separator === -1) fail("no 0x00 separator separating padding from message");
    const psLength = separator - padStart;
    if (psLength < 8) fail(`padding string is ${psLength} bytes, want at least 8`);
    for (let i = padStart; i < separator; i++) {
      if (em[i] === 0x00) fail("padding string contains a 0x00 byte");
    }

    const plaintext = em.subarray(separator + 1);
    if (plaintext.toString("utf-8") !== password) {
      fail(`decrypted password = ${JSON.stringify(plaintext.toString("utf-8"))}, want ${JSON.stringify(password)}`);
    }

    // Reciprocal arm: the SAME ciphertext must NOT decrypt as OAEP. If a
    // refactor swapped the padding in either direction, one of these two
    // assertions fails.
    expect(() =>
      privateDecrypt(
        {
          key: privateKey,
          padding: constants.RSA_PKCS1_OAEP_PADDING,
          oaepHash: "sha256",
        },
        ciphertext,
      ),
    ).toThrow();
  });
});

// ---------------------------------------------------------------------------
// newOriginatorID
// ---------------------------------------------------------------------------

describe("newOriginatorID", () => {
  it("returns 16 hex characters (matches Go/Python)", () => {
    const id = newOriginatorID();
    expect(id).toMatch(/^[0-9a-f]{16}$/);
  });

  it("produces unique values over 100 calls", () => {
    const ids = new Set<string>();
    for (let i = 0; i < 100; i++) {
      ids.add(newOriginatorID());
    }
    expect(ids.size).toBe(100);
  });

  it("each call is different (probabilistic, but 100 collisions impossible)", () => {
    const first = newOriginatorID();
    const second = newOriginatorID();
    expect(first).not.toBe(second);
  });
});

describe("logSafeRequest", () => {
  it("masks the live securityCredential (Go LogSafe parity)", () => {
    const out = logSafeRequest({
      initiatorName: "testapi",
      securityCredential: "BASE64RSA==",
      amount: 100,
    });
    expect(out.securityCredential).toBe("[REDACTED]");
    expect(out.initiatorName).toBe("testapi");
    expect(out.amount).toBe(100);
  });

  it("never mutates the caller's request object", () => {
    const req = { securityCredential: "secret", passkey: "pk" };
    logSafeRequest(req);
    expect(req.securityCredential).toBe("secret");
    expect(req.passkey).toBe("pk");
  });

  it("masks the passkey", () => {
    expect(logSafeRequest({ passkey: "bfb279..." }).passkey).toBe("[REDACTED]");
  });

  it("redacts the WHOLE value of URL fields (callback tokens may live in the PATH)", () => {
    // SECURITY.md recommends tokens in the URL PATH, so dropping only the
    // query is not enough — Go's LogSafe redacts the entire value.
    const out = logSafeRequest({
      callBackURL: "https://example.com/stk/cb/0123456789abcdef",
      resultURL: "https://example.com/payments/result?token=deadbeef",
      queueTimeOutURL: "https://example.com/payments/timeout",
    });
    expect(out.callBackURL).toBe("[REDACTED]");
    expect(out.resultURL).toBe("[REDACTED]");
    expect(out.queueTimeOutURL).toBe("[REDACTED]");
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("token");
    expect(blob).not.toContain("example.com");
  });

  it("passes through non-secret, non-PII fields untouched", () => {
    const req = { amount: 50, commandID: "BusinessPayment", remarks: "payout order 42" };
    expect(logSafeRequest(req)).toEqual(req);
  });

  it("redacts PartyA / PartyB / PhoneNumber / msisdn as caller PII", () => {
    // Phase 5.2: MSISDN fields are PII, not ordinary wire scalars. The
    // caller's object is never mutated.
    const req = {
      amount: 50,
      partyA: "254705912645",
      partyB: "254705912645",
      phoneNumber: "254705912645",
      msisdn: "254705912645",
    };
    const out = logSafeRequest(req);
    for (const key of ["partyA", "partyB", "phoneNumber", "msisdn"] as const) {
      expect(out[key]).toBe("[REDACTED]");
    }
    expect(req.partyA).toBe("254705912645"); // no mutation
    expect(JSON.stringify(out)).not.toContain("254705912645");
  });

  it("JSON.stringify of the redacted copy carries no secret", () => {
    const json = JSON.stringify(
      logSafeRequest({ securityCredential: "LIVE-CREDENTIAL", commandID: "BusinessPayment" }),
    );
    expect(json).not.toContain("LIVE-CREDENTIAL");
    expect(json).toContain("[REDACTED]");
  });

  // ── New secret / PII fields (B2B, Tax Remittance, Bill Manager) ──────────

  it("masks TaxPayerPIN (Tax Remittance) — a taxpayer PIN is a secret", () => {
    const req = {
      initiator: "testapi",
      securityCredential: "cred",
      taxPeriod: "2024Q3",
      taxObligation: "VAT",
      taxPayerPIN: "A001234567X",
    };
    const out = logSafeRequest(req);
    expect(out.taxPayerPIN).toBe("[REDACTED]");
    // The period label and obligation are not PII and stay readable.
    expect(out.taxPeriod).toBe("2024Q3");
    expect(out.taxObligation).toBe("VAT");
    expect(JSON.stringify(out)).not.toContain("A001234567X");
  });

  it("masks payerNumber/payerName (Bill Manager) — payer identity is PII", () => {
    const req = {
      shortCode: "600000",
      billRefNumber: "INV-001",
      billName: "Invoice 001",
      payerNumber: "254712345678",
      payerName: "Jane Doe",
    };
    const out = logSafeRequest(req);
    expect(out.payerNumber).toBe("[REDACTED]");
    expect(out.payerName).toBe("[REDACTED]");
    const json = JSON.stringify(out);
    expect(json).not.toContain("254712345678");
    expect(json).not.toContain("Jane Doe");
  });

  it("does NOT mask billRefNumber — it is the caller's join key, not a secret", () => {
    const req = {
      shortCode: "600000",
      billRefNumber: "INV-001",
      payerName: "Jane Doe",
    };
    const out = logSafeRequest(req);
    expect(out.billRefNumber).toBe("INV-001");
    expect(out.shortCode).toBe("600000");
    // Explicit pin (R2 F10): the join key survives into the rendered output.
    expect(JSON.stringify(out)).toContain("INV-001");
  });

  it("never mutates the caller's B2B/Tax/Bill request object", () => {
    const req = {
      initiator: "testapi",
      securityCredential: "LIVE",
      taxPayerPIN: "A001234567X",
      payerNumber: "254712345678",
    };
    logSafeRequest(req);
    expect(req.securityCredential).toBe("LIVE");
    expect(req.taxPayerPIN).toBe("A001234567X");
    expect(req.payerNumber).toBe("254712345678");
  });

  it("redacts the WHOLE B2B/Tax/Bill URL value, including a PATH token", () => {
    // queueTimeOutURL / resultURL (B2B + Tax Remittance) and callBackURL
    // (Bill Manager) are already in URL_FIELDS — pin that they stay there,
    // because a bearer capability token leaks wherever URLs are logged.
    const out = logSafeRequest({
      queueTimeOutURL: "https://mydomain.com/timeout/0123456789abcdef",
      resultURL: "https://mydomain.com/result?token=deadbeef",
      callBackURL: "https://mydomain.com/bill/cafebabe",
      initiator: "testapi",
    });
    expect(out.queueTimeOutURL).toBe("[REDACTED]");
    expect(out.resultURL).toBe("[REDACTED]");
    expect(out.callBackURL).toBe("[REDACTED]");
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("token");
    expect(blob).not.toContain("mydomain.com");
    expect(out.initiator).toBe("testapi"); // non-secret fields survive
  });

  it("JSON.stringify of a full Tax Remittance request carries no secret at all", () => {
    const json = JSON.stringify(
      logSafeRequest({
        originatorConversationID: "tax-ocid",
        initiator: "testapi",
        securityCredential: "LIVE-CREDENTIAL",
        commandID: "TaxRemittance",
        senderIdentifierType: "4",
        receiverIdentifierType: "4",
        amount: 5000,
        partyA: "600000",
        partyB: "572700",
        accountReference: "TAX-2024-Q3",
        remarks: "VAT Q3 2024",
        taxPeriod: "2024Q3",
        taxObligation: "VAT",
        taxPayerPIN: "A001234567X",
        queueTimeOutURL: "https://mydomain.com/timeout?token=0123456789abcdef",
        resultURL: "https://mydomain.com/result?token=deadbeef",
      }),
    );
    expect(json).not.toContain("A001234567X");
    expect(json).not.toContain("LIVE-CREDENTIAL");
    expect(json).not.toContain("token=");
    // The non-secret identifiers survive so the line stays debuggable.
    expect(json).toContain("TAX-2024-Q3");
    expect(json).toContain("2024Q3");
    expect(json).toContain("[REDACTED]");
  });

  it("redacts PascalCase wire payloads just like camelCase request objects", () => {
    // F-5: these are the EXACT keys the SDK puts on the wire. A
    // camelCase-only lookup left every one of them in cleartext.
    const out = logSafeRequest({
      SecurityCredential: "LIVE-CRED",
      TaxPayerPIN: "A001234567X",
      Passkey: "bfb279...",
      CallBackURL: "https://mydomain.com/cb/0123456789abcdef",
      ResultURL: "https://mydomain.com/result/deadbeef",
      QueueTimeOutURL: "https://mydomain.com/timeout/cafebabe",
      PayerName: "Jane Doe",
      PayerNumber: "254712345678",
      // Non-secret wire fields stay readable so the log line is debuggable.
      Amount: 5000,
      BillRefNumber: "INV-001",
    });
    for (const key of [
      "SecurityCredential", "TaxPayerPIN", "Passkey",
      "CallBackURL", "ResultURL", "QueueTimeOutURL",
      "PayerName", "PayerNumber",
    ]) {
      expect(out[key], key).toBe("[REDACTED]");
    }
    expect(out["Amount"]).toBe(5000);
    expect(out["BillRefNumber"]).toBe("INV-001");
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("LIVE-CRED");
    expect(blob).not.toContain("A001234567X");
    expect(blob).not.toContain("Jane Doe");
    expect(blob).not.toContain("mydomain.com");
  });

  // ── H-1: the shallow walk leaked secrets below the top level ──────────────

  it("redacts secrets nested inside plain objects", () => {
    const out = logSafeRequest({
      outer: {
        inner: {
          securityCredential: "LIVE-NESTED",
          callBackURL: "https://h/cb/TOKEN",
          amount: 5,
        },
      },
    });
    const inner = (out["outer"] as Record<string, unknown>)["inner"] as Record<string, unknown>;
    expect(inner["securityCredential"]).toBe("[REDACTED]");
    expect(inner["callBackURL"]).toBe("[REDACTED]");
    expect(inner["amount"]).toBe(5); // non-secret values survive at every depth
    expect(JSON.stringify(out)).not.toContain("LIVE-NESTED");
    expect(JSON.stringify(out)).not.toContain("TOKEN");
  });

  it("redacts secrets inside arrays of request objects", () => {
    const out = logSafeRequest({
      batch: [
        { securityCredential: "LIVE-1", resultURL: "https://h/r/TOKEN", amount: 1 },
        { Passkey: "PK-2", Amount: 2 },
      ],
    });
    const batch = out["batch"] as Record<string, unknown>[];
    expect(batch[0]!["securityCredential"]).toBe("[REDACTED]");
    expect(batch[0]!["resultURL"]).toBe("[REDACTED]");
    expect(batch[0]!["amount"]).toBe(1);
    expect(batch[1]!["Passkey"]).toBe("[REDACTED]"); // PascalCase in an array
    expect(batch[1]!["Amount"]).toBe(2);
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("LIVE-1");
    expect(blob).not.toContain("TOKEN");
    expect(blob).not.toContain("PK-2");
  });

  it("redacts a URL field whose value is an object ({href: ...}), regardless of value type", () => {
    // The old `typeof value === "string"` guard let this object — with a
    // capability token in its `href` — through in cleartext.
    const out = logSafeRequest({
      callBackURL: { href: "https://h/cb/TOKEN" },
      queueTimeOutURL: ["https://h/to/TOKEN"],
      resultURL: null,
      validationURL: 42,
      amount: 7,
    });
    expect(out["callBackURL"]).toBe("[REDACTED]");
    expect(out["queueTimeOutURL"]).toBe("[REDACTED]");
    expect(out["resultURL"]).toBe("[REDACTED]");
    expect(out["validationURL"]).toBe("[REDACTED]");
    expect(out["amount"]).toBe(7);
    expect(JSON.stringify(out)).not.toContain("TOKEN");
  });

  it("redacts mixed-case secret keys at every depth without touching lookalikes", () => {
    const out = logSafeRequest({
      Wrapper: {
        SecurityCredential: "LIVE",
        TaxPayerPIN: "A001234567X",
        CallBackURL: { Href: "https://h/cb/TOKEN" },
        billRefNumber: "INV-001", // deliberately NOT a secret
        Items: [{ PayerName: "Jane Doe", payerNumber: "254712345678", note: "ok" }],
      },
    });
    const w = out["Wrapper"] as Record<string, unknown>;
    expect(w["SecurityCredential"]).toBe("[REDACTED]");
    expect(w["TaxPayerPIN"]).toBe("[REDACTED]");
    expect(w["CallBackURL"]).toBe("[REDACTED]");
    expect(w["billRefNumber"]).toBe("INV-001");
    const item = (w["Items"] as Record<string, unknown>[])[0]!;
    expect(item["PayerName"]).toBe("[REDACTED]");
    expect(item["payerNumber"]).toBe("[REDACTED]");
    expect(item["note"]).toBe("ok");
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("LIVE");
    expect(blob).not.toContain("A001234567X");
    expect(blob).not.toContain("Jane Doe");
    expect(blob).not.toContain("TOKEN");
  });

  it("redacts the extended secret field set (password/consumerSecret/accessToken/token/authorization/apiKey/secret)", () => {
    const out = logSafeRequest({
      password: "live-password",
      consumerSecret: "live-secret",
      accessToken: "live-access-token",
      token: "live-token",
      authorization: "Bearer live-bearer",
      apiKey: "live-api-key",
      secret: "live-generic-secret",
      amount: 5,
    });
    for (const key of ["password", "consumerSecret", "accessToken", "token", "authorization", "apiKey", "secret"]) {
      expect(out[key], key).toBe("[REDACTED]");
    }
    expect(out["amount"]).toBe(5);
    const blob = JSON.stringify(out);
    for (const leaked of ["live-password", "live-secret", "live-access-token", "live-token", "live-bearer", "live-api-key", "live-generic-secret"]) {
      expect(blob).not.toContain(leaked);
    }
  });

  it("folds snake_case spellings onto the same redaction rules", () => {
    const out = logSafeRequest({
      access_token: "live-access-token",
      consumer_secret: "live-secret",
      api_key: "live-api-key",
      security_credential: "LIVE-CRED",
      tax_payer_pin: "A001234567X",
      call_back_url: "https://h/cb/TOKEN",
      result_url: "https://h/r/TOKEN",
      phone_number: "254712345678",
      token_type: "Bearer", // not a secret name — survives the fold
    });
    for (const key of ["access_token", "consumer_secret", "api_key", "security_credential", "tax_payer_pin", "call_back_url", "result_url", "phone_number"]) {
      expect(out[key], key).toBe("[REDACTED]");
    }
    expect(out["token_type"]).toBe("Bearer");
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("live-access-token");
    expect(blob).not.toContain("TOKEN");
    expect(blob).not.toContain("254712345678");
  });

  it("redacts numeric MSISDN-shaped leaves and MSISDN-shaped keys", () => {
    const out = logSafeRequest({
      note: 254712345678,
      other: 254112345678,
      amount: 250000,
      "254712345678": "value-under-msisdn-key",
      nested: { ref: 712345678 },
    });
    expect(out["note"]).toBe("[REDACTED]");
    expect(out["other"]).toBe("[REDACTED]");
    expect(out["amount"]).toBe(250000);
    expect(Object.keys(out)).not.toContain("254712345678");
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("254712345678");
    expect(blob).not.toContain("254112345678");
    // A bare 9-digit subscriber chunk is not a full MSISDN shape — untouched.
    expect((out["nested"] as Record<string, unknown>)["ref"]).toBe(712345678);
  });

  it("strips control characters from string leaves and from object keys", () => {
    const out = logSafeRequest({
      remarks: "line1\nline2\x1b[31mred\u200bzwsp",
      "bad\nkey\x07": "v",
    });
    expect(out["remarks"]).toBe("line1line2[31mredzwsp");
    expect(Object.keys(out)).toContain("badkey");
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("\n");
    expect(blob).not.toContain("\x1b");
    expect(blob).not.toContain("\u200b");
  });

  it("redacts non-plain containers (URL/Map/Buffer) instead of passing them through", () => {
    const out = logSafeRequest({
      homepage: new URL("https://example.com/cb/SECRET-TOKEN"),
      index: new Map([["password", "live-secret"]]),
      blob: Buffer.from("254712345678"),
      bytes: new Uint8Array([49, 50, 51]),
      when: new Date("2021-06-28T09:24:08Z"),
    });
    expect(out["homepage"]).toBe("[REDACTED]");
    expect(out["index"]).toBe("[REDACTED]");
    expect(out["blob"]).toBe("[REDACTED]");
    expect(out["bytes"]).toBe("[REDACTED]");
    // A Date renders as its (scrubbed) string form, never the live object.
    expect(typeof out["when"]).toBe("string");
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("SECRET-TOKEN");
    expect(blob).not.toContain("live-secret");
    expect(blob).not.toContain("254712345678");
  });

  it("does not pollute Object.prototype when an own __proto__ key is present", () => {
    const hostile = JSON.parse('{"__proto__":{"polluted":"yes"},"remarks":"ok"}') as Record<string, unknown>;
    const out = logSafeRequest(hostile);
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect((out as { polluted?: unknown }).polluted).toBeUndefined();
    expect(Object.getPrototypeOf(out)).toBe(Object.prototype);
    expect(out["remarks"]).toBe("ok");
    // The __proto__ key itself is preserved as an own data property (safely).
    expect(Object.prototype.hasOwnProperty.call(out, "__proto__")).toBe(true);
    const nested = logSafeRequest({ wrapper: JSON.parse('{"__proto__":{"polluted":"yes"}}') });
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(Object.getPrototypeOf(nested["wrapper"])).toBe(Object.prototype);
  });

  it("does not throw when a property getter throws", () => {
    const req = {
      amount: 5,
      get remarks(): string {
        throw new Error("getter boom");
      },
      nested: {
        get broken(): string {
          throw new Error("nested getter boom");
        },
        ok: "fine",
      },
    };
    let out: Record<string, unknown> | undefined;
    expect(() => {
      out = logSafeRequest(req);
    }).not.toThrow();
    expect(out?.["amount"]).toBe(5);
    expect(out?.["remarks"]).toBe("[unreadable]");
    expect((out?.["nested"] as Record<string, unknown>)["broken"]).toBe("[unreadable]");
    expect((out?.["nested"] as Record<string, unknown>)["ok"]).toBe("fine");
    // A throwing getter on a redacted field never even needs its value read.
    const secretGetter = {
      get securityCredential(): string {
        throw new Error("secret getter boom");
      },
    };
    expect(() => logSafeRequest(secretGetter)).not.toThrow();
    expect(logSafeRequest(secretGetter)["securityCredential"]).toBe("[REDACTED]");
  });

  it("breaks cycles without throwing and never mutates the caller's nested data", () => {
    const req: Record<string, unknown> = { amount: 1, nested: { securityCredential: "LIVE" } };
    req["self"] = req;
    (req["nested"] as Record<string, unknown>)["back"] = req;
    const out = logSafeRequest(req);
    expect(out["self"]).toBe("[CIRCULAR]");
    expect((out["nested"] as Record<string, unknown>)["back"]).toBe("[CIRCULAR]");
    expect((out["nested"] as Record<string, unknown>)["securityCredential"]).toBe("[REDACTED]");
    // The original object is untouched by the deep copy.
    expect(req["self"]).toBe(req);
    expect((req["nested"] as Record<string, unknown>)["securityCredential"]).toBe("LIVE");
  });
});
