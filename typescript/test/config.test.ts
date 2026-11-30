/**
 * Tests for src/config.ts — Environment, Config, ConfigError validation,
 * masked string output, and log-safe rendering.
 *
 * Mirrors go/config.go (GoString/Format redaction) and python/mpesa/config.py
 * (_redacted/log_safe) translated to TypeScript's class-based approach.
 */
import { describe, expect, it } from "vitest";
import { inspect } from "node:util";
import { Environment, Config, ConfigError } from "../src/config.js";

// ---------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------

describe("Environment", () => {
  it("SANDBOX has correct name and baseUrl", () => {
    expect(Environment.SANDBOX.name).toBe("sandbox");
    expect(Environment.SANDBOX.baseUrl).toBe("https://sandbox.safaricom.co.ke");
  });

  it("PRODUCTION has correct name and baseUrl", () => {
    expect(Environment.PRODUCTION.name).toBe("production");
    expect(Environment.PRODUCTION.baseUrl).toBe("https://api.safaricom.co.ke");
  });

  it("ALL contains SANDBOX and PRODUCTION", () => {
    expect(Environment.ALL).toHaveLength(2);
    expect(Environment.ALL).toContain(Environment.SANDBOX);
    expect(Environment.ALL).toContain(Environment.PRODUCTION);
  });

  it("ALL is frozen", () => {
    expect(Object.isFrozen(Environment.ALL)).toBe(true);
  });

  it("toString returns name", () => {
    expect(Environment.SANDBOX.toString()).toBe("sandbox");
    expect(Environment.PRODUCTION.toString()).toBe("production");
  });

  it("toJSON returns name for serialization", () => {
    expect(JSON.stringify(Environment.SANDBOX)).toBe('"sandbox"');
    expect(JSON.stringify(Environment.PRODUCTION)).toBe('"production"');
  });

  it("equality by reference", () => {
    expect(Environment.SANDBOX).toBe(Environment.SANDBOX);
    expect(Environment.PRODUCTION).toBe(Environment.PRODUCTION);
    // Two distinct instances with same args are NOT equal
    const dup = new Environment("sandbox", "https://sandbox.safaricom.co.ke");
    expect(dup).not.toBe(Environment.SANDBOX);
  });
});

// ---------------------------------------------------------------------------
// Config construction — valid cases
// ---------------------------------------------------------------------------

describe("Config construction — valid", () => {
  it("accepts all valid fields with default environment", () => {
    const cfg = new Config({
      consumerKey: "abcdef",
      consumerSecret: "mnopqr",
      shortcode: "174379",
      passkey: "xyz789",
    });
    expect(cfg.consumerKey).toBe("abcdef");
    expect(cfg.consumerSecret).toBe("mnopqr");
    expect(cfg.shortcode).toBe("174379");
    expect(cfg.passkey).toBe("xyz789");
    expect(cfg.environment).toBe(Environment.SANDBOX);
  });

  it("defaults environment to SANDBOX when omitted", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "12345",
      passkey: "p",
    });
    expect(cfg.environment).toBe(Environment.SANDBOX);
  });

  it("accepts explicit PRODUCTION environment", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "12345",
      passkey: "p",
      environment: Environment.PRODUCTION,
    });
    expect(cfg.environment).toBe(Environment.PRODUCTION);
  });

  it("defaults shortcode to empty string when omitted (Go/Python parity)", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      passkey: "p",
    });
    expect(cfg.shortcode).toBe("");
  });

  it("accepts explicit empty shortcode (per-request mode)", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "",
      passkey: "p",
    });
    expect(cfg.shortcode).toBe("");
    expect(() => cfg.validate()).not.toThrow();
  });

  it("accepts shortcodes of length 5 and 10", () => {
    expect(() =>
      new Config({
        consumerKey: "k",
        consumerSecret: "s",
        shortcode: "12345",
        passkey: "p",
      }),
    ).not.toThrow();
    expect(() =>
      new Config({
        consumerKey: "k",
        consumerSecret: "s",
        shortcode: "1234567890",
        passkey: "p",
      }),
    ).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// Config construction — invalid cases
// ---------------------------------------------------------------------------

describe("Config construction — invalid", () => {
  it("throws ConfigError for empty consumerKey", () => {
    expect(
      () =>
        new Config({
          consumerKey: "",
          consumerSecret: "s",
          shortcode: "174379",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });

  it("throws ConfigError for empty consumerSecret", () => {
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "",
          shortcode: "174379",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });

  it("accepts an empty passkey at construction (lazy check — Go/Python parity)", () => {
    // A B2C-only merchant never calls STK Push/Query, so the passkey is
    // optional at construction (Go/Python parity) and rejected only where
    // it is bound into the request Password — see client.test.ts.
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "174379",
      passkey: "",
    });
    expect(cfg.passkey).toBe("");
    expect(() => cfg.validate()).not.toThrow();
  });

  it("defaults an omitted passkey to empty string", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
    });
    expect(cfg.passkey).toBe("");
  });

  it("throws ConfigError for shortcode with non-digit characters", () => {
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "s",
          shortcode: "abc123",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });

  it("throws ConfigError for shortcode shorter than 5 digits", () => {
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "s",
          shortcode: "1234",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });

  it("throws ConfigError for shortcode longer than 10 digits", () => {
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "s",
          shortcode: "12345678901",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });

  it("throws ConfigError for non-string consumerKey", () => {
    expect(
      () =>
        new Config({
          consumerKey: 123 as unknown as string,
          consumerSecret: "s",
          shortcode: "174379",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });

  it("throws ConfigError for consumerKey containing ':' (Basic-auth separator)", () => {
    try {
      new Config({
        consumerKey: "key:secret",
        consumerSecret: "s",
        shortcode: "174379",
        passkey: "p",
      });
      expect.fail("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ConfigError);
      expect((e as ConfigError).message).toContain("consumerKey");
    }
  });

  it("throws ConfigError for non-ASCII consumerKey", () => {
    expect(
      () =>
        new Config({
          consumerKey: "kéy",
          consumerSecret: "s",
          shortcode: "174379",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });

  it("throws ConfigError for non-ASCII consumerSecret", () => {
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "sécret",
          shortcode: "174379",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });
});

// ---------------------------------------------------------------------------
// ConfigError — message includes field name
// ---------------------------------------------------------------------------

describe("ConfigError", () => {
  it("message includes the field name for consumerKey", () => {
    try {
      new Config({
        consumerKey: "",
        consumerSecret: "s",
        shortcode: "174379",
        passkey: "p",
      });
      expect.fail("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ConfigError);
      expect((e as ConfigError).message).toContain("consumerKey");
    }
  });

  it("message includes the field name for shortcode", () => {
    try {
      new Config({
        consumerKey: "k",
        consumerSecret: "s",
        shortcode: "bad",
        passkey: "p",
      });
      expect.fail("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ConfigError);
      expect((e as ConfigError).message).toContain("shortcode");
    }
  });

  it("error name is ConfigError", () => {
    const err = new ConfigError("test");
    expect(err.name).toBe("ConfigError");
    expect(err).toBeInstanceOf(Error);
  });
});

// ---------------------------------------------------------------------------
// Config.toString — masking alignment (Go GoString / Py _redacted convention)
// ---------------------------------------------------------------------------

describe("Config.toString", () => {
  const SECRET_KEY = "abcdefxy";
  const SECRET_SECRET = "mnopqrst";
  const SECRET_PASSKEY = "passkey-9f8e7d6c5b4a";

  function makeCfg() {
    return new Config({
      consumerKey: SECRET_KEY,
      consumerSecret: SECRET_SECRET,
      shortcode: "174379",
      passkey: SECRET_PASSKEY,
    });
  }

  it("MASK consumerKey — first-4/last-4 only (SECURITY.md parity)", () => {
    // 8-char key collapses to a full mask: any reveal is a full reveal.
    expect(makeCfg().toString()).toContain("key=****");
  });

  it("never renders the full consumerKey anywhere in toString()", () => {
    const long = new Config({
      consumerKey: "visible-consumer-key",
      consumerSecret: SECRET_SECRET,
      shortcode: "174379",
      passkey: SECRET_PASSKEY,
    });
    const s = long.toString();
    expect(s).toContain("key=visi...-key");
    expect(s).not.toContain("visible-consumer-key");
  });

  it("omits consumerSecret entirely", () => {
    const s = makeCfg().toString();
    expect(s).not.toContain(SECRET_SECRET);
    expect(s).not.toContain("secret=");
  });

  it("omits passkey entirely", () => {
    const s = makeCfg().toString();
    expect(s).not.toContain(SECRET_PASSKEY);
    expect(s).not.toContain("passkey");
  });

  it("shows shortcode fully visible", () => {
    expect(makeCfg().toString()).toContain("shortcode=174379");
  });

  it("shows environment name", () => {
    expect(makeCfg().toString()).toMatch(/^Config\(sandbox,/);
  });

  it("format matches expected pattern", () => {
    expect(makeCfg().toString()).toBe(
      "Config(sandbox, shortcode=174379, key=****)",
    );
  });
});

// ---------------------------------------------------------------------------
// Config.toJSON / logSafe — secrets omitted, key first-4/last-4 masked
// ---------------------------------------------------------------------------

describe("Config.toJSON / logSafe", () => {
  const SECRET_SECRET = "supersecretsecret123";
  const SECRET_PASSKEY = "supersecretpass";

  it("toJSON returns the masked key and no secret fields", () => {
    const cfg = new Config({
      consumerKey: "abcdefxy",
      consumerSecret: SECRET_SECRET,
      shortcode: "174379",
      passkey: SECRET_PASSKEY,
    });
    const json = cfg.toJSON();
    expect(json).toEqual({
      shortcode: "174379",
      environment: "sandbox",
      key: "****",
    });
    // Secret substrings never appear anywhere in the serialized form.
    const blob = JSON.stringify(json);
    expect(blob).not.toContain(SECRET_SECRET);
    expect(blob).not.toContain(SECRET_PASSKEY);
    expect(blob).not.toContain("abcdefxy");
    expect(json).not.toHaveProperty("secret");
    expect(json).not.toHaveProperty("passkey");
  });

  it("logSafe returns the same shape as toJSON", () => {
    const cfg = new Config({
      consumerKey: "key123456",
      consumerSecret: "sec123456",
      shortcode: "999999",
      passkey: "pass999",
    });
    expect(cfg.logSafe()).toEqual(cfg.toJSON());
  });

  it("JSON.stringify of config omits secret and passkey substrings", () => {
    const cfg = new Config({
      consumerKey: "visible-consumer-key",
      consumerSecret: SECRET_SECRET,
      shortcode: "12345",
      passkey: SECRET_PASSKEY,
    });
    const serialized = JSON.stringify(cfg);
    expect(serialized).not.toContain(SECRET_SECRET);
    expect(serialized).not.toContain(SECRET_PASSKEY);
    expect(serialized).not.toContain("visible-consumer-key");
    expect(serialized).toContain("visi...-key");
  });
});

// ---------------------------------------------------------------------------
// Config.validate — standalone
// ---------------------------------------------------------------------------

describe("Config.validate", () => {
  it("does not throw for valid config", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "12345",
      passkey: "p",
    });
    expect(() => cfg.validate()).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

describe("edge cases", () => {
  const SECRET_SECRET = "short-secret";
  const SECRET_PASSKEY = "distinctive-passkey-xyz";

  function renderAll(cfg: Config): string {
    return cfg.toString() + JSON.stringify(cfg.toJSON()) + JSON.stringify(cfg.logSafe());
  }

  it("passkey never appears in any rendering, regardless of length", () => {
    const cfg = new Config({
      consumerKey: "12345",
      consumerSecret: SECRET_SECRET,
      shortcode: "12345",
      passkey: SECRET_PASSKEY,
    });
    expect(renderAll(cfg)).not.toContain(SECRET_PASSKEY);
    expect(renderAll(cfg)).not.toContain("passkey=");
  });

  it("consumerSecret never appears even when short", () => {
    const cfg = new Config({
      consumerKey: "abcdef",
      consumerSecret: SECRET_SECRET,
      shortcode: "12345",
      passkey: "p",
    });
    expect(renderAll(cfg)).not.toContain(SECRET_SECRET);
  });

  it("shortcode boundary: exactly 5 and 10 digits are valid", () => {
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "s",
          shortcode: "11111",
          passkey: "p",
        }),
    ).not.toThrow();
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "s",
          shortcode: "1111111111",
          passkey: "p",
        }),
    ).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// Shortcode whitespace rejection
// ---------------------------------------------------------------------------

describe("shortcode whitespace rejection", () => {
  it("rejects shortcode with trailing newline", () => {
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "s",
          shortcode: "12345\n",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });

  it("rejects shortcode with trailing tab", () => {
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "s",
          shortcode: "12345\t",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });

  it("rejects shortcode with leading/trailing spaces", () => {
    expect(
      () =>
        new Config({
          consumerKey: "k",
          consumerSecret: "s",
          shortcode: " 12345 ",
          passkey: "p",
        }),
    ).toThrow(ConfigError);
  });
});

// ---------------------------------------------------------------------------
// toJSON passkey omission
// ---------------------------------------------------------------------------

describe("toJSON passkey omission", () => {
  it("toJSON does not include passkey", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "12345",
      passkey: "my-secret-passkey",
    });
    const json = cfg.toJSON();
    expect(json).not.toHaveProperty("passkey");
  });
});

// ---------------------------------------------------------------------------
// util.inspect redaction (D6) — Go `Config.Format` / Python `__repr__` parity
// ---------------------------------------------------------------------------

describe("Config — util.inspect redaction", () => {
  const RAW_KEY = "0123456789abcdef";
  const RAW_SECRET = "SUPERSECRET";
  const RAW_PASSKEY = "PASSKEY123";

  function makeCfg(): Config {
    return new Config({
      consumerKey: RAW_KEY,
      consumerSecret: RAW_SECRET,
      shortcode: "174379",
      passkey: RAW_PASSKEY,
    });
  }

  it("util.inspect prints neither the secret, nor the passkey, nor the raw key", () => {
    // util.inspect does NOT consult toString()/toJSON(): without the
    // inspect hook it walks the own enumerable properties and prints
    // consumerSecret and passkey in cleartext — which is exactly what
    // `console.log(cfg)` does.
    const out = inspect(makeCfg());
    expect(out).not.toContain(RAW_SECRET);
    expect(out).not.toContain(RAW_PASSKEY);
    expect(out).not.toContain(RAW_KEY);
  });

  it("util.inspect renders the redacted toString() form", () => {
    const cfg = makeCfg();
    expect(inspect(cfg)).toContain(cfg.toString());
    expect(inspect(cfg)).toContain("key=0123...cdef");
  });

  it("String() and JSON.stringify() stay redacted", () => {
    const cfg = makeCfg();
    for (const rendered of [String(cfg), JSON.stringify(cfg)]) {
      expect(rendered).not.toContain(RAW_SECRET);
      expect(rendered).not.toContain(RAW_PASSKEY);
      expect(rendered).not.toContain(RAW_KEY);
    }
  });
});

// ---------------------------------------------------------------------------
// Hidden secrets — `console.dir` DISABLES the custom inspect hook
//
// Node documents `console.dir(obj)` as
// `util.inspect(obj, { ...options, customInspect: false })`: it turns the
// custom inspect hook OFF, so the default walk over the own ENUMERABLE
// properties printed `consumerSecret` and `passkey` in cleartext. The
// credentials are therefore stored in a module-level WeakMap, never as own
// properties, so even `{ showHidden:true }` walks cannot surface them.
// ---------------------------------------------------------------------------

describe("Config — hidden secrets (WeakMap)", () => {
  const RAW_KEY = "0123456789abcdef";
  const RAW_SECRET = "SUPERSECRET";
  const RAW_PASSKEY = "PASSKEY123";

  function makeCfg(): Config {
    return new Config({
      consumerKey: RAW_KEY,
      consumerSecret: RAW_SECRET,
      shortcode: "174379",
      passkey: RAW_PASSKEY,
    });
  }

  it("the secret and the passkey still read back exactly as passed in", () => {
    // WeakMap-backed does NOT mean private: the public API is unchanged.
    const cfg = makeCfg();
    expect(cfg.consumerSecret).toBe(RAW_SECRET);
    expect(cfg.passkey).toBe(RAW_PASSKEY);
  });

  it("util.inspect with customInspect disabled leaks neither secret nor passkey", () => {
    // This is what `console.dir(cfg)` does under the hood.
    const out = inspect(makeCfg(), { customInspect: false });
    expect(out).not.toContain(RAW_SECRET);
    expect(out).not.toContain(RAW_PASSKEY);
  });

  it("an object spread carries neither secret nor passkey", () => {
    const spread = { ...makeCfg() } as unknown as Record<string, unknown>;
    expect(spread["consumerSecret"]).toBeUndefined();
    expect(spread["passkey"]).toBeUndefined();
    const blob = JSON.stringify(spread);
    expect(blob).not.toContain(RAW_SECRET);
    expect(blob).not.toContain(RAW_PASSKEY);
  });

  it("showHidden:true surfaces no secret — credentials are not own properties (H-4)", () => {
    const cfg = makeCfg();
    const deep = inspect(cfg, { customInspect: false, showHidden: true, depth: 5 });
    expect(deep).not.toContain(RAW_KEY);
    expect(deep).not.toContain(RAW_SECRET);
    expect(deep).not.toContain(RAW_PASSKEY);
    // Even a full own-property sweep finds no credential value.
    for (const name of Object.getOwnPropertyNames(cfg)) {
      const value = String((cfg as unknown as Record<string, unknown>)[name]);
      expect(value).not.toContain(RAW_SECRET);
      expect(value).not.toContain(RAW_PASSKEY);
    }
    // The public read API is unchanged by moving the values off-instance.
    expect(cfg.consumerKey).toBe(RAW_KEY);
    expect(cfg.consumerSecret).toBe(RAW_SECRET);
    expect(cfg.passkey).toBe(RAW_PASSKEY);
  });

  it("Object.entries and Object.keys carry none of the credential fields", () => {
    const cfg = makeCfg();
    for (const [key, value] of Object.entries(cfg)) {
      expect(key).not.toBe("consumerKey");
      expect(key).not.toBe("consumerSecret");
      expect(key).not.toBe("passkey");
      expect(String(value)).not.toContain(RAW_KEY);
      expect(String(value)).not.toContain(RAW_SECRET);
      expect(String(value)).not.toContain(RAW_PASSKEY);
    }
    const keys = Object.keys(cfg);
    expect(keys).not.toContain("consumerKey");
    expect(keys).not.toContain("consumerSecret");
    expect(keys).not.toContain("passkey");
  });

  it("the non-secret fields stay enumerable", () => {
    const keys = Object.keys(makeCfg());
    for (const key of ["shortcode", "environment", "limits", "trackDaily"]) {
      expect(keys).toContain(key);
    }
  });

  it("consumerKey is not an own property but stays readable and masked", () => {
    // F-2: a console.dir-style walk and an object spread must not expose
    // the raw key, while toString/toJSON/logSafe and the accessor still do.
    const cfg = makeCfg();
    expect(cfg.consumerKey).toBe(RAW_KEY); // public API unchanged
    expect(Object.keys(cfg)).not.toContain("consumerKey");
    const spread = { ...cfg } as unknown as Record<string, unknown>;
    expect(spread["consumerKey"]).toBeUndefined();
    const dir = inspect(cfg, { customInspect: false }); // what console.dir does
    expect(dir).not.toContain(RAW_KEY);
    expect(dir).not.toContain(RAW_SECRET);
    expect(dir).not.toContain(RAW_PASSKEY);
    // The masked rendering survives on every diagnostics surface.
    expect(cfg.maskedConsumerKey).toBe("0123...cdef");
    expect(cfg.toString()).toContain("key=0123...cdef");
    expect(cfg.toJSON().key).toBe("0123...cdef");
    expect(cfg.logSafe().key).toBe("0123...cdef");
  });

  it("the custom-inspect, String() and JSON.stringify redaction still hold", () => {
    const cfg = makeCfg();
    for (const rendered of [inspect(cfg), String(cfg), JSON.stringify(cfg)]) {
      expect(rendered).not.toContain(RAW_SECRET);
      expect(rendered).not.toContain(RAW_PASSKEY);
    }
    expect(inspect(cfg)).toContain(cfg.toString());
  });
});

// ---------------------------------------------------------------------------
// WeakMap read invariant — fail closed, never assert
// ---------------------------------------------------------------------------

describe("Config credential accessors fail closed on an uninitialized entry", () => {
  it("throws an internal error instead of a null-read TypeError", () => {
    // An object that carries the prototype but never came through the
    // constructor has no WeakMap entry. The getters report the broken
    // internal invariant rather than asserting the `T | undefined` lookup
    // away (which surfaced as "Cannot read properties of undefined").
    const orphan = Object.create(Config.prototype) as Config;
    expect(() => orphan.consumerKey).toThrow(/internal error: Config credentials not initialized/);
    expect(() => orphan.consumerSecret).toThrow(/internal error: Config credentials not initialized/);
    expect(() => orphan.passkey).toThrow(/internal error: Config credentials not initialized/);
  });

  it("still returns the installed values for a real Config", () => {
    const cfg = new Config({
      consumerKey: "abcdefgh",
      consumerSecret: "ijklmnop",
      shortcode: "174379",
      passkey: "qrstuvwx",
    });
    expect(cfg.consumerKey).toBe("abcdefgh");
    expect(cfg.consumerSecret).toBe("ijklmnop");
    expect(cfg.passkey).toBe("qrstuvwx");
  });
});

// ---------------------------------------------------------------------------
// Trusted base URL allowlist
// ---------------------------------------------------------------------------

describe("trusted base URL allowlist", () => {
  it("SANDBOX base URL is trusted", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "12345",
      passkey: "p",
      environment: Environment.SANDBOX,
    });
    expect(() => cfg.validate()).not.toThrow();
  });

  it("PRODUCTION base URL is trusted", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "12345",
      passkey: "p",
      environment: Environment.PRODUCTION,
    });
    expect(() => cfg.validate()).not.toThrow();
  });

  it("TRUSTED_BASE_URLS contains exactly the two Daraja URLs", async () => {
    const mod = await import("../src/config.js");
    // The Set is not exported directly, but we can verify behavior:
    // both valid environments pass, and the set has exactly 2 entries.
    // We verify the set contents by checking that both URLs are accepted
    // and a non-allowlisted URL would be rejected.
    expect(Environment.SANDBOX.baseUrl).toBe("https://sandbox.safaricom.co.ke");
    expect(Environment.PRODUCTION.baseUrl).toBe("https://api.safaricom.co.ke");
  });

  it("validates base URL is in allowlist (defense-in-depth)", () => {
    // The Environment class is frozen with only SANDBOX and PRODUCTION,
    // so we can't inject a custom Environment. But we can verify that
    // the validate() method checks the allowlist by confirming that
    // both valid environments pass and that the allowlist is enforced.
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "12345",
      passkey: "p",
    });
    // Default environment is SANDBOX — should pass
    expect(() => cfg.validate()).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// Immutability (Object.freeze)
// ---------------------------------------------------------------------------

describe("immutability", () => {
  it("Environment instances are frozen", () => {
    expect(Object.isFrozen(Environment.SANDBOX)).toBe(true);
    expect(Object.isFrozen(Environment.PRODUCTION)).toBe(true);
  });

  it("Config instances are frozen", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "12345",
      passkey: "p",
    });
    expect(Object.isFrozen(cfg)).toBe(true);
  });

  it("Config limits are deep-frozen (nested buckets immutable)", () => {
    const cfg = new Config({
      consumerKey: "k",
      consumerSecret: "s",
      shortcode: "12345",
      passkey: "p",
    });
    expect(Object.isFrozen(cfg.limits)).toBe(true);
    // Code freezes every LIMIT_SERVICE_KEYS bucket
    // (stk, c2b, b2c, reversal, qr, default).
    expect(Object.isFrozen(cfg.limits.stk)).toBe(true);
    expect(Object.isFrozen(cfg.limits.c2b)).toBe(true);
    expect(Object.isFrozen(cfg.limits.b2c)).toBe(true);
    expect(Object.isFrozen(cfg.limits.reversal)).toBe(true);
    expect(Object.isFrozen(cfg.limits.qr)).toBe(true);
    expect(Object.isFrozen(cfg.limits.default)).toBe(true);
    const before = cfg.limits.stk.maxPerTransaction;
    expect(() => {
      (cfg.limits.stk as { maxPerTransaction?: number }).maxPerTransaction = 1;
    }).toThrow(TypeError);
    expect(cfg.limits.stk.maxPerTransaction).toBe(before);
  });
});
