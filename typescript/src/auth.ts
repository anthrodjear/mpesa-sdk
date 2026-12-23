/**
 * OAuth token caching with generation-guarded refresh — TS mirror of
 * go/client.go (token cache + generation guard) and python/mpesa/auth.py
 * (TokenManager class). Daraja invalidates ALL outstanding tokens when any
 * app mints a new one (TTL ~3600s), so this manager caches one bearer per
 * process, refreshes eagerly before expiry, and resolves 401.003.01 through
 * a generation counter so concurrent callers never stampede the OAuth
 * endpoint across replicas.
 *
 * The documented pairing primitive for 401 recovery is
 * {@link TokenManager.getTokenWithGen}.
 *
 * **Single-flight**: The first stale caller performs the OAuth round-trip;
 * concurrent stale callers await the same Promise (TS natural dedup —
 * no explicit lock needed like Python's threading.Lock).
 *
 * **Wall-clock freshness**: Tokens are refreshed when the wall clock
 * passes `fetchedAt + (expiresIn - 60s)`, clamped to [60s, 50min].
 * This avoids both the late-refresh stampede and the early-refresh waste.
 *
 * @example
 * ```ts
 * const tm = new TokenManager({
 *   baseUrl: "https://sandbox.safaricom.co.ke",
 *   consumerKey: process.env.MPESA_CONSUMER_KEY!,
 *   consumerSecret: process.env.MPESA_CONSUMER_SECRET!,
 * });
 * const token = await tm.getToken(); // cached or fresh
 * ```
 * @see {@link getAccessToken} for a one-shot convenience wrapper.
 * @packageDocumentation
 */

import {
  ClientClosedError,
  MpesaDecodeError,
  MpesaError,
  NotDispatchedError,
  decodeJsonObject,
  isNotDispatchedError,
} from "./errors.js";
export { ClientClosedError, NotDispatchedError, isNotDispatchedError };
import { ConfigError, TRUSTED_BASE_URLS, normalizeBaseUrl } from "./config.js";
import { readBodyBounded, bodyTooLargeError } from "./_bounded-read.js";
import { MAX_TIMEOUT_MS, parseStrictContentLength } from "./_http-shared.js";
import { emitSecurityEvent } from "./types.js";
import { assertTLSVerificationEnabled } from "./tls-guard.js";

/**
 * TokenManager secret fields live HERE, never on the instance:
 * `console.dir(tm, { showHidden:true })` walks all own properties, including
 * non-enumerable ones. Prototype accessors below keep read-back unchanged.
 */
type TokenManagerSecrets = {
  consumerKey: string;
  consumerSecret: string;
  token: string | null;
};

const TM_SECRETS = new WeakMap<TokenManager, TokenManagerSecrets>();

/**
 * WeakMap read that fails CLOSED instead of asserting.
 *
 * The constructor installs the entry before any accessor can run (and before
 * the instance is used at all), so a miss means an accessor was invoked on an
 * object that never came through that constructor — a broken internal
 * invariant. Throwing here keeps the `_consumerKey` / `_consumerSecret` /
 * `_token` accessors honest without a non-null assertion on a lookup whose
 * type is `T | undefined`.
 */
function secretsOf(tm: TokenManager): TokenManagerSecrets {
  const entry = TM_SECRETS.get(tm);
  if (entry === undefined) {
    throw new Error(
      "mpesa: internal error: TokenManager credentials not initialized (constructed outside this module?)",
    );
  }
  return entry;
}

// ─── Constants ────────────────────────────────────────────────────────────────

/** OAuth endpoint path (docs/apis/oauth.md). */
const OAUTH_PATH = "/oauth/v1/generate?grant_type=client_credentials";

/** Credential validation error prefix. */
const CREDENTIALS_MSG =
  "mpesa: Config.ConsumerKey and Config.ConsumerSecret are required before calling any endpoint";

/** Max response body size (1 MiB, parity: go `_MAX_BODY_BYTES`). */
const MAX_BODY_BYTES = 1 << 20;

/** Default OAuth request timeout (30s). */
const DEFAULT_TIMEOUT_MS = 30_000;

/** Consecutive-failure threshold before throttling (Go `refreshFailures >= 3` parity). */
const REFRESH_FAILURE_THRESHOLD = 3;

/** Minimum time between OAuth refresh attempts after failures (Go `refreshRateLimit = 5s` parity). */
const REFRESH_RATE_LIMIT_MS = 5_000;

/**
 * Default monotonic clock for the refresh gate. `performance.now()` is
 * monotonic (immune to NTP steps) and available in every supported runtime
 * (Node >= 16); `Date.now()` is only a fallback for exotic embedders.
 */
const defaultMonotonicNow: () => number =
  typeof performance !== "undefined" && typeof performance.now === "function"
    ? () => performance.now()
    : () => Date.now();

/**
 * A bearer token paired with the generation it was minted under. The pair
 * is captured inside the mint's critical section (immediately after
 * `_generation++`) and carried through the whole refresh chain, so every
 * waiter receives a coherent snapshot even if another forced refresh
 * commits before that waiter resumes from its `await`.
 *
 * Go/Python capture the generation together with the token at the same
 * point; TypeScript must NOT re-read `_generation` after an `await`.
 */
type TokenSnapshot = [token: string, generation: number];

/**
 * Bounded response-body reader lives in `./_bounded-read.js` (shared with
 * client.ts — single implementation, tree-shake friendly).
 */

// ─── Errors ───────────────────────────────────────────────────────────────────
//
// `NotDispatchedError`, `ClientClosedError` and `isNotDispatchedError` live in
// `errors.ts` (cycle-free) and are re-exported above so `auth.js` consumers
// keep the same import surface. `ClientClosedError extends NotDispatchedError`
// so closed-client guards stay `instanceof NotDispatchedError`.

// ─── Refresh cadence ──────────────────────────────────────────────────────────

/**
 * Eager refresh window: TTL minus 60s safety, clamped to [60s, 50min].
 * At or below the 60s margin the window is half the TTL (1s floor), because
 * a 60s floor would serve the bearer past its real expiry. Unknown/zero
 * TTLs fall back to the 50-minute cadence.
 *
 * NaN-safe by construction: a non-finite `expiresInSec` (garbage string,
 * `1e999` → Infinity) MUST map to the 50-minute fallback, because
 * `Math.max(MIN, Math.min(MAX, NaN))` is NaN and `now + NaN` is NaN —
 * `now < NaN` is false, so the freshness fast path would NEVER cache and
 * every call would re-mint (each mint invalidates prior tokens → 401.003.01
 * storm).
 *
 * Go calls this `refreshCadence`; Python inlines the same formula.
 *
 * @param expiresInSec - Raw wire value from `expires_in` (string or number).
 * @returns Cadence in milliseconds.
 */
function refreshCadence(expiresInSec: number): number {
  // 60s floor (cross-SDK decision): a sub-minute cadence re-mints far
  // more often than Daraja's token invalidation semantics justify.
  const MIN = 60_000;
  const MAX = 50 * 60_000;
  const SAFETY = 60_000;
  if (!Number.isFinite(expiresInSec) || expiresInSec <= 0) return MAX;
  // A 60s floor is safe only when the TTL is longer than the safety margin.
  // For shorter TTLs, refresh at half the real lifetime (1s floor) so the
  // cached bearer is never served after it has actually expired.
  if (expiresInSec * 1000 <= SAFETY) {
    return Math.max(1000, (expiresInSec * 1000) / 2);
  }
  const ms = expiresInSec * 1000 - SAFETY;
  return Math.max(MIN, Math.min(MAX, ms));
}

/**
 * Normalize the wire `expires_in` to a usable seconds value.
 *
 * Daraja sends a string (`"3599"`), a number (`120`), or garbage. Every
 * unusable outcome — non-numeric or trailing-garbage strings (strict full
 * string digit gate), fractional/exponent strings (`"120.0"`, `"1e3"`),
 * `1e999` (JSON → Infinity), ±Infinity, and fractional or unsafe bare
 * numbers (`1.5`, `1e30` — C4 grammar: one strict-int grammar for both
 * engines; Go/Py bare-fractional parity) — becomes 0, which
 * {@link refreshCadence} already maps to the documented 50-minute fallback.
 * The same 0 covers a MISSING field (documented fallback, keep it).
 *
 * @param raw - Raw `expires_in` value from the decoded OAuth body.
 * @returns Finite seconds, or 0 for absent/unusable values.
 */
function normalizeExpiresIn(raw: unknown): number {
  // Bare numbers must be INTEGRAL safe integers: a fractional 1.5 would
  // otherwise mint a ~1s cadence (sub-safety-margin branch) and storm
  // Daraja's token invalidation; 1e30/non-finite are equally unusable.
  if (typeof raw === "number") return Number.isSafeInteger(raw) ? raw : 0;
  if (typeof raw === "string") {
    // Full-string parse, NOT parseInt: parseInt("3599garbage") === 3599
    // would turn a malformed TTL into a working token with a false expiry.
    // Anything not a plain signed ASCII integer maps to 0 (fallback cadence),
    // matching Python's coerce_int regex gate.
    const text = raw.trim();
    if (!/^[+-]?[0-9]+$/.test(text)) return 0;
    const parsed = Number(text);
    return Number.isSafeInteger(parsed) ? parsed : 0;
  }
  return 0;
}

// ─── TokenManager ─────────────────────────────────────────────────────────────

/**
 * Options for constructing a {@link TokenManager}.
 *
 * @property baseUrl - API base URL (e.g. `"https://sandbox.safaricom.co.ke"`).
 * @property consumerKey - OAuth consumer key (non-empty, ASCII, no colon).
 * @property consumerSecret - OAuth consumer secret (non-empty, ASCII).
 * @property timeoutMs - Per-request timeout in milliseconds (default 30s).
 * @property now - Injectable clock for testing (default `Date.now`).
 */
export interface TokenManagerOptions {
  readonly baseUrl: string;
  readonly consumerKey: string;
  readonly consumerSecret: string;
  readonly timeoutMs?: number;
  /** Wall clock: token freshness/expiry only. */
  readonly now?: () => number;
  /**
   * Monotonic clock for the refresh rate-limit gate ONLY (never for expiry).
   * Go parity: `go/client.go` stamps the gate with a raw `time.Now()`
   * monotonic reading — "never cfg.Now()" — so an NTP backward step cannot
   * spuriously re-arm the gate. Defaults to `performance.now()` where
   * available (Node >= 16), falling back to `Date.now()`.
   */
  readonly monotonicNow?: () => number;
  readonly fetch?: typeof globalThis.fetch;
}

/**
 * Concurrency-safe bearer cache for one Daraja environment.
 *
 * Create one per environment and share it. Refresh is single-flight via a
 * shared in-flight Promise: the first stale caller performs the OAuth
 * round-trip and concurrent stale callers await that same Promise (no
 * explicit lock — see {@link TokenManager._doRefresh}). Requesting a token
 * invalidates every previously issued one, so exactly one mint per refresh
 * window is required; awaiting the shared Promise gives that without
 * blocking unrelated callers with a held write lock.
 *
 * @example
 * ```ts
 * const tm = new TokenManager({
 *   baseUrl: "https://sandbox.safaricom.co.ke",
 *   consumerKey: "key", consumerSecret: "secret",
 * });
 * const token = await tm.getToken();
 * ```
 */
export class TokenManager {
  private readonly _baseUrl: string;
  private readonly _timeoutMs: number;
  private readonly _now: () => number;
  /** Monotonic clock driving ONLY the refresh rate-limit gate (see the option doc). */
  private readonly _monotonicNow: () => number;
  private readonly _fetch: typeof globalThis.fetch;

  /**
   * Secret fields are WeakMap-backed (see {@link TM_SECRETS}), so they are
   * prototype accessors — never own properties a `showHidden` walk can see.
   */
  private get _consumerKey(): string { return secretsOf(this).consumerKey; }
  private get _consumerSecret(): string { return secretsOf(this).consumerSecret; }
  /** Cached bearer token (null until first fetch). */
  private get _token(): string | null { return secretsOf(this).token; }
  private set _token(value: string | null) { secretsOf(this).token = value; }
  /** Wall-clock expiry of the cached token (ms epoch). */
  private _expiresAt: number = 0;
  /** Generation counter — bumped on every successful refresh. */
  private _generation: number = 0;
  /**
   * Clear epoch — bumped by {@link TokenManager.clear} ONLY (never exposed
   * via {@link TokenManager.generation}). A refresh captures the epoch at
   * entry; if `clear()` lands while its OAuth GET is in flight, the mint
   * must not COMMIT (no cache write, no expiry, no generation bump) when it
   * lands — the commit guard Go/Python apply at close, scoped to the clear
   * epoch so the manager stays usable for the next mint.
   */
  private _clearEpoch: number = 0;
  /** In-flight refresh promise for single-flight dedup. Carries the coherent (token, gen) pair. */
  private _refreshPromise: Promise<TokenSnapshot> | null = null;
  /** Clear epoch captured when `_refreshPromise` was started (epoch-aware dedup). */
  private _refreshEpoch: number = 0;
  /** Consecutive refresh failures; reset on success (Go `refreshFailures` parity). */
  private _failures: number = 0;
  /** Monotonic ms of the last refresh attempt (Go `lastRefreshFailureMono` parity, `go/client.go`: "monotonic reading; never cfg.Now()"; 0 = never). Measured with {@link _monotonicNow}, never the injectable wall clock, so an NTP step cannot re-arm or disarm the gate. */
  private _lastAttemptMs: number = 0;

  /**
   * Build a TokenManager.
   *
   * @throws {Error} When credentials are missing or malformed.
   * @throws {ConfigError} When baseUrl is not in the trusted allowlist.
   */
  constructor(opts: TokenManagerOptions) {
    // TokenManager is a public export that mints its own Basic-auth OAuth
    // leg: it must fail closed on a downgraded TLS configuration too, even
    // when built by hand without a MpesaClient.
    assertTLSVerificationEnabled();
    const key = opts.consumerKey;
    const secret = opts.consumerSecret;

    if (!key || !secret) {
      throw new Error(CREDENTIALS_MSG);
    }
    if (key.includes(":")) {
      throw new Error("mpesa: consumer_key must not contain ':'");
    }
    if (!isAscii(key) || !isAscii(secret)) {
      throw new Error("mpesa: credentials must be ASCII");
    }

    const normalizedBaseUrl = normalizeBaseUrl(opts.baseUrl);
    if (!TRUSTED_BASE_URLS.has(normalizedBaseUrl)) {
      // The rejected URL is NEVER copied into the event: it may carry a
      // query string, a callback capability token or a confused-deputy host.
      emitSecurityEvent("url_rejected", {
        service: "oauth", outcome: "rejected",
      });
      throw new ConfigError(
        `mpesa: refusing untrusted base_url ${JSON.stringify(normalizedBaseUrl)} ` +
        `(want https://sandbox.safaricom.co.ke or https://api.safaricom.co.ke)`,
      );
    }

    this._baseUrl = normalizedBaseUrl;
    // Credentials and the cached bearer live in the module-level WeakMap,
    // NOT as own properties: `console.dir(tm, { showHidden:true })` walks
    // own properties including non-enumerable ones and would print them.
    // The prototype accessors above keep read-back and the public API intact.
    TM_SECRETS.set(this, { consumerKey: key, consumerSecret: secret, token: null });
    // Explicit narrowing instead of a non-null assertion on the SAME optional
    // in the branch condition: absent / non-finite / non-positive values fall
    // back to DEFAULT_TIMEOUT_MS exactly as before.
    const timeoutMs = opts.timeoutMs;
    if (
      timeoutMs !== undefined && Number.isFinite(timeoutMs) &&
      timeoutMs > MAX_TIMEOUT_MS
    ) {
      throw new Error(
        `mpesa: timeoutMs must not exceed ${MAX_TIMEOUT_MS} (got ${timeoutMs})`,
      );
    }
    this._timeoutMs = timeoutMs !== undefined && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? timeoutMs
      : DEFAULT_TIMEOUT_MS;
    this._now = opts.now ?? (() => Date.now());
    // The gate clock is monotonic BY DEFAULT and independent of the injected
    // wall clock (Go parity). A caller who wants a fake clock to drive BOTH
    // expiry and the gate must inject `monotonicNow` explicitly — which is
    // exactly what the tests do, and what makes the immunity testable.
    this._monotonicNow = opts.monotonicNow ?? defaultMonotonicNow;
    this._fetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  // ── Public API ────────────────────────────────────────────────────────────

  /**
   * Valid cached bearer, refreshing single-flight when stale.
   *
   * @example
   * ```ts
   * const token = await tm.getToken();
   * fetch(url, { headers: { Authorization: `Bearer ${token}` } });
   * ```
   */
  async getToken(): Promise<string> {
    const [token] = await this.getTokenWithGen();
    return token;
  }

  /**
   * Return `[token, gen]` from ONE coherent snapshot. The generation
   * counter lets callers detect a concurrent refresh later (401.003.01
   * recovery).
   *
   * Fast path: a wall-clock-fresh cached token is read directly and
   * returned with NO state mutation and NO await. Stale callers funnel
   * into {@link TokenManager._doRefresh}, where a shared in-flight Promise
   * keeps concurrent refetches at exactly one (single-flight, no lock).
   * Both paths return the pair captured at mint time — never a generation
   * re-read after the await (that would pair a stale token with a newer
   * generation and turn the next 401 into a needless re-mint cascade).
   *
   * @example
   * ```ts
   * const [token, gen] = await tm.getTokenWithGen();
   * // ... on 401.003.01:
   * const fresh = await tm.refreshAfterInvalidToken(gen);
   * ```
   */
  async getTokenWithGen(): Promise<[string, number]> {
    // Fast path: fresh token — no mutation needed. token + generation are
    // read with no await between them, so they are one coherent snapshot.
    const [cached, gen] = this._cachedSnapshot();
    if (cached !== null && this._now() < this._expiresAt) {
      return [cached, gen];
    }
    // Stale: the refresh chain resolves the (token, generation) pair that
    // was captured atomically at mint time. Do NOT `await` here and then
    // re-read `this._generation`: a forced refresh can commit in that
    // window, and the mismatched pair makes 401 recovery force yet
    // another mint (the cascade this guard exists to prevent).
    return this._doRefresh();
  }

  /**
   * Resolve a 401.003.01 under the generation guard.
   *
   * If OUR view was current when it failed (`_generation` unchanged),
   * we clear the token and lead the hard refresh — a
   * Daraja-invalidated but clock-fresh token must never stay servable.
   * Otherwise a peer already refreshed and we adopt its token, but
   * ONLY while it is still wall-clock fresh (intentional deviation from
   * go/client.go: Go trusts the peer unconditionally; an expired adopt
   * would hand back a dead bearer).
   *
   * @param myGen - The generation from the paired snapshot that failed.
   * @returns Fresh bearer token.
   *
   * @example
   * ```ts
   * const [token, gen] = await tm.getTokenWithGen();
   * // ... business call returns 401.003.01 ...
   * const fresh = await tm.refreshAfterInvalidToken(gen);
   * ```
   */
  async refreshAfterInvalidToken(myGen: number): Promise<string> {
    if (this._generation === myGen) {
      // Our token was current — force refresh (bypasses rate limit, Go force=true parity)
      this._token = null;
      const [token] = await this._doRefresh(true);
      return token;
    }
    // Peer already refreshed — adopt its cached snapshot only while that
    // snapshot is still wall-clock fresh. Reading token + generation
    // together (no await) keeps the adopted bearer coherent with the
    // generation that minted it.
    const [peerToken] = this._cachedSnapshot();
    if (peerToken !== null && this._now() < this._expiresAt) {
      return peerToken;
    }
    // Peer token expired too — force refresh (bypasses rate limit)
    const [fresh] = await this._doRefresh(true);
    return fresh;
  }

  /**
   * Current generation counter (test/introspection seam).
   *
   * @example
   * ```ts
   * console.log(tm.generation); // 0 before first fetch, 1 after
   * ```
   */
  get generation(): number {
    return this._generation;
  }

  /**
   * Credential-safe: never renders the bearer value.
   *
   * @example
   * ```ts
   * console.log(tm.toString());
   * // TokenManager(gen=1, cached=true)
   * ```
   */
  toString(): string {
    return `TokenManager(gen=${this._generation}, cached=${this._token !== null})`;
  }

  /**
   * Redacted object for structured logging.
   *
   * @example
   * ```ts
   * logger.info(tm.toJSON());
   * // { generation: 1, cached: true }
   * ```
   */
  toJSON(): { generation: number; cached: boolean } {
    return { generation: this._generation, cached: this._token !== null };
  }

  /**
   * Drop the cached bearer WITHOUT touching refresh bookkeeping.
   *
   * Sets `_token` to `null` and resets `_expiresAt` to `0`, so a
   * subsequent {@link getToken}/{@link getTokenWithGen} MUST mint a fresh
   * bearer rather than replaying a cached (possibly revoked) one. The
   * generation counter `_generation` and the rate-limit failure counters
   * (`_failures`, `_lastAttemptMs`) are deliberately left UNTOUCHED:
   * clearing is not a refresh, so it neither invalidates a concurrent
   * 401-generation guard nor re-arms the refresh rate-limit gate.
   *
   * Called by `MpesaClient.close()` ONLY for a PRIVATELY-OWNED manager;
   * the process-wide shared manager is never cleared.
   *
   * **In-flight guard:** a refresh already in flight when `clear()` runs
   * captured the pre-clear epoch at entry. When its OAuth GET lands, the
   * commit is REFUSED for that epoch: the mint is not cached, expiry is
   * not set, and `_generation` is not bumped (Go/Python commit-guard
   * semantics, scoped to the epoch so the manager remains usable — the
   * next caller simply mints again). The pre-clear awaiters still receive
   * the snapshot they asked for, so a racing `MpesaClient` pre-dispatch
   * guard (closed/aborted) keeps its typed `NotDispatchedError` + refund
   * semantics instead of a stray token-leg error; a closed client
   * dispatches nothing further, so that snapshot can never be used
   * through it.
   */
  clear(): void {
    this._token = null;
    this._expiresAt = 0;
    this._clearEpoch++;
  }

  // ── Private ───────────────────────────────────────────────────────────────

  /**
   * Cached `[token, generation]` read as ONE synchronous snapshot. There is
   * no `await` between the two reads, so a concurrent mint cannot split
   * them (JS runs this to completion before any other continuation).
   */
  private _cachedSnapshot(): [string | null, number] {
    return [this._token, this._generation];
  }

  /**
   * Single-flight refresh. Concurrent stale callers share the same
   * Promise — a natural JS dedup without explicit locks — EXCEPT a
   * forced (401-triggered) refresh, which must never inherit a
   * possibly rate-limited non-forced promise.
   *
   * Adopt-on-success: when a forced refresh finds an in-flight refresh
   * that SUCCEEDS, it adopts the token that refresh just minted — the
   * mint is fresh and valid, and a second mint would invalidate the token
   * the in-flight refresh produced (Daraja invalidates ALL outstanding
   * tokens on every mint, so a chained re-mint hands every holder of the
   * first token a 401.003.01 and can cascade into re-mint churn). Only
   * when the in-flight refresh FAILS does the forced caller perform its
   * own attempt (bypassing the rate-limit gate) — so a forced refresh
   * never inherits a rate-limited non-forced 429.
   *
   * The resolved value is the (token, generation) pair captured at mint
   * time — including on the adopt path, where the forced caller receives
   * the in-flight refresh's own coherent pair, not a later re-read.
   *
   * @param force - When true, bypasses the refresh rate limit (401-triggered
   *   refreshes, Go `force=true` parity).
   */
  private _doRefresh(force = false): Promise<TokenSnapshot> {
    const inFlight = this._refreshPromise;
    // Epoch-aware single-flight: a refresh started BEFORE `clear()` belongs to
    // an older epoch and its result will be refused at commit. A caller
    // arriving after `clear()` must NOT join that stale promise (it would
    // receive the pre-clear token); it starts a fresh refresh for the current
    // epoch instead. The stale promise still settles its pre-clear waiters.
    const sameEpoch = inFlight !== null && this._refreshEpoch === this._clearEpoch;
    if (inFlight !== null && sameEpoch) {
      if (!force) return inFlight;
      return inFlight.then(
        (snapshot) => snapshot,
        () => this._doRefresh(true),
      );
    }
    const epoch = this._clearEpoch;
    const promise = this._refresh(force)
      .finally(() => {
        if (this._refreshPromise === promise) {
          this._refreshPromise = null;
        }
      });
    this._refreshPromise = promise;
    this._refreshEpoch = epoch;
    return promise;
  }

  /**
   * Hard OAuth round-trip against
   * `{base}/oauth/v1/generate?grant_type=client_credentials`
   * (docs/apis/oauth.md). This method performs the network call itself;
   * single-flight dedup is provided by the shared Promise in
   * {@link TokenManager._doRefresh}, not by a held lock. Concurrent stale
   * callers await that one Promise, so only one mint happens per refresh
   * window (see `Client.refresh` in go/client.go for the Go counterpart).
   *
   * Rate-limit parity with `Client.refresh` in go/client.go: non-forced
   * refreshes are throttled after 3 consecutive failures inside 5s;
   * 401-triggered refreshes (`force=true`) bypass the guard entirely
   * but still advance its clock.
   */
  private async _refresh(force = false): Promise<TokenSnapshot> {
    // Gate clock: MONOTONIC, never the injectable wall clock (Go
    // `lastRefreshFailureMono` parity, go/client.go). An NTP step therefore
    // cannot spuriously re-arm the gate (backward) nor disarm it (forward);
    // expiry below still uses the injected wall clock.
    const nowMono = this._monotonicNow();
    // Rate limit: only apply to non-forced refreshes after consecutive failures.
    if (!force) {
      if (
        this._failures >= REFRESH_FAILURE_THRESHOLD &&
        this._lastAttemptMs !== 0 &&
        nowMono - this._lastAttemptMs < REFRESH_RATE_LIMIT_MS
      ) {
        const agoMs = nowMono - this._lastAttemptMs;
        emitSecurityEvent("refresh_rate_limited", {
          service: "oauth",
          outcome: "rate_limited",
          statusCode: 429,
          generation: this._generation,
        });
        // Typed (MpesaError, HTTP 429) instead of a bare Error so callers
        // catching the SDK taxonomy see rate limiting like any other
        // failure mode. renderMessage prepends the canonical "mpesa: ".
        throw new MpesaError(429, null, null,
          `refresh rate limited after ${this._failures} consecutive failures ` +
          `(last attempt ${agoMs}ms ago, need ${REFRESH_RATE_LIMIT_MS}ms)`);
      }
    } else {
      // A forced round is exactly the 401.003.01 recovery path. It is emitted
      // only when THIS caller claims the round: `_doRefresh(true)` adopts an
      // in-flight peer's mint instead of calling `_refresh(true)`, and an
      // adopted token emits nothing (matches Python's refresh_forced rule).
      emitSecurityEvent("refresh_forced", {
        service: "oauth",
        outcome: "forced",
        generation: this._generation,
      });
    }
    // The clock advances on EVERY attempt — forced (401-triggered)
    // refreshes bypass the guard above but must still move the window,
    // or an all-forced crash loop leaves the clock stale and the guard
    // never fires for the next non-forced attempt (Go/Python parity:
    // go/client.go, python/mpesa/auth.py). A refused attempt throws
    // above and never reaches this line, so it never extends the window.
    this._lastAttemptMs = nowMono;

    try {
      const snapshot = await this._fetchToken();
      this._failures = 0;
      return snapshot;
    } catch (err) {
      this._failures++;
      // Re-stamp the window at the FAILURE instant (Go
      // `recordRefreshFailure` parity, go/client.go): a slow failing
      // attempt must not age the attempt-start stamp past the 5s
      // window, or the 3-failure gate would never trip against a slow
      // endpoint. A refused/gated attempt throws above and never
      // reaches this line ("refused is not an attempt"). Stamped on the
      // MONOTONIC clock for the same reason the gate reads it.
      this._lastAttemptMs = this._monotonicNow();
      throw err;
    }
  }

  /**
   * Raw OAuth fetch + parse. Split from {@link TokenManager._refresh} so the
   * rate-limit guard stays verbatim-portable from Go while the network logic
   * is untouched.
   *
   * Returns the `[token, generation]` pair captured immediately after
   * `this._generation++` — the same critical section that commits the
   * token, its expiry and the generation, with no `await` in between.
   */
  private async _fetchToken(): Promise<TokenSnapshot> {
    // Clear-epoch captured BEFORE any await (see clear()): a clear() that
    // lands while the GET is in flight makes this mint's commit stale.
    const epochAtStart = this._clearEpoch;
    // Node re-reads NODE_TLS_REJECT_UNAUTHORIZED per connection: re-assert
    // before the Basic-auth GET so a post-construction downgrade cannot put
    // consumer credentials on an unverified channel.
    assertTLSVerificationEnabled();
    const url = `${this._baseUrl}${OAUTH_PATH}`;
    const auth = Buffer.from(
      `${this._consumerKey}:${this._consumerSecret}`,
      "utf-8",
    ).toString("base64");

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this._timeoutMs);

    // One clear, on EVERY exit path: the timeout must cover the BODY read
    // too (a server that trickles the body after the headers would
    // otherwise leave this promise pending forever), and it must be
    // released when the fetch itself fails so no timer outlives the call.
    try {
      let resp: Response;
      try {
        resp = await this._fetch(url, {
          method: "GET",
          redirect: "error",
          headers: {
            Authorization: `Basic ${auth}`,
          },
          signal: controller.signal,
        });
      } catch (err) {
        // A `NotDispatchedError` from the (possibly injected) transport is
        // rethrown AS-IS; any other transport rejection is wrapped in a
        // typed `NotDispatchedError` with `{ cause }`, so the client can
        // refund by `instanceof` instead of matching a message prefix.
        // `message` text stays `mpesa: oauth request: <cause>`.
        if (err instanceof NotDispatchedError) throw err;
        const msg = err instanceof Error ? err.message : String(err);
        throw new NotDispatchedError(`mpesa: oauth request: ${msg}`, { cause: err });
      }

      // First guard: honest Content-Length over the cap → cancel without
      // consuming the body. Invalid headers (non-decimal, negative, unsafe)
      // parse to null and are ignored; the streaming cap below still
      // enforces the limit.
      const claimed = parseStrictContentLength(resp.headers.get("content-length"));
      if (claimed !== null && claimed > MAX_BODY_BYTES) {
        // A body whose stream already errored rejects cancel(); that
        // rejection must not become an unhandled rejection after the
        // typed 413 is delivered (same guard as _bounded-read.ts).
        void resp.body?.cancel().catch(() => { /* already errored/closed */ });
        emitSecurityEvent("oversize_rejected", {
          service: "oauth", outcome: "rejected", statusCode: 413,
        });
        throw bodyTooLargeError(OAUTH_PATH, MAX_BODY_BYTES, claimed);
      }

      const contentType = resp.headers.get("content-type") ?? "";

      // Second guard: bounded stream read — aborts once the accumulated chunk
      // total passes the cap even when Content-Length is absent or dishonest.
      // Abort-aware: a mid-body stall rejects with the typed timeout error.
      // TYPED failures (413 oversize / 408 abort-timeout `MpesaError`) pass
      // through unchanged; a raw stream/transport rejection on the OAuth
      // leg is wrapped in `NotDispatchedError` with `{ cause }`.
      let text: string;
      try {
        text = await readBodyBounded(resp.body, OAUTH_PATH, MAX_BODY_BYTES, controller.signal);
      } catch (err) {
        if (err instanceof MpesaError) {
          // The bounded reader reports a body over the cap as HTTP 413.
          if (err.statusCode === 413) {
            emitSecurityEvent("oversize_rejected", {
              service: "oauth", outcome: "rejected", statusCode: 413,
            });
          }
          throw err;
        }
        if (err instanceof NotDispatchedError) throw err;
        const msg = err instanceof Error ? err.message : String(err);
        throw new NotDispatchedError(`mpesa: oauth request: ${msg}`, { cause: err });
      }

      if (resp.status < 200 || resp.status > 299) {
        throw MpesaError.fromResponse(resp.status, text, contentType);
      }

      let parsed: Record<string, unknown>;
      try {
        parsed = decodeJsonObject<Record<string, unknown>>(text, "oauth");
      } catch (err) {
        // Keep the historic, actionable wording while upgrading the type.
        throw err instanceof MpesaDecodeError
          ? new MpesaDecodeError("mpesa: decode oauth response", resp.status)
          : err;
      }

      const accessToken =
        typeof parsed["access_token"] === "string"
          ? parsed["access_token"]
          : "";
      if (!accessToken) {
        throw new Error("mpesa: oauth response missing access_token");
      }
      // Bearer-token control-char rejection: a token carrying Cc/Cf/Zl/Zp
      // runes (newline, ANSI escape, zero-width format) can never be a real
      // Daraja bearer — refuse it at decode instead of caching a credential
      // that would forge log lines or break the Authorization header. The
      // token itself is never echoed into the error.
      if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(accessToken)) {
        throw new Error("mpesa: oauth response access_token contains control characters");
      }

      // Wire type is string ("3599"), not number — Safaricom quirk.
      // Non-finite/garbage TTLs normalize to 0 → 50-minute fallback cadence.
      const expiresInSec = normalizeExpiresIn(parsed["expires_in"]);

      const now = this._now();
      if (epochAtStart !== this._clearEpoch) {
        // clear() landed while this mint was in flight (commit guard): do
        // NOT cache, set expiry, or bump the generation. The snapshot is
        // still returned to the pre-clear awaiters (see clear() doc), paired
        // with the generation that minted nothing new — the next caller
        // mints (and commits) afresh under the new epoch.
        return [accessToken, this._generation];
      }
      this._token = accessToken;
      this._expiresAt = now + refreshCadence(expiresInSec);
      this._generation++;
      // CAPTURE POINT: token + generation are committed together here, with
      // no await in the critical section. Return the pair from this mint so
      // every waiter gets the generation that actually issued its token,
      // even when a forced refresh commits before the waiter resumes from
      // its await (Go/Python capture the two together at the same point).
      return [this._token, this._generation];
    } finally {
      clearTimeout(timer);
    }
  }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/**
 * `util.inspect` hook — the TypeScript equivalent of Python's
 * `TokenManager.__repr__` (python/mpesa/auth.py) and Go's `Client.Format`
 * (go/client.go).
 *
 * `util.inspect` does NOT consult `toString()`/`toJSON()`: left to its own
 * devices it walks the own enumerable properties and prints
 * `_consumerKey` and `_consumerSecret` in cleartext — which is exactly
 * what `console.log(tm)` does. SECURITY.md forbids cleartext credentials
 * in logs, so the hook routes `inspect` (and therefore `console.log`)
 * through the credential-safe {@link TokenManager.toString} form.
 *
 * The hook does NOT cover `console.dir` (which forces `customInspect:
 * false`) or an object spread. Those paths are safe because the three
 * secret fields live in a module-level WeakMap, not on the instance at
 * all — even `showHidden:true` cannot reach them, and `{ ...tm }` carries
 * no secret values either.
 *
 * Installed with `Symbol.for("nodejs.util.inspect.custom")` rather than an
 * import of `node:util`, so this module keeps no Node-only import. The
 * hook is NOT writable: a redaction hook must not be replaceable at
 * runtime.
 */
Object.defineProperty(TokenManager.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value(this: TokenManager): string { return this.toString(); },
  enumerable: false, configurable: true, writable: false,
});

/** Is every byte of `s` in the ASCII range? */
function isAscii(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 0x7f) return false;
  }
  return true;
}

// ─── Convenience ──────────────────────────────────────────────────────────────

/**
 * One-shot OAuth token fetch — creates a throwaway {@link TokenManager},
 * fetches the token, and returns it. Use for scripts, CLI tools, or any
 * context where caching is unnecessary.
 *
 * @param baseUrl    - API base URL.
 * @param key        - OAuth consumer key.
 * @param secret     - OAuth consumer secret.
 * @param timeoutMs  - Per-request timeout (default 30s).
 * @returns The bearer token string.
 *
 * @example
 * ```ts
 * const token = await getAccessToken(
 *   "https://sandbox.safaricom.co.ke",
 *   process.env.MPESA_CONSUMER_KEY!,
 *   process.env.MPESA_CONSUMER_SECRET!,
 * );
 * ```
 */
export async function getAccessToken(
  baseUrl: string,
  key: string,
  secret: string,
  timeoutMs?: number,
): Promise<string> {
  const tm = new TokenManager({
    baseUrl,
    consumerKey: key,
    consumerSecret: secret,
    ...(timeoutMs !== undefined && { timeoutMs }),
  });
  return tm.getToken();
}
