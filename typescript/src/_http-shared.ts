/**
 * Internal HTTP guards shared by `auth.ts` and `client.ts`.
 * NOT exported from the package barrel.
 */

/**
 * Node `setTimeout` 32-bit signed ceiling: a larger delay overflows and is
 * clamped to 1 ms, aborting every request immediately. Reject instead.
 */
export const MAX_TIMEOUT_MS = 2_147_483_647;

/**
 * Strict decimal Content-Length parse; malformed headers are ignored
 * (returns null) so callers fall back to the streaming byte cap. Rejects
 * `1e9`/`-1`/non-digit forms that `parseInt` would misinterpret.
 */
export function parseStrictContentLength(raw: string | null): number | null {
  if (raw === null || !/^\d+$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) ? n : null;
}
