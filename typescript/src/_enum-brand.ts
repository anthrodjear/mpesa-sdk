/**
 * Internal cross-build brand shared by `enums.ts` and `client.ts`.
 * NOT exported from the package barrel.
 *
 * `Symbol.for` uses the global symbol registry, so the ESM and CJS builds
 * (separate class objects) agree on the same brand key and a client compiled
 * in one module format can validate enum instances created by the other.
 */
export const MPESA_ENUM_BRAND = Symbol.for("mpesa-sdk.mpesaEnum");
