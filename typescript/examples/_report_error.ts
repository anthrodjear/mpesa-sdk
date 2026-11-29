import { MpesaDecodeError, MpesaError } from "@mpesa-sdk/core";

/**
 * Bound and strip control characters before logging free text. Gateway-derived
 * fields are already Cc/Cf-sanitized and capped in errors.ts; this is defence
 * in depth for SDK/runtime-authored messages and IDs.
 */
function scrub(text: string, limit = 512): string {
  return text.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, limit);
}

/** Log a bounded, actionable diagnostic and exit. Shared by all examples. */
export function reportAndExit(err: unknown): never {
  if (err instanceof MpesaDecodeError) {
    // Decode diagnostics are SDK-authored (endpoint label + JSON.parse error
    // name), never raw gateway bytes — they are the only useful cause here.
    console.error(`\n✗ Response decode failed: ${scrub(err.message)}`);
  } else if (err instanceof MpesaError) {
    // errorMessage / errorCode / requestId are sanitized and length-capped in
    // src/errors.ts. name is redundant with the instanceof branch, so prefer
    // the human-readable sanitized field.
    const trace = err.requestId ? `, requestId ${scrub(err.requestId)}` : "";
    console.error(
      `\n✗ Daraja error: ${scrub(err.errorMessage ?? err.name)} ` +
        `(HTTP ${err.statusCode}, code ${scrub(err.errorCode ?? "n/a")}${trace})`,
    );
  } else {
    // Local runtime failures (fetch, TLS, DNS, config) — runtime-authored
    // messages, not untrusted gateway response text.
    const name = err instanceof Error ? err.name : "Error";
    const detail = err instanceof Error ? scrub(err.message) : "unknown error";
    console.error(`\n✗ Unexpected error: ${name}: ${detail}`);
  }
  process.exit(1);
}
