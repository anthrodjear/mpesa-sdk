/**
 * Fail-closed guard against TLS-downgrade configuration.
 *
 * Node's `NODE_TLS_REJECT_UNAUTHORIZED=0` disables certificate verification
 * for the ENTIRE process, so a machine-in-the-middle could terminate the
 * Daraja HTTPS connection and read the consumer secret / Bearer token. Node
 * re-reads the variable for EVERY new connection, so a value flipped after
 * construction must still be refused at the credential-bearing dispatch —
 * both the OAuth Basic-auth GET and the business Bearer POST.
 *
 * The check is `typeof process`-guarded so it is a no-op in non-Node runtimes
 * (browsers, Deno, edge workers) where the variable cannot exist. Kept in a
 * leaf module so both `client.ts` and `auth.ts` can call it without a cycle.
 */
export function assertTLSVerificationEnabled(): void {
  if (typeof process === "undefined" || !process.env) return;
  const raw = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  if (raw === undefined) return;
  const normalized = raw.trim().toLowerCase();
  if (
    normalized === "" ||
    normalized === "0" ||
    normalized === "false" ||
    normalized === "no" ||
    normalized === "off"
  ) {
    throw new Error(
      "mpesa: insecure TLS configuration — NODE_TLS_REJECT_UNAUTHORIZED must not " +
        "disable certificate verification (use \"1\" or leave it unset); refusing " +
        "to send credentials over an unverified connection",
    );
  }
}
