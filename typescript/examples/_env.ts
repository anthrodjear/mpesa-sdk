import { ConfigError, Environment } from "@mpesa-sdk/core";

/**
 * Read a required environment variable, or exit with a clear, value-free
 * message instead of passing `undefined` into Config (raw ConfigError).
 */
export function requiredEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    console.error(`Missing required env var ${name} — check your environment`);
    process.exit(1);
  }
  return value;
}

/**
 * Resolve the target Environment from MPESA_ENVIRONMENT using the SAME
 * normalization as `MpesaClient.fromEnv`: unset/blank → sandbox,
 * "sandbox" → SANDBOX, "production"/"prod" → PRODUCTION; anything else
 * fails loudly instead of silently hitting sandbox.
 */
export function environmentFromEnv(): Environment {
  const raw = (process.env.MPESA_ENVIRONMENT ?? "sandbox").trim().toLowerCase();
  switch (raw) {
    case "":
    case "sandbox":
      return Environment.SANDBOX;
    case "production":
    case "prod":
      return Environment.PRODUCTION;
    default:
      throw new ConfigError(
        `mpesa: MPESA_ENVIRONMENT must be "sandbox", "production" or "prod", got ${JSON.stringify(raw)}`,
      );
  }
}
