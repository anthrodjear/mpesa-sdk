/**
 * Compile-time contract tests for request types (no runtime behavior —
 * this file exists to be type-checked by `npm run typecheck:examples`).
 *
 * TransactionStatusRequest enforces transactionID ⊕ originalConversationID
 * via a discriminated union: both-present and both-absent must be compile
 * errors, single-identifier variants must compile cleanly.
 *
 * This file is also the gated compile-time pin for barrel type exports:
 * `test/` is excluded from both tsconfigs and vitest does not typecheck
 * tests, so type aliases in test files can never fail a gate. An exported
 * alias here fails `npm run typecheck:examples` if the barrel drops the
 * name.
 */
import {
  CommandID,
  type CallOptions,
  type TransactionStatusRequest,
} from "@mpesa-sdk/core";

/**
 * Barrel pin: `CallOptions` must be exported from `@mpesa-sdk/core`
 * (src/index.ts re-exports it from client.ts). Exported (not a bare local
 * alias) so `noUnusedLocals` cannot flag it.
 */
export type _CallOptionsExported = CallOptions;

const base = {
  initiator: "testapi",
  securityCredential: "cred",
  commandID: CommandID.TransactionStatusQuery,
  partyA: "600992",
  remarks: "reconcile",
  resultURL: "https://example.com/result",
  queueTimeOutURL: "https://example.com/timeout",
} as const;

// OK: receipt-based lookup.
const byReceipt: TransactionStatusRequest = { ...base, transactionID: "DEMO-RECEIPT" };

// OK: conversation-based lookup.
const byConversation: TransactionStatusRequest = {
  ...base,
  originalConversationID: "AG_20240706_20106e9209f64bebd05b",
};

// @ts-expect-error both identifiers present is a TYPE error (XOR contract)
const bothPresent: TransactionStatusRequest = {
  ...base,
  transactionID: "DEMO-RECEIPT",
  originalConversationID: "AG_20240706_20106e9209f64bebd05b",
};

// @ts-expect-error neither identifier present is a TYPE error (XOR contract)
const bothAbsent: TransactionStatusRequest = { ...base };

// Optional fields accept explicit `undefined` (EOPT friction removal)...
const withExplicitUndefineds: TransactionStatusRequest = {
  ...base,
  commandID: undefined,
  identifierType: undefined,
  occasion: undefined,
  transactionID: "DEMO-RECEIPT",
};

// ...and remarks is REQUIRED on TransactionStatusRequest.
// @ts-expect-error omitting remarks is a TYPE error
const missingRemarks: TransactionStatusRequest = {
  initiator: "testapi",
  securityCredential: "cred",
  partyA: "600992",
  resultURL: "https://example.com/result",
  queueTimeOutURL: "https://example.com/timeout",
  transactionID: "DEMO-RECEIPT",
};

void byReceipt;
void byConversation;
void bothPresent;
void bothAbsent;
void withExplicitUndefineds;
void missingRemarks;
