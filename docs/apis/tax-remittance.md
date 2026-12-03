# Tax Remittance

> Remit tax (KRA and other obligations) to a revenue authority shortcode.
> Async: the sync reply is a queue ACK; the verdict arrives as a `Result`
> envelope on your `ResultURL`.

## Endpoint

| Env | URL |
|---|---|
| Sandbox | `POST https://sandbox.safaricom.co.ke/mpesa/b2b/v1/remittax` |
| Production | `POST https://api.safaricom.co.ke/mpesa/b2b/v1/remittax` |

## Request

Same core as [B2B](b2b.md) — `OriginatorConversationID` (optional —
auto-generated (16-char CSPRNG) when empty; **persist the ACK's effective
`OriginatorConversationID` and reuse it on every retry** — the gateway
de-duplicates on it), `Initiator`,
`SecurityCredential`, `SenderIdentifierType`/`ReceiverIdentifierType` (both default `"4"`), `Amount`, `PartyA` (your shortcode), `PartyB` (the authority
shortcode), `AccountReference`, `Remarks`, `QueueTimeOutURL`, `ResultURL` —
with `CommandID` fixed to `TaxRemittance` (anything else is rejected
client-side) plus three tax-specific fields:

| Field | Type | Notes |
|---|---|---|
| `TaxPeriod` | string | accounting period, e.g. `2024Q3` |
| `TaxObligation` | string | obligation type, e.g. `VAT`, `PAYE`, `Excise` |
| `TaxPayerPIN` | string | **taxpayer PIN — a secret.** Redacted in every rendered form of the request; never log it |

`Amount` is gated on the `tax` per-transaction ceiling before any network
I/O.

In Go, a supplied non-empty `SenderIdentifierType` / `ReceiverIdentifierType` outside the documented set (`"4"`) — e.g. `"11"`, `"99"`, `"abc"`, a whitespace-padded `"4 "` or `"-"` — is refused client-side before any network I/O, with an error naming the field and the valid set; empty still means the client-side default. Python and TypeScript currently forward the value to the gateway, which answers `500.001.1001` / `500.002.1001`; see `contract/known-divergences.md`.

## Response (queue ACK only)

Same shape as the B2B ACK (`OriginatorConversationID`, `ConversationID`,
`ResponseCode`, `ResponseDescription`).

## Security notes

- The PIN is personally identifiable financial data: it is masked by the same
  redaction hooks as `SecurityCredential` in all three engines, and the
  per-transaction limit error names only the config path — never the value.
