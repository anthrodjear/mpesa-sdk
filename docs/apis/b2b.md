# B2B Express Checkout

> Business-to-business payment between two shortcodes. Async: the sync reply
> is a queue ACK; the verdict arrives as a `Result` envelope on your
> `ResultURL` (timeout notice to `QueueTimeOutURL`).

## Endpoint

| Env | URL |
|---|---|
| Sandbox | `POST https://sandbox.safaricom.co.ke/mpesa/b2b/v3/paymentrequest` |
| Production | `POST https://api.safaricom.co.ke/mpesa/b2b/v3/paymentrequest` |

## Request

| Field | Type | Notes |
|---|---|---|
| `OriginatorConversationID` | string | optional — auto-generated (16-char CSPRNG) when empty; **persist the ACK's effective `OriginatorConversationID` and reuse it on every retry** (the gateway de-duplicates on it) |
| `Initiator` | string | API operator name (**note: `Initiator`, not B2C's `InitiatorName`**) |
| `SecurityCredential` | string | RSA-encrypted initiator password — see [getting-started.md](getting-started.md#securitycredential-b2c--transaction-status--reversal--account-balance) |
| `CommandID` | enum | `BusinessPayBill` (paybill receiver) · `BusinessBuyGoods` (till receiver) — anything else is rejected client-side |
| `SenderIdentifierType` | string | default `"4"` (organization shortcode) |
| `ReceiverIdentifierType` | string | default `"4"` |
| `Amount` | integer | whole shillings; per-transaction ceiling enforced client-side (bucket `b2b`) |
| `PartyA` | shortcode | sender, 5–10 digits |
| `PartyB` | shortcode | receiver, 5–10 digits |
| `AccountReference` | string | your reference |
| `Remarks` | string | free text |
| `QueueTimeOutURL` | URL | timeout notice endpoint |
| `ResultURL` | URL | final verdict endpoint |

In Go, a supplied non-empty `SenderIdentifierType` / `ReceiverIdentifierType` outside the documented set (`"4"`) — e.g. `"11"`, `"99"`, `"abc"`, a whitespace-padded `"4 "` or `"-"` — is refused client-side before any network I/O, with an error naming the field and the valid set; empty still means the client-side default. Python and TypeScript currently forward the value to the gateway, which answers `500.001.1001` / `500.002.1001`; see `contract/known-divergences.md`.

## Response (queue ACK only)

```json
{
  "OriginatorConversationID": "...",
  "ConversationID": "AG_...",
  "ResponseCode": "0",
  "ResponseDescription": "Success"
}
```

`ResponseCode "0"` means queued, not settled. Bind on
`OriginatorConversationID` against your own records before acting — the push
is unsigned like every Daraja callback.

## Security notes

- `SecurityCredential` and any secret-class field are redacted in every
  rendered form of the request (Go `GoString`/`Format`, Python `repr`,
  TypeScript `logSafeRequest`) — never log the raw request object.
  (`TaxPayerPIN` belongs to [tax-remittance.md](tax-remittance.md), not to
  B2B.)
- Amounts above the configured `b2b` ceiling fail locally before any network
  I/O; a request rejected pre-dispatch consumes no daily quota.
