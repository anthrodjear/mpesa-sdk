"""STK Push example using the M-Pesa Daraja SDK.

Run:

    export MPESA_CONSUMER_KEY=... MPESA_CONSUMER_SECRET=... \\
           MPESA_SHORTCODE=... MPESA_PASSKEY=... \
           MPESA_TEST_MSISDN=<dummy sandbox payer number>
    python stk_push.py
"""
from __future__ import annotations

import os
import sys

from mpesa import (
    Config,
    Environment,
    MpesaClient,
    MpesaError,
    STKPushRequest,
    TransactionType,
)


def main() -> None:
    # 1. Build config from environment variables.
    cfg = Config(
        consumer_key=os.environ["MPESA_CONSUMER_KEY"],
        consumer_secret=os.environ["MPESA_CONSUMER_SECRET"],
        shortcode=os.environ["MPESA_SHORTCODE"],
        passkey=os.environ["MPESA_PASSKEY"],
        environment=Environment.from_config(
            os.environ.get("MPESA_ENVIRONMENT")),  # sandbox default; "production"/"prod"
        timeout_seconds=30.0,  # default ceiling per request
    )

    # 2. Create a client (shares the underlying requests.Session).
    client = MpesaClient(cfg)

    try:
        # 3. Send the STK Push prompt. Payer numbers are PII: this example
        #    reads a DUMMY sandbox number from the environment instead of
        #    embedding a real customer MSISDN in source code.
        test_msisdn = os.environ["MPESA_TEST_MSISDN"]
        resp = client.stk_push(STKPushRequest(
            transaction_type=TransactionType.CUSTOMER_PAY_BILL_ONLINE,
            amount=100,
            party_a=test_msisdn,
            phone_number=test_msisdn,
            call_back_url="https://example.com/callback",
            account_reference="Order 42",
            transaction_desc="test payment",
        ))

        # 4. Check acceptance (response_code "0" = Daraja accepted the request).
        #    Accepted is NOT paid — settle only via callback or STK Query.
        print(f"MerchantRequestID:  {resp.merchant_request_id}")
        print(f"CheckoutRequestID:  {resp.checkout_request_id}")
        print(f"ResponseCode:       {resp.response_code}")
        print(f"CustomerMessage:    {resp.customer_message}")

        if resp.is_accepted:
            print("\n✓ Push accepted — wait for callback or query with stk_query.")
        else:
            print(f"\n✗ Push rejected (code {resp.response_code}): "
                  f"{resp.response_description}")

    except MpesaError as exc:
        # str(exc) only: it is the scrubbed render. The raw error_code /
        # request_id attributes are deliberately NOT printed -- they stay
        # verbatim for the retry probe/trace join, so a gateway echo of a
        # payer number there would leak straight into this log line.
        print(f"\n✗ Daraja error: {exc}", file=sys.stderr)
        sys.exit(1)
    except ValueError as exc:
        # The most common first-day failure: a bad MPESA_* env var shape or an
        # amount over a client-side ceiling raises here, before any network I/O.
        print(f"\n✗ Config/validation error: {exc}", file=sys.stderr)
        print("  check your MPESA_* env vars and limits config", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
