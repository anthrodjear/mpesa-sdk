// STK Push example using the M-Pesa Daraja SDK.
//
// Run:
//
//	export MPESA_CONSUMER_KEY=... MPESA_CONSUMER_SECRET=... \
//	       MPESA_SHORTCODE=... MPESA_PASSKEY=...
//	go run .
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	mpesa "github.com/anthrodjear/mpesa-sdk/go"
)

func main() {
	// 1. Create a concurrency-safe client from the MPESA_* env vars (share across goroutines).
	client, err := mpesa.NewClientFromEnv()
	if err != nil {
		log.Fatal(err) // names the missing MPESA_* variable
	}
	// Close() zeroes the cached bearer token in memory; the client must not be reused after it.
	defer client.Close()

	// 2. Send the STK Push prompt.
	//    ctx is the per-call deadline; the shorter of this and the client's default timeout (30s) wins.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := client.STKPush(ctx, mpesa.STKPushRequest{
		TransactionType: mpesa.TransactionTypePayBillOnline,
		Amount:          100,
		// No PII literals in examples: supply a SANDBOX test MSISDN via the
		// environment. The SDK redacts both fields at every render anyway.
		PartyA:           os.Getenv("MPESA_TEST_MSISDN"),
		PhoneNumber:      os.Getenv("MPESA_TEST_MSISDN"),
		CallBackURL:      "https://example.com/callback",
		AccountReference: "Order 42",
		TransactionDesc:  "test payment",
	})
	if err != nil {
		log.Fatalf("STK Push failed: %v", err)
	}

	// 3. Check acceptance (ResponseCode "0" = Daraja accepted the request).
	//    Accepted is NOT paid — settle only via callback or STK Query.
	fmt.Printf("MerchantRequestID:  %s\n", resp.MerchantRequestID)
	fmt.Printf("CheckoutRequestID:  %s\n", resp.CheckoutRequestID)
	fmt.Printf("ResponseCode:       %s\n", resp.ResponseCode)
	fmt.Printf("CustomerMessage:    %s\n", resp.CustomerMessage)

	if resp.IsAccepted() {
		fmt.Println("\n✓ Push accepted — wait for callback or query with STKQuery.")
	} else {
		fmt.Printf("\n✗ Push rejected (code %s): %s\n", resp.ResponseCode, resp.ResponseDescription)
	}
}
