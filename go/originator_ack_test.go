package mpesa

// Idempotency-key regression tests: a gateway ACK that omits
// OriginatorConversationID must still hand the caller the EFFECTIVE key that
// went on the wire (SDK-minted or caller-supplied), so a timeout retry can
// reuse it instead of minting a second key for money that may already have
// moved. C2B carries no initiator on the request, so it must never invent one.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// originatorServers returns a Client whose async ACKs deliberately omit the
// OriginatorConversationID field, plus a recorder of every business wire
// body per path. The gateway echo is deliberately absent: that is the timeout
// case where the caller has nothing to persist.
func originatorServers(t *testing.T) (*Client, func(string) []map[string]any) {
	t.Helper()
	var mu sync.Mutex
	bodies := map[string][]map[string]any{}

	record := func(path string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode %s body: %v", path, err)
			}
			mu.Lock()
			bodies[path] = append(bodies[path], body)
			mu.Unlock()
			// No OriginatorConversationID in the ACK -- exactly the case that
			// used to lose the key on an internal value copy.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ConversationID":"AG_1","ResponseCode":"0","ResponseDescription":"Accept"}`))
		}
	}

	mux := http.NewServeMux()
	oauthHits := 0
	mux.Handle("/oauth/v1/generate", oauthHandler(t, &oauthHits))
	for _, path := range []string{b2cPath, b2bPaymentPath, taxRemittancePath} {
		mux.HandleFunc(path, record(path))
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return testClient(t, srv.URL), func(path string) []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]any(nil), bodies[path]...)
	}
}

func assertAckCarriesWireKey(t *testing.T, ackID string, bodies []map[string]any) {
	t.Helper()
	if ackID == "" {
		t.Fatal("ACK OriginatorConversationID is empty; caller cannot persist a retry key")
	}
	if len(bodies) == 0 {
		t.Fatal("no business request was recorded")
	}
	wireID, _ := bodies[0]["OriginatorConversationID"].(string)
	if wireID == "" {
		t.Fatalf("business request carried no OriginatorConversationID: %v", bodies[0])
	}
	if wireID != ackID {
		t.Fatalf("ACK key %q != wire key %q", ackID, wireID)
	}
}

func originatorB2C(id string) B2CPayoutRequest {
	return B2CPayoutRequest{
		OriginatorConversationID: id,
		InitiatorName:            "testapi",
		SecurityCredential:       strings.Repeat("x", 344),
		CommandID:                CommandBusinessPayment,
		Amount:                   100,
		PartyA:                   "600992",
		PartyB:                   "254705912645",
		Remarks:                  "refund order 42",
		QueueTimeOutURL:          "https://mydomain.com/timeout",
		ResultURL:                "https://mydomain.com/result",
	}
}

func originatorB2B(id string) B2BRequest {
	return B2BRequest{
		OriginatorConversationID: id,
		Initiator:                "testapi",
		SecurityCredential:       strings.Repeat("x", 344),
		CommandID:                CommandBusinessPayBill,
		Amount:                   100,
		PartyA:                   "600992",
		PartyB:                   "600123",
		AccountReference:         "INV-001",
		Remarks:                  "services",
		QueueTimeOutURL:          "https://mydomain.com/timeout",
		ResultURL:                "https://mydomain.com/result",
	}
}

func originatorTax(id string) TaxRemittanceRequest {
	return TaxRemittanceRequest{
		OriginatorConversationID: id,
		Initiator:                "testapi",
		SecurityCredential:       strings.Repeat("x", 344),
		CommandID:                CommandTaxRemittance,
		Amount:                   100,
		PartyA:                   "600992",
		PartyB:                   "572700",
		AccountReference:         "TAX-2024-Q3",
		Remarks:                  "VAT Q3 2024",
		QueueTimeOutURL:          "https://mydomain.com/timeout",
		ResultURL:                "https://mydomain.com/result",
		TaxPeriod:                "2024Q3",
		TaxObligation:            "VAT",
		TaxPayerPIN:              "A001234567X",
	}
}

// An auto-generated key lives only on the client's value copy; the ACK must
// carry it back for all three money-moving async endpoints.
func TestAsyncACKRestoresGeneratedOriginatorID(t *testing.T) {
	client, bodies := originatorServers(t)
	ctx := context.Background()

	b2c, err := client.B2CPayout(ctx, originatorB2C(""))
	if err != nil {
		t.Fatalf("B2CPayout: %v", err)
	}
	assertAckCarriesWireKey(t, b2c.OriginatorConversationID, bodies(b2cPath))

	b2b, err := client.B2BPayment(ctx, originatorB2B(""))
	if err != nil {
		t.Fatalf("B2BPayment: %v", err)
	}
	assertAckCarriesWireKey(t, b2b.OriginatorConversationID, bodies(b2bPaymentPath))

	tax, err := client.TaxRemittance(ctx, originatorTax(""))
	if err != nil {
		t.Fatalf("TaxRemittance: %v", err)
	}
	assertAckCarriesWireKey(t, tax.OriginatorConversationID, bodies(taxRemittancePath))
}

// A caller-supplied key is echoed too, and the SAME key reaches the wire on
// every retry (no new mint when the caller persists and reuses it).
func TestAsyncACKEchoesCallerKeyAndRetryReusesIt(t *testing.T) {
	client, bodies := originatorServers(t)
	ctx := context.Background()

	const key = "my-own-idempotency" // 18 chars: within Daraja's <20 contract
	for i := 0; i < 2; i++ {
		ack, err := client.B2CPayout(ctx, originatorB2C(key))
		if err != nil {
			t.Fatalf("B2CPayout retry %d: %v", i, err)
		}
		if ack.OriginatorConversationID != key {
			t.Fatalf("B2C ACK key = %q, want caller key %q", ack.OriginatorConversationID, key)
		}
		ack, err = client.B2BPayment(ctx, originatorB2B(key))
		if err != nil {
			t.Fatalf("B2BPayment retry %d: %v", i, err)
		}
		if ack.OriginatorConversationID != key {
			t.Fatalf("B2B ACK key = %q, want caller key %q", ack.OriginatorConversationID, key)
		}
		ack, err = client.TaxRemittance(ctx, originatorTax(key))
		if err != nil {
			t.Fatalf("TaxRemittance retry %d: %v", i, err)
		}
		if ack.OriginatorConversationID != key {
			t.Fatalf("Tax ACK key = %q, want caller key %q", ack.OriginatorConversationID, key)
		}
	}

	for _, path := range []string{b2cPath, b2bPaymentPath, taxRemittancePath} {
		seen := bodies(path)
		if len(seen) != 2 {
			t.Fatalf("%s got %d requests, want 2 retries", path, len(seen))
		}
		for i, body := range seen {
			wireID, _ := body["OriginatorConversationID"].(string)
			if wireID != key {
				t.Errorf("%s attempt %d wire key = %q, want reused %q", path, i, wireID, key)
			}
		}
	}
}

// The retry contract: persist the generated key from the first ACK, pass it
// back explicitly, and the second dispatch carries the SAME key.
func TestGeneratedKeyCanBePersistedAndReused(t *testing.T) {
	client, bodies := originatorServers(t)
	ctx := context.Background()

	first, err := client.B2CPayout(ctx, originatorB2C(""))
	if err != nil {
		t.Fatalf("first B2CPayout: %v", err)
	}
	persisted := first.OriginatorConversationID
	if persisted == "" {
		t.Fatal("first ACK did not expose the generated key")
	}

	if _, err := client.B2CPayout(ctx, originatorB2C(persisted)); err != nil {
		t.Fatalf("retry B2CPayout: %v", err)
	}
	seen := bodies(b2cPath)
	if len(seen) != 2 {
		t.Fatalf("got %d dispatches, want 2", len(seen))
	}
	for i, body := range seen {
		wireID, _ := body["OriginatorConversationID"].(string)
		if wireID != persisted {
			t.Errorf("attempt %d wire key = %q, want persisted %q", i, wireID, persisted)
		}
	}
}

// A gateway that DOES echo the key is authoritative: never overwrite it.
func TestAsyncACKPreservesGatewayEcho(t *testing.T) {
	mux := http.NewServeMux()
	oauthHits := 0
	mux.Handle("/oauth/v1/generate", oauthHandler(t, &oauthHits))
	mux.HandleFunc(b2cPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"OriginatorConversationID":"gateway-echo","ConversationID":"AG_1","ResponseCode":"0","ResponseDescription":"Accept"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ack, err := testClient(t, srv.URL).B2CPayout(context.Background(), originatorB2C(""))
	if err != nil {
		t.Fatalf("B2CPayout: %v", err)
	}
	if ack.OriginatorConversationID != "gateway-echo" {
		t.Fatalf("ACK key = %q, want the gateway's own echo", ack.OriginatorConversationID)
	}
}

// C2B requests carry no initiator at all: an ACK without one must stay empty
// rather than having a key invented for it.
func TestC2BAckDoesNotInventOriginatorID(t *testing.T) {
	mux := http.NewServeMux()
	oauthHits := 0
	mux.Handle("/oauth/v1/generate", oauthHandler(t, &oauthHits))
	ack := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ResponseCode":"0","ResponseDescription":"Accept"}`))
	}
	mux.HandleFunc(c2bRegisterPath, ack)
	mux.HandleFunc(c2bSimulatePath, ack)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(t, srv.URL)

	reg, err := c.C2BRegisterURL(context.Background(), C2BRegisterRequest{
		ResponseType:    ResponseTypeCompleted,
		ConfirmationURL: "https://mydomain.com/c2b/confirmation",
		ValidationURL:   "https://mydomain.com/c2b/validation",
	})
	if err != nil {
		t.Fatalf("C2BRegisterURL: %v", err)
	}
	if reg.OriginatorConversationID != "" {
		t.Fatalf("C2B registration invented an OriginatorConversationID: %q", reg.OriginatorConversationID)
	}
	sim, err := c.C2BSimulate(context.Background(), C2BSimulateRequest{
		CommandID: TransactionTypePayBillOnline, Amount: 10,
		Msisdn: "0712345678", BillRefNumber: "acct-1",
	})
	if err != nil {
		t.Fatalf("C2BSimulate: %v", err)
	}
	if sim.OriginatorConversationID != "" {
		t.Fatalf("C2B simulation invented an OriginatorConversationID: %q", sim.OriginatorConversationID)
	}
}
