package mpesa

// Regression tests for the 2026-11-30 review findings (S1, M4, M5, M7, M8,
// L2). Each test is written BEFORE its production fix and must fail for the
// exact reason the finding describes.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// S1: *Client and a struct embedding Client by value are value forms. fmt
// walks their fields when only *Client owns the redaction hooks, exposing the
// exported secrets on the nested Config. Build the value forms via reflect so
// that go vet's copylocks does not reject the TEST itself for copying the
// embedded sync.RWMutex (external callers may still write *c by hand).
type clientEmbedder struct {
	Client
}

func TestClientValueFormsNeverLeakCredentials(t *testing.T) {
	const (
		leakKey    = "SUPERSECRETKEY-S1"
		leakSecret = "SUPERSECRET-S1"
		leakPass   = "PASSKEY123-S1"
	)
	c, err := NewClient(Config{
		ConsumerKey:    leakKey,
		ConsumerSecret: leakSecret,
		Shortcode:      testShortcode,
		Passkey:        leakPass,
		Environment:    Sandbox,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.mu.Lock()
	c.tokenBytes = []byte("bearer-token-S1")
	c.mu.Unlock()

	value := reflect.ValueOf(c).Elem().Interface() // a Client VALUE, not *Client
	embed := reflect.New(reflect.TypeOf(clientEmbedder{})).Elem()
	embed.Field(0).Set(reflect.ValueOf(c).Elem())
	embedded := embed.Interface()         // a clientEmbedder VALUE embedding Client
	embedPtr := reflect.New(embed.Type()) // a *clientEmbedder embedding Client
	embedPtr.Elem().Field(0).Set(reflect.ValueOf(c).Elem())

	renderings := map[string]string{
		"value %v":     fmt.Sprintf("%v", value),
		"value %+v":    fmt.Sprintf("%+v", value),
		"value %#v":    fmt.Sprintf("%#v", value),
		"value %s":     fmt.Sprintf("%s", value),
		"value %q":     fmt.Sprintf("%q", value),
		"embed %v":     fmt.Sprintf("%v", embedded),
		"embed %+v":    fmt.Sprintf("%+v", embedded),
		"embed %#v":    fmt.Sprintf("%#v", embedded),
		"embed %s":     fmt.Sprintf("%s", embedded),
		"embed %q":     fmt.Sprintf("%q", embedded),
		"embedptr %v":  fmt.Sprintf("%v", embedPtr.Interface()),
		"embedptr %+v": fmt.Sprintf("%+v", embedPtr.Interface()),
		"embedptr %#v": fmt.Sprintf("%#v", embedPtr.Interface()),
		"embedptr %s":  fmt.Sprintf("%s", embedPtr.Interface()),
		"embedptr %q":  fmt.Sprintf("%q", embedPtr.Interface()),
	}
	for name, rendered := range renderings {
		for _, secret := range []string{leakKey, leakSecret, leakPass, "bearer-token-S1"} {
			if strings.Contains(rendered, secret) {
				t.Errorf("%s leaks %q: %s", name, secret, rendered)
			}
		}
	}
}

// M4: B2C, TransactionStatus and AccountBalance must gate PartyA with the
// same 5-10 digit shortcode check B2B and Tax already apply, rather than the
// weaker non-empty check.
func TestPartyARequiresShortcodeShape(t *testing.T) {
	cases := []struct {
		name     string
		validate func(partyA string) error
	}{
		{"B2C", func(pa string) error {
			r := B2CPayoutRequest{
				OriginatorConversationID: "abc123", InitiatorName: "init",
				SecurityCredential: "cred", CommandID: CommandSalaryPayment,
				Amount: 100, PartyA: pa, PartyB: "254712345678", Remarks: "payout",
				QueueTimeOutURL: "https://example.com/timeout", ResultURL: "https://example.com/result",
			}
			return r.Validate()
		}},
		{"TransactionStatus", func(pa string) error {
			r := TransactionStatusRequest{
				Initiator: "init", SecurityCredential: "cred", TransactionID: "TX123",
				PartyA: pa, Remarks: "reconcile",
				ResultURL: "https://example.com/result", QueueTimeOutURL: "https://example.com/timeout",
			}
			return r.Validate()
		}},
		{"AccountBalance", func(pa string) error {
			r := AccountBalanceRequest{
				CommandID: CommandAccountBalance, Initiator: "init",
				SecurityCredential: "cred", PartyA: pa, Remarks: "balance",
				QueueTimeOutURL: "https://example.com/timeout", ResultURL: "https://example.com/result",
			}
			return r.Validate()
		}},
	}
	if err := cases[0].validate("600992"); err != nil ||
		cases[1].validate("600992") != nil || cases[2].validate("600992") != nil {
		t.Fatalf("valid 6-digit PartyA rejected: %v / %v / %v",
			cases[0].validate("600992"), cases[1].validate("600992"), cases[2].validate("600992"))
	}
	for _, malformed := range []string{"1234", "abcde", "254712345678", "60099x"} {
		for _, tc := range cases {
			err := tc.validate(malformed)
			if err == nil {
				t.Errorf("%s: malformed PartyA %q accepted, want shortcode rejection", tc.name, malformed)
			} else if !strings.Contains(err.Error(), "PartyA") {
				t.Errorf("%s: err %v does not name PartyA", tc.name, err)
			}
		}
	}
}

// M5: the four endpoints that length-cap Remarks must also reject control
// characters, as B2B and Tax already do with requirePrintable.
func TestRemarksRejectsControlCharacters(t *testing.T) {
	cases := []struct {
		name     string
		validate func(remarks string) error
	}{
		{"B2C", func(rm string) error {
			r := B2CPayoutRequest{
				OriginatorConversationID: "abc123", InitiatorName: "init",
				SecurityCredential: "cred", CommandID: CommandSalaryPayment,
				Amount: 100, PartyA: "600992", PartyB: "254712345678", Remarks: rm,
				QueueTimeOutURL: "https://example.com/timeout", ResultURL: "https://example.com/result",
			}
			return r.Validate()
		}},
		{"TransactionStatus", func(rm string) error {
			r := TransactionStatusRequest{
				Initiator: "init", SecurityCredential: "cred", TransactionID: "TX123",
				PartyA: "600992", Remarks: rm,
				ResultURL: "https://example.com/result", QueueTimeOutURL: "https://example.com/timeout",
			}
			return r.Validate()
		}},
		{"Reversal", func(rm string) error {
			r := ReversalRequest{
				Initiator: "init", SecurityCredential: "cred", TransactionID: "TX123",
				Amount: 100, ReceiverParty: "600992", Remarks: rm,
				ResultURL: "https://example.com/result", QueueTimeOutURL: "https://example.com/timeout",
			}
			return r.Validate()
		}},
		{"AccountBalance", func(rm string) error {
			r := AccountBalanceRequest{
				CommandID: CommandAccountBalance, Initiator: "init",
				SecurityCredential: "cred", PartyA: "600992", Remarks: rm,
				QueueTimeOutURL: "https://example.com/timeout", ResultURL: "https://example.com/result",
			}
			return r.Validate()
		}},
	}
	for _, tc := range cases {
		if err := tc.validate("clean remarks"); err != nil {
			t.Fatalf("%s: clean Remarks rejected: %v", tc.name, err)
		}
		for _, dirty := range []string{"ok\nINJECTED log line", "pay\x00load", "bell\x07here"} {
			err := tc.validate(dirty)
			if err == nil {
				t.Errorf("%s: control-character Remarks %q accepted", tc.name, dirty)
			} else if !strings.Contains(err.Error(), "Remarks") {
				t.Errorf("%s: err %v does not name Remarks", tc.name, err)
			}
		}
	}
}

// M7: QR Size must be 1-12 ASCII digits. strconv.Atoi alone accepts a leading
// '+' and rejects nothing by shape, and has no length cap.
func TestQRSizeRequiresTwelveDigitsMax(t *testing.T) {
	valid := func(size string) (QRCodeRequest, error) {
		r := QRCodeRequest{
			MerchantName: "TEST", RefNo: "ref", Amount: 1,
			TrxCode: QRTrxBuyGoods, CPI: "174379", Size: size,
		}
		return r, r.Validate()
	}
	for _, bad := range []string{"+300", "300px", "1234567890123", "-1", "3 00"} {
		r, err := valid(bad)
		if err == nil {
			t.Errorf("Size %q accepted, want rejection; stored=%q", bad, r.Size)
		} else if !strings.Contains(err.Error(), "Size") {
			t.Errorf("Size %q: err %v does not name Size", bad, err)
		}
	}
	for _, good := range []string{"300", " 300 ", "000000000300"} {
		r, err := valid(good)
		if err != nil {
			t.Errorf("Size %q rejected: %v", good, err)
		} else if r.Size != strings.TrimSpace(good) {
			t.Errorf("Size %q stored as %q, want %q", good, r.Size, strings.TrimSpace(good))
		}
	}
}

// M8: an out-of-range Environment must fail closed rather than silently
// aliasing the sandbox host (which would send production credentials to a
// test environment).
func TestEnvironmentBaseURLFailsClosed(t *testing.T) {
	for want, env := range map[string]Environment{
		"https://sandbox.safaricom.co.ke": Sandbox,
		"https://api.safaricom.co.ke":     Production,
	} {
		if got := env.BaseURL(); got != want {
			t.Errorf("Environment(%d).BaseURL() = %q, want %q", env, got, want)
		}
	}
	for _, env := range []Environment{Environment(99), Environment(-1), Environment(2)} {
		if got := env.BaseURL(); got != "" {
			t.Errorf("Environment(%d).BaseURL() = %q, want empty (reject)", env, got)
		}
		cfg := Config{ConsumerKey: "k", ConsumerSecret: "s", Environment: env}
		if err := cfg.Validate(); err == nil {
			t.Errorf("Config.Validate with Environment(%d) accepted, want rejection", env)
		}
	}
}

// C-2 (approved review finding): identifier-type fields are ALLOWLISTS.
//
// A SUPPLIED value outside the documented set used to reach the gateway
// verbatim, so the only failure available was a remote
// 500.001.1001/500.002.1001-style rejection instead of a local one. It is now
// refused client-side, before any network I/O, with an error naming the field
// and the valid set. Mirrors the existing c2bResponseTypes / qrTrxCodes
// allowlists.
//
// An EMPTY value keeps meaning "use the client-side default": each client
// method substitutes "4"/"11" BEFORE it calls the validator, so empty must
// stay accepted here. The comparison is exact — "4 " is not the documented
// wire code and must be refused, not trimmed into it.
func TestIdentifierTypeAllowlistFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		field    string
		valid    string
		rejected string // a documented value that belongs to a DIFFERENT field
		validate func(identifierType string) error
	}{
		{
			name:     "TransactionStatus",
			field:    "IdentifierType",
			valid:    IdentifierOrgShortcode,
			rejected: ReceiverIdentifierOrg,
			validate: func(v string) error {
				r := TransactionStatusRequest{
					Initiator: "init", SecurityCredential: "cred", TransactionID: "TX123",
					PartyA: "600992", Remarks: "reconcile",
					ResultURL: "https://example.com/result", QueueTimeOutURL: "https://example.com/timeout",
				}
				r.IdentifierType = v
				return r.Validate()
			},
		},
		{
			name:     "AccountBalance",
			field:    "IdentifierType",
			valid:    IdentifierOrgShortcode,
			rejected: ReceiverIdentifierOrg,
			validate: func(v string) error {
				r := AccountBalanceRequest{
					CommandID: CommandAccountBalance, Initiator: "init",
					SecurityCredential: "cred", PartyA: "600992", Remarks: "balance",
					QueueTimeOutURL: "https://example.com/timeout", ResultURL: "https://example.com/result",
				}
				r.IdentifierType = v
				return r.Validate()
			},
		},
		{
			// The wire key stays Safaricom's misspelling
			// RecieverIdentifierType; the error names the GO field.
			name:     "Reversal",
			field:    "ReceiverIdentifierType",
			valid:    ReceiverIdentifierOrg,
			rejected: IdentifierOrgShortcode,
			validate: func(v string) error {
				r := ReversalRequest{
					Initiator: "init", SecurityCredential: "cred", TransactionID: "TX123",
					Amount: 100, ReceiverParty: "600992", Remarks: "reverse",
					ResultURL: "https://example.com/result", QueueTimeOutURL: "https://example.com/timeout",
				}
				r.ReceiverIdentifierType = v
				return r.Validate()
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Empty is NOT a rejection: the client substitutes its documented
			// default before the validator ever runs.
			if err := tc.validate(""); err != nil {
				t.Fatalf("empty identifier type rejected: %v", err)
			}
			if err := tc.validate(tc.valid); err != nil {
				t.Fatalf("documented value %q rejected: %v", tc.valid, err)
			}
			for _, bad := range []string{tc.rejected, "99", "abc", "4 ", "-"} {
				err := tc.validate(bad)
				if err == nil {
					t.Errorf("%s %q accepted, want allowlist rejection", tc.name, bad)
					continue
				}
				want := fmt.Sprintf("mpesa: %s not in {%s} (got %d bytes)", tc.field, tc.valid, len(bad))
				if err.Error() != want {
					t.Errorf("%s %q error:\n got %q\nwant %q", tc.name, bad, err.Error(), want)
				}
			}
		})
	}
}

// L2: MPESA_ENVIRONMENT is normalized (trim + lowercase) like Python/TS,
// without widening the documented accepted spellings.
func TestConfigFromEnvNormalizesEnvironment(t *testing.T) {
	setEnvCredentials(t)
	for raw, want := range map[string]Environment{
		" sandbox ": Sandbox, "\tsandbox\n": Sandbox,
		"Production": Production, " PRODUCTION ": Production, "PROD": Production,
	} {
		t.Setenv("MPESA_ENVIRONMENT", raw)
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Errorf("MPESA_ENVIRONMENT=%q: unexpected error: %v", raw, err)
			continue
		}
		if cfg.Environment != want {
			t.Errorf("MPESA_ENVIRONMENT=%q: got %v, want %v", raw, cfg.Environment, want)
		}
	}
}
