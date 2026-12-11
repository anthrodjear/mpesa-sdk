// Helpers: EAT clock/password generation, MSISDN normalization and
// SecurityCredential encryption.

package mpesa

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// eatZone is East Africa Time (UTC+3), the only timezone Safaricom accepts in
// request timestamps.
var eatZone = time.FixedZone("EAT", 3*60*60)

const eatLayout = "20060102150405"

// GeneratePassword builds the STK Push/Query Password and Timestamp pair from
// a single instant. The returned timestamp MUST be sent verbatim in the
// request body alongside the password — deriving them from different clocks
// causes intermittent 500.001.1001 errors (the two-clock bug). A zero
// time.Time is rejected with an error instead of emitting well-formed
// garbage like "00010101030000".
func GeneratePassword(shortcode, passkey string, t time.Time) (password, timestamp string, err error) {
	// The input's OWN year is the gate (Python/TS parity): any year-1
	// instant — the zero time, or a June in year 1 that IsZero passes —
	// renders as well-formed garbage ("00010615150000"), so refuse it.
	if t.IsZero() || t.Year() <= 1 {
		return "", "", fmt.Errorf("mpesa: zero time.Time cannot produce an EAT timestamp")
	}
	// Fail fast on a misconfigured passkey instead of emitting a
	// well-formed-looking base64 password that the gateway rejects with an
	// opaque 500.001.1001. Python rejects blank passkeys too, and TypeScript
	// now does as well in generatePassword.
	if strings.TrimSpace(passkey) == "" {
		return "", "", fmt.Errorf("mpesa: passkey must not be empty")
	}
	// Bind the TRIMMED passkey. The blank gate above accepts " pk ", and the
	// padding would otherwise be concatenated into the base64 plaintext: the
	// Password exchanges while carrying invisible whitespace, and the other
	// two engines (TypeScript, Python) bind the trimmed key identically.
	passkey = strings.TrimSpace(passkey)
	timestamp = t.In(eatZone).Format(eatLayout)
	password = base64.StdEncoding.EncodeToString([]byte(shortcode + passkey + timestamp))
	return password, timestamp, nil
}

// maxMSISDNInputLen caps raw input before any stripping so pathological
// payloads fail fast instead of churning through normalization.
const maxMSISDNInputLen = 32

var phonePattern = regexp.MustCompile(`^254[17]\d{8}$`)

// NormalizePhone converts Kenyan MSISDN shorthand to gateway form:
// 07XXXXXXXX / +2547XXXXXXXX / 2547XXXXXXXX → 2547XXXXXXXX (or 2541…).
// Leading/trailing whitespace of any kind is trimmed, then spaces, dashes
// and parentheses are stripped MID-STRING — not only at edges ("0723 456
// 789" normalizes fine). Inputs longer than 32 bytes are rejected outright.
func NormalizePhone(s string) (string, error) {
	if len(s) > maxMSISDNInputLen {
		return "", fmt.Errorf("mpesa: input too long for a Kenyan MSISDN")
	}
	p := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '(', ')':
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	switch {
	case strings.HasPrefix(p, "+254"):
		p = p[1:]
	case strings.HasPrefix(p, "0"):
		p = "254" + p[1:]
	}
	if !phonePattern.MatchString(p) {
		// Length, never the value: a phone number is caller-supplied PII, and
		// the caller will log whatever exception this function hands back
		// (Python's `_phone` reports the same way).
		return "", fmt.Errorf("mpesa: input is not a valid Kenyan MSISDN (got %d bytes, want 07XX/+2547XX/2547XX)", len(s))
	}
	return p, nil
}

// minRSAPublicKeyBits is the floor for the M-Pesa certificate's RSA key.
//
// Why a floor: that public key encrypts the initiator password on the wire,
// so a key below 2048 bits protects the credential less than the gateway
// credential is meant to be protected. The official M-Pesa certificates
// ship 2048-bit keys (assets/certs/*), so the floor refuses only a
// misconfigured or tampered certificate — never a legitimate one. Python
// and TypeScript enforce the same floor.
const minRSAPublicKeyBits = 2048

// SecurityCredential encrypts the initiator password with the M-Pesa public
// key certificate using RSA PKCS#1 v1.5 and base64-encodes the ciphertext.
//
// Padding note (Context7 pyca/cryptography baseline): OAEP is recommended
// for new applications, but Daraja mandates legacy PKCS#1 v1.5 on the wire —
// the SDK uses EncryptPKCS1v15 deliberately, never OAEP. Ciphertexts are
// short-lived initiator passwords, never long-term secrets.
//
// The certificate may be PEM or raw DER; validity dates and chains are
// deliberately NOT verified because official certs ship long-expired by design
// (assets/certs/* — encryption-only public keys, not trust anchors).
// Max plaintext is keySize-11 bytes (245 B for RSA-2048); longer passwords
// fail with an encryption error. Errors never echo password/cert material.
// The certificate's RSA key must be at least minRSAPublicKeyBits (2048).
func SecurityCredential(certPEMorDER []byte, initiatorPassword string) (string, error) {
	if strings.TrimSpace(initiatorPassword) == "" {
		return "", fmt.Errorf("mpesa: initiator password is required")
	}
	der := certPEMorDER
	if block, _ := pem.Decode(der); block != nil {
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", fmt.Errorf("mpesa: parse M-Pesa certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return "", fmt.Errorf("mpesa: M-Pesa certificate carries non-RSA public key %T", cert.PublicKey)
	}
	// The key-size floor is checked BEFORE any encryption runs: a
	// 1024-bit key would happily encrypt the password, and the weak
	// ciphertext would only be discovered to be weak later.
	if bits := pub.N.BitLen(); bits < minRSAPublicKeyBits {
		return "", fmt.Errorf("mpesa: M-Pesa certificate RSA key is %d bits, want at least %d", bits, minRSAPublicKeyBits)
	}
	pwBytes := []byte(initiatorPassword)
	// Zero the password bytes after use to minimise the window where the
	// plaintext credential resides in memory.
	defer func() {
		for i := range pwBytes {
			pwBytes[i] = 0
		}
	}()
	// SA1019: Go 1.26 deprecates EncryptPKCS1v15 as general crypto hygiene.
	// Daraja specifies the initiator password as RSA/ECB/PKCS1Padding over the
	// certificate's public key, so OAEP would emit ciphertext Safaricom cannot
	// decrypt. The primitive is fixed by the wire format, not chosen here.
	//nolint:staticcheck // wire-format requirement, see the doc comment above
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, pwBytes)
	if err != nil {
		return "", fmt.Errorf("mpesa: encrypt security credential: %w", err)
	}
	return base64.StdEncoding.EncodeToString(ct), nil
}

// randRead is an indirect seam for tests. Production uses crypto/rand.Read,
// which fatals on entropy failure since Go 1.24; the error branch remains as
// defense-in-depth.
var randRead = rand.Read

// newOriginatorID mints an idempotency key for async APIs when the caller
// omits OriginatorConversationID (<20 chars per Daraja constraint). Entropy
// failures propagate as errors — there is NO predictable fallback.
func newOriginatorID() (string, error) {
	b := make([]byte, 8)
	if _, err := randRead(b); err != nil {
		return "", fmt.Errorf("mpesa: generate originator id: %w", err)
	}
	return fmt.Sprintf("%x", b), nil
}

// NewOriginatorID mints a fresh <20-char idempotency key for async APIs.
// Python and TypeScript already export the same helper. Callers that may
// RETRY a payout after an ambiguous timeout should generate the key ONCE per
// business operation and reuse it on every attempt: the gateway de-duplicates
// on it, so a reused key cannot pay twice.
//
// Leaving OriginatorConversationID empty lets the client mint one on a value
// copy; the effective key is then echoed in the response ACK (see B2CPayout,
// B2BPayment, TaxRemittance). Persist that ACK key before relying on it: an
// attempt that receives no ACK at all (a timeout after dispatch) leaves a
// minted key unrecoverable, and a retry would mint a new one. (Formerly this
// comment claimed the auto-generated key "is never returned"; that was true
// before the ACK echo shipped and is no longer.)
func NewOriginatorID() (string, error) { return newOriginatorID() }
