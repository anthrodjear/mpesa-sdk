// Responses: synchronous acknowledgement payloads.

package mpesa

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// STKPushResponse is the synchronous acknowledgement. ResponseCode "0" means
// accepted — NOT paid. Persist CheckoutRequestID as the dedup/join key.
// ResponseCode is a FlexString: Daraja spells it "0" in some captures and 0
// (bare number) in others, and a rigid string field used to fail the WHOLE
// ack decode on the numeric spelling (C3 parity with Python/TS).
type STKPushResponse struct {
	MerchantRequestID   string     `json:"MerchantRequestID"`
	CheckoutRequestID   string     `json:"CheckoutRequestID"`
	ResponseCode        FlexString `json:"ResponseCode"`
	ResponseDescription string     `json:"ResponseDescription"`
	CustomerMessage     string     `json:"CustomerMessage"`
}

// normalizeACKCode trims a decoded status code at the ACK decode boundary.
// Python's coerce_str and TypeScript's coerceWireString both trim, so a
// padded wire value (" 0 ") must classify and accept identically in Go.
func normalizeACKCode(code FlexString) FlexString {
	return FlexString(strings.TrimSpace(code.String()))
}

// UnmarshalJSON decodes the ACK and normalizes the trimmed ResponseCode and
// identity fields (Python coerce_str / TypeScript coerceWireString parity).
func (r *STKPushResponse) UnmarshalJSON(b []byte) error {
	type plain STKPushResponse
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	r.MerchantRequestID = strings.TrimSpace(p.MerchantRequestID)
	r.CheckoutRequestID = strings.TrimSpace(p.CheckoutRequestID)
	r.ResponseCode = normalizeACKCode(p.ResponseCode)
	r.ResponseDescription = p.ResponseDescription
	r.CustomerMessage = p.CustomerMessage
	return nil
}

// IsAccepted reports whether Daraja acknowledged the push (ResponseCode "0").
// Acceptance is NOT payment confirmation — settle only via callback or query.
func (r STKPushResponse) IsAccepted() bool { return r.ResponseCode == "0" }

// redactedACK routes every fmt verb and LogSafe through scrubPII: gateway
// free-text fields (descriptions, customer messages) can echo an MSISDN or
// receipt, so no render of a sync ACK may print them raw.
func (r STKPushResponse) redactedACK() string {
	return fmt.Sprintf("STKPushResponse{ResponseCode:%q ResponseDescription:%q CustomerMessage:%q MerchantRequestID:%q CheckoutRequestID:%q}",
		scrubPII(r.ResponseCode.String()), scrubPII(r.ResponseDescription), scrubPII(r.CustomerMessage),
		scrubPII(r.MerchantRequestID), scrubPII(r.CheckoutRequestID))
}

func (r STKPushResponse) String() string   { return r.redactedACK() }
func (r STKPushResponse) GoString() string { return r.redactedACK() }
func (r STKPushResponse) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.redactedACK())
}

// LogSafe returns the whitelist ACK fields, scrubbed, for structured logging.
func (r STKPushResponse) LogSafe() map[string]any {
	return map[string]any{
		"ResponseCode":        scrubPII(r.ResponseCode.String()),
		"ResponseDescription": scrubPII(r.ResponseDescription),
		"CustomerMessage":     scrubPII(r.CustomerMessage),
		"MerchantRequestID":   scrubPII(r.MerchantRequestID),
		"CheckoutRequestID":   scrubPII(r.CheckoutRequestID),
	}
}

// STKQueryResponse carries both the ack and the transaction outcome;
// ResultCode coerces Safaricom's inconsistent string/int encodings.
type STKQueryResponse struct {
	ResponseCode        FlexString `json:"ResponseCode"`
	ResponseDescription string     `json:"ResponseDescription"`
	MerchantRequestID   string     `json:"MerchantRequestID"`
	CheckoutRequestID   string     `json:"CheckoutRequestID"`
	ResultCode          FlexString `json:"ResultCode"`
	ResultDesc          string     `json:"ResultDesc"`
}

// UnmarshalJSON decodes the query response and normalizes the trimmed
// ResponseCode and ResultCode (Python/TS trim parity).
func (r *STKQueryResponse) UnmarshalJSON(b []byte) error {
	type plain STKQueryResponse
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	r.ResponseCode = normalizeACKCode(p.ResponseCode)
	r.ResponseDescription = p.ResponseDescription
	r.MerchantRequestID = strings.TrimSpace(p.MerchantRequestID)
	r.CheckoutRequestID = strings.TrimSpace(p.CheckoutRequestID)
	r.ResultCode = normalizeACKCode(p.ResultCode)
	r.ResultDesc = p.ResultDesc
	return nil
}

func (r STKQueryResponse) redactedACK() string {
	return fmt.Sprintf("STKQueryResponse{ResponseCode:%q ResponseDescription:%q MerchantRequestID:%q CheckoutRequestID:%q ResultCode:%q ResultDesc:%q}",
		scrubPII(r.ResponseCode.String()), scrubPII(r.ResponseDescription),
		scrubPII(r.MerchantRequestID), scrubPII(r.CheckoutRequestID),
		scrubPII(r.ResultCode.String()), scrubPII(r.ResultDesc))
}

func (r STKQueryResponse) String() string   { return r.redactedACK() }
func (r STKQueryResponse) GoString() string { return r.redactedACK() }
func (r STKQueryResponse) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.redactedACK())
}

func (r STKQueryResponse) LogSafe() map[string]any {
	return map[string]any{
		"ResponseCode":        scrubPII(r.ResponseCode.String()),
		"ResponseDescription": scrubPII(r.ResponseDescription),
		"MerchantRequestID":   scrubPII(r.MerchantRequestID),
		"CheckoutRequestID":   scrubPII(r.CheckoutRequestID),
		"ResultCode":          scrubPII(r.ResultCode.String()),
		"ResultDesc":          scrubPII(r.ResultDesc),
	}
}

// ConversationResponse is the sync ACK of async APIs
// (B2C, Transaction Status, Reversal, Account Balance).
type ConversationResponse struct {
	OriginatorConversationID string     `json:"OriginatorConversationID"`
	ConversationID           string     `json:"ConversationID"`
	ResponseCode             FlexString `json:"ResponseCode"`
	ResponseDescription      string     `json:"ResponseDescription"`
}

// B2CResponse aliases the shared ACK shape returned by B2CPayout.
type B2CResponse = ConversationResponse

// UnmarshalJSON decodes the ACK and normalizes the trimmed ResponseCode.
func (r *ConversationResponse) UnmarshalJSON(b []byte) error {
	type plain ConversationResponse
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	r.OriginatorConversationID = strings.TrimSpace(p.OriginatorConversationID)
	r.ConversationID = strings.TrimSpace(p.ConversationID)
	r.ResponseCode = normalizeACKCode(p.ResponseCode)
	r.ResponseDescription = p.ResponseDescription
	return nil
}

func (r ConversationResponse) redactedACK() string {
	return fmt.Sprintf("ConversationResponse{OriginatorConversationID:%q ConversationID:%q ResponseCode:%q ResponseDescription:%q}",
		scrubPII(r.OriginatorConversationID), scrubPII(r.ConversationID),
		scrubPII(r.ResponseCode.String()), scrubPII(r.ResponseDescription))
}

func (r ConversationResponse) String() string   { return r.redactedACK() }
func (r ConversationResponse) GoString() string { return r.redactedACK() }
func (r ConversationResponse) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.redactedACK())
}

func (r ConversationResponse) LogSafe() map[string]any {
	return map[string]any{
		"OriginatorConversationID": scrubPII(r.OriginatorConversationID),
		"ConversationID":           scrubPII(r.ConversationID),
		"ResponseCode":             scrubPII(r.ResponseCode.String()),
		"ResponseDescription":      scrubPII(r.ResponseDescription),
	}
}

// C2BAckResponse matches Safaricom's unique ACK shape: the misspelled
// OriginatorCoversationID key and NO ConversationID field.
type C2BAckResponse struct {
	OriginatorConversationID string     `json:"OriginatorCoversationID"`
	ResponseCode             FlexString `json:"ResponseCode"`
	ResponseDescription      string     `json:"ResponseDescription"`
}

// UnmarshalJSON decodes the ACK and normalizes the trimmed ResponseCode.
func (r *C2BAckResponse) UnmarshalJSON(b []byte) error {
	type plain C2BAckResponse
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	r.OriginatorConversationID = strings.TrimSpace(p.OriginatorConversationID)
	r.ResponseCode = normalizeACKCode(p.ResponseCode)
	r.ResponseDescription = p.ResponseDescription
	return nil
}

func (r C2BAckResponse) redactedACK() string {
	return fmt.Sprintf("C2BAckResponse{OriginatorConversationID:%q ResponseCode:%q ResponseDescription:%q}",
		scrubPII(r.OriginatorConversationID), scrubPII(r.ResponseCode.String()), scrubPII(r.ResponseDescription))
}

func (r C2BAckResponse) String() string   { return r.redactedACK() }
func (r C2BAckResponse) GoString() string { return r.redactedACK() }
func (r C2BAckResponse) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.redactedACK())
}

func (r C2BAckResponse) LogSafe() map[string]any {
	return map[string]any{
		"OriginatorConversationID": scrubPII(r.OriginatorConversationID),
		"ResponseCode":             scrubPII(r.ResponseCode.String()),
		"ResponseDescription":      scrubPII(r.ResponseDescription),
	}
}

// QRCodeResponse exposes the QR payload verbatim. ResponseCode here is an
// opaque alphanumeric tracking string, not a status code.
type QRCodeResponse struct {
	ResponseCode        FlexString `json:"ResponseCode"`
	RequestID           string     `json:"RequestID"`
	ResponseDescription string     `json:"ResponseDescription"`
	QRCode              string     `json:"QRCode"`
}

// UnmarshalJSON decodes the ACK and normalizes the trimmed ResponseCode
// (Python/TS coerce_str trim parity; the payload QRCode stays verbatim).
func (r *QRCodeResponse) UnmarshalJSON(b []byte) error {
	type plain QRCodeResponse
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	r.ResponseCode = normalizeACKCode(p.ResponseCode)
	r.RequestID = strings.TrimSpace(p.RequestID)
	r.ResponseDescription = p.ResponseDescription
	r.QRCode = p.QRCode
	return nil
}

// redactedACK never renders the QRCode payload (an opaque, potentially
// large blob): only its length, mirroring the OAuth bearer render.
func (r QRCodeResponse) redactedACK() string {
	return fmt.Sprintf("QRCodeResponse{ResponseCode:%q RequestID:%q ResponseDescription:%q QRCodeLen:%d}",
		scrubPII(r.ResponseCode.String()), scrubPII(r.RequestID),
		scrubPII(r.ResponseDescription), len(r.QRCode))
}

func (r QRCodeResponse) String() string   { return r.redactedACK() }
func (r QRCodeResponse) GoString() string { return r.redactedACK() }
func (r QRCodeResponse) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.redactedACK())
}

func (r QRCodeResponse) LogSafe() map[string]any {
	return map[string]any{
		"ResponseCode":        scrubPII(r.ResponseCode.String()),
		"RequestID":           scrubPII(r.RequestID),
		"ResponseDescription": scrubPII(r.ResponseDescription),
		"QRCodeLen":           len(r.QRCode),
	}
}

// BillAckResponse is the synchronous ACK of the Bill Manager family
// (register/query/update/delete), which answers on the same tick as the
// request rather than through a ResultURL callback.
//
// OPTIONAL FIELD ASSUMPTION (the planning spec did not pin the exact ACK
// body): the shape below ASSUMES the bill-manager ack mirrors the other
// synchronous ACK envelopes Daraja returns — ResponseCode,
// ResponseDescription and both conversation IDs. Safaricom's public
// documentation does not spell out the bill-manager ack key-for-key, so
// BillRefNumber is OPTIONAL (no omitempty on the wire side, no presence
// requirement here) while the four envelope fields the plan documented are
// required. Absence of BillRefNumber therefore decodes to "" and must be
// tolerated: the bill remains identified by the BillRefNumber the caller
// already sent, not by this echo.
type BillAckResponse struct {
	ResponseCode             FlexString `json:"ResponseCode"`
	ResponseDescription      string     `json:"ResponseDescription"`
	ConversationID           string     `json:"ConversationID"`
	OriginatorConversationID string     `json:"OriginatorConversationID"`
	// BillRefNumber echoes the bill reference when the gateway returns it;
	// absent from some ACKs, so it must never be treated as required.
	BillRefNumber string `json:"BillRefNumber"`
}

// UnmarshalJSON decodes the ACK and normalizes the trimmed ResponseCode.
func (r *BillAckResponse) UnmarshalJSON(b []byte) error {
	type plain BillAckResponse
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	r.ResponseCode = normalizeACKCode(p.ResponseCode)
	r.ResponseDescription = p.ResponseDescription
	r.ConversationID = strings.TrimSpace(p.ConversationID)
	r.OriginatorConversationID = strings.TrimSpace(p.OriginatorConversationID)
	r.BillRefNumber = p.BillRefNumber
	return nil
}

func (r BillAckResponse) redactedACK() string {
	return fmt.Sprintf("BillAckResponse{ResponseCode:%q ResponseDescription:%q ConversationID:%q OriginatorConversationID:%q BillRefNumber:%q}",
		scrubPII(r.ResponseCode.String()), scrubPII(r.ResponseDescription),
		scrubPII(r.ConversationID), scrubPII(r.OriginatorConversationID), scrubPII(r.BillRefNumber))
}

func (r BillAckResponse) String() string   { return r.redactedACK() }
func (r BillAckResponse) GoString() string { return r.redactedACK() }
func (r BillAckResponse) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, r.redactedACK())
}

func (r BillAckResponse) LogSafe() map[string]any {
	return map[string]any{
		"ResponseCode":             scrubPII(r.ResponseCode.String()),
		"ResponseDescription":      scrubPII(r.ResponseDescription),
		"ConversationID":           scrubPII(r.ConversationID),
		"OriginatorConversationID": scrubPII(r.OriginatorConversationID),
		"BillRefNumber":            scrubPII(r.BillRefNumber),
	}
}

// oauthTokenResponse is the GET /oauth/v1/generate payload; ExpiresIn
// coerces Safaricom's string-or-number expires_in encodings.
type oauthTokenResponse struct {
	AccessToken string         `json:"access_token"`
	ExpiresIn   oauthExpiresIn `json:"expires_in"`
}

// oauthExpiresIn is the TOLERANT expires_in grammar used only at the OAuth
// boundary (C4): a strict-int string (^[+-]?[0-9]+$ that fits int64) or a
// bare number yields its value; every other spelling — "120.0"/"1e3"
// strings, >int64 magnitudes, non-integral, booleans, objects — yields 0,
// which refreshCadence maps to the 50-minute fallback cadence. It NEVER
// errors: a garbage expires_in must not hard-fail an otherwise valid token
// response. FlexInt64 stays strict everywhere else.
type oauthExpiresIn int64

var strictIntStringRe = regexp.MustCompile(`^[+-]?[0-9]+$`)

func (e *oauthExpiresIn) UnmarshalJSON(b []byte) error {
	*e = oauthExpiresIn(parseOAuthExpiresIn(b))
	return nil
}

func parseOAuthExpiresIn(b []byte) int64 {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == "" {
		return 0
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return 0
		}
		str = strings.TrimSpace(str)
		if !strictIntStringRe.MatchString(str) {
			return 0
		}
		v, err := strconv.ParseInt(str, 10, 64)
		if err != nil {
			return 0 // >int64 strict-int string: fall back, never hard-fail
		}
		return v
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v
	}
	if v, err := parseIntegralFloat(s); err == nil {
		return v
	}
	return 0
}

// redactedOAuth renders the token response without the bearer value: only
// the token LENGTH (proof of presence/shape) and the TTL are shown. The
// bearer is a live credential — even len+prefix would aid brute-force
// validation, so only len is exposed and never any token bytes.
func (t oauthTokenResponse) redactedOAuth() string {
	return fmt.Sprintf("oauthTokenResponse{access_token_len:%d expires_in:%d}", len(t.AccessToken), int64(t.ExpiresIn))
}

// String redacts the bearer token (len-only, never the bearer) for %v/%s
// formatting so accidental log.Printf("%v", tok) cannot leak credentials.
func (t oauthTokenResponse) String() string { return t.redactedOAuth() }

// GoString redacts the bearer token (len-only, never the bearer) for %#v
// formatting.
func (t oauthTokenResponse) GoString() string { return t.redactedOAuth() }

// Format routes EVERY fmt verb through the redacted form (GoStringer only
// covers %#v and Stringer only %v/%s, while %+v on a struct with no Format
// prints raw fields including the bearer).
func (t oauthTokenResponse) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, t.redactedOAuth())
}
