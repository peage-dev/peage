package peage

import (
	"errors"
	"fmt"
	"net/http"
)

// Code says why a request was refused. The values are those of the TypeScript
// packages, which don't report CodeCredentialsMissing, CodeBodyTooLarge and
// CodeEncodingUnsupported.
type Code string

const (
	// CodeRequestMalformed means that something is missing or isn't in its accepted form.
	CodeRequestMalformed Code = "REQUEST_MALFORMED"
	// CodePlatformDisabled means that the server doesn't have this platform configured.
	CodePlatformDisabled Code = "PLATFORM_DISABLED"
	// CodeCredentialsMissing means that a protected request has no keyId or no assertion.
	CodeCredentialsMissing Code = "CREDENTIALS_MISSING"
	// CodeChallengeUnknown means that the challenge was never issued, already used, or expired.
	CodeChallengeUnknown Code = "CHALLENGE_UNKNOWN"
	// CodeAttestationInvalid means that the proof failed verification.
	CodeAttestationInvalid Code = "ATTESTATION_INVALID"
	// CodeKeyUnknown means that no usable key is registered under this keyId.
	CodeKeyUnknown Code = "KEY_UNKNOWN"
	// CodeSignatureInvalid means that the signature or the debug token doesn't match.
	CodeSignatureInvalid Code = "SIGNATURE_INVALID"
	// CodeBodyTooLarge means that the body is over its limit.
	CodeBodyTooLarge Code = "BODY_TOO_LARGE"
	// CodeEncodingUnsupported means that the server doesn't accept this Content-Encoding.
	CodeEncodingUnsupported Code = "ENCODING_UNSUPPORTED"
)

// refusal is why the server refused a request.
type refusal struct {
	code Code
	err  error
}

func (r *refusal) Error() string { return fmt.Sprintf("peage: %s: %v", r.code, r.err) }

func (r *refusal) Unwrap() error { return r.err }

func refuse(code Code, reason string) *refusal {
	return &refusal{code: code, err: errors.New(reason)}
}

func refuseBecause(code Code, err error) *refusal {
	return &refusal{code: code, err: err}
}

func (r *refusal) status() int {
	switch r.code {
	case CodeRequestMalformed, CodePlatformDisabled:
		return http.StatusBadRequest
	case CodeBodyTooLarge:
		return http.StatusRequestEntityTooLarge
	case CodeEncodingUnsupported:
		return http.StatusUnsupportedMediaType
	default:
		return http.StatusUnauthorized
	}
}

func (r *refusal) wwwAuthenticate() string {
	switch r.code {
	case CodeChallengeUnknown:
		return `Peage error="unknown_challenge"`
	case CodeAttestationInvalid:
		return `Peage error="invalid_attestation"`
	case CodeKeyUnknown:
		return `Peage error="unknown_key"`
	case CodeSignatureInvalid:
		return `Peage error="invalid_signature"`
	default:
		return "Peage"
	}
}

// EventType is what an Event reports.
type EventType string

// What an Event reports.
const (
	EventRegistrationAccepted EventType = "registration.accepted"
	EventRegistrationRejected EventType = "registration.rejected"
	EventRequestVerified      EventType = "request.verified"
	EventRequestRejected      EventType = "request.rejected"
)

// Event reports a registration or a protected request.
type Event struct {
	Type EventType
	// KeyID is the one the client claims when the request was refused, and empty
	// when it isn't well-formed.
	KeyID string
	// Platform is empty when the server doesn't know it.
	Platform Platform
	// Debug is true for a request accepted with the debug token.
	Debug bool
	// Code is empty, and Err nil, when the request was accepted.
	Code Code
	Err  error
}
