package binding

import (
	"context"
	"time"

	"github.com/eu-oidc4vp-verifier/go-openid4vp-errors/pkg/errors"
)

// SecurityValidatorImpl implements security-focused validation
type SecurityValidatorImpl struct {
	config Config
}

// NewSecurityValidator creates a new security validator
func NewSecurityValidator(config Config) SecurityValidator {
	return &SecurityValidatorImpl{
		config: config,
	}
}

// ValidateNonce verifies the nonce value meets security requirements
// per OpenID4VP Section 5.2 and 14.1.2
func (s *SecurityValidatorImpl) ValidateNonce(nonce, expectedNonce string) error {
	if nonce == "" {
		return errors.NewInvalidRequestError("nonce is required for holder binding")
	}

	if expectedNonce == "" {
		return errors.NewInvalidRequestError("expected nonce is required")
	}

	if nonce != expectedNonce {
		return errors.NewInvalidRequestError("nonce mismatch in holder binding")
	}

	// Validate nonce format per OpenID4VP Section 5.2
	// Values MUST only contain ASCII URL safe characters
	if !isURLSafeASCII(nonce) {
		return errors.NewInvalidRequestError("nonce contains invalid characters")
	}

	// Validate minimum entropy (implementation guideline)
	if len(nonce) < 16 {
		return errors.NewInvalidRequestError("nonce too short, minimum 16 characters required")
	}

	return nil
}

// ValidateAudience verifies the audience value matches the client ID
// per OpenID4VP Section 14.1.2
func (s *SecurityValidatorImpl) ValidateAudience(audience, expectedClientID string) error {
	if audience == "" {
		return errors.NewInvalidRequestError("audience is required for holder binding")
	}

	if expectedClientID == "" {
		return errors.NewInvalidRequestError("expected client_id is required")
	}

	if audience != expectedClientID {
		return errors.NewInvalidRequestError("audience mismatch in holder binding")
	}

	return nil
}

// ValidateTimestamp verifies presentation timestamp constraints
// per OpenID4VP Section 14.1.2
func (s *SecurityValidatorImpl) ValidateTimestamp(issuedAt time.Time, maxAge time.Duration) error {
	now := time.Now()

	// Allow for clock skew
	clockSkew := time.Duration(s.config.MaxClockSkew) * time.Second

	// Check if issued in the future (with clock skew tolerance)
	if issuedAt.After(now.Add(clockSkew)) {
		return errors.NewInvalidRequestError("holder binding issued in the future")
	}

	// Check if expired
	if now.Sub(issuedAt) > maxAge {
		return errors.NewInvalidRequestError("holder binding has expired")
	}

	return nil
}

// ValidateSignature verifies cryptographic signature
func (s *SecurityValidatorImpl) ValidateSignature(ctx context.Context, data []byte, signature []byte, publicKey interface{}) error {
	if s.config.CryptoProvider == nil {
		return errors.NewInvalidRequestError("crypto provider is required for signature validation")
	}

	// Use crypto provider to verify signature
	// Note: Using placeholder keyID - in production this should be derived from the public key
	// To Do
	if err := s.config.CryptoProvider.Verify(ctx, "default", data, signature, nil); err != nil {
		return errors.NewInvalidRequestError("signature verification failed")
	}

	return nil
}

// isURLSafeASCII checks if string contains only URL-safe ASCII characters
// per OpenID4VP Section 5.2: uppercase and lowercase letters, decimal digits,
// hyphen, period, underscore, and tilde
func isURLSafeASCII(s string) bool {
	for _, c := range s {
		if !((c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}

// Common error types for holder binding validation
var (
	ErrInvalidNonce      = errors.NewInvalidRequestError("invalid nonce in holder binding")
	ErrInvalidAudience   = errors.NewInvalidRequestError("invalid audience in holder binding")
	ErrExpiredBinding    = errors.NewInvalidRequestError("holder binding has expired")
	ErrInvalidSignature  = errors.NewInvalidRequestError("invalid holder binding signature")
	ErrUnsupportedFormat = errors.NewVPFormatsNotSupportedError("unsupported credential format")
	ErrMissingBinding    = errors.NewInvalidRequestError("holder binding required but not present")
)
