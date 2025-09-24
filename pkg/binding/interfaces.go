// Package binding provides cryptographic holder binding validation
// for OpenID for Verifiable Presentations 1.0 specification compliance.
//
// This package implements Section 14.1.2 of the OpenID4VP specification,
// providing secure validation of holder binding proofs across multiple
// credential formats including SD-JWT VC, W3C VC, and ISO mDoc.
package binding

import (
	"context"
	"time"

	"github.com/eu-oidc4vp-verifier/go-openid4vp-crypto/pkg/crypto"
)

// Format represents supported credential formats for holder binding validation
type Format string

const (
	// FormatSDJWTVC represents IETF SD-JWT VC format with Key Binding JWT
	FormatSDJWTVC Format = "dc+sd-jwt"

	// FormatJWTVC represents W3C Verifiable Credentials in JWT format
	FormatJWTVC Format = "jwt_vc_json"

	// FormatLDPVC represents W3C Verifiable Credentials with Linked Data Proofs
	FormatLDPVC Format = "ldp_vc"

	// FormatMDoc represents ISO mobile documents (ISO 18013-5, ISO 23220-4)
	FormatMDoc Format = "mso_mdoc"
)

// BindingMethod represents the type of holder binding mechanism
type BindingMethod string

const (
	// MethodCryptographic represents cryptographic holder binding (Section 14.1.2)
	MethodCryptographic BindingMethod = "cryptographic"

	// MethodBiometric represents biometric-based holder binding
	MethodBiometric BindingMethod = "biometric"

	// MethodClaims represents claims-based holder binding
	MethodClaims BindingMethod = "claims"

	// MethodDeviceSignature represents device signature binding for mDoc
	MethodDeviceSignature BindingMethod = "device_signature"

	// MethodDeviceMAC represents device MAC binding for mDoc
	MethodDeviceMAC BindingMethod = "device_mac"
)

// ValidationRequest contains the data required for holder binding validation
type ValidationRequest struct {
	// Presentation contains the verifiable presentation to validate
	Presentation []byte `json:"presentation"`

	// Format specifies the credential format being validated
	Format Format `json:"format"`

	// Nonce is the challenge value from the authorization request (REQUIRED)
	Nonce string `json:"nonce"`

	// ClientID is the verifier's client identifier (REQUIRED)
	ClientID string `json:"client_id"`

	// BindingMethod specifies the expected binding method (optional, defaults to cryptographic)
	BindingMethod BindingMethod `json:"binding_method,omitempty"`

	// MaxAge specifies the maximum age of the presentation (optional)
	MaxAge *time.Duration `json:"max_age,omitempty"`

	// RequiredClaims specifies claims required for claims-based binding
	RequiredClaims []string `json:"required_claims,omitempty"`

	// BiometricData contains biometric validation data (format-specific)
	BiometricData interface{} `json:"biometric_data,omitempty"`

	// AdditionalContext provides format-specific validation context
	AdditionalContext map[string]interface{} `json:"additional_context,omitempty"`
}

// ValidationResult contains the results of holder binding validation
type ValidationResult struct {
	// Valid indicates whether the holder binding validation passed
	Valid bool `json:"valid"`

	// Method indicates the binding method that was validated
	Method BindingMethod `json:"method"`

	// Format indicates the credential format that was processed
	Format Format `json:"format"`

	// HolderKeyID contains the identifier of the holder's key (if applicable)
	HolderKeyID string `json:"holder_key_id,omitempty"`

	// HolderPublicKey contains the holder's public key (if applicable)
	HolderPublicKey interface{} `json:"holder_public_key,omitempty"`

	// Nonce contains the validated nonce value
	Nonce string `json:"nonce,omitempty"`

	// Audience contains the validated audience value
	Audience string `json:"audience,omitempty"`

	// IssuedAt contains the timestamp when the binding was created
	IssuedAt *time.Time `json:"issued_at,omitempty"`

	// ExpiresAt contains the expiration time of the binding (if applicable)
	ExpiresAt *time.Time `json:"expires_at,omitempty"`

	// ValidationDetails contains format-specific validation details
	ValidationDetails map[string]interface{} `json:"validation_details,omitempty"`

	// Errors contains any non-fatal validation errors or warnings
	Errors []string `json:"errors,omitempty"`
}

// Validator provides the main interface for holder binding validation
type Validator interface {
	// ValidateBinding validates holder binding for a verifiable presentation
	// according to OpenID4VP Section 14.1.2 requirements
	ValidateBinding(ctx context.Context, req *ValidationRequest) (*ValidationResult, error)

	// SupportedFormats returns the credential formats supported by this validator
	SupportedFormats() []Format

	// SupportedMethods returns the binding methods supported by this validator
	SupportedMethods() []BindingMethod

	// ValidateFormat checks if the given format is supported
	ValidateFormat(format Format) bool

	// ValidateMethod checks if the given binding method is supported
	ValidateMethod(method BindingMethod) bool
}

// FormatHandler provides format-specific holder binding validation
type FormatHandler interface {
	// Format returns the credential format handled by this handler
	Format() Format

	// ValidateBinding performs format-specific holder binding validation
	ValidateBinding(ctx context.Context, req *ValidationRequest) (*ValidationResult, error)

	// SupportedMethods returns the binding methods supported for this format
	SupportedMethods() []BindingMethod

	// ValidatePresentation performs basic presentation format validation
	ValidatePresentation(presentation []byte) error
}

// SecurityValidator provides security-focused validation functions
type SecurityValidator interface {
	// ValidateNonce verifies the nonce value meets security requirements
	ValidateNonce(nonce, expectedNonce string) error

	// ValidateAudience verifies the audience value matches the client ID
	ValidateAudience(audience, expectedClientID string) error

	// ValidateTimestamp verifies presentation timestamp constraints
	ValidateTimestamp(issuedAt time.Time, maxAge time.Duration) error

	// ValidateSignature verifies cryptographic signature
	ValidateSignature(ctx context.Context, data []byte, signature []byte, publicKey interface{}) error
}

// Config contains configuration for the holder binding validator
type Config struct {
	// CryptoProvider provides cryptographic operations
	CryptoProvider crypto.Provider `json:"-"`

	// RequireBinding indicates whether holder binding is required (default: true)
	RequireBinding bool `json:"require_binding"`

	// MaxClockSkew specifies the maximum allowed clock skew in seconds (default: 300)
	MaxClockSkew int `json:"max_clock_skew"`

	// MaxPresentationAge specifies the maximum age of presentations in seconds (default: 3600)
	MaxPresentationAge int `json:"max_presentation_age"`

	// AllowedSigningAlgorithms specifies the allowed signing algorithms
	AllowedSigningAlgorithms []string `json:"allowed_signing_algorithms"`

	// TrustFramework provides trust framework configuration
	TrustFramework *TrustFramework `json:"trust_framework,omitempty"`

	// SDJWTSettings provides SD-JWT specific configuration
	SDJWTSettings *SDJWTConfig `json:"sdjwt_settings,omitempty"`

	// JWTVCSettings provides JWT VC specific configuration
	JWTVCSettings *JWTVCConfig `json:"jwt_vc_settings,omitempty"`

	// LDPVCSettings provides LDP VC specific configuration
	LDPVCSettings *LDPVCConfig `json:"ldp_vc_settings,omitempty"`

	// MDocSettings provides mDoc specific configuration
	MDocSettings *MDocConfig `json:"mdoc_settings,omitempty"`

	// CustomValidators provides additional custom validation functions
	CustomValidators []CustomValidator `json:"-"`
}

// TrustFramework contains trust framework configuration
type TrustFramework struct {
	// TrustedIssuers specifies trusted issuer identifiers
	TrustedIssuers []string `json:"trusted_issuers"`

	// RevocationChecking enables revocation status checking
	RevocationChecking bool `json:"revocation_checking"`

	// CertificateValidation enables X.509 certificate validation
	CertificateValidation bool `json:"certificate_validation"`

	// TrustChainValidation enables trust chain validation
	TrustChainValidation bool `json:"trust_chain_validation"`
}

// SDJWTConfig contains SD-JWT specific configuration
type SDJWTConfig struct {
	// RequireKeyBinding requires Key Binding JWT presence
	RequireKeyBinding bool `json:"require_key_binding"`

	// ValidateIssuer enables issuer validation
	ValidateIssuer bool `json:"validate_issuer"`

	// ValidateConfirmation enables cnf claim validation
	ValidateConfirmation bool `json:"validate_confirmation"`

	// AllowedHashAlgorithms specifies allowed hash algorithms for selective disclosure
	AllowedHashAlgorithms []string `json:"allowed_hash_algorithms"`
}

// JWTVCConfig contains JWT VC specific configuration
type JWTVCConfig struct {
	// ValidateVCStructure enables VC structure validation
	ValidateVCStructure bool `json:"validate_vc_structure"`

	// RequireVPStructure requires VP wrapper structure
	RequireVPStructure bool `json:"require_vp_structure"`

	// ValidateCredentialSubject enables credential subject validation
	ValidateCredentialSubject bool `json:"validate_credential_subject"`
}

// LDPVCConfig contains LDP VC specific configuration
type LDPVCConfig struct {
	// AllowedProofTypes specifies allowed Data Integrity proof types
	AllowedProofTypes []string `json:"allowed_proof_types"`

	// AllowedCryptosuites specifies allowed cryptographic suites
	AllowedCryptosuites []string `json:"allowed_cryptosuites"`

	// ValidateProofPurpose enables proof purpose validation
	ValidateProofPurpose bool `json:"validate_proof_purpose"`

	// RequireChallenge requires challenge in proof
	RequireChallenge bool `json:"require_challenge"`

	// RequireDomain requires domain in proof
	RequireDomain bool `json:"require_domain"`
}

// MDocConfig contains mDoc specific configuration
type MDocConfig struct {
	// ValidateDeviceAuth enables device authentication validation
	ValidateDeviceAuth bool `json:"validate_device_auth"`

	// RequireHandover requires OpenID4VP handover structure
	RequireHandover bool `json:"require_handover"`

	// ValidateSessionTranscript enables session transcript validation
	ValidateSessionTranscript bool `json:"validate_session_transcript"`

	// AllowedDeviceAuthAlgorithms specifies allowed device auth algorithms
	AllowedDeviceAuthAlgorithms []string `json:"allowed_device_auth_algorithms"`
}

// CustomValidator provides a way to add custom validation logic
type CustomValidator func(ctx context.Context, req *ValidationRequest) error
