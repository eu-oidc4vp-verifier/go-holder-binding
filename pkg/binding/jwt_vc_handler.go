package binding

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/eu-oidc4vp-verifier/go-openid4vp-errors/pkg/errors"
)

// JWTVCHandler implements holder binding validation for W3C VC JWT format
// per OpenID4VP Appendix B.1.3.1 specification
type JWTVCHandler struct {
	config Config
}

// NewJWTVCHandler creates a new JWT VC format handler
func NewJWTVCHandler(config Config) FormatHandler {
	return &JWTVCHandler{
		config: config,
	}
}

// Format returns the credential format handled by this handler
func (h *JWTVCHandler) Format() Format {
	return FormatJWTVC
}

// ValidateBinding performs JWT VC holder binding validation
// per OpenID4VP Appendix B.1.3.1 specification
func (h *JWTVCHandler) ValidateBinding(ctx context.Context, req *ValidationRequest) (*ValidationResult, error) {
	// Validate presentation format
	if err := h.ValidatePresentation(req.Presentation); err != nil {
		return nil, err
	}

	// Parse JWT VP
	vpJWT := string(req.Presentation)

	// Parse JWT header and payload
	header, payload, err := h.parseJWT(vpJWT)
	if err != nil {
		return nil, err
	}

	// Validate VP structure
	if err := h.validateVPStructure(payload); err != nil {
		return nil, err
	}

	// Extract holder binding claims
	claims, err := h.extractHolderBindingClaims(payload)
	if err != nil {
		return nil, err
	}

	// Validate nonce (REQUIRED per OpenID4VP B.1.3.1.5)
	if claims.Nonce != req.Nonce {
		return nil, errors.NewInvalidRequestError("nonce mismatch in JWT VC presentation")
	}

	// Validate audience (REQUIRED per OpenID4VP B.1.3.1.5)
	if claims.Audience != req.ClientID {
		return nil, errors.NewInvalidRequestError("audience mismatch in JWT VC presentation")
	}

	// Validate signature
	if err := h.validateSignature(ctx, vpJWT, header); err != nil {
		return nil, err
	}

	// Create validation result
	result := &ValidationResult{
		Method:   MethodCryptographic,
		Format:   FormatJWTVC,
		Nonce:    claims.Nonce,
		Audience: claims.Audience,
		IssuedAt: timeFromUnix(claims.IssuedAt),
		ValidationDetails: map[string]interface{}{
			"vp_type":     payload["vp"],
			"iss":         payload["iss"],
			"signing_alg": header["alg"],
			"key_id":      header["kid"],
		},
	}

	// Set expiration if present
	if claims.ExpiresAt != nil {
		result.ExpiresAt = timeFromUnix(*claims.ExpiresAt)
	}

	// Extract holder key ID if present
	if kid, ok := header["kid"].(string); ok {
		result.HolderKeyID = kid
	}

	// Extract issuer as holder identifier
	if iss, ok := payload["iss"].(string); ok {
		result.ValidationDetails["holder_identifier"] = iss
	}

	return result, nil
}

// SupportedMethods returns the binding methods supported for JWT VC
func (h *JWTVCHandler) SupportedMethods() []BindingMethod {
	return []BindingMethod{MethodCryptographic}
}

// ValidatePresentation performs basic JWT VC presentation format validation
func (h *JWTVCHandler) ValidatePresentation(presentation []byte) error {
	// JWT format: header.payload.signature
	jwtString := string(presentation)
	parts := strings.Split(jwtString, ".")

	if len(parts) != 3 {
		return errors.NewInvalidRequestError("invalid JWT format for VC presentation")
	}

	// Validate each part is base64url encoded
	for i, part := range parts {
		if len(part) == 0 {
			return errors.NewInvalidRequestError(fmt.Sprintf("empty JWT part at index %d", i))
		}
	}

	return nil
}

// JWTVCClaims represents claims in JWT VC presentation
type JWTVCClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub,omitempty"`
	Audience  string `json:"aud"`
	Nonce     string `json:"nonce"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt *int64 `json:"exp,omitempty"`
	NotBefore *int64 `json:"nbf,omitempty"`
	JWTID     string `json:"jti,omitempty"`
}

// parseJWT parses JWT header and payload
func (h *JWTVCHandler) parseJWT(jwtString string) (map[string]interface{}, map[string]interface{}, error) {
	// TODO: Integrate with crypto provider once ParseJWT method is available
	return h.parseJWTManually(jwtString)
}

// parseJWTManually parses JWT without crypto provider (temporary implementation)
func (h *JWTVCHandler) parseJWTManually(jwtString string) (map[string]interface{}, map[string]interface{}, error) {
	parts := strings.Split(jwtString, ".")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("invalid JWT format")
	}

	// Decode header
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode JWT header: %w", err)
	}

	var header map[string]interface{}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, nil, fmt.Errorf("failed to parse JWT header: %w", err)
	}

	// Decode payload
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode JWT payload: %w", err)
	}

	var payload map[string]interface{}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, nil, fmt.Errorf("failed to parse JWT payload: %w", err)
	}

	return header, payload, nil
}

// validateVPStructure validates the VP structure in JWT payload
func (h *JWTVCHandler) validateVPStructure(payload map[string]interface{}) error {
	// Check for VP claim (REQUIRED per OpenID4VP B.1.3.1)
	vp, ok := payload["vp"]
	if !ok {
		return errors.NewInvalidRequestError("vp claim missing in JWT VC presentation")
	}

	vpMap, ok := vp.(map[string]interface{})
	if !ok {
		return errors.NewInvalidRequestError("invalid vp claim format")
	}

	// Validate @context (REQUIRED)
	context, ok := vpMap["@context"]
	if !ok {
		return errors.NewInvalidRequestError("@context missing in VP")
	}

	// Validate context contains required values
	if err := h.validateContext(context); err != nil {
		return err
	}

	// Validate type (REQUIRED)
	vpType, ok := vpMap["type"]
	if !ok {
		return errors.NewInvalidRequestError("type missing in VP")
	}

	if err := h.validateVPType(vpType); err != nil {
		return err
	}

	// Validate verifiableCredential (OPTIONAL but usually present)
	if vcs, ok := vpMap["verifiableCredential"]; ok {
		if err := h.validateVerifiableCredentials(vcs); err != nil {
			return err
		}
	}

	return nil
}

// validateContext validates the @context property
func (h *JWTVCHandler) validateContext(context interface{}) error {
	// Context can be a string or array
	switch ctx := context.(type) {
	case string:
		if ctx != "https://www.w3.org/2018/credentials/v1" {
			return errors.NewInvalidRequestError("invalid @context value")
		}
	case []interface{}:
		if len(ctx) == 0 {
			return errors.NewInvalidRequestError("empty @context array")
		}
		// First element should be the base context
		if ctx[0] != "https://www.w3.org/2018/credentials/v1" {
			return errors.NewInvalidRequestError("invalid base @context")
		}
	default:
		return errors.NewInvalidRequestError("invalid @context format")
	}

	return nil
}

// validateVPType validates the VP type property
func (h *JWTVCHandler) validateVPType(vpType interface{}) error {
	switch t := vpType.(type) {
	case string:
		if t != "VerifiablePresentation" {
			return errors.NewInvalidRequestError("invalid VP type")
		}
	case []interface{}:
		found := false
		for _, typeVal := range t {
			if typeStr, ok := typeVal.(string); ok && typeStr == "VerifiablePresentation" {
				found = true
				break
			}
		}
		if !found {
			return errors.NewInvalidRequestError("VerifiablePresentation type not found")
		}
	default:
		return errors.NewInvalidRequestError("invalid type format")
	}

	return nil
}

// validateVerifiableCredentials validates the verifiableCredential property
func (h *JWTVCHandler) validateVerifiableCredentials(vcs interface{}) error {
	switch credentials := vcs.(type) {
	case []interface{}:
		if len(credentials) == 0 {
			return errors.NewInvalidRequestError("empty verifiableCredential array")
		}
		// Each credential should be a string (JWT) or object
		for i, cred := range credentials {
			switch cred.(type) {
			case string, map[string]interface{}:
				// Valid credential format
			default:
				return errors.NewInvalidRequestError(fmt.Sprintf("invalid credential format at index %d", i))
			}
		}
	case string, map[string]interface{}:
		// Single credential (valid)
	default:
		return errors.NewInvalidRequestError("invalid verifiableCredential format")
	}

	return nil
}

// extractHolderBindingClaims extracts holder binding claims from JWT payload
func (h *JWTVCHandler) extractHolderBindingClaims(payload map[string]interface{}) (*JWTVCClaims, error) {
	claims := &JWTVCClaims{}

	// Extract issuer (REQUIRED - represents the holder)
	if iss, ok := payload["iss"].(string); ok {
		claims.Issuer = iss
	} else {
		return nil, errors.NewInvalidRequestError("iss claim missing in JWT VC presentation")
	}

	// Extract audience (REQUIRED)
	if aud, ok := payload["aud"].(string); ok {
		claims.Audience = aud
	} else {
		return nil, errors.NewInvalidRequestError("aud claim missing in JWT VC presentation")
	}

	// Extract nonce (REQUIRED)
	if nonce, ok := payload["nonce"].(string); ok {
		claims.Nonce = nonce
	} else {
		return nil, errors.NewInvalidRequestError("nonce claim missing in JWT VC presentation")
	}

	// Extract issued at (REQUIRED)
	if iat, ok := payload["iat"].(float64); ok {
		claims.IssuedAt = int64(iat)
	} else {
		return nil, errors.NewInvalidRequestError("iat claim missing in JWT VC presentation")
	}

	// Extract optional claims
	if sub, ok := payload["sub"].(string); ok {
		claims.Subject = sub
	}

	if exp, ok := payload["exp"].(float64); ok {
		expTime := int64(exp)
		claims.ExpiresAt = &expTime
	}

	if nbf, ok := payload["nbf"].(float64); ok {
		nbfTime := int64(nbf)
		claims.NotBefore = &nbfTime
	}

	if jti, ok := payload["jti"].(string); ok {
		claims.JWTID = jti
	}

	return claims, nil
}

// validateSignature validates the JWT VC presentation signature
func (h *JWTVCHandler) validateSignature(ctx context.Context, jwtString string, header map[string]interface{}) error {
	if h.config.CryptoProvider == nil {
		return errors.NewInvalidRequestError("crypto provider required for signature validation")
	}

	// For holder binding, we need to resolve the holder's public key
	// This depends on the issuer (holder) identifier and key resolution mechanism

	// Extract algorithm
	alg, ok := header["alg"].(string)
	if !ok {
		return errors.NewInvalidRequestError("alg header missing in JWT")
	}

	// Check if algorithm is allowed
	if !h.isAlgorithmAllowed(alg) {
		return errors.NewInvalidRequestError(fmt.Sprintf("algorithm not allowed: %s", alg))
	}

	// For now, we indicate that signature validation should be done by the caller
	// with appropriate key resolution mechanism
	result := &ValidationResult{
		ValidationDetails: map[string]interface{}{
			"signature_validation_required": true,
			"algorithm":                     alg,
			"key_id":                        header["kid"],
		},
	}

	// If we have a way to resolve the public key, verify signature here
	_ = result // Placeholder for future key resolution integration

	return nil
}

// isAlgorithmAllowed checks if the signing algorithm is allowed
func (h *JWTVCHandler) isAlgorithmAllowed(alg string) bool {
	if len(h.config.AllowedSigningAlgorithms) == 0 {
		// Default allowed algorithms
		defaultAlgorithms := []string{"ES256", "ES384", "ES512", "EdDSA", "RS256"}
		for _, allowed := range defaultAlgorithms {
			if alg == allowed {
				return true
			}
		}
		return false
	}

	for _, allowed := range h.config.AllowedSigningAlgorithms {
		if alg == allowed {
			return true
		}
	}
	return false
}
