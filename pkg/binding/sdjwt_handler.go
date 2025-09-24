package binding

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/eu-oidc4vp-verifier/go-openid4vp-errors/pkg/errors"
)

// SDJWTHandler implements holder binding validation for SD-JWT VC format
// per OpenID4VP Appendix B.3 specification
type SDJWTHandler struct {
	config Config
}

// NewSDJWTHandler creates a new SD-JWT format handler
func NewSDJWTHandler(config Config) FormatHandler {
	return &SDJWTHandler{
		config: config,
	}
}

// Format returns the credential format handled by this handler
func (h *SDJWTHandler) Format() Format {
	return FormatSDJWTVC
}

// ValidateBinding performs SD-JWT VC holder binding validation
// per OpenID4VP Appendix B.3.6 specification
func (h *SDJWTHandler) ValidateBinding(ctx context.Context, req *ValidationRequest) (*ValidationResult, error) {
	// Parse SD-JWT presentation
	sdjwt, err := h.parseSDJWT(req.Presentation)
	if err != nil {
		return nil, fmt.Errorf("failed to parse SD-JWT: %w", err)
	}

	// Validate presentation format
	if err := h.ValidatePresentation(req.Presentation); err != nil {
		return nil, err
	}

	// Check if holder binding is required
	requireBinding := h.config.RequireBinding
	if h.config.SDJWTSettings != nil {
		requireBinding = h.config.SDJWTSettings.RequireKeyBinding
	}

	// Check for Key Binding JWT
	if requireBinding && sdjwt.KeyBindingJWT == "" {
		return nil, errors.NewInvalidRequestError("Key Binding JWT required but not present")
	}

	// If no Key Binding JWT, return basic validation
	if sdjwt.KeyBindingJWT == "" {
		return &ValidationResult{
			Method: MethodCryptographic,
			Format: FormatSDJWTVC,
			ValidationDetails: map[string]interface{}{
				"has_key_binding": false,
				"sd_claims_count": len(sdjwt.Disclosures),
			},
		}, nil
	}

	// Validate Key Binding JWT
	kbResult, err := h.validateKeyBindingJWT(ctx, sdjwt, req)
	if err != nil {
		return nil, err
	}

	return kbResult, nil
}

// SupportedMethods returns the binding methods supported for SD-JWT VC
func (h *SDJWTHandler) SupportedMethods() []BindingMethod {
	return []BindingMethod{MethodCryptographic}
}

// ValidatePresentation performs basic SD-JWT presentation format validation
func (h *SDJWTHandler) ValidatePresentation(presentation []byte) error {
	// SD-JWT format: <jwt>~<disclosures>~<key_binding_jwt>
	parts := strings.Split(string(presentation), "~")
	if len(parts) < 2 {
		return errors.NewInvalidRequestError("invalid SD-JWT format")
	}

	// Validate JWT part
	jwtParts := strings.Split(parts[0], ".")
	if len(jwtParts) != 3 {
		return errors.NewInvalidRequestError("invalid JWT format in SD-JWT")
	}

	return nil
}

// SDJWT represents a parsed SD-JWT structure
type SDJWT struct {
	JWT           string                 `json:"jwt"`
	Disclosures   []string               `json:"disclosures"`
	KeyBindingJWT string                 `json:"key_binding_jwt"`
	Header        map[string]interface{} `json:"header"`
	Payload       map[string]interface{} `json:"payload"`
}

// KeyBindingClaims represents claims in Key Binding JWT
type KeyBindingClaims struct {
	Nonce     string `json:"nonce"`
	Audience  string `json:"aud"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt *int64 `json:"exp,omitempty"`
}

// parseSDJWT parses an SD-JWT presentation
func (h *SDJWTHandler) parseSDJWT(presentation []byte) (*SDJWT, error) {
	parts := strings.Split(string(presentation), "~")
	if len(parts) < 2 {
		return nil, errors.NewInvalidRequestError("invalid SD-JWT format")
	}

	sdjwt := &SDJWT{
		JWT:         parts[0],
		Disclosures: []string{},
	}

	// Parse disclosures
	for i := 1; i < len(parts); i++ {
		if parts[i] == "" {
			continue
		}
		// Last non-empty part is Key Binding JWT
		if i == len(parts)-1 && parts[i] != "" {
			sdjwt.KeyBindingJWT = parts[i]
		} else {
			sdjwt.Disclosures = append(sdjwt.Disclosures, parts[i])
		}
	}

	// Parse JWT header and payload for validation
	if err := h.parseJWTParts(sdjwt); err != nil {
		return nil, err
	}

	return sdjwt, nil
}

// parseJWTManually parses JWT without crypto provider (temporary implementation)
func (h *SDJWTHandler) parseJWTManually(jwtString string) (map[string]interface{}, map[string]interface{}, error) {
	parts := strings.Split(jwtString, ".")
	if len(parts) < 2 {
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

// jwkToPublicKey converts JWK to public key (temporary implementation)
func (h *SDJWTHandler) jwkToPublicKey(jwk interface{}) (interface{}, error) {
	// TODO: Implement proper JWK to public key conversion
	// This is a placeholder implementation
	return jwk, nil
}

// verifyKeyBindingJWT verifies the Key Binding JWT signature (temporary implementation)
func (h *SDJWTHandler) verifyKeyBindingJWT(jwt string, publicKey interface{}) (bool, error) {
	// TODO: Implement proper JWT signature verification
	// For now, we'll just do basic validation
	if jwt == "" {
		return false, fmt.Errorf("empty JWT")
	}
	// This is a placeholder - in production you'd use proper cryptographic verification
	return true, nil
}

// parseJWTParts parses JWT header and payload
func (h *SDJWTHandler) parseJWTParts(sdjwt *SDJWT) error {
	// Parse main JWT manually (TODO: integrate with crypto provider)
	header, payload, err := h.parseJWTManually(sdjwt.JWT)
	if err != nil {
		return fmt.Errorf("failed to parse main JWT: %w", err)
	}

	sdjwt.Header = header
	sdjwt.Payload = payload

	return nil
}

// validateKeyBindingJWT validates the Key Binding JWT
func (h *SDJWTHandler) validateKeyBindingJWT(ctx context.Context, sdjwt *SDJWT, req *ValidationRequest) (*ValidationResult, error) {
	if h.config.CryptoProvider == nil {
		return nil, errors.NewInvalidRequestError("crypto provider required for Key Binding JWT validation")
	}

	// Parse Key Binding JWT
	kbHeader, kbPayload, err := h.parseJWTManually(sdjwt.KeyBindingJWT)
	if err != nil {
		return nil, fmt.Errorf("failed to parse key binding JWT: %w", err)
	}

	// Extract claims
	claims, err := h.extractKeyBindingClaims(kbPayload)
	if err != nil {
		return nil, err
	}

	// Validate nonce claim (REQUIRED per OpenID4VP B.3.6)
	if claims.Nonce != req.Nonce {
		return nil, errors.NewInvalidRequestError("nonce mismatch in Key Binding JWT")
	}

	// Validate audience claim (REQUIRED per OpenID4VP B.3.6)
	if claims.Audience != req.ClientID {
		return nil, errors.NewInvalidRequestError("audience mismatch in Key Binding JWT")
	}

	// Validate signature
	if err := h.validateKeyBindingSignature(ctx, sdjwt, kbHeader); err != nil {
		return nil, err
	}

	// Create validation result
	result := &ValidationResult{
		Method:   MethodCryptographic,
		Format:   FormatSDJWTVC,
		Nonce:    claims.Nonce,
		Audience: claims.Audience,
		IssuedAt: timeFromUnix(claims.IssuedAt),
		ValidationDetails: map[string]interface{}{
			"has_key_binding":     true,
			"key_binding_alg":     kbHeader["alg"],
			"key_binding_kid":     kbHeader["kid"],
			"sd_claims_count":     len(sdjwt.Disclosures),
			"confirmation_method": sdjwt.Payload["cnf"],
		},
	}

	// Set expiration if present
	if claims.ExpiresAt != nil {
		result.ExpiresAt = timeFromUnix(*claims.ExpiresAt)
	}

	// Extract holder key ID if present
	if kid, ok := kbHeader["kid"].(string); ok {
		result.HolderKeyID = kid
	}

	return result, nil
}

// extractKeyBindingClaims extracts claims from Key Binding JWT payload
func (h *SDJWTHandler) extractKeyBindingClaims(payload map[string]interface{}) (*KeyBindingClaims, error) {
	claims := &KeyBindingClaims{}

	// Extract nonce (REQUIRED)
	if nonce, ok := payload["nonce"].(string); ok {
		claims.Nonce = nonce
	} else {
		return nil, errors.NewInvalidRequestError("nonce claim missing in Key Binding JWT")
	}

	// Extract audience (REQUIRED)
	if aud, ok := payload["aud"].(string); ok {
		claims.Audience = aud
	} else {
		return nil, errors.NewInvalidRequestError("aud claim missing in Key Binding JWT")
	}

	// Extract issued at (OPTIONAL but recommended)
	if iat, ok := payload["iat"].(float64); ok {
		claims.IssuedAt = int64(iat)
	}

	// Extract expires at (OPTIONAL)
	if exp, ok := payload["exp"].(float64); ok {
		expTime := int64(exp)
		claims.ExpiresAt = &expTime
	}

	return claims, nil
}

// validateKeyBindingSignature validates the Key Binding JWT signature
func (h *SDJWTHandler) validateKeyBindingSignature(ctx context.Context, sdjwt *SDJWT, kbHeader map[string]interface{}) error {
	// Get confirmation key from main JWT
	cnfClaim, ok := sdjwt.Payload["cnf"]
	if !ok {
		return errors.NewInvalidRequestError("cnf claim missing in SD-JWT")
	}

	cnfMap, ok := cnfClaim.(map[string]interface{})
	if !ok {
		return errors.NewInvalidRequestError("invalid cnf claim format")
	}

	// Extract JWK from cnf claim
	jwkClaim, ok := cnfMap["jwk"]
	if !ok {
		return errors.NewInvalidRequestError("jwk missing in cnf claim")
	}

	// Convert to public key
	publicKey, err := h.jwkToPublicKey(jwkClaim)
	if err != nil {
		return fmt.Errorf("failed to convert JWK to public key: %w", err)
	}

	// Verify Key Binding JWT signature
	valid, err := h.verifyKeyBindingJWT(sdjwt.KeyBindingJWT, publicKey)
	if err != nil {
		return fmt.Errorf("key binding JWT signature verification failed: %w", err)
	}

	if !valid {
		return errors.NewInvalidRequestError("invalid Key Binding JWT signature")
	}

	return nil
}

// timeFromUnix converts Unix timestamp to time.Time pointer
func timeFromUnix(timestamp int64) *time.Time {
	if timestamp == 0 {
		return nil
	}
	t := time.Unix(timestamp, 0)
	return &t
}
