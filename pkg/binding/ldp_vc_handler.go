package binding

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/eu-oidc4vp-verifier/go-openid4vp-errors/pkg/errors"
)

// LDPVCHandler implements holder binding validation for W3C VC LDP format
// per OpenID4VP Appendix B.1.3.2 specification
type LDPVCHandler struct {
	config Config
}

// NewLDPVCHandler creates a new LDP VC format handler
func NewLDPVCHandler(config Config) FormatHandler {
	return &LDPVCHandler{
		config: config,
	}
}

// Format returns the credential format handled by this handler
func (h *LDPVCHandler) Format() Format {
	return FormatLDPVC
}

// ValidateBinding performs LDP VC holder binding validation
// per OpenID4VP Appendix B.1.3.2 specification
func (h *LDPVCHandler) ValidateBinding(ctx context.Context, req *ValidationRequest) (*ValidationResult, error) {
	// Validate presentation format
	if err := h.ValidatePresentation(req.Presentation); err != nil {
		return nil, err
	}

	// Parse LDP VP
	var vp LDPVerifiablePresentation
	if err := json.Unmarshal(req.Presentation, &vp); err != nil {
		return nil, fmt.Errorf("failed to parse LDP VP: %w", err)
	}

	// Validate VP structure
	if err := h.validateVPStructure(&vp); err != nil {
		return nil, err
	}

	// Validate proof (REQUIRED for holder binding)
	if vp.Proof == nil {
		return nil, errors.NewInvalidRequestError("proof missing in LDP VP")
	}

	// Validate holder binding in proof
	if err := h.validateHolderBindingProof(ctx, vp.Proof, req); err != nil {
		return nil, err
	}

	// Create validation result
	result := &ValidationResult{
		Method:   MethodCryptographic,
		Format:   FormatLDPVC,
		Nonce:    vp.Proof.Challenge,
		Audience: vp.Proof.Domain,
		ValidationDetails: map[string]interface{}{
			"proof_type":          vp.Proof.Type,
			"cryptosuite":         vp.Proof.Cryptosuite,
			"proof_purpose":       vp.Proof.ProofPurpose,
			"verification_method": vp.Proof.VerificationMethod,
			"holder":              vp.Holder,
		},
	}

	// Parse creation time if present
	if vp.Proof.Created != "" {
		if created, err := parseW3CDateTime(vp.Proof.Created); err == nil {
			result.IssuedAt = &created
		}
	}

	// Extract holder key ID from verification method
	if vp.Proof.VerificationMethod != "" {
		result.HolderKeyID = vp.Proof.VerificationMethod
	}

	return result, nil
}

// SupportedMethods returns the binding methods supported for LDP VC
func (h *LDPVCHandler) SupportedMethods() []BindingMethod {
	return []BindingMethod{MethodCryptographic}
}

// ValidatePresentation performs basic LDP VC presentation format validation
func (h *LDPVCHandler) ValidatePresentation(presentation []byte) error {
	var vp map[string]interface{}
	if err := json.Unmarshal(presentation, &vp); err != nil {
		return errors.NewInvalidRequestError("invalid JSON format for LDP VP")
	}

	// Check required fields
	if _, ok := vp["@context"]; !ok {
		return errors.NewInvalidRequestError("@context missing in LDP VP")
	}

	if _, ok := vp["type"]; !ok {
		return errors.NewInvalidRequestError("type missing in LDP VP")
	}

	return nil
}

// LDPVerifiablePresentation represents an LDP Verifiable Presentation
type LDPVerifiablePresentation struct {
	Context              []string            `json:"@context"`
	Type                 []string            `json:"type"`
	ID                   string              `json:"id,omitempty"`
	Holder               string              `json:"holder,omitempty"`
	VerifiableCredential []interface{}       `json:"verifiableCredential,omitempty"`
	Proof                *DataIntegrityProof `json:"proof,omitempty"`
}

// DataIntegrityProof represents a Data Integrity proof
// per W3C Data Integrity specification
type DataIntegrityProof struct {
	Type               string `json:"type"`
	Cryptosuite        string `json:"cryptosuite,omitempty"`
	Created            string `json:"created,omitempty"`
	ProofPurpose       string `json:"proofPurpose"`
	VerificationMethod string `json:"verificationMethod"`
	Challenge          string `json:"challenge,omitempty"`
	Domain             string `json:"domain,omitempty"`
	ProofValue         string `json:"proofValue"`
	PreviousProof      string `json:"previousProof,omitempty"`
}

// validateVPStructure validates the LDP VP structure
func (h *LDPVCHandler) validateVPStructure(vp *LDPVerifiablePresentation) error {
	// Validate @context
	if len(vp.Context) == 0 {
		return errors.NewInvalidRequestError("@context cannot be empty")
	}

	// First context should be the base VC context
	if vp.Context[0] != "https://www.w3.org/2018/credentials/v1" {
		return errors.NewInvalidRequestError("invalid base @context")
	}

	// Validate type
	if len(vp.Type) == 0 {
		return errors.NewInvalidRequestError("type cannot be empty")
	}

	// Should contain VerifiablePresentation type
	found := false
	for _, t := range vp.Type {
		if t == "VerifiablePresentation" {
			found = true
			break
		}
	}
	if !found {
		return errors.NewInvalidRequestError("VerifiablePresentation type not found")
	}

	return nil
}

// validateHolderBindingProof validates the holder binding proof
// per OpenID4VP Appendix B.1.3.2.5 specification
func (h *LDPVCHandler) validateHolderBindingProof(ctx context.Context, proof *DataIntegrityProof, req *ValidationRequest) error {
	// Validate proof type
	if proof.Type == "" {
		return errors.NewInvalidRequestError("proof type missing")
	}

	// Check if proof type is allowed
	if !h.isProofTypeAllowed(proof.Type) {
		return errors.NewInvalidRequestError(fmt.Sprintf("proof type not allowed: %s", proof.Type))
	}

	// Validate proof purpose (REQUIRED for holder binding)
	if proof.ProofPurpose != "authentication" {
		return errors.NewInvalidRequestError("proof purpose must be 'authentication' for holder binding")
	}

	// Validate verification method (REQUIRED)
	if proof.VerificationMethod == "" {
		return errors.NewInvalidRequestError("verification method missing in proof")
	}

	// Validate challenge matches nonce (REQUIRED per OpenID4VP B.1.3.2.5)
	if proof.Challenge != req.Nonce {
		return errors.NewInvalidRequestError("challenge mismatch in LDP VP proof")
	}

	// Validate domain matches client ID (REQUIRED per OpenID4VP B.1.3.2.5)
	if proof.Domain != req.ClientID {
		return errors.NewInvalidRequestError("domain mismatch in LDP VP proof")
	}

	// Validate cryptosuite if present
	if proof.Cryptosuite != "" && !h.isCryptosuiteAllowed(proof.Cryptosuite) {
		return errors.NewInvalidRequestError(fmt.Sprintf("cryptosuite not allowed: %s", proof.Cryptosuite))
	}

	// Validate proof value exists
	if proof.ProofValue == "" {
		return errors.NewInvalidRequestError("proof value missing")
	}

	// Validate signature (requires crypto provider)
	if err := h.validateProofSignature(ctx, proof); err != nil {
		return err
	}

	return nil
}

// isProofTypeAllowed checks if the proof type is allowed
func (h *LDPVCHandler) isProofTypeAllowed(proofType string) bool {
	if h.config.LDPVCSettings != nil && len(h.config.LDPVCSettings.AllowedProofTypes) > 0 {
		for _, allowed := range h.config.LDPVCSettings.AllowedProofTypes {
			if proofType == allowed {
				return true
			}
		}
		return false
	}

	// Default allowed proof types
	defaultTypes := []string{
		"DataIntegrityProof",
		"Ed25519Signature2020",
		"EcdsaSecp256k1Signature2019",
		"EcdsaSecp256r1Signature2019",
		"RsaSignature2018",
	}

	for _, allowed := range defaultTypes {
		if proofType == allowed {
			return true
		}
	}
	return false
}

// isCryptosuiteAllowed checks if the cryptosuite is allowed
func (h *LDPVCHandler) isCryptosuiteAllowed(cryptosuite string) bool {
	if h.config.LDPVCSettings != nil && len(h.config.LDPVCSettings.AllowedCryptosuites) > 0 {
		for _, allowed := range h.config.LDPVCSettings.AllowedCryptosuites {
			if cryptosuite == allowed {
				return true
			}
		}
		return false
	}

	// Default allowed cryptosuites
	defaultSuites := []string{
		"ecdsa-rdfc-2019",
		"ecdsa-sd-2023",
		"ecdsa-jcs-2019",
		"eddsa-rdfc-2022",
		"bbs-2023",
	}

	for _, allowed := range defaultSuites {
		if cryptosuite == allowed {
			return true
		}
	}
	return false
}

// validateProofSignature validates the Data Integrity proof signature
func (h *LDPVCHandler) validateProofSignature(ctx context.Context, proof *DataIntegrityProof) error {
	if h.config.CryptoProvider == nil {
		return errors.NewInvalidRequestError("crypto provider required for proof signature validation")
	}

	// For Data Integrity proofs, signature validation is complex and requires:
	// 1. Canonicalization of the secured document
	// 2. Hash computation according to the cryptosuite
	// 3. Signature verification using the verification method key

	// This is a placeholder for the actual implementation
	// In a real implementation, this would:
	// 1. Resolve the verification method to get the public key
	// 2. Canonicalize the document without the proof
	// 3. Compute the hash according to the cryptosuite specification
	// 4. Verify the signature

	// For now, we mark that signature validation is required
	_ = ctx
	_ = proof

	// TODO: Implement full Data Integrity proof verification
	// This requires integration with a Data Integrity proof library

	return nil
}

// parseW3CDateTime parses W3C datetime string to time.Time
func parseW3CDateTime(dateStr string) (time.Time, error) {
	// W3C datetime format: RFC3339 (ISO 8601)
	return time.Parse(time.RFC3339, dateStr)
}
