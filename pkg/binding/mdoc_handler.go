package binding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// MDocHandler handles holder binding validation for ISO 18013-5 mobile documents
// according to OpenID4VP Appendix B.2
type MDocHandler struct {
	config Config
}

// NewMDocHandler creates a new mDoc format handler
func NewMDocHandler(config Config) FormatHandler {
	return &MDocHandler{
		config: config,
	}
}

// Format returns the credential format handled by this handler
func (h *MDocHandler) Format() Format {
	return FormatMDoc
}

// SupportedMethods returns the binding methods supported for this format
func (h *MDocHandler) SupportedMethods() []BindingMethod {
	return []BindingMethod{
		MethodDeviceSignature,
		MethodDeviceMAC,
	}
}

// ValidatePresentation performs basic presentation format validation
func (h *MDocHandler) ValidatePresentation(presentation []byte) error {
	_, err := h.parseMDocResponse(presentation)
	return err
}

// ValidateBinding validates holder binding for ISO 18013-5 mobile documents
func (h *MDocHandler) ValidateBinding(ctx context.Context, req *ValidationRequest) (*ValidationResult, error) {
	// Parse mDoc presentation
	mDocResponse, err := h.parseMDocResponse(req.Presentation)
	if err != nil {
		return &ValidationResult{
			Valid:  false,
			Format: FormatMDoc,
			Method: req.BindingMethod,
			Errors: []string{fmt.Sprintf("Failed to parse mDoc response: %v", err)},
		}, nil
	}

	// Validate SessionTranscript for holder binding
	if err := h.validateSessionTranscript(mDocResponse, *req); err != nil {
		return &ValidationResult{
			Valid:  false,
			Format: FormatMDoc,
			Method: req.BindingMethod,
			Errors: []string{err.Error()},
		}, nil
	}

	// Validate device authentication
	if err := h.validateDeviceAuthentication(mDocResponse, *req); err != nil {
		return &ValidationResult{
			Valid:  false,
			Format: FormatMDoc,
			Method: req.BindingMethod,
			Errors: []string{err.Error()},
		}, nil
	}

	// Extract holder binding information
	bindingInfo := h.extractBindingInfo(mDocResponse)

	return &ValidationResult{
		Valid:             true,
		Format:            FormatMDoc,
		Method:            req.BindingMethod,
		Nonce:             req.Nonce,
		Audience:          req.ClientID,
		ValidationDetails: bindingInfo,
	}, nil
}

// MDocResponse represents the structure of an ISO 18013-5 mDoc response
type MDocResponse struct {
	Version              string                `json:"version"`
	Documents            []MDocDocument        `json:"documents"`
	Status               int                   `json:"status"`
	SessionTranscript    []byte                `json:"sessionTranscript,omitempty"`
	DeviceAuthentication *DeviceAuthentication `json:"deviceAuthentication,omitempty"`
}

// MDocDocument represents a single document in the mDoc response
type MDocDocument struct {
	DocType      string                 `json:"docType"`
	IssuerSigned *IssuerSigned          `json:"issuerSigned,omitempty"`
	DeviceSigned *DeviceSigned          `json:"deviceSigned,omitempty"`
	Errors       map[string]interface{} `json:"errors,omitempty"`
}

// IssuerSigned contains issuer-signed data elements
type IssuerSigned struct {
	NameSpaces map[string]interface{} `json:"nameSpaces"`
	IssuerAuth []byte                 `json:"issuerAuth"`
}

// DeviceSigned contains device-signed data and authentication
type DeviceSigned struct {
	NameSpaces map[string]interface{} `json:"nameSpaces"`
	DeviceAuth *DeviceAuth            `json:"deviceAuth"`
}

// DeviceAuth contains device authentication information
type DeviceAuth struct {
	DeviceSignature []byte `json:"deviceSignature,omitempty"`
	DeviceMAC       []byte `json:"deviceMAC,omitempty"`
}

// DeviceAuthentication contains the overall device authentication data
type DeviceAuthentication struct {
	DeviceAuth *DeviceAuth `json:"deviceAuth"`
	DeviceKey  []byte      `json:"deviceKey,omitempty"`
}

// parseMDocResponse parses the mDoc response from the credential data
func (h *MDocHandler) parseMDocResponse(credential interface{}) (*MDocResponse, error) {
	// Handle different input formats
	var credentialBytes []byte
	var err error

	switch cred := credential.(type) {
	case string:
		credentialBytes = []byte(cred)
	case []byte:
		credentialBytes = cred
	case map[string]interface{}:
		credentialBytes, err = json.Marshal(cred)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal credential map: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported credential type: %T", credential)
	}

	var mDocResp MDocResponse
	if err := json.Unmarshal(credentialBytes, &mDocResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal mDoc response: %w", err)
	}

	// Basic structure validation
	if mDocResp.Version == "" {
		return nil, fmt.Errorf("missing mDoc version")
	}

	if len(mDocResp.Documents) == 0 {
		return nil, fmt.Errorf("no documents in mDoc response")
	}

	return &mDocResp, nil
}

// validateSessionTranscript validates the SessionTranscript for holder binding
// according to ISO 18013-5 and OpenID4VP Appendix B.2
func (h *MDocHandler) validateSessionTranscript(mDocResp *MDocResponse, req ValidationRequest) error {
	if len(mDocResp.SessionTranscript) == 0 {
		return fmt.Errorf("SessionTranscript is required for holder binding")
	}

	// Parse SessionTranscript structure
	// SessionTranscript = [
	//   DeviceEngagementBytes,
	//   EReaderKeyBytes,
	//   Handover
	// ]
	sessionTranscript, err := h.parseSessionTranscript(mDocResp.SessionTranscript)
	if err != nil {
		return fmt.Errorf("failed to parse SessionTranscript: %w", err)
	} // Validate Handover contains OpenID4VP binding information
	if err := h.validateHandover(sessionTranscript.Handover, req); err != nil {
		return err
	}

	return nil
}

// SessionTranscript represents the parsed SessionTranscript structure
type SessionTranscript struct {
	DeviceEngagement []byte    `json:"deviceEngagement"`
	EReaderKey       []byte    `json:"eReaderKey"`
	Handover         *Handover `json:"handover"`
}

// Handover contains the handover information for OpenID4VP
type Handover struct {
	HandoverSelectMessage  *HandoverSelectMessage  `json:"handoverSelectMessage,omitempty"`
	HandoverRequestMessage *HandoverRequestMessage `json:"handoverRequestMessage,omitempty"`
}

// HandoverSelectMessage contains selection information
type HandoverSelectMessage struct {
	Version        string `json:"version"`
	HandoverMethod string `json:"handoverMethod"`
}

// HandoverRequestMessage contains request information including nonce/client_id
type HandoverRequestMessage struct {
	Version  string                 `json:"version"`
	Nonce    string                 `json:"nonce,omitempty"`
	ClientID string                 `json:"client_id,omitempty"`
	State    string                 `json:"state,omitempty"`
	Extra    map[string]interface{} `json:"extra,omitempty"`
}

// parseSessionTranscript parses the SessionTranscript bytes
func (h *MDocHandler) parseSessionTranscript(transcriptBytes []byte) (*SessionTranscript, error) {
	// For this implementation, we assume JSON encoding
	// In a real implementation, this would be CBOR according to ISO 18013-5
	var transcript SessionTranscript
	if err := json.Unmarshal(transcriptBytes, &transcript); err != nil {
		return nil, fmt.Errorf("failed to parse SessionTranscript: %w", err)
	}

	return &transcript, nil
}

// validateHandover validates the Handover structure contains binding information
func (h *MDocHandler) validateHandover(handover *Handover, req ValidationRequest) error {
	if handover == nil {
		return fmt.Errorf("handover is required in SessionTranscript")
	}

	// Check HandoverRequestMessage for binding data
	if handover.HandoverRequestMessage == nil {
		return fmt.Errorf("handoverRequestMessage is required for holder binding")
	}

	reqMsg := handover.HandoverRequestMessage

	// Validate nonce binding
	if req.Nonce != "" {
		if reqMsg.Nonce == "" {
			return fmt.Errorf("nonce not found in HandoverRequestMessage")
		}
		if reqMsg.Nonce != req.Nonce {
			return fmt.Errorf("nonce mismatch: expected %s, got %s", req.Nonce, reqMsg.Nonce)
		}
	}

	// Validate client_id binding
	if req.ClientID != "" {
		if reqMsg.ClientID == "" {
			return fmt.Errorf("clientID not found in HandoverRequestMessage")
		}
		if reqMsg.ClientID != req.ClientID {
			return fmt.Errorf("clientID mismatch: expected %s, got %s", req.ClientID, reqMsg.ClientID)
		}
	}

	return nil
}

// validateDeviceAuthentication validates the device signature or MAC
func (h *MDocHandler) validateDeviceAuthentication(mDocResp *MDocResponse, req ValidationRequest) error {
	if mDocResp.DeviceAuthentication == nil {
		return fmt.Errorf("deviceAuthentication is required for holder binding")
	}

	deviceAuth := mDocResp.DeviceAuthentication.DeviceAuth
	if deviceAuth == nil {
		return fmt.Errorf("deviceAuth is required in DeviceAuthentication")
	}

	// Check for either device signature or device MAC
	hasSignature := len(deviceAuth.DeviceSignature) > 0
	hasMAC := len(deviceAuth.DeviceMAC) > 0

	if !hasSignature && !hasMAC {
		return fmt.Errorf("either DeviceSignature or DeviceMAC is required")
	}

	// Validate device signature if present
	if hasSignature {
		if err := h.validateDeviceSignature(mDocResp, req); err != nil {
			return err
		}
	}

	// Validate device MAC if present
	if hasMAC {
		if err := h.validateDeviceMAC(mDocResp, req); err != nil {
			return err
		}
	}

	return nil
}

// validateDeviceSignature validates the device signature
func (h *MDocHandler) validateDeviceSignature(mDocResp *MDocResponse, req ValidationRequest) error {
	// In a real implementation, this would:
	// 1. Extract the device public key from DeviceAuthentication
	// 2. Construct the signed data (SessionTranscript + DocRequest)
	// 3. Verify the signature using the device public key

	deviceAuth := mDocResp.DeviceAuthentication
	if len(deviceAuth.DeviceKey) == 0 {
		return fmt.Errorf("deviceKey is required for signature verification")
	}

	// Placeholder for cryptographic signature verification
	// This would use the crypto provider to verify the signature
	if h.config.CryptoProvider != nil {
		signedData := h.constructSignedData(mDocResp)

		// Use a placeholder validation for now
		if len(signedData) == 0 {
			return fmt.Errorf("failed to construct signed data for verification")
		}
	}

	return nil
}

// validateDeviceMAC validates the device MAC
func (h *MDocHandler) validateDeviceMAC(mDocResp *MDocResponse, req ValidationRequest) error {
	// In a real implementation, this would:
	// 1. Derive the MAC key from the shared secret
	// 2. Construct the MAC input data
	// 3. Compute and verify the MAC

	// Placeholder for MAC verification
	deviceMAC := mDocResp.DeviceAuthentication.DeviceAuth.DeviceMAC
	if len(deviceMAC) == 0 {
		return fmt.Errorf("deviceMAC cannot be empty")
	}

	// Basic MAC format validation (should be 32 bytes for SHA-256 based MAC)
	if len(deviceMAC) < 16 {
		return fmt.Errorf("deviceMAC length is too short")
	}

	return nil
} // constructSignedData constructs the data that should be signed for device authentication
func (h *MDocHandler) constructSignedData(mDocResp *MDocResponse) []byte {
	// In ISO 18013-5, the signed data includes:
	// - SessionTranscript
	// - DocRequest (the request for documents)

	// For now, return a hash of the SessionTranscript
	if len(mDocResp.SessionTranscript) > 0 {
		hash := sha256.Sum256(mDocResp.SessionTranscript)
		return hash[:]
	}

	return nil
}

// extractBindingInfo extracts holder binding information from the mDoc response
func (h *MDocHandler) extractBindingInfo(mDocResp *MDocResponse) map[string]interface{} {
	bindingInfo := make(map[string]interface{})

	// Add mDoc specific binding information
	bindingInfo["format"] = string(FormatMDoc)
	bindingInfo["version"] = mDocResp.Version
	bindingInfo["document_count"] = len(mDocResp.Documents)

	// Add document types
	var docTypes []string
	for _, doc := range mDocResp.Documents {
		if doc.DocType != "" {
			docTypes = append(docTypes, doc.DocType)
		}
	}
	bindingInfo["document_types"] = docTypes

	// Add authentication method
	if mDocResp.DeviceAuthentication != nil && mDocResp.DeviceAuthentication.DeviceAuth != nil {
		deviceAuth := mDocResp.DeviceAuthentication.DeviceAuth
		if len(deviceAuth.DeviceSignature) > 0 {
			bindingInfo["auth_method"] = "device_signature"
			bindingInfo["signature_present"] = true
		}
		if len(deviceAuth.DeviceMAC) > 0 {
			bindingInfo["auth_method"] = "device_mac"
			bindingInfo["mac_present"] = true
		}
	}

	// Add SessionTranscript hash for verification
	if len(mDocResp.SessionTranscript) > 0 {
		hash := sha256.Sum256(mDocResp.SessionTranscript)
		bindingInfo["session_transcript_hash"] = hex.EncodeToString(hash[:])
	}

	return bindingInfo
}

// Helper function to check if a string contains only URL-safe ASCII characters
func (h *MDocHandler) isURLSafeASCII(s string) bool {
	for _, r := range s {
		if r < 32 || r > 126 {
			return false
		}
		// Check for URL-unsafe characters
		if strings.ContainsRune("\"#%<>\\^`{|} ", r) {
			return false
		}
	}
	return true
}
