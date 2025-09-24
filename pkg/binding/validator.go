package binding

import (
	"context"
	"fmt"
	"time"

	"github.com/eu-oidc4vp-verifier/go-openid4vp-errors/pkg/errors"
)

// ValidatorImpl implements the Validator interface
type ValidatorImpl struct {
	config   Config
	handlers map[Format]FormatHandler
	security SecurityValidator
}

// NewValidator creates a new holder binding validator with the given configuration
func NewValidator(config Config) Validator {
	// Set defaults
	if config.MaxClockSkew == 0 {
		config.MaxClockSkew = 300 // 5 minutes
	}
	if config.MaxPresentationAge == 0 {
		config.MaxPresentationAge = 3600 // 1 hour
	}
	if len(config.AllowedSigningAlgorithms) == 0 {
		config.AllowedSigningAlgorithms = []string{"ES256", "ES384", "ES512", "EdDSA"}
	}

	validator := &ValidatorImpl{
		config:   config,
		handlers: make(map[Format]FormatHandler),
		security: NewSecurityValidator(config),
	}

	// Register format handlers
	validator.registerHandlers()

	return validator
}

// ValidateBinding validates holder binding for a verifiable presentation
func (v *ValidatorImpl) ValidateBinding(ctx context.Context, req *ValidationRequest) (*ValidationResult, error) {
	// Input validation
	if err := v.validateRequest(req); err != nil {
		return nil, err
	}

	// Check if format is supported
	if !v.ValidateFormat(req.Format) {
		return nil, errors.NewInvalidRequestError(fmt.Sprintf("unsupported format: %s", req.Format))
	}

	// Set default binding method
	if req.BindingMethod == "" {
		req.BindingMethod = MethodCryptographic
	}

	// Check if binding method is supported
	if !v.ValidateMethod(req.BindingMethod) {
		return nil, errors.NewInvalidRequestError(fmt.Sprintf("unsupported binding method: %s", req.BindingMethod))
	}

	// Get format handler
	handler, exists := v.handlers[req.Format]
	if !exists {
		return nil, errors.NewInvalidRequestError(fmt.Sprintf("no handler for format: %s", req.Format))
	}

	// Perform format-specific validation
	result, err := handler.ValidateBinding(ctx, req)
	if err != nil {
		return nil, err
	}

	// Apply security validation
	if err := v.applySecurityValidation(result, req); err != nil {
		return nil, err
	}

	// Apply custom validators
	if err := v.applyCustomValidators(ctx, req); err != nil {
		return nil, err
	}

	// Mark as valid if no errors
	result.Valid = true

	return result, nil
}

// SupportedFormats returns the credential formats supported by this validator
func (v *ValidatorImpl) SupportedFormats() []Format {
	formats := make([]Format, 0, len(v.handlers))
	for format := range v.handlers {
		formats = append(formats, format)
	}
	return formats
}

// SupportedMethods returns the binding methods supported by this validator
func (v *ValidatorImpl) SupportedMethods() []BindingMethod {
	return []BindingMethod{
		MethodCryptographic,
		MethodBiometric,
		MethodClaims,
		MethodDeviceSignature,
		MethodDeviceMAC,
	}
}

// ValidateFormat checks if the given format is supported
func (v *ValidatorImpl) ValidateFormat(format Format) bool {
	_, exists := v.handlers[format]
	return exists
}

// ValidateMethod checks if the given binding method is supported
func (v *ValidatorImpl) ValidateMethod(method BindingMethod) bool {
	supportedMethods := v.SupportedMethods()
	for _, supported := range supportedMethods {
		if method == supported {
			return true
		}
	}
	return false
}

// registerHandlers registers format-specific handlers
func (v *ValidatorImpl) registerHandlers() {
	// Register all handlers by default - they will handle missing config gracefully
	v.handlers[FormatSDJWTVC] = NewSDJWTHandler(v.config)
	v.handlers[FormatJWTVC] = NewJWTVCHandler(v.config)
	v.handlers[FormatLDPVC] = NewLDPVCHandler(v.config)
	v.handlers[FormatMDoc] = NewMDocHandler(v.config)
}

// validateRequest validates the validation request
func (v *ValidatorImpl) validateRequest(req *ValidationRequest) error {
	if req == nil {
		return errors.NewInvalidRequestError("validation request is required")
	}

	if len(req.Presentation) == 0 {
		return errors.NewInvalidRequestError("presentation is required")
	}

	if req.Format == "" {
		return errors.NewInvalidRequestError("format is required")
	}

	if req.Nonce == "" {
		return errors.NewInvalidRequestError("nonce is required")
	}

	if req.ClientID == "" {
		return errors.NewInvalidRequestError("client_id is required")
	}

	// Validate nonce format per OpenID4VP specification
	if err := v.security.ValidateNonce(req.Nonce, req.Nonce); err != nil {
		return err
	}

	return nil
}

// applySecurityValidation applies security-focused validation
func (v *ValidatorImpl) applySecurityValidation(result *ValidationResult, req *ValidationRequest) error {
	// Validate nonce
	if err := v.security.ValidateNonce(result.Nonce, req.Nonce); err != nil {
		return err
	}

	// Validate audience
	if err := v.security.ValidateAudience(result.Audience, req.ClientID); err != nil {
		return err
	}

	// Validate timestamp if present
	if result.IssuedAt != nil {
		maxAge := time.Duration(v.config.MaxPresentationAge) * time.Second
		if req.MaxAge != nil {
			maxAge = *req.MaxAge
		}
		if err := v.security.ValidateTimestamp(*result.IssuedAt, maxAge); err != nil {
			return err
		}
	}

	return nil
}

// applyCustomValidators applies custom validation functions
func (v *ValidatorImpl) applyCustomValidators(ctx context.Context, req *ValidationRequest) error {
	for _, validator := range v.config.CustomValidators {
		if err := validator(ctx, req); err != nil {
			return err
		}
	}
	return nil
}
