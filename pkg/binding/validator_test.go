package binding

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidator_BasicCreation(t *testing.T) {
	config := Config{}
	validator := NewValidator(config)
	assert.NotNil(t, validator)
}

func TestValidator_SupportedFormats(t *testing.T) {
	config := Config{}
	validator := NewValidator(config)

	formats := validator.SupportedFormats()
	assert.Contains(t, formats, FormatSDJWTVC)
	assert.Contains(t, formats, FormatJWTVC)
	assert.Contains(t, formats, FormatLDPVC)
	assert.Contains(t, formats, FormatMDoc)
}

func TestValidator_SupportedMethods(t *testing.T) {
	config := Config{}
	validator := NewValidator(config)

	methods := validator.SupportedMethods()
	assert.Contains(t, methods, MethodCryptographic)
	assert.Contains(t, methods, MethodDeviceSignature)
	assert.Contains(t, methods, MethodDeviceMAC)
}
