# Holder Binding Package for OpenID4VP

> **⚠️ DEVELOPMENT STATUS**: This package is currently under active development. Core interfaces and framework are implemented, but cryptographic validation is in progress. Not ready for production use.

This package implements cryptographic holder binding validation according to Section 14.1.2 of the OpenID for Verifiable Presentations 1.0 specification.

## Overview

The `go-holder-binding` package provides secure validation of holder binding proofs across multiple credential formats:

- **SD-JWT VC**: Key Binding JWT validation with nonce and audience verification
- **W3C VC JWT**: JWT-based verifiable presentation holder binding
- **W3C VC LDP**: Data Integrity proof-based holder binding with challenge/domain
- **ISO mDoc**: Device signature/MAC validation for mobile documents

## Key Features

- 🚧 **Cryptographic Holder Binding**: Framework implemented, cryptographic validation in progress (Section 14.1.2)
- ✅ **Format Structure Support**: Parses and validates structure for all major credential formats
- 🚧 **Security Validation**: Basic nonce and client_id validation (cryptographic verification pending)
- 📋 **Multi-Format Framework**: Interface support for SD-JWT VC, W3C VC JWT/LDP, ISO mDoc
- 📋 **Biometric Binding Support**: Interface defined (implementation pending)
- 📋 **Claims-Based Binding**: Interface defined (implementation pending)
- 🚧 **OpenID4VP Compliance**: Partial implementation of Section 14 requirements

## Installation

```bash
go get github.com/eu-digital-identity-wallet/go-holder-binding
```

## Quick Start

```go
package main

import (
    "context"
    "fmt"
    
    "github.com/eu-digital-identity-wallet/go-holder-binding/pkg/binding"
    "github.com/eu-digital-identity-wallet/go-openid4vp-crypto/pkg/crypto"
)

func main() {
    // Initialize crypto provider
    cryptoProvider := crypto.NewMemoryProvider()
    
    // Create holder binding validator
    validator := binding.NewValidator(binding.Config{
        CryptoProvider: cryptoProvider,
        RequireBinding: true,
        MaxClockSkew:   300, // 5 minutes
    })
    
    // Validate holder binding for a presentation
    req := &binding.ValidationRequest{
        Presentation: vpToken,
        Format:       binding.FormatSDJWTVC,
        Nonce:        "n-0S6_WzA2Mj",
        ClientID:     "x509_san_dns:client.example.org",
    }
    
    result, err := validator.ValidateBinding(context.Background(), req)
    if err != nil {
        panic(err)
    }
    
    fmt.Printf("Holder binding valid: %v\n", result.Valid)
    fmt.Printf("Binding method: %s\n", result.Method)
}
```

## Architecture

### Core Components

- **Validator**: Main validation engine implementing format-agnostic binding verification
- **Format Handlers**: Specialized handlers for each credential format
- **Security Validators**: Nonce, audience, and timestamp validation
- **Binding Methods**: Support for cryptographic, biometric, and claims-based binding

### Validation Flow

```mermaid
graph TB
    A[Validation Request] --> B[Format Detection]
    B --> C{Format Type}
    C -->|SD-JWT VC| D[SD-JWT Handler]
    C -->|W3C VC JWT| E[JWT VC Handler]
    C -->|W3C VC LDP| F[LDP VC Handler]
    C -->|ISO mDoc| G[mDoc Handler]
    
    D --> H[Key Binding JWT Validation]
    E --> I[VP JWT Validation]
    F --> J[Data Integrity Proof Validation]
    G --> K[Device Signature Validation]
    
    H --> L[Security Validation]
    I --> L
    J --> L
    K --> L
    
    L --> M[Nonce Check]
    L --> N[Audience Check]
    L --> O[Timestamp Check]
    
    M --> P[Validation Result]
    N --> P
    O --> P
```

## Supported Formats

### 1. SD-JWT VC (IETF Draft)

```go
// Key Binding JWT validation for SD-JWT VC
req := &binding.ValidationRequest{
    Presentation: sdjwtVCWithKeyBinding,
    Format:       binding.FormatSDJWTVC,
    Nonce:        authRequest.Nonce,
    ClientID:     authRequest.ClientID,
}
```

**Current Status**: Partial implementation

- ✅ Parses SD-JWT structure and disclosures
- ✅ Extracts Key Binding JWT claims
- 🚧 Key Binding JWT signature verification (placeholder implementation)
- ✅ Validates nonce and aud claims match request
- 🚧 Confirmation key binding (manual JWK handling)

### 2. W3C Verifiable Credentials (JWT)

```go
// JWT VC holder binding validation
req := &binding.ValidationRequest{
    Presentation: jwtVP,
    Format:       binding.FormatJWTVC,
    Nonce:        authRequest.Nonce,
    ClientID:     authRequest.ClientID,
}
```

**Current Status**: Basic implementation

- ✅ Parses JWT VP structure
- ✅ Extracts header and payload claims
- 🚧 VP JWT signature validation (placeholder implementation)
- ✅ Verifies nonce and aud claims in VP
- 🚧 Holder key possession confirmation (pending crypto provider integration)

### 3. W3C Verifiable Credentials (LDP)

```go
// LDP VC Data Integrity proof validation
req := &binding.ValidationRequest{
    Presentation: ldpVP,
    Format:       binding.FormatLDPVC,
    Nonce:        authRequest.Nonce,
    ClientID:     authRequest.ClientID,
}
```

**Current Status**: Framework implementation

- ✅ Parses LDP VP structure
- ✅ Extracts Data Integrity proof information
- ✅ Validates challenge and domain claims
- 🚧 Cryptographic proof verification (placeholder implementation)
- 📋 Multiple cryptosuites support (basic framework)

### 4. ISO Mobile Documents (mDoc)

```go
// mDoc device signature validation
req := &binding.ValidationRequest{
    Presentation: deviceResponse,
    Format:       binding.FormatMDoc,
    Nonce:        authRequest.Nonce,
    ClientID:     authRequest.ClientID,
}
```

**Current Status**: Basic framework

- ✅ Parses mDoc device response structure
- ✅ Validates SessionTranscript format
- ✅ Extracts handover information
- 🚧 Device signature/MAC verification (placeholder implementation)
- 📋 Full ISO 18013-5 compliance (in progress)

## Security Features

### Replay Attack Prevention (Section 14.1.2)

The package implements comprehensive replay protection:

```go
// Nonce validation - REQUIRED per spec
if result.Nonce != expectedNonce {
    return ErrInvalidNonce
}

// Client ID binding - REQUIRED per spec
if result.Audience != expectedClientID {
    return ErrInvalidAudience
}

// Timestamp validation - prevents replay
if time.Since(result.IssuedAt) > maxAge {
    return ErrExpiredBinding
}
```

### Cryptographic Validation

- **Signature Verification**: All presentations must have valid signatures
- **Key Confirmation**: Holder must prove possession of private key
- **Algorithm Support**: ES256, ES384, ES512, EdDSA, and more
- **HSM Integration**: Support for hardware security modules

## Advanced Features

### Biometric Holder Binding

```go
// Biometric binding validation (implementation-specific)
req := &binding.ValidationRequest{
    Presentation: credential,
    Format:       binding.FormatMDoc,
    BindingMethod: binding.MethodBiometric,
    BiometricData: biometricProof, // Implementation-specific
}
```

### Claims-Based Holder Binding

```go
// Claims-based binding validation
req := &binding.ValidationRequest{
    Presentation: credential,
    Format:       binding.FormatJWTVC,
    BindingMethod: binding.MethodClaims,
    RequiredClaims: []string{"given_name", "family_name", "birthdate"},
}
```

### Custom Validation Rules

```go
validator := binding.NewValidator(binding.Config{
    CryptoProvider: cryptoProvider,
    CustomValidators: []binding.CustomValidator{
        func(ctx context.Context, req *binding.ValidationRequest) error {
            // Custom business logic validation
            return nil
        },
    },
})
```

## Configuration

### Validator Configuration

```go
config := binding.Config{
    // Crypto provider for signature verification
    CryptoProvider: cryptoProvider,
    
    // Security settings
    RequireBinding:     true,           // Require holder binding by default
    MaxClockSkew:      300,             // 5 minutes clock skew tolerance
    MaxPresentationAge: 3600,           // 1 hour max presentation age
    
    // Algorithm restrictions
    AllowedSigningAlgorithms: []string{"ES256", "ES384", "EdDSA"},
    
    // Format-specific settings
    SDJWTSettings: &binding.SDJWTConfig{
        RequireKeyBinding: true,
        ValidateIssuer:    true,
    },
    
    MDocSettings: &binding.MDocConfig{
        ValidateDeviceAuth: true,
        RequireHandover:    true,
    },
}
```

### Trust Framework Integration

```go
config := binding.Config{
    CryptoProvider: cryptoProvider,
    TrustFramework: &binding.TrustFramework{
        TrustedIssuers: []string{
            "https://issuer.example.gov",
            "did:web:issuer.example.edu",
        },
        RevocationChecking: true,
        CertificateValidation: true,
    },
}
```

## Error Handling

The package provides comprehensive error types for different validation failures:

```go
import "github.com/eu-digital-identity-wallet/go-holder-binding/pkg/errors"

// Validation errors
var (
    ErrInvalidNonce     = errors.New("invalid nonce in holder binding")
    ErrInvalidAudience  = errors.New("invalid audience in holder binding")  
    ErrExpiredBinding   = errors.New("holder binding has expired")
    ErrInvalidSignature = errors.New("invalid holder binding signature")
    ErrUnsupportedFormat = errors.New("unsupported credential format")
    ErrMissingBinding   = errors.New("holder binding required but not present")
)

// Error handling in validation
result, err := validator.ValidateBinding(ctx, req)
if err != nil {
    switch {
    case errors.Is(err, binding.ErrInvalidNonce):
        // Handle nonce validation failure
    case errors.Is(err, binding.ErrInvalidSignature):
        // Handle signature validation failure
    default:
        // Handle other validation errors
    }
}
```

## Testing

### Unit Tests

```bash
go test ./pkg/binding/...
```

### Integration Tests

```bash
go test -tags=integration ./test/...
```

### Test Coverage

```bash
go test -cover ./...
```

**Current Coverage**: 4.0% (Basic implementation tests)

The package currently includes:

- ✅ Basic validator creation tests
- ✅ Supported formats and methods validation
- 🚧 Unit tests for validation functions (in progress)
- 📋 Integration tests with real credential examples (planned)
- 📋 Security tests for replay attack prevention (planned)
- 📋 Performance benchmarks for validation speed (planned)

## Compliance Status

**Current Implementation Status** for OpenID4VP 1.0 specification:

- 🚧 **Section 14.1.2**: Verifiable Presentations holder binding validation (framework implemented, cryptographic validation in progress)
- 🚧 **Section 14.2**: Session fixation attack prevention (basic nonce validation implemented)
- 🚧 **Section 8.6**: VP Token validation requirements (structure validation implemented)
- 📋 **Appendix B**: Format-specific validation rules (interfaces implemented, validation logic in progress)
- 📋 **Section 15**: Privacy considerations and selective disclosure (planned)

## Performance

**Current Status**: Performance metrics not yet available

Performance testing will be conducted once cryptographic validation is fully implemented.

**Planned optimizations**:

- Signature algorithm selection
- Key caching strategies  
- Parallel validation for multiple presentations
- Hardware security module integration

## Contributing

1. Fork the repository
2. Create a feature branch
3. Implement changes with tests
4. Run full test suite
5. Submit pull request

## License

This project is licensed under the Apache License 2.0 - see the LICENSE file for details.

## Security

For security issues, please email: [security@eu-digital-identity-wallet.org](mailto:security@eu-digital-identity-wallet.org)

Do not open public issues for security vulnerabilities.

## References

- [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
- [IETF SD-JWT VC Draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/)
- [W3C Verifiable Credentials Data Model](https://www.w3.org/TR/vc-data-model/)
- [ISO/IEC 18013-5:2021](https://www.iso.org/standard/69084.html)
