module github.com/eu-oidc4vp-verifier/go-holder-binding

go 1.23.9

require github.com/eu-oidc4vp-verifier/go-openid4vp-crypto v0.0.1

require (
	github.com/eu-oidc4vp-verifier/go-openid4vp-errors v0.0.1
	github.com/stretchr/testify v1.9.0
)

require (
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace github.com/eu-oidc4vp-verifier/go-openid4vp-crypto => ../go-openid4vp-crypto

replace github.com/eu-oidc4vp-verifier/go-openid4vp-errors => ../go-openid4vp-errors
