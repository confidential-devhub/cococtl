// Package sealed handles sealed secret generation for Confidential Containers.
package sealed

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
)

// DefaultSigningKID is the default KBS URI of the public key used to verify
// sealed secrets. The matching private key stays on the client.
const DefaultSigningKID = "kbs:///default/sealed-signing-key/jwk_public"

// SecretSpec represents the sealed secret specification.
type SecretSpec struct {
	Version          string                 `json:"version"`
	Type             string                 `json:"type"`
	Name             string                 `json:"name"`
	Provider         string                 `json:"provider"`
	ProviderSettings map[string]interface{} `json:"provider_settings"` //nolint:tagliatelle // CoCo spec requires snake_case
	Annotations      map[string]interface{} `json:"annotations"`
}

// jwsHeader is the protected header of the sealed-secret JWS.
// b64 is kept for compatibility with the CoCo CDH JWS format.
type jwsHeader struct {
	B64 bool   `json:"b64"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// privateJWK is the subset of the JWK format used for the P-256 signing key.
type privateJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	D   string `json:"d,omitempty"`
}

// Signer signs sealed secrets using an ES256 (P-256) key.
type Signer struct {
	key *ecdsa.PrivateKey
	kid string
}

// NewSigner creates a Signer from an existing P-256 private key.
func NewSigner(key *ecdsa.PrivateKey, kid string) (*Signer, error) {
	if key == nil {
		return nil, errors.New("signing key is required")
	}
	if key.Curve == nil {
		return nil, errors.New("signing key curve is not set")
	}
	if key.D == nil {
		return nil, errors.New("signing key private scalar is not set")
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("unsupported signing key curve: %s", key.Curve.Params().Name)
	}
	if kid == "" {
		kid = DefaultSigningKID
	}
	return &Signer{key: key, kid: kid}, nil
}

// GenerateSigner creates a new P-256 signing key.
func GenerateSigner(kid string) (*Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate P-256 signing key: %w", err)
	}
	return NewSigner(key, kid)
}

// LoadSigner loads a P-256 private JWK from path and returns a Signer.
func LoadSigner(path, kid string) (*Signer, error) {
	// #nosec G304 -- path is provided by the user via flag or config
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read sealed-secret signing key %s: %w", path, err)
	}
	return ParseSigner(data, kid)
}

// ParseSigner parses a P-256 private JWK and returns a Signer.
func ParseSigner(data []byte, kid string) (*Signer, error) {
	var jwk privateJWK
	if err := json.Unmarshal(data, &jwk); err != nil {
		return nil, fmt.Errorf("failed to parse sealed-secret signing key JWK: %w", err)
	}

	if jwk.Kty != "EC" {
		return nil, fmt.Errorf("unsupported signing key type %q, expected EC", jwk.Kty)
	}
	if jwk.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported signing key curve %q, expected P-256", jwk.Crv)
	}
	if jwk.D == "" {
		return nil, errors.New("signing key JWK is missing private key parameter \"d\"")
	}

	dBytes, err := decodeJWKParam(jwk.D)
	if err != nil {
		return nil, fmt.Errorf("invalid signing key \"d\" parameter: %w", err)
	}

	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), dBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid signing key \"d\" parameter: %w", err)
	}

	if jwk.X != "" || jwk.Y != "" {
		if jwk.X == "" || jwk.Y == "" {
			return nil, errors.New("signing key JWK must contain both \"x\" and \"y\" when either is present")
		}
		jwkX, err := decodeJWKParam(jwk.X)
		if err != nil {
			return nil, fmt.Errorf("invalid signing key \"x\" parameter: %w", err)
		}
		jwkY, err := decodeJWKParam(jwk.Y)
		if err != nil {
			return nil, fmt.Errorf("invalid signing key \"y\" parameter: %w", err)
		}
		if key.X.Cmp(new(big.Int).SetBytes(jwkX)) != 0 || key.Y.Cmp(new(big.Int).SetBytes(jwkY)) != 0 {
			return nil, errors.New("signing key public parameters do not match the private key")
		}
	}

	return NewSigner(key, kid)
}

// KID returns the KBS URI of the public key used to verify sealed secrets.
func (s *Signer) KID() string {
	if s == nil {
		return ""
	}
	return s.kid
}

// PublicKey returns the signer's public key.
func (s *Signer) PublicKey() *ecdsa.PublicKey {
	if s == nil {
		return nil
	}
	return &s.key.PublicKey
}

// PrivateJWK returns the signer's private key as a JWK.
func (s *Signer) PrivateJWK() ([]byte, error) {
	if s == nil {
		return nil, errors.New("signer is nil")
	}
	size := (s.key.Curve.Params().BitSize + 7) / 8
	jwk := privateJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   encodeJWKParam(s.key.X, size),
		Y:   encodeJWKParam(s.key.Y, size),
		D:   encodeJWKParam(s.key.D, size),
	}
	data, err := json.Marshal(jwk)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private JWK: %w", err)
	}
	return data, nil
}

// PublicJWK returns the signer's public key as a JWK.
func (s *Signer) PublicJWK() ([]byte, error) {
	if s == nil {
		return nil, errors.New("signer is nil")
	}
	size := (s.key.Curve.Params().BitSize + 7) / 8
	jwk := privateJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   encodeJWKParam(s.key.X, size),
		Y:   encodeJWKParam(s.key.Y, size),
	}
	data, err := json.Marshal(jwk)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public JWK: %w", err)
	}
	return data, nil
}

// GenerateSealedSecret creates a signed sealed secret from a KBS resource URI.
// Format: sealed.{base64url JWS header}.{base64url JWS payload}.{base64url signature}.
func GenerateSealedSecret(resourceURI string, signer *Signer) (string, error) {
	if signer == nil {
		return "", errors.New("sealed-secret signing key is required")
	}

	spec := SecretSpec{
		Version:          "0.1.0",
		Type:             "vault",
		Name:             resourceURI,
		Provider:         "kbs",
		ProviderSettings: make(map[string]interface{}),
		Annotations:      make(map[string]interface{}),
	}

	payload, err := json.Marshal(spec)
	if err != nil {
		return "", fmt.Errorf("failed to marshal secret spec: %w", err)
	}

	header, err := json.Marshal(jwsHeader{
		B64: true,
		Alg: "ES256",
		Kid: signer.kid,
	})
	if err != nil {
		return "", fmt.Errorf("failed to marshal JWS header: %w", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(header)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := headerB64 + "." + payloadB64
	digest := sha256.Sum256([]byte(signingInput))

	r, s, err := ecdsa.Sign(rand.Reader, signer.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("failed to sign sealed secret: %w", err)
	}

	keySize := (signer.key.Curve.Params().BitSize + 7) / 8
	signature := make([]byte, keySize*2)
	r.FillBytes(signature[:keySize])
	s.FillBytes(signature[keySize:])
	signatureB64 := base64.RawURLEncoding.EncodeToString(signature)

	return fmt.Sprintf("sealed.%s.%s.%s", headerB64, payloadB64, signatureB64), nil
}

// ParseResourceURI extracts the path components from a KBS resource URI.
// Example: kbs:///default/mysecret/user -> namespace=default, resource=mysecret, key=user.
func ParseResourceURI(uri string) (namespace, resource, key string, err error) {
	// Remove kbs:// prefix
	if !strings.HasPrefix(uri, "kbs://") {
		return "", "", "", fmt.Errorf("invalid KBS URI format, must start with kbs://")
	}

	// Remove prefix and split by /
	path := strings.TrimPrefix(uri, "kbs://")
	parts := strings.Split(strings.Trim(path, "/"), "/")

	if len(parts) < 3 {
		return "", "", "", fmt.Errorf("invalid KBS URI format, expected kbs:///namespace/resource/key")
	}

	return parts[0], parts[1], parts[2], nil
}

func decodeJWKParam(value string) ([]byte, error) {
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("empty value")
	}
	return data, nil
}

func encodeJWKParam(value *big.Int, size int) string {
	buf := make([]byte, size)
	value.FillBytes(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}
