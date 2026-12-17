package sealed

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

func mustSigner(t *testing.T, kid string) *Signer {
	t.Helper()
	signer, err := GenerateSigner(kid)
	if err != nil {
		t.Fatalf("GenerateSigner() failed: %v", err)
	}
	return signer
}

// verifySealedSecret decodes the JWS and verifies its signature and payload.
func verifySealedSecret(t *testing.T, secret string, signer *Signer) (map[string]interface{}, SecretSpec) {
	t.Helper()

	parts := strings.Split(secret, ".")
	if len(parts) != 4 {
		t.Fatalf("Expected 4 parts in sealed secret, got %d: %s", len(parts), secret)
	}
	if parts[0] != "sealed" {
		t.Errorf("parts[0] = %q, want %q", parts[0], "sealed")
	}

	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("Failed to decode header: %v", err)
	}
	var header map[string]interface{}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatalf("Failed to parse header JSON: %v", err)
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("Failed to decode payload: %v", err)
	}
	var spec SecretSpec
	if err := json.Unmarshal(payloadJSON, &spec); err != nil {
		t.Fatalf("Failed to parse payload JSON: %v", err)
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		t.Fatalf("Failed to decode signature: %v", err)
	}
	if len(signature) != 64 {
		t.Fatalf("Signature length = %d, want 64 (P-256 R||S)", len(signature))
	}

	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	digest := sha256.Sum256([]byte(parts[1] + "." + parts[2]))
	if !ecdsa.Verify(signer.PublicKey(), digest[:], r, s) {
		t.Error("JWS signature verification failed")
	}

	return header, spec
}

// TestJSONFieldNames ensures the JSON field names match the CoCo specification.
func TestJSONFieldNames(t *testing.T) {
	uri := "kbs:///default/mysecret/key1"
	signer := mustSigner(t, DefaultSigningKID)

	secret, err := GenerateSealedSecret(uri, signer)
	if err != nil {
		t.Fatalf("GenerateSealedSecret() failed: %v", err)
	}

	parts := strings.Split(secret, ".")
	jsonData, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("Failed to decode payload: %v", err)
	}
	jsonStr := string(jsonData)

	if !strings.Contains(jsonStr, `"provider_settings"`) {
		t.Errorf("JSON does not contain 'provider_settings' field (required by CoCo spec). Got: %s", jsonStr)
	}
	if strings.Contains(jsonStr, `"providerSettings"`) {
		t.Errorf("JSON incorrectly uses 'providerSettings' (camelCase) instead of 'provider_settings' (snake_case). Got: %s", jsonStr)
	}

	expectedFields := []string{`"version"`, `"type"`, `"name"`, `"provider"`, `"annotations"`}
	for _, field := range expectedFields {
		if !strings.Contains(jsonStr, field) {
			t.Errorf("JSON missing expected field %s. Got: %s", field, jsonStr)
		}
	}
}

// TestSecretSpecMarshaling verifies the SecretSpec marshals correctly to JSON.
func TestSecretSpecMarshaling(t *testing.T) {
	spec := SecretSpec{
		Version:          "0.1.0",
		Type:             "vault",
		Name:             "kbs:///test/secret/key",
		Provider:         "kbs",
		ProviderSettings: map[string]interface{}{"key": "value"},
		Annotations:      map[string]interface{}{"anno": "test"},
	}

	jsonData, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("Failed to marshal SecretSpec: %v", err)
	}
	jsonStr := string(jsonData)
	if !strings.Contains(jsonStr, `"provider_settings"`) {
		t.Errorf("Marshaled JSON missing 'provider_settings'. Got: %s", jsonStr)
	}

	var decoded SecretSpec
	if err := json.Unmarshal(jsonData, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal JSON: %v", err)
	}
	if decoded.Version != spec.Version {
		t.Errorf("Version = %q, want %q", decoded.Version, spec.Version)
	}
	if decoded.Provider != spec.Provider {
		t.Errorf("Provider = %q, want %q", decoded.Provider, spec.Provider)
	}
}

// TestGenerateSealedSecretFormat verifies the JWS structure and signature.
func TestGenerateSealedSecretFormat(t *testing.T) {
	uri := "kbs:///default/test/key"
	kid := "kbs:///default/custom-signing-key/jwk_public"
	signer := mustSigner(t, kid)

	secret, err := GenerateSealedSecret(uri, signer)
	if err != nil {
		t.Fatalf("GenerateSealedSecret() failed: %v", err)
	}

	header, spec := verifySealedSecret(t, secret, signer)

	if header["alg"] != "ES256" {
		t.Errorf("header alg = %v, want ES256", header["alg"])
	}
	if header["kid"] != kid {
		t.Errorf("header kid = %v, want %s", header["kid"], kid)
	}
	if header["b64"] != true {
		t.Errorf("header b64 = %v, want true", header["b64"])
	}
	if spec.Name != uri {
		t.Errorf("spec.Name = %q, want %q", spec.Name, uri)
	}
	if spec.Version != "0.1.0" || spec.Type != "vault" || spec.Provider != "kbs" {
		t.Errorf("unexpected secret spec: %+v", spec)
	}
}

func TestGenerateSealedSecretRequiresSigner(t *testing.T) {
	if _, err := GenerateSealedSecret("kbs:///default/test/key", nil); err == nil {
		t.Fatal("Expected error when signer is nil")
	}
}

func TestParseSignerRoundTrip(t *testing.T) {
	kid := "kbs:///default/custom-signing-key/jwk_public"
	original := mustSigner(t, kid)

	jwk, err := original.PrivateJWK()
	if err != nil {
		t.Fatalf("PrivateJWK() failed: %v", err)
	}

	parsed, err := ParseSigner(jwk, kid)
	if err != nil {
		t.Fatalf("ParseSigner() failed: %v", err)
	}
	if parsed.KID() != kid {
		t.Errorf("KID() = %q, want %q", parsed.KID(), kid)
	}

	secret, err := GenerateSealedSecret("kbs:///default/test/key", parsed)
	if err != nil {
		t.Fatalf("GenerateSealedSecret() with parsed signer failed: %v", err)
	}
	verifySealedSecret(t, secret, original)
}

func TestParseSignerDerivesPublicKey(t *testing.T) {
	signer := mustSigner(t, DefaultSigningKID)
	jwk, err := signer.PrivateJWK()
	if err != nil {
		t.Fatalf("PrivateJWK() failed: %v", err)
	}

	var fields map[string]interface{}
	if err := json.Unmarshal(jwk, &fields); err != nil {
		t.Fatalf("Failed to unmarshal JWK: %v", err)
	}
	delete(fields, "x")
	delete(fields, "y")
	jwkWithoutPublic, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("Failed to marshal JWK: %v", err)
	}

	parsed, err := ParseSigner(jwkWithoutPublic, DefaultSigningKID)
	if err != nil {
		t.Fatalf("ParseSigner() without x/y failed: %v", err)
	}
	secret, err := GenerateSealedSecret("kbs:///default/test/key", parsed)
	if err != nil {
		t.Fatalf("GenerateSealedSecret() failed: %v", err)
	}
	verifySealedSecret(t, secret, signer)
}

func TestParseSignerInvalid(t *testing.T) {
	tests := []struct {
		name string
		jwk  string
	}{
		{"invalid JSON", "not-json"},
		{"wrong kty", `{"kty":"RSA","crv":"P-256","d":"AA"}`},
		{"wrong curve", `{"kty":"EC","crv":"P-384","d":"AA"}`},
		{"missing d", `{"kty":"EC","crv":"P-256"}`},
		{"invalid d", `{"kty":"EC","crv":"P-256","d":"!!!"}`},
		{"only x", `{"kty":"EC","crv":"P-256","d":"AA","x":"AA"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseSigner([]byte(tt.jwk), ""); err == nil {
				t.Error("ParseSigner() expected error, got nil")
			}
		})
	}
}

func TestPublicJWK(t *testing.T) {
	signer := mustSigner(t, DefaultSigningKID)
	data, err := signer.PublicJWK()
	if err != nil {
		t.Fatalf("PublicJWK() failed: %v", err)
	}
	var jwk map[string]interface{}
	if err := json.Unmarshal(data, &jwk); err != nil {
		t.Fatalf("Failed to parse public JWK: %v", err)
	}
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
		t.Errorf("unexpected public JWK: %s", data)
	}
	if _, ok := jwk["d"]; ok {
		t.Error("Public JWK must not contain the private parameter d")
	}
}

func TestSignerDefaultKID(t *testing.T) {
	signer := mustSigner(t, "")
	if signer.KID() != DefaultSigningKID {
		t.Errorf("KID() = %q, want %q", signer.KID(), DefaultSigningKID)
	}
}
