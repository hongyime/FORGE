package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

func TestSAMLForgeEscapesAndSignsAssertion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	result, err := samlForge(&SAMLRequest{
		Issuer:     "issuer<&",
		Subject:    "subject<&",
		Audience:   "audience<&",
		Attributes: map[string]string{"role<&": "admin<&"},
		SigningKey: string(pemKey),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out SAMLResult
	if err := json.Unmarshal([]byte(result.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	xml, err := base64.StdEncoding.DecodeString(out.ForgedToken)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(xml), "issuer&lt;&amp;") || !strings.Contains(string(xml), "subject&lt;&amp;") {
		t.Fatalf("SAML values were not escaped: %s", xml)
	}
	if !strings.Contains(string(xml), "Signature") {
		t.Fatalf("SAML assertion was not signed: %s", xml)
	}
}
