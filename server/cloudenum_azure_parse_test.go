package server

import (
	"testing"
)

func TestClassifyAzureCredentialSAS(t *testing.T) {
	sas := "https://storage.blob.core.windows.net/container?sv=2023-01-01&sig=abc123"
	cred := ClassifyAzureCredential(sas, "test")
	if cred == nil {
		t.Fatal("expected SAS token to be classified")
	}
	if cred.Type != "sas_token" {
		t.Errorf("type = %s, want sas_token", cred.Type)
	}
	if cred.Masked == "" || containsRawSecret(cred.Masked, "abc123") {
		t.Error("secret not masked")
	}
}

func TestClassifyAzureCredentialStorageKey(t *testing.T) {
	key := "DefaultEndpointsProtocol=https;AccountName=myaccount;AccountKey=verylongbase64stringwith20pluschars==;EndpointSuffix=core.windows.net"
	cred := ClassifyAzureCredential(key, "test")
	if cred == nil {
		t.Fatal("expected storage key to be classified")
	}
	if cred.Type != "storage_key" {
		t.Errorf("type = %s, want storage_key", cred.Type)
	}
}

func TestClassifyAzureCredentialServicePrincipal(t *testing.T) {
	sp := `{"client_id":"abc","client_secret":"secret123"}`
	cred := ClassifyAzureCredential(sp, "test")
	if cred == nil {
		t.Fatal("expected service principal to be classified")
	}
	if cred.Type != "service_principal" {
		t.Errorf("type = %s, want service_principal", cred.Type)
	}
}

func TestClassifyAzureCredentialKudu(t *testing.T) {
	kudu := "eyJhbGciOiJSUzI1NiIsImtpZCI6IjEyMzQ1Nj'.'gciOiJ.dRlciI6MTIzfQ.scm.azurewebsites.net"
	cred := ClassifyAzureCredential(kudu, "test")
	if cred == nil {
		t.Fatal("expected kudu token to be classified")
	}
	if cred.Type != "kudu_token" {
		t.Errorf("type = %s, want kudu_token", cred.Type)
	}
}

func TestClassifyAzureCredentialNoMatch(t *testing.T) {
	cred := ClassifyAzureCredential("not a credential", "test")
	if cred != nil {
		t.Errorf("expected nil for non-credential, got %+v", cred)
	}
}

func containsRawSecret(s, secret string) bool {
	// Check if raw secret appears in string
	return len(s) > 0 && len(secret) > 0 && (s == secret || len(s) >= len(secret) && s[len(s)-len(secret):] == secret)
}
