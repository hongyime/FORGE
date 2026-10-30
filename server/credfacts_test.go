package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fixture secrets. Every one of these strings is fake and must never survive a
// parser call in any form: not in a fact field, a payload, a String() render, or
// (by static check) a log/print statement in the parser sources.
var credFixtureSecrets = []string{
	"4f1d2e3a5b6c7d8e9f0a1b2c3d4e5f60",
	"9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
	"$DCC2$10240#alice#c1a2b3c4d5e6f708192a3b4c5d6e7f80",
	"0x1f2e3d4c5b6a79880716253443526170",
	"$6$FakeSalt$FakeShadowHashSentinelABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef",
	"$5$FakeSalt2$FakeSha256HashSentinel0123456789abcdefABCDEFGHIJ",
	"RkFLRVBSSVZBVEVLRVlCQVNFRTY0Q09OVEVOVFNPTkxZRk9SVEVTVElORw==",
	"AKIAFAKEFAKEFAKEFAKE",
	"FakeAwsSecretKey/9xQ2mN7pR4sT6vW8yZ0aB3cD5eF7gH",
	"AKIAFAKEBACKUPKEYFAKE",
	"FakeBackupAwsSecretSentinel0123456789",
	"FakeGcloudClientSecretSentinel012345",
	"1//FakeGcloudRefreshTokenSentinel0123456789",
	"FakeDockerPasswordSentinel012",
	"npm_FakeNpmTokenSentinel0123456789",
	"FakeNetrcPasswordSentinel123",
	"FakeGitTokenSentinel456",
	"ghp_FakeGithubTokenSentinel789",
	"FakePyPIPasswordSentinel345",
}

const credFixtureOrigin = "host.example.test"

type credParserCase struct {
	file  string
	kinds []string
	parse func(source, origin string, content []byte) []CredFact
}

func credParserCases() []credParserCase {
	return []credParserCase{
		{"secretsdump.txt", []string{"ntlm", "ntlm", "dcc2", "dpapi"}, ParseSecretsDump},
		{"shadow", []string{"sha512crypt", "sha256crypt"}, ParseShadow},
		{"id_ed25519", []string{"ssh-private-key"}, ParseSSHPrivateKeys},
		{"aws_credentials", []string{"aws-access-key-id", "aws-secret-access-key", "aws-access-key-id", "aws-secret-access-key"}, ParseCloudCLIConfig},
		{"gcloud_adc.json", []string{"oauth-client-secret", "oauth-refresh-token"}, ParseCloudCLIConfig},
		{"docker_config.json", []string{"docker-basic"}, ParseCITokenFile},
		{"npmrc", []string{"npm-token"}, ParseCITokenFile},
		{"netrc", []string{"netrc-password"}, ParseCITokenFile},
		{"git-credentials", []string{"url-credential"}, ParseCITokenFile},
		{"hosts.yml", []string{"oauth-token"}, ParseCITokenFile},
		{"pypirc", []string{"password"}, ParseCITokenFile},
		{"login.keyring", []string{"encrypted-keyring"}, func(s, o string, _ []byte) []CredFact { return ParseKeyring(s, o) }},
	}
}

func readCredFixture(t *testing.T, name string) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", "credfacts", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return content
}

// TestCredFactParsersYieldMaskedFacts is the fixture matrix: each parser finds
// the expected credential kinds and every fact carries the required origin.
func TestCredFactParsersYieldMaskedFacts(t *testing.T) {
	for _, tc := range credParserCases() {
		t.Run(tc.file, func(t *testing.T) {
			facts := tc.parse(tc.file, credFixtureOrigin, readCredFixture(t, tc.file))
			if len(facts) != len(tc.kinds) {
				t.Fatalf("facts = %d, want %d (%v)", len(facts), len(tc.kinds), facts)
			}
			for i, want := range tc.kinds {
				f := facts[i]
				if f.Kind != want {
					t.Errorf("fact %d kind = %q, want %q", i, f.Kind, want)
				}
				if f.OriginTarget != credFixtureOrigin {
					t.Errorf("fact %d origin = %q, want %q", i, f.OriginTarget, credFixtureOrigin)
				}
				if strings.TrimSpace(f.Hint) == "" {
					t.Errorf("fact %d has empty hint", i)
				}
				if f.Kind == "encrypted-keyring" {
					continue
				}
				if prefix := strings.TrimRight(f.Hint, "*"); len(prefix) > 2 {
					t.Errorf("fact %d hint reveals %q (prefix %d chars), want at most 2", i, f.Hint, len(prefix))
				}
				if !strings.Contains(f.Hint, "*") {
					t.Errorf("fact %d hint %q is not masked", i, f.Hint)
				}
			}
		})
	}
}

// TestCredFactRawValueNeverInContext scans every returned render for every
// fixture secret. A failure here means a raw value reached the planner context.
func TestCredFactRawValueNeverInContext(t *testing.T) {
	for _, tc := range credParserCases() {
		t.Run(tc.file, func(t *testing.T) {
			content := readCredFixture(t, tc.file)
			batches := [][]CredFact{
				tc.parse(tc.file, credFixtureOrigin, content),
				ParseCredentialArtifact(tc.file, credFixtureOrigin, content),
			}
			var renders []string
			for _, facts := range batches {
				raw, err := json.Marshal(facts)
				if err != nil {
					t.Fatalf("marshal facts: %v", err)
				}
				renders = append(renders, string(raw), fmt.Sprintf("%v", facts))
				for _, f := range facts {
					renders = append(renders, f.String())
					payload, err := f.FactPayload()
					if err != nil {
						t.Fatalf("payload: %v", err)
					}
					rawPayload, err := json.Marshal(payload)
					if err != nil {
						t.Fatalf("marshal payload: %v", err)
					}
					renders = append(renders, string(rawPayload), fmt.Sprint(payload))
				}
			}
			for _, rendered := range renders {
				for _, secret := range credFixtureSecrets {
					if strings.Contains(rendered, secret) {
						t.Fatalf("raw secret %q leaked into parser output: %s", secret, rendered)
					}
				}
			}
		})
	}
}

type credFactRecorder struct {
	payloads []map[string]any
}

func (r *credFactRecorder) AddNode(_ string, payload map[string]any, _ int, _, _ string, _ []int64) (int64, error) {
	r.payloads = append(r.payloads, payload)
	return int64(len(r.payloads)), nil
}

// TestCredFactOriginContainment proves a fact cannot be recorded without an
// on-list origin_target, and that the recorded payload keeps kind=credential.
func TestCredFactOriginContainment(t *testing.T) {
	fact := CredFact{Username: "deploy", Source: "shadow", Kind: "sha512crypt", Hint: "ab******", OriginTarget: credFixtureOrigin}
	if _, err := (CredFact{Source: "shadow", Kind: "sha512crypt", Hint: "ab******"}).FactPayload(); !errors.Is(err, ErrCredFactOrigin) {
		t.Fatalf("payload without origin error = %v, want ErrCredFactOrigin", err)
	}

	rec := &credFactRecorder{}
	denied := OriginChecker(func(string) (bool, error) { return false, nil })
	if _, err := fact.Record(rec, nil, denied); !errors.Is(err, ErrCredFactOrigin) {
		t.Fatalf("record off-list origin error = %v, want ErrCredFactOrigin", err)
	}
	if len(rec.payloads) != 0 {
		t.Fatalf("off-list fact wrote %d payloads", len(rec.payloads))
	}
	if _, err := fact.Record(rec, nil, nil); !errors.Is(err, ErrCredFactOrigin) {
		t.Fatalf("record without checker error = %v, want ErrCredFactOrigin", err)
	}

	allowed := OriginChecker(func(target string) (bool, error) { return target == credFixtureOrigin, nil })
	if _, err := fact.Record(rec, []int64{7}, allowed); err != nil {
		t.Fatalf("record on-list fact: %v", err)
	}
	if len(rec.payloads) != 1 {
		t.Fatalf("on-list fact wrote %d payloads, want 1", len(rec.payloads))
	}
	payload := rec.payloads[0]
	if payload["kind"] != credFactKind || payload["origin_target"] != credFixtureOrigin {
		t.Fatalf("payload = %v, want kind=credential with origin_target", payload)
	}
	if payload["cred_kind"] != "sha512crypt" {
		t.Fatalf("payload cred_kind = %v, want sha512crypt", payload["cred_kind"])
	}

	for _, tc := range credParserCases() {
		if facts := tc.parse(tc.file, "", readCredFixture(t, tc.file)); len(facts) != 0 {
			t.Fatalf("%s: parsed %d facts without an origin_target", tc.file, len(facts))
		}
	}
}

// TestCredFactMaskingInvariant pins the masking rule: long secrets keep at most
// two leading characters, short secrets keep none, and the raw value is gone.
func TestCredFactMaskingInvariant(t *testing.T) {
	cases := []struct {
		name   string
		secret string
		want   string
	}{
		{"long", "FakeSecretValue", "Fa*************"},
		{"short", "ab", "**"},
		{"single", "x", "*"},
		{"empty", "", "(empty)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := maskedCredHint(tc.secret); got != tc.want {
				t.Fatalf("maskedCredHint(%q) = %q, want %q", tc.secret, got, tc.want)
			}
			if tc.secret != "" && strings.Contains(maskedCredHint(tc.secret), tc.secret) {
				t.Fatalf("hint contains raw secret %q", tc.secret)
			}
		})
	}
}

// TestCredFactParsersNeverPrint statically proves the parser files contain no
// log or stdout write, so no code path can leak a secret to t.Log or stdout.
func TestCredFactParsersNeverPrint(t *testing.T) {
	files := []string{
		"credfacts.go", "credfacts_winparse.go", "credfacts_parsers.go",
		"credfacts_cloud.go", "credfacts_ci.go",
	}
	forbidden := []string{"log.", "fmt.Print", "println(", "os.Stdout"}
	for _, name := range files {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, needle := range forbidden {
			if strings.Contains(string(src), needle) {
				t.Errorf("%s contains %q", name, needle)
			}
		}
	}
}
