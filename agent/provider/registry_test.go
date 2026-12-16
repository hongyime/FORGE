package provider

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/cli"
)

func TestRegistryCoversCLIAdapters(t *testing.T) {
	for _, name := range cli.AdapterNames() {
		d, ok := Lookup(name)
		if !ok || d.CLI == nil {
			t.Errorf("CLI adapter %q is not registered with a CLI spec", name)
		}
	}
}

func TestRegistryCoversBrokerAdapters(t *testing.T) {
	for _, name := range cli.BrokerAdapters() {
		d, ok := Lookup(name)
		if !ok || !d.Broker {
			t.Errorf("broker adapter %q is not registered as broker-capable", name)
		}
	}
}

func TestRegistryCoversManifestSources(t *testing.T) {
	manifest, err := cli.LoadCredentialManifest(filepath.Join("..", "..", "config", "cli-credential-sources.json"))
	if err != nil {
		t.Fatalf("load credential manifest: %v", err)
	}
	for _, src := range manifest.Sources {
		d, ok := Lookup(src.Adapter)
		if !ok || !d.Manifest {
			t.Errorf("manifest adapter %q is not registered as manifest-capable", src.Adapter)
		}
	}
}

func TestSnapshotGolden(t *testing.T) {
	const golden = `[{"name":"agy","text_cli":true,"broker":true,"manifest":true,"direct_oauth":false},{"name":"claude","text_cli":true,"broker":true,"manifest":true,"direct_oauth":true},{"name":"codex","text_cli":false,"broker":true,"manifest":true,"direct_oauth":true},{"name":"copilot","text_cli":true,"broker":true,"manifest":true,"direct_oauth":true},{"name":"gemini","text_cli":true,"broker":false,"manifest":true,"direct_oauth":true},{"name":"kiro-cli","text_cli":true,"broker":true,"manifest":true,"direct_oauth":false},{"name":"opencode","text_cli":true,"broker":true,"manifest":true,"direct_oauth":false},{"name":"pi","text_cli":true,"broker":false,"manifest":true,"direct_oauth":false}]`
	got, err := json.Marshal(Snapshot())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if string(got) != golden {
		t.Fatalf("snapshot changed:\n got: %s\nwant: %s", got, golden)
	}
}

func TestSnapshotCarriesNoSecrets(t *testing.T) {
	raw, err := json.Marshal(Snapshot())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	lower := strings.ToLower(string(raw))
	for _, word := range []string{"token", "secret", "key", "password", "path", "http"} {
		if strings.Contains(lower, word) {
			t.Errorf("status snapshot leaks %q: %s", word, raw)
		}
	}
}
