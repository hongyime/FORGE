package traffic

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"forge/traffic/impersonate"
)

func TestInstalledScannersUseRecordingProxyPersona(t *testing.T) {
	if _, err := exec.LookPath("nuclei"); err != nil {
		t.Skip("nuclei is not installed")
	}
	if _, err := exec.LookPath("ffuf"); err != nil {
		t.Skip("ffuf is not installed")
	}
	hellos := make(chan []byte, 4)
	target := newClientHelloCapturingHTTPS(t, hellos)
	defer target.Close()
	tr, dir := openTraffic(t)
	defer tr.Close()
	tr.SetImpersonateTarget(string(impersonate.Firefox))
	go func() { _ = tr.Start() }()
	waitForProxy(t, tr.ProxyAddr())

	work := t.TempDir()
	template := filepath.Join(work, "local.yaml")
	wordlist := filepath.Join(work, "words.txt")
	if err := os.WriteFile(template, []byte("id: local-proxy\ninfo:\n  name: local proxy\n  author: forge\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/probe'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wordlist, []byte("probe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	targetURL := "https://" + target.addr
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	env := append(os.Environ(), "SSL_CERT_FILE="+filepath.Join(dir, "_ca", "mitmproxy-ca-cert.pem"))
	for _, args := range [][]string{
		{"-proxy", tr.ProxyAddr(), "-u", targetURL, "-t", template, "-silent", "-disable-update-check"},
		{"-x", tr.ProxyAddr(), "-u", targetURL + "/FUZZ", "-w", wordlist, "-mc", "all", "-s", "-t", "1"},
	} {
		name := "nuclei"
		if args[0] == "-x" {
			name = "ffuf"
		}
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = env
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s through proxy: %v: %s", name, err, output)
		}
	}

	wantJA3, wantHash := firefoxJA3Fixture()
	for range 2 {
		select {
		case hello := <-hellos:
			ja3, hash, err := impersonate.JA3(hello)
			if err != nil || ja3 != wantJA3 || hash != wantHash {
				t.Fatalf("scanner ClientHello = %q (%s), %v; want Firefox %q (%s)", ja3, hash, err, wantJA3, wantHash)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("scanner traffic did not reach TLS target through recording proxy")
		}
	}
	var exchanges int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=?`, hostOnly(target.addr)).Scan(&exchanges); err != nil {
			t.Fatal(err)
		}
		if exchanges >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if exchanges < 2 {
		t.Fatalf("recorded exchanges = %d, want at least 2", exchanges)
	}
}

func firefoxJA3Fixture() (string, string) {
	return "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171-49172-156-157-47-53,23-65281-10-11-35-16-5-34-51-43-13-45-28-65037,29-23-24-25-256-257,0", "a4a7efb11da858ab9c34dc7fbb241bcb"
}
