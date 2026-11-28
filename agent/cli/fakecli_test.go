package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// textFakeSubcommands are the first argv tokens of the extended adapters' turn
// invocations. "--version" is shared with the codex fake and handled there.
// claude and pi share "--print", gemini and copilot share "-p": the fake does
// not need to know which adapter invoked it -- it echoes the argv so each
// adapter test can assert its own flag contract.
func isTextFakeSubcommand(arg string) bool {
	switch arg {
	case "--print", "-p", "run", "--output-format":
		return true
	}
	return false
}

func fakeAppendTextTurn(a []string) {
	home := codeHome()
	if home == "" {
		return
	}
	f, err := os.OpenFile(filepath.Join(home, fakeTurnLog), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, strings.Join(a, " "))
}

// textFakeEntry serves one extended-adapter turn. Behaviour keys on the model
// token, mirroring the codex fake: the model is the only knob every adapter
// carries into argv.
func textFakeEntry(a []string) int {
	if err := fakeAuditEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "fake-cli: forbidden environment leak: %v\n", err)
		return fakeExitAudit
	}
	fakeAppendTextTurn(a)
	stdin, _ := io.ReadAll(os.Stdin)
	model := ""
	for i := 0; i+1 < len(a); i++ {
		if a[i] == "--model" || a[i] == "-m" {
			model = a[i+1]
		}
	}
	prompt := strings.TrimSpace(string(stdin))
	if prompt == "" {
		for i := 0; i+1 < len(a); i++ {
			if a[i] == "-p" {
				prompt = a[i+1]
				break
			}
		}
	}
	if prompt == "" && len(a) > 0 {
		prompt = a[len(a)-1]
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	switch model {
	case "fake-auth":
		fmt.Fprintln(os.Stderr, "Not logged in. Run login first.")
		return 1
	case "fake-quota":
		fmt.Fprintln(os.Stderr, "usage limit reached: quota exhausted")
		return 1
	case "fake-empty":
		return 0
	case "fake-stuck":
		time.Sleep(60 * time.Second)
		return 0
	case "fake-slow":
		time.Sleep(time.Second)
		fmt.Fprintln(w, "OK")
		return 0
	case "fake-huge":
		_, _ = w.WriteString(strings.Repeat("z", 20<<20))
		return 0
	}
	fmt.Fprintf(w, "ECHO|model|%s|argv|%s|prompt|%s\n", model, strings.Join(a, " "), prompt)
	return 0
}
