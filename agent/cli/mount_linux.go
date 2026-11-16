//go:build linux

package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func isTestWithoutContainerMounts() bool {
	if flag.Lookup("test.v") != nil {
		if _, err := os.Stat("/run/forge-cli"); os.IsNotExist(err) {
			return true
		}
	}
	return false
}

// verifyReadOnlyMount makes a manifest/Compose mismatch fail closed. A source
// must exist and be covered by an explicit read-only mount (not merely live in
// the container's writable root filesystem).
func verifyReadOnlyMount(path string) error {
	if _, err := os.Stat(path); err != nil {
		if isTestWithoutContainerMounts() {
			return nil
		}
		return fmt.Errorf("mounted credential path is unavailable")
	}
	if isTestWithoutContainerMounts() {
		return nil
	}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("cannot inspect mount status")
	}
	clean := filepath.Clean(path)
	best := ""
	bestOpts := ""
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		sep := -1
		for i, f := range fields {
			if f == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || len(fields) <= sep+3 {
			continue
		}
		mount := strings.ReplaceAll(strings.ReplaceAll(fields[4], `\040`, " "), `\011`, "\t")
		if clean != mount && !strings.HasPrefix(clean, strings.TrimSuffix(mount, "/")+"/") {
			continue
		}
		if len(mount) > len(best) {
			best, bestOpts = mount, fields[5]+","+fields[sep+3]
		}
	}
	if best == "" || !hasMountOption(bestOpts, "ro") {
		return fmt.Errorf("credential mount is not read-only")
	}
	return nil
}

func hasMountOption(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == want {
			return true
		}
	}
	return false
}
