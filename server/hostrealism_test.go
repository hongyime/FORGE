package server

import (
	"strings"
	"testing"
)

func TestHostRealismDiscoverySequencesAreAdminShaped(t *testing.T) {
	linux := DiscoverySequence("linux")
	for _, want := range []string{"whoami", "netstat -an", "ps aux", "uname -a"} {
		if !sequenceHas(linux, want) {
			t.Errorf("linux sequence missing %q: %+v", want, linux)
		}
	}
	windows := DiscoverySequence("windows")
	for _, want := range []string{"whoami /all", "netstat -ano", "Get-Process", "tasklist"} {
		if !sequenceHas(windows, want) {
			t.Errorf("windows sequence missing %q: %+v", want, windows)
		}
	}
	if got := DiscoverySequence("plan9"); got != nil {
		t.Fatalf("unknown OS produced %+v, want nil", got)
	}
}

func TestHostRealismSequencesContainNoIOCNames(t *testing.T) {
	for _, osName := range []string{"linux", "windows"} {
		for _, step := range DiscoverySequence(osName) {
			lower := strings.ToLower(step.Command)
			for _, ioc := range knownIOCProcessNames {
				if strings.Contains(lower, ioc) {
					t.Errorf("%s command contains IOC name %q: %s", osName, ioc, step.Command)
				}
			}
		}
	}
}

func TestHostRealismAlternateLoaderNameHidesIOC(t *testing.T) {
	for _, original := range []string{"mimikatz.exe", "LaZagne.exe"} {
		name := AlternateLoaderName(original, 7)
		if IsKnownIOCProcessName(name) {
			t.Fatalf("alternate name %q still matches a known IOC", name)
		}
		if strings.Contains(strings.ToLower(name), strings.ToLower(strings.TrimSuffix(original, ".exe"))) {
			t.Fatalf("alternate name %q contains original %q", name, original)
		}
		if !strings.HasSuffix(name, ".exe") {
			t.Fatalf("alternate name %q is not a Windows binary name", name)
		}
		if again := AlternateLoaderName(original, 7); again != name {
			t.Fatalf("alternate name is not deterministic: %q != %q", again, name)
		}
	}
}

func sequenceHas(seq []HostCommand, want string) bool {
	for _, step := range seq {
		if strings.Contains(step.Command, want) {
			return true
		}
	}
	return false
}
