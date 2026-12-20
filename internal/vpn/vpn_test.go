package vpn

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestParseStatus(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		cmdErr  error
		want    string
		wantErr bool
	}{
		{
			name: "connected with hostname",
			text: "Status: Connected\nHostname: us1234.nordvpn.com\nCountry: United States\n",
			want: "us1234.nordvpn.com",
		},
		{
			name: "connected without hostname",
			text: "Status: Connected\nCountry: United States\n",
			want: "Connected",
		},
		{
			name:    "disconnected",
			text:    "Status: Disconnected\n",
			wantErr: true,
		},
		{
			name:    "command failed",
			text:    "",
			cmdErr:  errors.New("exec: \"nordvpn\": executable file not found in $PATH"),
			wantErr: true,
		},
		{
			name: "indented hostname line",
			text: "  Status: Connected\n  Hostname: de42.nordvpn.com\n",
			want: "de42.nordvpn.com",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseStatus(tt.text, tt.cmdErr)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseStatus(%q) = %q, want error", tt.text, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseStatus(%q) unexpected error: %v", tt.text, err)
			}
			if got != tt.want {
				t.Fatalf("parseStatus(%q) = %q, want %q", tt.text, got, tt.want)
			}
		})
	}
}

func TestContainerStatus(t *testing.T) {
	responses := map[string]string{
		"docker inspect --format {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} forge-vpn-tunnel": "running healthy",
		"docker exec forge-vpn-tunnel /sbin/ip link show dev tun0":                                                                   "3: tun0: <POINTOPOINT,UP,LOWER_UP> mtu 1420",
		"docker exec forge-vpn-tunnel cat /etc/resolv.conf":                                                                          "nameserver 127.0.0.1\n",
		"docker exec forge-vpn-tunnel /usr/bin/wget -q -T 10 -O - https://api.ipify.org":                                             "203.0.113.10\n",
		"/usr/bin/wget -q -T 10 -O - https://api.ipify.org":                                                                          "198.51.100.20\n",
	}
	run := func(name string, args ...string) ([]byte, error) {
		key := strings.TrimSpace(name + " " + strings.Join(args, " "))
		value, ok := responses[key]
		if !ok {
			return nil, errors.New("unexpected command: " + key)
		}
		return []byte(value), nil
	}
	got, err := containerStatus("forge-vpn-tunnel", run)
	if err != nil {
		t.Fatal(err)
	}
	if got != "Gluetun healthy; tun0 up; namespace-local DNS; distinct public egress" {
		t.Fatalf("status = %q", got)
	}
}

func TestContainerStatusFailsClosed(t *testing.T) {
	responses := map[string]string{
		"docker inspect --format {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} forge-vpn-tunnel": "running healthy",
		"docker exec forge-vpn-tunnel /sbin/ip link show dev tun0":                                                                   "3: tun0: <POINTOPOINT,UP,LOWER_UP>",
		"docker exec forge-vpn-tunnel cat /etc/resolv.conf":                                                                          "nameserver 8.8.8.8\n",
	}
	run := func(name string, args ...string) ([]byte, error) {
		return []byte(responses[strings.TrimSpace(name+" "+strings.Join(args, " "))]), nil
	}
	if _, err := containerStatus("forge-vpn-tunnel", run); err == nil {
		t.Fatal("non-local DNS was accepted")
	}
}

func TestInterfaceStatus(t *testing.T) {
	list := func() ([]net.Interface, error) { return []net.Interface{{Name: "tun0", Flags: net.FlagUp}}, nil }
	if got, err := interfaceStatus("tun0", list); err != nil || got != "VPN interface tun0 is up" {
		t.Fatalf("status = %q, err = %v", got, err)
	}
	missing := func() ([]net.Interface, error) { return nil, nil }
	if _, err := interfaceStatus("tun0", missing); err == nil {
		t.Fatal("missing tunnel interface was accepted")
	}
}
