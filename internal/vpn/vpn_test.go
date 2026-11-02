package vpn

import (
	"errors"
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
