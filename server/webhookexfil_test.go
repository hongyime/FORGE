package server

import (
	"context"
	"net"
	"testing"
)

func TestWebhookEndpointRejectsPrivateAddresses(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1/hook",
		"http://[::1]/hook",
		"http://10.0.0.1/hook",
		"http://169.254.169.254/latest/meta-data",
		"http://localhost/hook",
	} {
		if err := validateWebhookEndpoint(context.Background(), raw); err == nil {
			t.Errorf("validateWebhookEndpoint(%q) accepted a private endpoint", raw)
		}
	}
	if !privateWebhookIP(net.ParseIP("192.168.1.1")) || privateWebhookIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("private address classification drifted")
	}
}

func TestWebhookDialRejectsPrivateAddress(t *testing.T) {
	if _, err := dialWebhookEndpoint(context.Background(), "tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("private destination was dialed")
	}
}
