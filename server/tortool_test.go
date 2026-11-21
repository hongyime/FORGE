package server

import (
	"net"
	"strings"
	"testing"
)

func TestTorSendCommandReadsDataBlock(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		buf := make([]byte, 64)
		_, _ = server.Read(buf)
		_, _ = server.Write([]byte("250+circuit-status=\r\n1 BUILT\r\n.\r\n250 OK\r\n"))
	}()
	got, err := torSendCommand(client, "GETINFO circuit-status")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "1 BUILT") || !strings.Contains(got, "250 OK") {
		t.Fatalf("response = %q", got)
	}
}
