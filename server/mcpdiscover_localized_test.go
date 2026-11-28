package server

import (
	"context"
	"testing"

	"forge/db"
)

func TestConnectMCPErrorsLocalized(t *testing.T) {

	for _, c := range []struct{ label, msg string }{
		{"stdio_no_command", errMCPStdioNoCommand},
		{"http_no_url", errMCPHTTPNoURL},
		{"sse_no_url", errMCPSSENoURL},
		{"unknown_transport", errMCPUnknownTransportFmt},
	} {
		assertEnglishOutput(t, c.label, c.msg)
	}

	for _, c := range []struct {
		label string
		srv   *db.MCPServer
	}{
		{"stdio_missing_command", &db.MCPServer{Transport: "stdio", Command: ""}},
		{"http_missing_url", &db.MCPServer{Transport: "http", URL: ""}},
		{"sse_missing_url", &db.MCPServer{Transport: "sse", URL: ""}},
		{"unknown_transport_path", &db.MCPServer{Transport: "websocket"}},
	} {
		_, err := connectMCP(context.Background(), c.srv)
		if err == nil {
			t.Fatalf("%s: \uC624\uB958\uAC00 \uC5C6\uC2B5\uB2C8\uB2E4(\uAC80\uC99D\uC744 \uD1B5\uACFC\uD568)", c.label)
		}
		assertEnglishOutput(t, c.label, err.Error())
	}
}
