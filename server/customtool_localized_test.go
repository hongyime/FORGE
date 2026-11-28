package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"forge/db"
)

func TestCustomToolErrorConstantsLocalized(t *testing.T) {
	for _, c := range []struct{ name, msg string }{
		{"keyFormat", errCustomToolKeyFormat},
		{"kindInvalid", errCustomToolKindInvalid},
		{"httpSchemaRequired", errCustomToolHTTPSchemaRequired},
		{"keyExists", errCustomToolKeyExists},
		{"editCustomOnly", errCustomToolEditCustomOnly},
		{"badBody", errCustomToolBadBody},
		{"shellNoExec", errCustomToolShellNoExec},
		{"unknownKindPrefix", errCustomToolUnknownKindPrefix},
	} {
		assertEnglishOutput(t, "customtool."+c.name, c.msg)
	}
}

func newCustomToolServer() *Server {
	return &Server{m: &Manager{pg: &db.DB{}}}
}

func TestCustomToolCreateValidationLocalized(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"bad-key", `{"key":"BadKey","kind":"command"}`, errCustomToolKeyFormat},
		{"bad-kind", `{"key":"goodkey","kind":"bogus"}`, errCustomToolKindInvalid},
		{"http-no-schema", `{"key":"goodkey","kind":"http"}`, errCustomToolHTTPSchemaRequired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newCustomToolServer()
			req := httptest.NewRequest(http.MethodPost, "/api/tools/custom", strings.NewReader(c.body))
			rec := httptest.NewRecorder()
			s.pgCreateCustomTool(rec, req)
			if rec.Code != 400 && rec.Code != 409 {
				t.Fatalf("\uAC80\uC99D \uC624\uB958 \uC0C1\uD0DC \uCF54\uB4DC\uB97C \uAE30\uB300\uD588\uC73C\uB098 %d (\uBCF8\uBB38 %q)", rec.Code, rec.Body.String())
			}
			got := decodeErrorField(t, rec.Body.Bytes())
			if got != c.want {
				t.Fatalf("\uC751\uB2F5 \uBCF8\uBB38 \uBD88\uC77C\uCE58: got %q want %q", got, c.want)
			}
			assertEnglishOutput(t, "customtool.create."+c.name, got)
		})
	}
}

func TestCustomToolTestRunValidationLocalized(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"bad-body", `not-json`, errCustomToolBadBody},
		{"shell", `{"kind":"shell"}`, errCustomToolShellNoExec},
		{"unknown-kind", `{"kind":"bogus"}`, errCustomToolUnknownKindPrefix + "bogus"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newCustomToolServer()
			req := httptest.NewRequest(http.MethodPost, "/api/tools/custom/test", strings.NewReader(c.body))
			rec := httptest.NewRecorder()
			s.pgTestCustomTool(rec, req)
			if rec.Code != 400 {
				t.Fatalf("\uC0C1\uD0DC \uCF54\uB4DC 400 \uC744 \uAE30\uB300\uD588\uC73C\uB098 %d (\uBCF8\uBB38 %q)", rec.Code, rec.Body.String())
			}
			got := decodeErrorField(t, rec.Body.Bytes())
			if got != c.want {
				t.Fatalf("\uC751\uB2F5 \uBCF8\uBB38 \uBD88\uC77C\uCE58: got %q want %q", got, c.want)
			}

			assertEnglishOutput(t, "customtool.test."+c.name, errCustomToolUnknownKindPrefix)
		})
	}
}
