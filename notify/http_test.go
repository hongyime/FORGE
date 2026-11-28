package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

//

func replyServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDoJSONClassifiesHTTPStatus(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		permanent bool
	}{
		{"200 \u6210\u529F\u4E0D\u7B97\u9519\u8BEF", 200, false},
		{"429 \u9650\u6D41\u53EF\u91CD\u8BD5", 429, false},
		{"408 \u8BF7\u6C42\u8D85\u65F6\u53EF\u91CD\u8BD5", 408, false},
		{"500 \u670D\u52A1\u7AEF\u9519\u8BEF\u53EF\u91CD\u8BD5", 500, false},
		{"502 \u7F51\u5173\u9519\u8BEF\u53EF\u91CD\u8BD5", 502, false},
		{"503 \u670D\u52A1\u4E0D\u53EF\u7528\u53EF\u91CD\u8BD5", 503, false},
		{"400 \u53C2\u6570\u9519\u8BEF\u6C38\u4E45\u5931\u8D25", 400, true},
		{"401 \u9274\u6743\u5931\u8D25\u6C38\u4E45\u5931\u8D25", 401, true},
		{"403 \u7981\u6B62\u8BBF\u95EE\u6C38\u4E45\u5931\u8D25", 403, true},
		{"404 \u5730\u5740\u4E0D\u5B58\u5728\u6C38\u4E45\u5931\u8D25", 404, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := replyServer(t, tc.status, `{"detail":"upstream says no"}`)
			_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
			if tc.status < 300 {
				if err != nil {
					t.Fatalf("2xx \u4E0D\u5E94\u62A5\u9519: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("\u975E 2xx \u5E94\u62A5\u9519")
			}
			if got := IsPermanent(err); got != tc.permanent {
				t.Fatalf("HTTP %d \u7684 permanent \u5224\u5B9A\u9519\u8BEF:\u671F\u671B %v \u5F97\u5230 %v (%v)",
					tc.status, tc.permanent, got, err)
			}

			if !strings.Contains(err.Error(), strconv.Itoa(tc.status)) {
				t.Errorf("\u9519\u8BEF\u4FE1\u606F\u5E94\u5E26\u4E0A HTTP \u72B6\u6001\u7801 %d,\u5F97\u5230 %v", tc.status, err)
			}
		})
	}
}

func TestDoJSONIncludesResponseSnippet(t *testing.T) {
	srv := replyServer(t, 400, `{"error":"invalid webhook token"}`)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("\u5E94\u62A5\u9519")
	}
	if !strings.Contains(err.Error(), "invalid webhook token") {
		t.Errorf("\u9519\u8BEF\u4FE1\u606F\u5E94\u5E26\u56DE\u5BF9\u7AEF\u7684\u8BF4\u660E,\u5F97\u5230 %v", err)
	}
}

func TestDoJSONSnippetIsSingleLineAndBounded(t *testing.T) {

	long := strings.Repeat("x", 5000)
	srv := replyServer(t, 500, "line1\nline2\r\n\tline3 "+long)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("\u5E94\u62A5\u9519")
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\r\n\t") {
		t.Errorf("\u9519\u8BEF\u4FE1\u606F\u5E94\u538B\u6210\u5355\u884C,\u5F97\u5230 %q", msg)
	}

	if len(msg) > 400 {
		t.Errorf("\u9519\u8BEF\u4FE1\u606F\u8FC7\u957F(%d \u5B57\u8282),\u5E94\u88AB snippet \u622A\u65AD: %q", len(msg), msg)
	}
}

func TestDoJSONRejectsOversizedResponse(t *testing.T) {
	huge := strings.Repeat("A", 1<<20) // 1 MiB
	srv := replyServer(t, 400, huge)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("\u5E94\u62A5\u9519")
	}
	if len(err.Error()) > 400 {
		t.Errorf("\u8D85\u5927\u54CD\u5E94\u5E94\u88AB\u9650\u957F\u8BFB\u53D6\u5E76\u622A\u65AD,\u9519\u8BEF\u4FE1\u606F\u957F\u5EA6 %d", len(err.Error()))
	}
}
