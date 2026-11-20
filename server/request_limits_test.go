package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLifecycleRequestValidation(t *testing.T) {
	oversized := func(limit int) string { return strings.Repeat("x", limit+1) }
	tests := []struct {
		name    string
		body    string
		handler http.HandlerFunc
		want    int
	}{
		{"create too large", `{"goal":"` + oversized(maxCreateTaskRequestBytes) + `"}`, (&Server{}).createTask, http.StatusRequestEntityTooLarge},
		{"create blank goal", `{"goal":" \t "}`, (&Server{}).createTask, http.StatusBadRequest},
		{"settings too large", `{"ignored":"` + oversized(maxSettingsRequestBytes) + `"}`, (&Server{}).putSettings, http.StatusRequestEntityTooLarge},
		{"archive task batch too large", `{"task_ids":["` + oversized(maxArchiveBatchRequestBytes) + `"]}`, (&Server{}).queueTaskArchivesBatch, http.StatusRequestEntityTooLarge},
		{"archive restore batch too large", `{"archive_ids":["` + oversized(maxArchiveBatchRequestBytes) + `"]}`, (&Server{}).restoreTaskArchivesBatch, http.StatusRequestEntityTooLarge},
		{"archive delete batch too large", `{"archive_ids":["` + oversized(maxArchiveBatchRequestBytes) + `"]}`, (&Server{}).deleteTaskArchivesBatch, http.StatusRequestEntityTooLarge},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			test.handler(recorder, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(test.body)))
			if recorder.Code != test.want {
				t.Fatalf("status=%d, want %d: %s", recorder.Code, test.want, recorder.Body.String())
			}
		})
	}
}
