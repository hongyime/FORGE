package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"forge/internal/norma/permission"
)

type fixedSearchProvider struct {
	name    string
	results []SearchResult
	err     error
	query   string
	limit   int
}

func (p *fixedSearchProvider) Name() string { return p.name }

func (p *fixedSearchProvider) Search(_ context.Context, query string, limit int) ([]SearchResult, error) {
	p.query, p.limit = query, limit
	return p.results, p.err
}

func callTool(t *testing.T, tool CoreTool, raw string, tc *ToolContext) Result {
	t.Helper()
	result, err := tool.Call(t.Context(), json.RawMessage(raw), tc)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestAskUserQuestionContracts(t *testing.T) {
	if got, err := NewAskUserQuestion(nil).Call(t.Context(), []byte("{"), nil); err == nil || got.IsError {
		t.Fatalf("malformed question = %#v, %v", got, err)
	}
	if got := callTool(t, NewAskUserQuestion(nil), `{"questions":[]}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "no questions") {
		t.Fatalf("empty questions = %#v", got)
	}
	if got := callTool(t, NewAskUserQuestion(nil), `{"questions":[{"question":"continue?","options":[]}]}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "no question handler") {
		t.Fatalf("nil handler = %#v", got)
	}
	var seen Question
	tool := NewAskUserQuestion(func(_ context.Context, q Question) Answer {
		seen = q
		return Answer{Selected: []string{"yes", "later"}}
	})
	got := callTool(t, tool, `{"questions":[{"header":"Next","question":"continue?","multiSelect":true,"options":[{"label":"yes","description":"proceed"}]}]}`, nil)
	if got.IsError || got.Flatten() != "Q: continue?\nA: yes, later" || !seen.MultiSelect || seen.Options[0].Description != "proceed" {
		t.Fatalf("question result=%#v seen=%#v", got, seen)
	}
}

func TestTodoContracts(t *testing.T) {
	store := NewTodoStore()
	if got, err := store.Tool().Call(t.Context(), []byte("{"), nil); err == nil || got.IsError {
		t.Fatalf("malformed todo = %#v, %v", got, err)
	}
	got := callTool(t, store.Tool(), `{"todos":[{"content":"inspect","status":"in_progress"},{"content":"report","status":"pending"}]}`, nil)
	if got.IsError || got.Flatten() != todoAck || RenderTodoReminder(store.List()) != "1. [in_progress] inspect\n2. [pending] report" {
		t.Fatalf("todo result=%#v list=%#v", got, store.List())
	}
	items := store.List()
	items[0].Content = "mutated"
	if store.List()[0].Content != "inspect" || RenderTodoReminder(nil) != "" {
		t.Fatalf("TodoStore leaked its state: %#v", store.List())
	}
}

func TestDeferredToolsEnforceDiscoveryUnlockAndSchema(t *testing.T) {
	var received string
	deferred := Build(Spec{
		Name:        "mcp__scope__list_projects",
		Description: "List projects in scope",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"project": map[string]any{"type": "string"},
		}, "required": []any{"project"}},
		Run: func(_ context.Context, raw json.RawMessage, _ *ToolContext) (Result, error) {
			received = string(raw)
			return Text("called"), nil
		},
	})
	reg := NewRegistry(deferred)
	search := NewSearchExtraTools(reg, []string{deferred.Name()})
	if got := callTool(t, search, `{"query":""}`, nil); !got.IsError {
		t.Fatalf("empty search = %#v", got)
	}
	if got := callTool(t, search, `{"query":"select:list_projects"}`, nil); got.IsError || !strings.Contains(got.Flatten(), deferred.Name()) || !strings.Contains(got.Flatten(), "params schema") {
		t.Fatalf("suffix search = %#v", got)
	}
	if got := callTool(t, search, `{"query":"scope projects"}`, nil); got.IsError || !strings.Contains(got.Flatten(), deferred.Name()) {
		t.Fatalf("keyword search = %#v", got)
	}
	if got := callTool(t, search, `{"query":"missing"}`, nil); got.IsError || !strings.Contains(got.Flatten(), "No matching") {
		t.Fatalf("missing search = %#v", got)
	}

	unlock := NewUnlockSet()
	execute := NewExecuteExtraTool(reg, unlock)
	if got := callTool(t, execute, `not-json`, nil); !got.IsError || !strings.Contains(got.Flatten(), "invalid character") {
		t.Fatalf("malformed execute = %#v", got)
	}
	if got := callTool(t, execute, `{}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "tool_name is required") {
		t.Fatalf("missing name = %#v", got)
	}
	if got := callTool(t, execute, `{"tool_name":"missing"}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "unknown tool") {
		t.Fatalf("unknown tool = %#v", got)
	}
	if got := callTool(t, execute, `{"tool_name":"mcp__scope__list_projects","params":{"project":"x"}}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "not unlocked") {
		t.Fatalf("locked tool = %#v", got)
	}
	unlock.Add(deferred.Name())
	if got := callTool(t, execute, `{"tool_name":"mcp__scope__list_projects","params":{}}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "missing required") {
		t.Fatalf("invalid params = %#v", got)
	}
	if got := callTool(t, execute, `{"tool_name":"mcp__scope__list_projects","params":{"project":"p"}}`, nil); got.IsError || got.Flatten() != "called" || received != `{"project":"p"}` {
		t.Fatalf("executed tool = %#v received=%q", got, received)
	}
	if got := NewUnlockSet("b", "a"); strings.Join(got.List(), ",") != "a,b" || !strings.Contains(RenderDeferredToolsBlock([]string{"b", "a"}), "a\nb") || RenderDeferredToolsBlock(nil) != "" {
		t.Fatal("unlock/deferred rendering is not stable")
	}
}

func TestSchemaAndOutputContracts(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"name":  map[string]any{"type": "string"},
		"count": map[string]any{"type": "integer"},
		"ok":    map[string]any{"type": "boolean"},
		"tags":  map[string]any{"type": "array", "items": map[string]any{"type": "number"}},
	}, "required": []any{"name", "count"}}
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{"name":"x","count":2,"ok":true,"tags":[1.5]}`, true},
		{`{"name":"x"}`, false},
		{`{"name":2,"count":2}`, false},
		{`{"name":"x","count":2.5}`, false},
		{`{"name":"x","count":2,"tags":["bad"]}`, false},
		{`{`, false},
	} {
		err := ValidateInput(schema, json.RawMessage(tc.raw))
		if (err == nil) != tc.want {
			t.Fatalf("ValidateInput(%s) = %v, want valid=%v", tc.raw, err, tc.want)
		}
	}
	if ValidateInput(nil, []byte("not json")) != nil {
		t.Fatal("nil schema should accept raw input")
	}

	tc := &ToolContext{MaxOutputChars: 4}
	if got := Capture(tc, "abcdefgh"); !strings.Contains(got, "characters truncated") || !strings.HasPrefix(got, "ab") || !strings.HasSuffix(got, "gh") {
		t.Fatalf("truncated capture = %q", got)
	}
	dir := t.TempDir()
	spill := &ToolContext{MaxOutputChars: 4, OutputDir: dir, WorkingDir: dir}
	got := Capture(spill, "abcdefgh")
	if !strings.Contains(got, "<persisted-output>") || !strings.Contains(got, "output-") || CaptureOnce(spill, got) != got {
		t.Fatalf("spilled capture = %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("spill files = %v, %v", entries, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil || string(data) != "abcdefgh" {
		t.Fatalf("spill content = %q, %v", data, err)
	}
	if head, lines := headWithinBudget("one\ntwo\n", 5); head != "one\n" || lines != 1 {
		t.Fatalf("headWithinBudget = %q, %d", head, lines)
	}
	if !isBinary([]byte("x\x00")) || isBinary([]byte("text")) || resolvePath(&ToolContext{WorkingDir: "/tmp/root"}, "child") != "/tmp/root/child" {
		t.Fatal("output helper contract failed")
	}
}

func TestFileEditAndListToolContracts(t *testing.T) {
	root := t.TempDir()
	tc := &ToolContext{WorkingDir: root}
	write := NewWrite()
	if got, err := write.Call(t.Context(), []byte("{"), tc); err == nil || got.IsError {
		t.Fatalf("malformed write = %#v, %v", got, err)
	}
	if got := callTool(t, write, `{"file_path":"nested/note.txt","content":"one\ntwo\nthree"}`, tc); got.IsError || !strings.Contains(got.Flatten(), "Created") {
		t.Fatalf("create = %#v", got)
	}
	path := filepath.Join(root, "nested", "note.txt")
	if data, err := os.ReadFile(path); err != nil || string(data) != "one\ntwo\nthree" {
		t.Fatalf("written content = %q, %v", data, err)
	}
	if got := callTool(t, write, `{"file_path":"nested/note.txt","content":"red red blue"}`, tc); got.IsError || !strings.Contains(got.Flatten(), "Overwrote") {
		t.Fatalf("overwrite = %#v", got)
	}
	if got := callTool(t, write, `{"file_path":"nested","content":"bad"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "existing directory") {
		t.Fatalf("directory write = %#v", got)
	}

	read := NewRead()
	if got := callTool(t, read, `{"file_path":"nested/note.txt","offset":1,"limit":1}`, tc); got.IsError || !strings.Contains(got.Flatten(), "     1\tred red blue") {
		t.Fatalf("paged read = %#v", got)
	}
	if got := callTool(t, read, `{"file_path":"missing"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "Error reading") {
		t.Fatalf("missing read = %#v", got)
	}
	if got := callTool(t, read, `{"file_path":"nested"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "is a directory") {
		t.Fatalf("directory read = %#v", got)
	}
	if err := os.WriteFile(filepath.Join(root, "binary"), []byte{'x', 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := callTool(t, read, `{"file_path":"binary"}`, tc); got.IsError || !strings.Contains(got.Flatten(), "binary file") {
		t.Fatalf("binary read = %#v", got)
	}
	if err := os.WriteFile(filepath.Join(root, "empty"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := callTool(t, read, `{"file_path":"empty"}`, tc); got.IsError || got.Flatten() != "(file is empty)" {
		t.Fatalf("empty read = %#v", got)
	}

	edit := NewEdit()
	if got := callTool(t, edit, `{"file_path":"nested/note.txt","old_string":"red","new_string":"red"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "identical") {
		t.Fatalf("identical edit = %#v", got)
	}
	if got := callTool(t, edit, `{"file_path":"nested/note.txt","old_string":"missing","new_string":"x"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "not found") {
		t.Fatalf("missing edit = %#v", got)
	}
	if got := callTool(t, edit, `{"file_path":"nested/note.txt","old_string":"red","new_string":"green"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "not unique") {
		t.Fatalf("ambiguous edit = %#v", got)
	}
	if got := callTool(t, edit, `{"file_path":"nested/note.txt","old_string":"red","new_string":"green","replace_all":true}`, tc); got.IsError || !strings.Contains(got.Flatten(), "2 replacement") {
		t.Fatalf("replace-all edit = %#v", got)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "green green blue" {
		t.Fatalf("edited content = %q, %v", data, err)
	}

	multi := NewMultiEdit()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := callTool(t, multi, `{"file_path":"nested/note.txt","edits":[{"old_string":"green","new_string":"yellow","replace_all":true},{"old_string":"missing","new_string":"x"}]}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "edit 2") {
		t.Fatalf("atomic failure = %#v", got)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatalf("failed multi-edit wrote %q", after)
	}
	if got := callTool(t, multi, `{"file_path":"nested/note.txt","edits":[{"old_string":"green","new_string":"yellow","replace_all":true},{"old_string":"blue","new_string":"orange"}]}`, tc); got.IsError || !strings.Contains(got.Flatten(), "Applied 2 edits") {
		t.Fatalf("multi-edit = %#v", got)
	}

	if err := os.Mkdir(filepath.Join(root, "adir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := callTool(t, NewLS(), `{}`, tc); got.IsError || !strings.Contains(got.Flatten(), "adir/\n") || !strings.Contains(got.Flatten(), "binary\t2 bytes") {
		t.Fatalf("directory list = %#v", got)
	}
	if got := callTool(t, NewLS(), `{"path":"missing"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "Error listing") {
		t.Fatalf("missing list = %#v", got)
	}
}

func TestBackgroundTaskToolContracts(t *testing.T) {
	manager, err := NewManager(t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Cleanup)
	tc := &ToolContext{Tasks: manager}

	monitor := NewMonitor()
	if got, err := monitor.Call(t.Context(), []byte("{"), tc); err == nil || got.IsError {
		t.Fatalf("malformed monitor = %#v, %v", got, err)
	}
	if got := callTool(t, monitor, `{"command":" "}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "command is required") {
		t.Fatalf("blank monitor = %#v", got)
	}
	if got := callTool(t, monitor, `{"command":"printf monitor"}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "not enabled") {
		t.Fatalf("disabled monitor = %#v", got)
	}
	if got := callTool(t, monitor, `{"command":"printf monitor","description":"watch"}`, tc); got.IsError || !strings.Contains(got.Flatten(), "Started monitor task_1") {
		t.Fatalf("start monitor = %#v", got)
	}
	if got := callTool(t, monitor, `{"command":"printf monitor"}`, &ToolContext{Tasks: manager, WorkingDir: filepath.Join(t.TempDir(), "missing")}); !got.IsError || !strings.Contains(got.Flatten(), "failed to start monitor") {
		t.Fatalf("monitor start failure = %#v", got)
	}
	if info, ok := manager.Wait(t.Context(), "task_1", time.Second); !ok || info.Status != TaskCompleted || info.Kind != KindMonitor {
		t.Fatalf("monitor completion = %#v, %v", info, ok)
	}
	if got := callTool(t, NewTaskList(), `{}`, tc); got.IsError || !strings.Contains(got.Flatten(), "task_1 [monitor] completed exit=0") {
		t.Fatalf("task list = %#v", got)
	}
	if got := callTool(t, NewTaskOutput(), `{"task_id":"task_1"}`, tc); got.IsError || !strings.Contains(got.Flatten(), "[task task_1 | completed | exit 0]\nmonitor") {
		t.Fatalf("task output = %#v", got)
	}
	if got := callTool(t, NewTaskOutput(), `{"task_id":"missing"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "unknown task") {
		t.Fatalf("missing output = %#v", got)
	}
	if got := callTool(t, NewTaskOutput(), `{}`, tc); !got.IsError || got.Flatten() != "Error: task_id is required" {
		t.Fatalf("empty output id = %#v", got)
	}
	if got := callTool(t, NewTaskOutput(), `{"task_id":"task_1"}`, nil); !got.IsError || got.Flatten() != "Error: background tasks are not enabled" {
		t.Fatalf("disabled output = %#v", got)
	}
	if info, ok := manager.Get("task_1"); !ok || os.Remove(info.OutputPath) != nil {
		t.Fatalf("remove task output = %#v, %v", info, ok)
	}
	if got := callTool(t, NewTaskOutput(), `{"task_id":"task_1"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "no such file") {
		t.Fatalf("missing output file = %#v", got)
	}
	blocked, err := manager.Spawn(SpawnSpec{Command: "sleep 0.02; printf delayed"})
	if err != nil {
		t.Fatal(err)
	}
	if got := callTool(t, NewTaskOutput(), fmt.Sprintf(`{"task_id":%q,"block":true,"timeout_ms":1000}`, blocked.ID), tc); got.IsError || !strings.Contains(got.Flatten(), "completed | exit 0]\ndelayed") {
		t.Fatalf("blocked output = %#v", got)
	}

	if got := callTool(t, NewTaskStop(), `{"task_id":"missing"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "unknown task") {
		t.Fatalf("missing stop = %#v", got)
	}
	if _, err := manager.Spawn(SpawnSpec{Command: "sleep 5"}); err != nil {
		t.Fatal(err)
	}
	if got := callTool(t, NewTaskStop(), `{}`, tc); got.IsError || got.Flatten() != "Stopped 1 running task(s)." {
		t.Fatalf("stop all = %#v", got)
	}
	if _, ok := manager.Wait(t.Context(), "task_4", time.Second); !ok {
		t.Fatal("killed task did not finish")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := NewSleep().Call(ctx, []byte(`{"seconds":0}`), nil); err != nil || got.IsError || got.Flatten() != "sleep interrupted" {
		t.Fatalf("cancelled sleep = %#v, %v", got, err)
	}
	if got, err := NewSleep().Call(t.Context(), []byte(`{"seconds":0}`), nil); err != nil || got.IsError || got.Flatten() != "slept 1s" {
		t.Fatalf("minimum sleep = %#v, %v", got, err)
	}
}

func TestTaskManagerForegroundAndNotificationContracts(t *testing.T) {
	manager, err := NewManager(t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Cleanup)

	foreground, finished, output, err := manager.RunForeground(t.Context(), SpawnSpec{Command: "printf foreground"}, time.Second)
	if err != nil || !finished || output != "foreground" || foreground.Status != TaskCompleted {
		t.Fatalf("foreground = %#v, %v, %q, %v", foreground, finished, output, err)
	}
	manager.Forget(foreground.ID)

	notify, err := manager.Spawn(SpawnSpec{Command: "printf notification", Kind: KindMonitor})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.Wait(t.Context(), notify.ID, time.Second); !ok {
		t.Fatal("notification task did not finish")
	}
	manager.Background(notify.ID)
	notes := manager.DrainNotifications()
	if len(notes) != 1 || notes[0].TaskID != notify.ID || notes[0].Status != TaskCompleted || !strings.Contains(notes[0].String(), "<task-type>monitor</task-type>") || manager.DrainNotifications() != nil {
		t.Fatalf("notifications = %#v", notes)
	}
	if tail, err := tailFile(notify.OutputPath, 4); err != nil || !strings.HasSuffix(tail, "tion") || !strings.Contains(tail, "earlier output omitted") {
		t.Fatalf("truncated tail = %q, %v", tail, err)
	}

	slow, finished, _, err := manager.RunForeground(t.Context(), SpawnSpec{Command: "sleep 5"}, time.Millisecond)
	if err != nil || finished || slow.Status != TaskRunning {
		t.Fatalf("foreground timeout = %#v, %v, %v", slow, finished, err)
	}
	if !manager.Kill(slow.ID) {
		t.Fatal("failed to stop timed-out foreground task")
	}
	if _, ok := manager.Wait(t.Context(), slow.ID, time.Second); !ok {
		t.Fatal("timed-out foreground task did not stop")
	}
}

func TestGlobAndGrepFallbackContracts(t *testing.T) {
	t.Setenv("NORMA_DISABLE_RIPGREP", "1")
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "node_modules"), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		"a.go":                    "before\nAlpha\nbeta\nAlpha\n",
		"nested/b.py":             "alpha\npython\n",
		"notes.txt":               "Alpha note\n",
		"node_modules/ignored.go": "Alpha ignored\n",
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tc := &ToolContext{WorkingDir: root}
	if got, err := NewGlob().Call(t.Context(), []byte("{"), tc); err == nil || got.IsError {
		t.Fatalf("malformed glob = %#v, %v", got, err)
	}
	if got := callTool(t, NewGlob(), `{"pattern":"**/*.go"}`, tc); got.IsError || !strings.Contains(got.Flatten(), filepath.Join(root, "a.go")) || strings.Contains(got.Flatten(), "ignored.go") {
		t.Fatalf("glob result = %#v", got)
	}
	if got := callTool(t, NewGlob(), `{"pattern":"*.missing"}`, tc); got.IsError || got.Flatten() != "No files found" {
		t.Fatalf("empty glob = %#v", got)
	}
	for _, c := range []struct{ pattern, path string }{{"*.go", "nested/a.go"}, {"**/*.go", "nested/a.go"}, {"a?go", "a.go"}, {"*.go", "a.txt"}} {
		if got := matchGlob(c.pattern, c.path); got != (c.path != "a.txt") {
			t.Fatalf("matchGlob(%q, %q) = %v", c.pattern, c.path, got)
		}
	}

	grep := NewGrep()
	if got, err := grep.Call(t.Context(), []byte("{"), tc); err == nil || got.IsError {
		t.Fatalf("malformed grep = %#v, %v", got, err)
	}
	if got := callTool(t, grep, `{"pattern":"["}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "invalid regex") {
		t.Fatalf("invalid regex = %#v", got)
	}
	if got := callTool(t, grep, `{"pattern":"alpha","-i":true,"type":"go","output_mode":"content","-C":1}`, tc); got.IsError || !strings.Contains(got.Flatten(), "a.go:2:Alpha") || !strings.Contains(got.Flatten(), "a.go-1-before") || strings.Contains(got.Flatten(), "ignored.go") {
		t.Fatalf("content grep = %#v", got)
	}
	if got := callTool(t, grep, `{"pattern":"alpha","-i":true,"output_mode":"count"}`, tc); got.IsError || got.Flatten() != "a.go: 2\nnested/b.py: 1\nnotes.txt: 1\n" {
		t.Fatalf("count grep = %q", got.Flatten())
	}
	if got := callTool(t, grep, `{"pattern":"Alpha\\nbeta","multiline":true,"output_mode":"files_with_matches"}`, tc); got.IsError || got.Flatten() != "a.go\n" {
		t.Fatalf("multiline grep = %#v", got)
	}
	if got := callTool(t, grep, `{"pattern":"alpha","-i":true,"output_mode":"content","head_limit":1,"offset":1}`, tc); got.IsError || !strings.Contains(got.Flatten(), "a.go:4:Alpha") || !strings.Contains(got.Flatten(), "more result") {
		t.Fatalf("paged grep = %#v", got)
	}
	if got := callTool(t, grep, `{"pattern":"absent"}`, tc); got.IsError || got.Flatten() != "No matches found" {
		t.Fatalf("empty grep = %#v", got)
	}
}

func TestWebFetchAndReconContracts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "norma/0.4" {
			t.Errorf("user agent = %q", r.Header.Get("User-Agent"))
		}
		if r.URL.Path == "/text" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("plain response"))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "fixture")
		w.Header().Set("X-Powered-By", "tests")
		_, _ = w.Write([]byte(`<!doctype html><title>Title</title><h1>Heading</h1><p>Hello <strong>world</strong> <a href="/docs">docs</a>.</p><img alt="logo" src="/logo.png"><pre> code </pre><!-- secret comment --><script src="/app.js"></script><script>fetch('/api/v1')</script><form method="post" action="/login"><input type="hidden" name="csrf" value="token"><input name="user"></form><meta name="generator" content="fixture"><a href="/docs">again</a>`))
	}))
	t.Cleanup(server.Close)
	fetch := NewWebFetch(WebFetchConfig{})
	if got, err := fetch.Call(t.Context(), []byte("{"), nil); err == nil || got.IsError {
		t.Fatalf("malformed fetch = %#v, %v", got, err)
	}
	if got := callTool(t, fetch, `{"url":"ftp://example.test"}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "must start") {
		t.Fatalf("bad scheme = %#v", got)
	}
	if got := callTool(t, fetch, `{"url":"https://example.test/app.js?x=1"}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "static assets (.js file)") {
		t.Fatalf("static asset = %#v", got)
	}
	if got := callTool(t, fetch, fmt.Sprintf(`{"url":%q,"extract":true}`, server.URL), nil); got.IsError || !strings.Contains(got.Flatten(), "[200 OK]") || !strings.Contains(got.Flatten(), "Server: fixture") || !strings.Contains(got.Flatten(), "# Heading") || !strings.Contains(got.Flatten(), "**world**") || !strings.Contains(got.Flatten(), "![logo](/logo.png)") || !strings.Contains(got.Flatten(), "```\ncode\n```") || !strings.Contains(got.Flatten(), "=== RECON ===") || !strings.Contains(got.Flatten(), "secret comment") || !strings.Contains(got.Flatten(), "/api/v1") || !strings.Contains(got.Flatten(), "POST /login -> csrf(hidden=token) user(input)") {
		t.Fatalf("HTML fetch = %#v", got)
	}
	if got := callTool(t, fetch, fmt.Sprintf(`{"url":%q}`, server.URL+"/text"), nil); got.IsError || !strings.Contains(got.Flatten(), "plain response") {
		t.Fatalf("text fetch = %#v", got)
	}
	for raw, want := range map[string]string{
		"https://x.test/a.CSS?v=1": ".css",
		"/asset/image.png#top":     ".png",
		"https://x.test/docs":      "",
	} {
		if got := staticAssetExt(raw); got != want {
			t.Fatalf("staticAssetExt(%q) = %q, want %q", raw, got, want)
		}
	}
	if !proxyLikelyErr(fmt.Errorf("tls: protocol error")) || proxyLikelyErr(fmt.Errorf("context deadline exceeded")) {
		t.Fatal("proxy error classification is wrong")
	}
	if got := callTool(t, fetch, `{"url":"http://["}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "missing '") {
		t.Fatalf("malformed request URL = %#v", got)
	}
	if got := callTool(t, NewWebFetch(WebFetchConfig{Proxy: "http://127.0.0.1:1"}), fmt.Sprintf(`{"url":%q}`, server.URL+"/text"), nil); got.IsError || !strings.Contains(got.Flatten(), "plain response") {
		t.Fatalf("proxy direct retry = %#v", got)
	}
	if d := fetch.CheckPermissions(t.Context(), []byte(`{"url":"https://ask.test"}`), permission.Context{}); string(d.Behavior) != "ask" || d.Message != "fetch external URL: https://ask.test" {
		t.Fatalf("fetch permission = %#v", d)
	}
	if c := newFetchClient(WebFetchConfig{Proxy: "http://proxy.test", InsecureTLS: true}); c.Transport == nil {
		t.Fatal("proxy/TLS client was not configured")
	}
	if oneLine("a  b", 1) != "a..." || !slices.Equal(dedup([]string{"a", "", "a", "b"}), []string{"a", "b"}) || !slices.Equal(capSlice([]string{"a", "b", "c"}, 2), []string{"a", "b", "... (1 more)"}) {
		t.Fatal("web fetch helper behavior is wrong")
	}
}

func TestWebSearchParserAndRunnerContracts(t *testing.T) {
	for _, cfg := range []WebSearchConfig{
		{},
		{Backend: "brave-free", BraveAPIKey: "key"},
		{Backend: "tavily", TavilyAPIKey: "key"},
		{Backend: "deepseek", DeepSeekAPIKey: "key", DeepSeekBaseURL: "https://deepseek.test/v1", DeepSeekModel: "model"},
	} {
		if _, err := newSearchProvider(cfg); err != nil {
			t.Fatalf("provider config %#v: %v", cfg, err)
		}
	}
	for _, cfg := range []WebSearchConfig{{Backend: "unknown"}, {Backend: "brave-free"}, {Backend: "tavily"}, {Backend: "deepseek", DeepSeekAPIKey: "key"}} {
		if _, err := newSearchProvider(cfg); err == nil {
			t.Fatalf("invalid provider config %#v succeeded", cfg)
		}
	}
	if got := deepseekMessagesURL(" https://deepseek.test/v1/ "); got != "https://deepseek.test/v1/messages" {
		t.Fatalf("DeepSeek URL = %q", got)
	}

	doc, err := html.Parse(strings.NewReader(`<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fone.test"> One title </a><div class="result__snippet"> One description </div><a class="result__a" href="https://two.test">Two</a><div class="result__snippet">Two description</div>`))
	if err != nil {
		t.Fatal(err)
	}
	ddgs := parseDDGS(doc, 1)
	if len(ddgs) != 1 || ddgs[0] != (SearchResult{Title: "One title", URL: "https://one.test", Description: "One description", Position: 1}) || unwrapDDGHref("relative") != "" || unwrapDDGHref("https://plain.test") != "https://plain.test" {
		t.Fatalf("DDGS parse = %#v", ddgs)
	}

	stream := `event: ping
data: {"type":"content_block_start","content_block":{"type":"web_search_tool_result","content":[{"title":"One","url":"https://one.test"},{"url":"https://two.test"},{"title":"dupe","url":"https://one.test"},{"error_code":"max_uses_exceeded"}]}}
data: [DONE]
`
	results, err := parseDeepSeekStream(strings.NewReader(stream), 10)
	if err != nil || len(results) != 2 || results[0].Position != 1 || results[1].Title != "two.test" || results[1].Position != 2 {
		t.Fatalf("DeepSeek stream = %#v, %v", results, err)
	}
	if _, err := parseDeepSeekStream(strings.NewReader(`data: {"type":"error","error":{"message":"bad key"}}`), 1); err == nil || !strings.Contains(err.Error(), "bad key") {
		t.Fatalf("DeepSeek error frame = %v", err)
	}
	if _, err := parseDeepSeekStream(strings.NewReader(`data: {"type":"content_block_start","content_block":{"type":"web_search_tool_result","content":[{"error_code":"blocked"}]}}`), 1); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("DeepSeek tool error = %v", err)
	}

	provider := &fixedSearchProvider{name: "fixture", results: []SearchResult{{Title: "hit", URL: "https://hit.test", Position: 1}}}
	runner := webSearchRunner(provider)
	if got, err := runner(t.Context(), []byte("{"), nil); err == nil || got.IsError {
		t.Fatalf("malformed search = %#v, %v", got, err)
	}
	if got, err := runner(t.Context(), []byte(`{"query":"  "}`), nil); err != nil || !got.IsError || !strings.Contains(got.Flatten(), "must not be empty") {
		t.Fatalf("empty search = %#v, %v", got, err)
	}
	if got, err := runner(t.Context(), []byte(`{"query":" query ","limit":99}`), nil); err != nil || got.IsError || provider.query != "query" || provider.limit != 20 || !strings.Contains(got.Flatten(), `"backend": "fixture"`) {
		t.Fatalf("search runner = %#v, %v, %#v", got, err, provider)
	}
	provider.err = fmt.Errorf("offline")
	if got, err := runner(t.Context(), []byte(`{"query":"query"}`), nil); err != nil || !got.IsError || !strings.Contains(got.Flatten(), "via fixture: offline") {
		t.Fatalf("search error = %#v, %v", got, err)
	}
	if firstNonEmpty(" ", "value") != "value" || hostOf("https://host.test/path") != "host.test" || hostOf("bad") != "bad" {
		t.Fatal("web search helpers are wrong")
	}
}

func TestWebSearchHTTPProviderContracts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ddgs":
			if r.Method != http.MethodPost || r.FormValue("q") != "query" || r.Header.Get("User-Agent") == "" {
				t.Errorf("DDGS request = %#v", r)
			}
			_, _ = w.Write([]byte(`<a class="result__a" href="https://ddgs.test">DDGS</a><div class="result__snippet">snippet</div>`))
		case "/brave":
			if r.Header.Get("X-Subscription-Token") != "brave-key" || r.URL.Query().Get("count") != "20" {
				t.Errorf("Brave request = %#v", r)
			}
			_, _ = w.Write([]byte(`{"web":{"results":[{"title":"Brave","url":"https://brave.test","description":"desc"}]}}`))
		case "/tavily":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if r.Method != http.MethodPost || body["api_key"] != "tavily-key" || body["max_results"] != float64(20) {
				t.Errorf("Tavily request = %#v", body)
			}
			_, _ = w.Write([]byte(`{"results":[{"title":"Tavily","url":"https://tavily.test","content":"content"}]}`))
		case "/deep":
			if r.Header.Get("x-api-key") != "deep-key" || r.Header.Get("Accept") != "text/event-stream" {
				t.Errorf("DeepSeek request headers = %#v", r.Header)
			}
			_, _ = w.Write([]byte("data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"web_search_tool_result\",\"content\":[{\"title\":\"Deep\",\"url\":\"https://deep.test\"}]}}\n"))
		case "/invalid":
			_, _ = w.Write([]byte("{"))
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	ctx := t.Context()
	for _, tc := range []struct {
		name string
		call func() ([]SearchResult, error)
		want SearchResult
	}{
		{"ddgs", func() ([]SearchResult, error) {
			return (&ddgsProvider{client: client, endpoint: server.URL + "/ddgs"}).Search(ctx, "query", 20)
		}, SearchResult{Title: "DDGS", URL: "https://ddgs.test", Description: "snippet", Position: 1}},
		{"brave", func() ([]SearchResult, error) {
			return (&braveProvider{apiKey: "brave-key", client: client, endpoint: server.URL + "/brave"}).Search(ctx, "query", 30)
		}, SearchResult{Title: "Brave", URL: "https://brave.test", Description: "desc", Position: 1}},
		{"tavily", func() ([]SearchResult, error) {
			return (&tavilyProvider{apiKey: "tavily-key", client: client, endpoint: server.URL + "/tavily"}).Search(ctx, "query", 30)
		}, SearchResult{Title: "Tavily", URL: "https://tavily.test", Description: "content", Position: 1}},
		{"deepseek", func() ([]SearchResult, error) {
			return (&deepseekProvider{apiKey: "deep-key", model: "model", client: client, endpoint: server.URL + "/deep"}).Search(ctx, "query", 11)
		}, SearchResult{Title: "Deep", URL: "https://deep.test", Position: 1}},
	} {
		got, err := tc.call()
		if err != nil || len(got) != 1 || got[0] != tc.want {
			t.Fatalf("%s result = %#v, %v", tc.name, got, err)
		}
	}
	for _, call := range []func() ([]SearchResult, error){
		func() ([]SearchResult, error) {
			return (&ddgsProvider{client: client, endpoint: server.URL + "/error"}).Search(ctx, "query", 1)
		},
		func() ([]SearchResult, error) {
			return (&braveProvider{client: client, endpoint: server.URL + "/invalid"}).Search(ctx, "query", 1)
		},
		func() ([]SearchResult, error) {
			return (&tavilyProvider{client: client, endpoint: server.URL + "/error"}).Search(ctx, "query", 1)
		},
		func() ([]SearchResult, error) {
			return (&deepseekProvider{client: client, endpoint: server.URL + "/error"}).Search(ctx, "query", 1)
		},
	} {
		if _, err := call(); err == nil {
			t.Fatal("provider error response succeeded")
		}
	}
}

func TestRipgrepBackendContracts(t *testing.T) {
	rg, err := exec.LookPath("rg")
	if err != nil {
		t.Skip("rg is required for ripgrep backend contract")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.go"), []byte("Alpha\nBeta\nAlpha\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.txt"), []byte("alpha\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	limit := 1
	for _, tc := range []struct {
		name string
		req  ripgrepReq
		want string
	}{
		{"files", ripgrepReq{pattern: "alpha", root: root, mode: "files_with_matches", ignoreCase: true}, "./a.go\n./b.txt\n"},
		{"count", ripgrepReq{pattern: "Alpha", root: root, mode: "count"}, "./a.go:2\n"},
		{"content", ripgrepReq{pattern: "Alpha", root: root, mode: "content", showLines: true, before: 1, after: 1}, "./a.go:1:Alpha\n./a.go-2-Beta\n./a.go:3:Alpha\n"},
		{"paged", ripgrepReq{pattern: "Alpha", root: root, mode: "content", showLines: true, headLimit: &limit, offset: 1}, "./a.go:3:Alpha\n"},
		{"unknown-type", ripgrepReq{pattern: "alpha", root: root, mode: "files_with_matches", ignoreCase: true, typ: "txt"}, "./b.txt\n"},
	} {
		got, ok := runWithRipgrep(rg, tc.req, nil)
		if !ok || got.IsError || (tc.name == "files" && (!strings.Contains(got.Flatten(), "./a.go\n") || !strings.Contains(got.Flatten(), "./b.txt\n"))) || (tc.name != "files" && got.Flatten() != tc.want) {
			t.Fatalf("%s ripgrep = %#v, ok=%v", tc.name, got, ok)
		}
	}
	if got, ok := runWithRipgrep(rg, ripgrepReq{pattern: "missing", root: root}, nil); !ok || got.Flatten() != "No matches found" {
		t.Fatalf("no-match ripgrep = %#v, ok=%v", got, ok)
	}
	if _, ok := runWithRipgrep(filepath.Join(root, "missing-rg"), ripgrepReq{pattern: "Alpha", root: root}, nil); ok {
		t.Fatal("missing ripgrep binary did not request fallback")
	}
	if resolveRipgrep() == "" || npmGlobalRipgrep() != "" && !filepath.IsAbs(npmGlobalRipgrep()) {
		t.Fatal("ripgrep resolution returned an invalid path")
	}
}

func TestShellSessionStateContracts(t *testing.T) {
	t.Setenv("FORGE_SHELL_STALE_READ_THRESHOLD", "2")
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "yes")
	if !InteractiveShellDisabled() {
		t.Fatal("interactive shell disable flag was ignored")
	}
	if got, ok := keyToBytes(" CTRL+A "); !ok || got != "\x01" {
		t.Fatalf("ctrl key = %q, %v", got, ok)
	}
	if got, ok := keyToBytes("escape"); !ok || got != "\x1b" {
		t.Fatalf("named key = %q, %v", got, ok)
	}
	if _, ok := keyToBytes("unknown"); ok || string(hexToBytes([]string{"0x41", "42", "bad"})) != "AB" {
		t.Fatal("key/hex parsing is wrong")
	}

	resetShellLimitCounters()
	s := &ptySession{rows: 2, cols: 8, state: "running", notifyCh: make(chan struct{}, 2), done: make(chan struct{})}
	s.append([]byte("one\ntwo\nthree"))
	if out, cursor, omitted := s.readSince(0, 1, 0, false); out != "one\n" || cursor != 4 || omitted {
		t.Fatalf("line page = %q, %d, %v", out, cursor, omitted)
	}
	if out, cursor, omitted := s.readSince(-100, 0, 3, false); out != "one" || cursor != 3 || !omitted {
		t.Fatalf("byte page = %q, %d, %v", out, cursor, omitted)
	}
	if out, cursor, omitted := s.readSince(4, 0, 0, true); out != "two\nthree" || cursor != s.total || omitted {
		t.Fatalf("drain page = %q, %d, %v", out, cursor, omitted)
	}
	if grid, rows, cols, _, _ := s.screen(); rows != 2 || cols != 8 || !strings.Contains(grid, "th\nree") {
		t.Fatalf("screen = %q, %d, %d", grid, rows, cols)
	}
	if s.staleHint("same") != "" || !strings.Contains(s.staleHint("same"), "[STALE] 2 identical") || ShellLimitCounters().StaleWarned != 1 {
		t.Fatalf("stale hint = %q, %#v", s.staleHint("same"), ShellLimitCounters())
	}
	s.resetStale()
	if s.staleHint("changed") != "" {
		t.Fatal("reset stale state was ignored")
	}
	if got := s.waitComplete(t.Context(), time.Second, 0, time.Second, nil, "three"); got != "sentinel" {
		t.Fatalf("completion sentinel = %q", got)
	}
	close(s.done)
	if got := s.waitComplete(t.Context(), time.Second, 0, time.Second, nil, ""); got != "exited" {
		t.Fatalf("completion exit = %q", got)
	}
	if !s.running() || s.exit() != nil || s.readCursor() != 0 {
		t.Fatalf("initial session state wrong")
	}
	s.setReadCursor(9)
	if s.readCursor() != 9 || s.tailStr(5) != "three" || nthByte([]byte("a\nb\n"), '\n', 2) != 3 {
		t.Fatal("session cursor/tail helpers are wrong")
	}

	manager := &Manager{sessions: map[string]*ptySession{"old": {state: "exited", exitedAt: time.Now().Add(-2 * sessRereadMs * time.Millisecond)}, "idle": {state: "running", lastOut: time.Now().Add(-2 * sessDefIdleMs * time.Millisecond)}}}
	manager.reapSessions()
	if len(manager.sessions) != 0 {
		t.Fatalf("stale sessions not reaped: %#v", manager.sessions)
	}
}

func TestShellToolValidationAndReadContracts(t *testing.T) {
	manager := &Manager{sessions: map[string]*ptySession{}}
	tc := &ToolContext{Tasks: manager}
	open := NewShellOpen()
	for _, raw := range []string{`{}`, `{"command":"echo","mode":"bad"}`, `{"command":"echo","mode":"monitor"}`, `{"command":"echo","mode":"monitor","watch":["["]}`, `{"command":"echo","prompt_regex":"["}`} {
		if got := callTool(t, open, raw, tc); !got.IsError {
			t.Fatalf("invalid shell open %s = %#v", raw, got)
		}
	}
	if got := callTool(t, NewShellOpen(), `{"command":"echo"}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "requires the background task manager") {
		t.Fatalf("disabled manager open = %#v", got)
	}

	s := &ptySession{id: "sh_1", command: "fixture", rows: 2, cols: 8, mode: "hands-free", state: "running", notifyCh: make(chan struct{}, 1), done: make(chan struct{})}
	s.append([]byte("hello\nworld\n"))
	manager.sessions[s.id] = s
	if got := callTool(t, NewShellRead(), `{"session_id":"missing"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "session not found") {
		t.Fatalf("missing shell read = %#v", got)
	}
	if got := callTool(t, NewShellRead(), `{"session_id":"sh_1","max_lines":1}`, tc); got.IsError || !strings.Contains(got.Flatten(), `"output":"hello\n"`) || !strings.Contains(got.Flatten(), `"cursor":6`) {
		t.Fatalf("stream shell read = %#v", got)
	}
	if got := callTool(t, NewShellRead(), `{"session_id":"sh_1","view":"screen"}`, tc); got.IsError || !strings.Contains(got.Flatten(), `"view":"screen"`) || !strings.Contains(got.Flatten(), `"screen":"ld\n\n"`) {
		t.Fatalf("screen shell read = %#v", got)
	}
	if got := callTool(t, NewShellSend(), `{"session_id":"sh_1"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "no input to send") {
		t.Fatalf("empty shell send = %#v", got)
	}
	if got := callTool(t, NewShellSend(), `{"session_id":"sh_1","keys":["wat"]}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "unknown key") {
		t.Fatalf("unknown shell key = %#v", got)
	}
	if got := callTool(t, NewShellList(), `{}`, tc); got.IsError || !strings.Contains(got.Flatten(), `"session_id":"sh_1"`) || !strings.Contains(got.Flatten(), `"state":"running"`) {
		t.Fatalf("shell list = %#v", got)
	}
	if got := callTool(t, NewShellClose(), `{"session_id":"sh_1"}`, tc); got.IsError || !strings.Contains(got.Flatten(), `"closed":"sh_1"`) || len(manager.sessions) != 0 {
		t.Fatalf("shell close = %#v, %#v", got, manager.sessions)
	}
	if got := callTool(t, NewShellClose(), `{"session_id":"sh_1"}`, tc); !got.IsError || !strings.Contains(got.Flatten(), "session not found") {
		t.Fatalf("missing shell close = %#v", got)
	}
	if fmtExit(nil) != "?" || exitOrNil(nil) != nil {
		t.Fatal("exit helpers are wrong")
	}
}

func TestShellToolPTYRoundTripContract(t *testing.T) {
	manager, err := NewManager(t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Cleanup)
	tc := &ToolContext{Tasks: manager}
	opened := callTool(t, NewShellOpen(), `{"command":"cat","mode":"hands-free"}`, tc)
	if opened.IsError {
		t.Fatalf("open PTY = %#v", opened)
	}
	var session struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal([]byte(opened.Flatten()), &session); err != nil || session.SessionID == "" {
		t.Fatalf("open response = %q, %v", opened.Flatten(), err)
	}
	sent := callTool(t, NewShellSend(), fmt.Sprintf(`{"session_id":%q,"text":"roundtrip","submit":true,"prompt_regex":"roundtrip"}`, session.SessionID), tc)
	if sent.IsError || !strings.Contains(sent.Flatten(), "roundtrip") || !strings.Contains(sent.Flatten(), `"done_by":"prompt"`) {
		t.Fatalf("PTY send = %#v", sent)
	}
	read := callTool(t, NewShellRead(), fmt.Sprintf(`{"session_id":%q,"drain":true}`, session.SessionID), tc)
	if read.IsError || !strings.Contains(read.Flatten(), "roundtrip") {
		t.Fatalf("PTY read = %#v", read)
	}
	closed := callTool(t, NewShellClose(), fmt.Sprintf(`{"session_id":%q}`, session.SessionID), tc)
	if closed.IsError || !strings.Contains(closed.Flatten(), session.SessionID) {
		t.Fatalf("PTY close = %#v", closed)
	}
}

func TestShellOutputHelperContracts(t *testing.T) {
	t.Setenv("FORGE_SHELL_AUTO_BACKGROUND_SECONDS", "1")
	t.Setenv("FORGE_SHELL_INLINE_OUTPUT_BYTES", "1024")
	t.Setenv("FORGE_SHELL_SCRATCH_PREVIEW_BYTES", "1024")
	resetShellLimitCounters()
	if got := compressScanLines("x\nx\nx\nx\nx\nx\nx\nx"); !strings.Contains(got, "2 similar lines omitted") || !strings.Contains(got, "x\nx\nx") {
		t.Fatalf("compressed scan lines = %q", got)
	}
	if scanLineSignature("  ") != "" || scanLineSignature(strings.Repeat("x", 41)) != strings.Repeat("x", 40) {
		t.Fatal("scan line signatures are wrong")
	}
	root := t.TempDir()
	tc := &ToolContext{WorkingDir: root}
	inline := shellOutput(tc, "\x1b[31mred\x1b[0m")
	if inline != "red" || ShellLimitCounters().ANSIBytesSaved == 0 {
		t.Fatalf("inline shell output = %q, %#v", inline, ShellLimitCounters())
	}
	large := strings.Repeat("output ", 300)
	offloaded := shellOutput(tc, large)
	if !strings.Contains(offloaded, "output offloaded") || !strings.Contains(offloaded, ".scratch/shell-output-") || ShellLimitCounters().InlineOffloaded != 1 {
		t.Fatalf("offloaded shell output = %q, %#v", offloaded, ShellLimitCounters())
	}
	scratch := shellScratchDir(tc)
	entries, err := os.ReadDir(scratch)
	if err != nil || len(entries) != 1 {
		t.Fatalf("scratch files = %#v, %v", entries, err)
	}
	if data, err := os.ReadFile(filepath.Join(scratch, entries[0].Name())); err != nil || string(data) != large {
		t.Fatalf("scratch data = %q, %v", data, err)
	}
	old := filepath.Join(scratch, "shell-output-old.txt")
	if err := os.WriteFile(old, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	then := time.Now().Add(-2 * shellScratchTTL)
	if err := os.Chtimes(old, then, then); err != nil {
		t.Fatal(err)
	}
	pruneShellScratch(scratch, time.Now())
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("stale scratch remained: %v", err)
	}
	if got, clamped := shellForegroundWait("echo ok", 2*time.Second); got != time.Second || !clamped {
		t.Fatalf("foreground clamp = %s, %v", got, clamped)
	}
	if got, clamped := shellForegroundWait("sleep 5", 2*time.Second); got != 2*time.Second || clamped {
		t.Fatalf("sleep must not auto-background = %s, %v", got, clamped)
	}
	if ms(0, 42) != 42*time.Millisecond || ms(7, 42) != 7*time.Millisecond {
		t.Fatal("millisecond conversion is wrong")
	}
}

func TestBashExecutionContracts(t *testing.T) {
	t.Setenv("FORGE_SHELL_INLINE_OUTPUT_BYTES", "1024")
	t.Setenv("FORGE_SHELL_HARD_OUTPUT_BYTES", "1024")
	resetShellLimitCounters()
	bash := NewBash()
	if got, err := bash.Call(t.Context(), []byte("{"), nil); err == nil || got.IsError {
		t.Fatalf("malformed bash = %#v, %v", got, err)
	}
	if got := callTool(t, bash, `{"command":" "}`, nil); !got.IsError || got.Flatten() != "Error: command is required" {
		t.Fatalf("blank bash = %#v", got)
	}
	if got := callTool(t, bash, `{"command":"printf $FIXTURE"}`, &ToolContext{Env: []string{"FIXTURE=success"}}); got.IsError || got.Flatten() != "success" {
		t.Fatalf("successful bash = %#v", got)
	}
	if got := callTool(t, bash, `{"command":"true"}`, nil); got.IsError || got.Flatten() != "(command produced no output)" {
		t.Fatalf("empty bash = %#v", got)
	}
	if got := callTool(t, bash, `{"command":"printf fail; exit 7"}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "fail") || !strings.Contains(got.Flatten(), "exit code 7") {
		t.Fatalf("failed bash = %#v", got)
	}
	for _, command := range []string{"rm -rf /", ":(){ :|:& };", "mkfs.ext4 /dev/sda", "dd if=x of=/dev/nvme0"} {
		if d := bashPermissions(t.Context(), []byte(fmt.Sprintf(`{"command":%q}`, command)), permission.Context{}); string(d.Behavior) != "deny" {
			t.Fatalf("unsafe command %q was not denied: %#v", command, d)
		}
	}
	if d := bashPermissions(t.Context(), []byte(`{"command":"echo safe"}`), permission.Context{}); string(d.Behavior) != "allow" {
		t.Fatalf("safe command was not allowed: %#v", d)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := bash.Call(cancelled, []byte(`{"command":"sleep 1","timeout_ms":601000}`), nil); err != nil || !got.IsError || !strings.Contains(got.Flatten(), "command cancelled") {
		t.Fatalf("cancelled bash = %#v, %v", got, err)
	}
	if got := callTool(t, bash, `{"command":"yes x"}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "output killed after 1024 bytes") || ShellLimitCounters().HardKilled == 0 {
		t.Fatalf("hard limited bash = %#v, %#v", got, ShellLimitCounters())
	}

	manager, err := NewManager(t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Cleanup)
	tc := &ToolContext{Tasks: manager}
	if got, err := runBashManaged(t.Context(), &ToolContext{Tasks: manager, WorkingDir: filepath.Join(t.TempDir(), "missing")}, "printf nope", time.Second, false); err != nil || !got.IsError || !strings.Contains(got.Flatten(), "failed to start") {
		t.Fatalf("managed start failure = %#v, %v", got, err)
	}
	if got := callTool(t, bash, `{"command":"printf managed"}`, tc); got.IsError || got.Flatten() != "managed" || len(manager.List()) != 0 {
		t.Fatalf("managed bash = %#v, %#v", got, manager.List())
	}
	if got, err := runBashManaged(t.Context(), tc, "false", time.Second, false); err != nil || !got.IsError || !strings.Contains(got.Flatten(), "(no output)") || !strings.Contains(got.Flatten(), "exit code 1") {
		t.Fatalf("managed failure = %#v, %v", got, err)
	}
	if got := callTool(t, bash, `{"command":"printf background","run_in_background":true}`, tc); got.IsError || !strings.Contains(got.Flatten(), "Running in background as task_") {
		t.Fatalf("background bash = %#v", got)
	}
	tasks := manager.List()
	if len(tasks) == 0 {
		t.Fatal("background bash was not tracked")
	}
	if _, ok := manager.Wait(t.Context(), tasks[len(tasks)-1].ID, time.Second); !ok {
		t.Fatal("background bash did not finish")
	}
	if got, err := runBashManaged(t.Context(), tc, "echo delayed; sleep 1", time.Millisecond, false); err != nil || got.IsError || !strings.Contains(got.Flatten(), "moved to background") || ShellLimitCounters().AutoBackgrounded == 0 {
		t.Fatalf("automatic background = %#v, %v, %#v", got, err, ShellLimitCounters())
	}
	if got, err := runBashManaged(t.Context(), tc, "sleep 1", time.Millisecond, false); err != nil || !got.IsError || !strings.Contains(got.Flatten(), "timed out") {
		t.Fatalf("non-backgroundable timeout = %#v, %v", got, err)
	}
	if autoBackgroundAllowed("/usr/bin/sleep 1") || !autoBackgroundAllowed("/usr/bin/echo ok") {
		t.Fatal("auto-background command classification is wrong")
	}
}
