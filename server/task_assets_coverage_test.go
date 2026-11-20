package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"forge/db"
)

func TestAttachTaskAssetAppearsInCoverageGraph(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("coverage attachment", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	assetID, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: fmt.Sprintf("attached-%d.example.test", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.Assets().DeleteByIDs([]int64{assetID}) })

	body := fmt.Sprintf(`{"asset_ids":[%d],"source_summary":"operator list"}`, assetID)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/1/assets", strings.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	(&Server{m: m}).attachTaskAssets(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("attach status=%d body=%s", rec.Code, rec.Body.String())
	}

	graph, err := m.Assets().BuildCoverageGraph(mustTaskID(t, task.ID), task.ExpID)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range graph.Nodes {
		if node.AssetID == assetID {
			if node.InScope || node.Membership != "attached" {
				t.Fatalf("attached graph node=%+v", node)
			}
			return
		}
	}
	t.Fatalf("attached asset %d missing from graph: %+v", assetID, graph.Nodes)
}

func TestAssetMutationLimitsReturn413(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("mutation limits", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	s := &Server{m: m}

	t.Run("asset create count", func(t *testing.T) {
		assets := make([]map[string]string, maxAssetMutationCount+1)
		for i := range assets {
			assets[i] = map[string]string{"type": "root_domain", "domain": fmt.Sprintf("limit-%d.example.test", i)}
		}
		body, err := json.Marshal(map[string]any{"assets": assets})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		s.insertAssets(rec, httptest.NewRequest(http.MethodPost, "/api/assets", bytes.NewReader(body)))
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("asset delete count", func(t *testing.T) {
		ids := make([]int64, maxAssetMutationCount+1)
		body, err := json.Marshal(map[string]any{"ids": ids})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		s.deleteAssets(rec, httptest.NewRequest(http.MethodDelete, "/api/assets", bytes.NewReader(body)))
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("task scope count", func(t *testing.T) {
		scope := make([]map[string]string, db.MaxTaskScopeMutationCount+1)
		for i := range scope {
			scope[i] = map[string]string{"kind": "keyword", "value": fmt.Sprintf("limit-%d", i)}
		}
		body, err := json.Marshal(map[string]any{"scope": scope})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/1/assets", bytes.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		s.attachTaskAssets(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("task asset ID count", func(t *testing.T) {
		ids := make([]int64, db.MaxTaskAssetMutationCount+1)
		for i := range ids {
			ids[i] = int64(i + 1)
		}
		body, err := json.Marshal(map[string]any{"asset_ids": ids, "source_summary": "limit test"})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/1/assets", bytes.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		s.attachTaskAssets(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("duplicate task asset ID count", func(t *testing.T) {
		ids := make([]int64, db.MaxTaskAssetMutationCount+1)
		for i := range ids {
			ids[i] = 1
		}
		body, err := json.Marshal(map[string]any{"asset_ids": ids, "source_summary": "limit test"})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/1/assets", bytes.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		s.attachTaskAssets(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("body size", func(t *testing.T) {
		rec := httptest.NewRecorder()
		s.insertAssets(rec, httptest.NewRequest(http.MethodPost, "/api/assets", strings.NewReader(`{"assets":[{"type":"root_domain","domain":"`+strings.Repeat("x", maxAssetMutationBytes)+`"}]}`)))
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})
}
