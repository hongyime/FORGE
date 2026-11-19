package server

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestSkillMetadataRejectsFrontmatterInjection(t *testing.T) {
	dir := t.TempDir()
	s := &Server{skillDir: dir}

	create := httptest.NewRequest(http.MethodPost, "/api/skills", bytes.NewBufferString(`{"name":"safe","description":"normal\nmcps: [injected]"}`))
	createRec := httptest.NewRecorder()
	s.fsCreateSkill(createRec, create)
	if createRec.Code != http.StatusBadRequest {
		t.Fatalf("create status = %d, want 400: %s", createRec.Code, createRec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "safe")); !os.IsNotExist(err) {
		t.Fatalf("rejected skill was created: %v", err)
	}

	if err := os.Mkdir(filepath.Join(dir, "safe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "safe", "SKILL.md"), []byte("---\nname: safe\ndescription: normal\n---\nbody\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	update := httptest.NewRequest(http.MethodPut, "/api/skills/safe/meta", bytes.NewBufferString(`{"compatibility":"ok\nmcps: [injected]"}`))
	update.SetPathValue("name", "safe")
	updateRec := httptest.NewRecorder()
	s.fsUpdateSkillMeta(updateRec, update)
	if updateRec.Code != http.StatusBadRequest {
		t.Fatalf("update status = %d, want 400: %s", updateRec.Code, updateRec.Body.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, "safe", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "---\nname: safe\ndescription: normal\n---\nbody\n" {
		t.Fatalf("rejected update changed SKILL.md: %q", raw)
	}
}

func TestUploadSkillOverwriteReplacesStagedSkill(t *testing.T) {
	dir := t.TempDir()
	skillPath := filepath.Join(dir, "demo")
	if err := os.Mkdir(skillPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillPath, "old.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	data := buildZip(t, zipFile{name: "demo/SKILL.md", body: "---\nname: demo\ndescription: new\n---\n", method: 8})

	rr, _ := uploadZip(t, dir, "demo.zip", data)
	if rr.Code != http.StatusConflict {
		t.Fatalf("initial upload status = %d, want 409: %s", rr.Code, rr.Body.String())
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "demo.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/skills/upload?overwrite=true", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	(&Server{skillDir: dir}).fsUploadSkill(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("overwrite status = %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(skillPath, "old.txt")); !os.IsNotExist(err) {
		t.Fatalf("old skill content remains after successful replacement: %v", err)
	}
	if _, err := os.Stat(filepath.Join(skillPath, "SKILL.md")); err != nil {
		t.Fatalf("replacement skill missing: %v", err)
	}
}
