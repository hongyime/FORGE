package main

import (
	"os"
	"testing"

	"forge/db"
)

func TestDeleteDisposableEndpointTaskRechecksClaim(t *testing.T) {
	dsn := os.Getenv("FORGE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("FORGE_TEST_PG_DSN is not configured")
	}
	store, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	claimed, err := store.CreateTaskWithOptions("repair claimed", "repair-claimed.example.com", db.TaskCreateOptions{AdmissionSource: db.TaskAdmissionEndpoint})
	if err != nil {
		t.Fatal(err)
	}
	defer store.DeleteTask(claimed.ID)
	if _, err := store.Exec(`UPDATE tasks SET queued=true, owner='worker', first_run_at=now() WHERE id=$1`, claimed.ID); err != nil {
		t.Fatal(err)
	}
	deleted, err := deleteDisposableEndpointTask(store, claimed.ID)
	if err != nil || deleted {
		t.Fatalf("claimed task deleted=%t err=%v, want false, nil", deleted, err)
	}
	if task, err := store.GetTask(claimed.ID); err != nil || task == nil {
		t.Fatalf("claimed task was removed: task=%v err=%v", task, err)
	}

	disposable, err := store.CreateTaskWithOptions("repair disposable", "repair-disposable.example.com", db.TaskCreateOptions{AdmissionSource: db.TaskAdmissionEndpoint})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`UPDATE tasks SET queued=true WHERE id=$1`, disposable.ID); err != nil {
		t.Fatal(err)
	}
	deleted, err = deleteDisposableEndpointTask(store, disposable.ID)
	if err != nil || !deleted {
		t.Fatalf("disposable task deleted=%t err=%v, want true, nil", deleted, err)
	}
	if task, err := store.GetTask(disposable.ID); err != nil || task != nil {
		t.Fatalf("disposable task remains: task=%v err=%v", task, err)
	}
}
