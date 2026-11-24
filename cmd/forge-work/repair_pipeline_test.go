package main

import (
	"os"
	"testing"

	"forge/db"
)

func TestDeleteDisposableDuplicateTaskRechecksClaim(t *testing.T) {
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
	deleted, err := deleteDisposableDuplicateTask(store, claimed.ID)
	if err != nil || deleted {
		t.Fatalf("claimed task deleted=%t err=%v, want false, nil", deleted, err)
	}
	if task, err := store.GetTask(claimed.ID); err != nil || task == nil {
		t.Fatalf("claimed task was removed: task=%v err=%v", task, err)
	}

	disposable, err := store.CreateTaskWithOptions("repair disposable", "repair-disposable.example.com", db.TaskCreateOptions{AdmissionSource: db.TaskAdmissionManual})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`UPDATE tasks SET queued=true WHERE id=$1`, disposable.ID); err != nil {
		t.Fatal(err)
	}
	deleted, err = deleteDisposableDuplicateTask(store, disposable.ID)
	if err != nil || !deleted {
		t.Fatalf("disposable task deleted=%t err=%v, want true, nil", deleted, err)
	}
	if task, err := store.GetTask(disposable.ID); err != nil || task != nil {
		t.Fatalf("disposable task remains: task=%v err=%v", task, err)
	}
}

func TestDeleteDisposableStaticTaskRechecksState(t *testing.T) {
	dsn := os.Getenv("FORGE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("FORGE_TEST_PG_DSN is not configured")
	}
	store, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	failed, err := store.CreateTask("failed static", "https://static-repair.example.com/font.woff2/probe", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`UPDATE tasks SET status='failed' WHERE id=$1`, failed.ID); err != nil {
		t.Fatal(err)
	}
	deleted, err := deleteDisposableStaticTask(store, failed.ID)
	if err != nil || !deleted {
		t.Fatalf("failed static task deleted=%t err=%v, want true, nil", deleted, err)
	}
	if task, err := store.GetTask(failed.ID); err != nil || task != nil {
		t.Fatalf("failed static task remains: task=%v err=%v", task, err)
	}

	queued, err := store.CreateTask("queued static", "https://static-repair.example.com/font.woff2/probe", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`UPDATE tasks SET queued=true WHERE id=$1`, queued.ID); err != nil {
		t.Fatal(err)
	}
	deleted, err = deleteDisposableStaticTask(store, queued.ID)
	if err != nil || !deleted {
		t.Fatalf("queued static task deleted=%t err=%v, want true, nil", deleted, err)
	}

	claimed, err := store.CreateTask("claimed static", "https://static-repair.example.com/font.woff2/probe", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer store.DeleteTask(claimed.ID)
	if _, err := store.Exec(`UPDATE tasks SET queued=true, owner='worker', first_run_at=now() WHERE id=$1`, claimed.ID); err != nil {
		t.Fatal(err)
	}
	deleted, err = deleteDisposableStaticTask(store, claimed.ID)
	if err != nil || deleted {
		t.Fatalf("claimed static task deleted=%t err=%v, want false, nil", deleted, err)
	}
	if task, err := store.GetTask(claimed.ID); err != nil || task == nil {
		t.Fatalf("claimed static task was removed: task=%v err=%v", task, err)
	}
}
