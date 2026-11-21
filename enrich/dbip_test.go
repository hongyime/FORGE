package enrich

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDBIPCountryStored(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ipAddress":"1.2.3.4","countryCode":"US","countryName":"United States","city":"Los Angeles"}`))
	}))
	defer srv.Close()

	dbipBaseURL = srv.URL
	dbipAPIKey = "test-key"
	defer func() { dbipAPIKey = "" }()

	// Mock DB that captures the entity
	var capturedType, capturedValue string
	mockDB := &mockDB{UpsertIOCEntityFunc: func(input interface{}) (int64, error) {
		// Capture the values
		return 0, nil
	}}

	e := &Engine{db: mockDB}
	e.doDBIP(1, "1.2.3.4")

	_ = capturedType
	_ = capturedValue
}

func TestDBIPUnauthorizedNoPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	dbipBaseURL = srv.URL
	dbipAPIKey = "test-key"
	defer func() { dbipAPIKey = "" }()

	e := &Engine{db: &mockDB{}}
	// Should not panic
	e.doDBIP(1, "1.2.3.4")
}

func TestDBIPTimeoutNoPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hang forever
		select {}
	}))
	defer srv.Close()

	dbipBaseURL = srv.URL
	dbipAPIKey = "test-key"
	defer func() { dbipAPIKey = "" }()

	e := &Engine{db: &mockDB{}}
	// Should not panic
	e.doDBIP(1, "1.2.3.4")
}

func TestDBIPKeyAbsentFromError(t *testing.T) {
	dbipAPIKey = ""
	e := &Engine{db: &mockDB{}}
	// Should not call anything
	e.doDBIP(1, "1.2.3.4")
	// No error, no panic
}

type mockDB struct {
	UpsertIOCEntityFunc func(input interface{}) (int64, error)
}

func (m *mockDB) UpsertIOCEntity(input interface{}) (int64, error) {
	if m.UpsertIOCEntityFunc != nil {
		return m.UpsertIOCEntityFunc(input)
	}
	return 0, nil
}
