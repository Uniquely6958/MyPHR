package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestEmptyProblemListsAreJSONArrays(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "records.enc"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	const userID = "user-id"
	if err := store.update(func(db *Database) error {
		db.Users[userID] = User{ID: userID, Name: "Test"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	server := NewServer(store)
	sessionRecorder := httptest.NewRecorder()
	if err := server.createSession(sessionRecorder, httptest.NewRequest(http.MethodGet, "/", nil), userID); err != nil {
		t.Fatal(err)
	}
	cookie := sessionRecorder.Result().Cookies()[0]

	for _, path := range []string{"/api/problems", "/api/problems?archived=true"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(cookie)
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want %d", path, recorder.Code, http.StatusOK)
		}
		var problems []Problem
		if err := json.Unmarshal(recorder.Body.Bytes(), &problems); err != nil {
			t.Fatalf("GET %s response: %v", path, err)
		}
		if problems == nil || len(problems) != 0 {
			t.Fatalf("GET %s = %#v, want an empty array", path, problems)
		}
	}
}

func TestRegistrationCanBeDisabled(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "records.enc"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/register", nil)
	NewServer(store, false).Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("POST /api/register status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
}
