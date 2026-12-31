package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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

func TestDoctorProfilesAndVisitLinks(t *testing.T) {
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
	csrf := sessionRecorder.Header().Get("X-CSRF-Token")

	request := httptest.NewRequest(http.MethodPost, "/api/doctors", strings.NewReader(`{"name":"Dr Example","address":"1 Main St","phone":"555-0100"}`))
	request.AddCookie(cookie)
	request.Header.Set("X-CSRF-Token", csrf)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("POST /api/doctors status = %d, want %d", recorder.Code, http.StatusCreated)
	}
	var doctor Doctor
	if err := json.Unmarshal(recorder.Body.Bytes(), &doctor); err != nil {
		t.Fatal(err)
	}
	if doctor.ID == "" || doctor.UserID != userID || doctor.Name != "Dr Example" {
		t.Fatalf("created doctor = %#v", doctor)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/visits", strings.NewReader(`{"doctor_id":"`+doctor.ID+`","problem_ids":[]}`))
	request.AddCookie(cookie)
	request.Header.Set("X-CSRF-Token", csrf)
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("POST /api/visits status = %d, want %d: %s", recorder.Code, http.StatusCreated, recorder.Body.String())
	}
	var visit Visit
	if err := json.Unmarshal(recorder.Body.Bytes(), &visit); err != nil {
		t.Fatal(err)
	}
	if visit.DoctorID != doctor.ID || visit.Doctor != doctor.Name {
		t.Fatalf("visit doctor association = %#v", visit)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/doctors/"+doctor.ID, strings.NewReader(`{"name":"Dr Updated","address":"2 Main St","phone":"555-0101"}`))
	request.AddCookie(cookie)
	request.Header.Set("X-CSRF-Token", csrf)
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("POST /api/doctors/{id} status = %d, want %d", recorder.Code, http.StatusOK)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/visits", nil)
	request.AddCookie(cookie)
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	var visits []Visit
	if err := json.Unmarshal(recorder.Body.Bytes(), &visits); err != nil {
		t.Fatal(err)
	}
	if len(visits) != 1 || visits[0].DoctorID != doctor.ID || visits[0].Doctor != "Dr Updated" {
		t.Fatalf("visits after doctor rename = %#v", visits)
	}
}
