package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreEncryptsAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.enc")
	key := make([]byte, 32)
	store, err := NewStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.update(func(db *Database) error {
		db.Users["user-id"] = User{ID: "user-id", Name: "Private Patient"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "Private Patient") {
		t.Fatal("data store contains readable personal data")
	}
	reloaded, err := NewStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := reloaded.view(func(db Database) error {
		if got := db.Users["user-id"].Name; got != "Private Patient" {
			t.Errorf("reloaded name = %q", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wrongKey := make([]byte, 32)
	wrongKey[0] = 1
	if _, err := NewStore(path, wrongKey); err == nil {
		t.Fatal("expected a different encryption key to fail")
	}
}

func TestStoreUpdateIsTransactionalOnCallbackFailure(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "records.enc"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.update(func(db *Database) error {
		db.Users["id"] = User{ID: "id"}
		return errNotFound
	}); err == nil {
		t.Fatal("expected callback failure")
	}
	if err := store.view(func(db Database) error {
		if _, ok := db.Users["id"]; ok {
			t.Error("failed update was committed in memory")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestScheduleWeeklySelectedDaysAndCount(t *testing.T) {
	start := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC) // Monday
	schedule := Schedule{Start: start, End: start.AddDate(0, 0, 14), Every: "week", Weekdays: []int{1, 3}}
	if !scheduleOn(schedule, start) || !scheduleOn(schedule, start.AddDate(0, 0, 2)) {
		t.Fatal("expected selected days in the first week to be scheduled")
	}

	func TestPasswordHashMatchesPBKDF2HMACSHA256(t *testing.T) {
		const want = "66fb3eadeac9a027142642b593359613d587ca1be360b8b53d84eda5c784574e"
		if got := passwordHash("password", []byte("salt")); got != want {
			t.Fatalf("passwordHash() = %s, want %s", got, want)
		}
	}
	if scheduleOn(schedule, start.AddDate(0, 0, 1)) || scheduleOn(schedule, start.AddDate(0, 0, 7)) {
		t.Fatal("unexpected day in weekly schedule")
	}
	if got := medicineCount([]Schedule{schedule}); got != 5 {
		t.Fatalf("medicineCount() = %d, want 5", got)
	}
}
