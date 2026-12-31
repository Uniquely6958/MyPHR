package main

import "time"

type Database struct {
	Users     map[string]User     `json:"users"`
	Sessions  map[string]Session  `json:"sessions"`
	Problems  map[string]Problem  `json:"problems"`
	Doctors   map[string]Doctor   `json:"doctors"`
	Visits    map[string]Visit    `json:"visits"`
	Tests     map[string]Test     `json:"tests"`
	Medicines map[string]Medicine `json:"medicines"`
	Shares    map[string]Share    `json:"shares"`
}

type User struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash"`
	PasswordSalt string    `json:"password_salt"`
	CreatedAt    time.Time `json:"created_at"`
}

type Session struct {
	UserID    string    `json:"user_id"`
	CSRFToken string    `json:"csrf_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Problem struct {
	ID        string          `json:"id"`
	UserID    string          `json:"user_id"`
	Title     string          `json:"title"`
	Tags      []string        `json:"tags,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	Resolved  bool            `json:"resolved"`
	Entries   []ProblemEntry `json:"entries"`
}

type ProblemEntry struct {
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}

type Doctor struct {
	ID      string `json:"id"`
	UserID  string `json:"user_id"`
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
	Phone   string `json:"phone,omitempty"`
}

type Visit struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	DoctorID   string     `json:"doctor_id,omitempty"`
	Doctor     string     `json:"doctor"`
	At         time.Time  `json:"at"`
	Completed  bool       `json:"completed,omitempty"`
	ProblemIDs []string   `json:"problem_ids,omitempty"`
	Notes      string     `json:"notes,omitempty"`
	Questions  []Question `json:"questions,omitempty"`
}

type Question struct {
	Text   string `json:"text"`
	Answer string `json:"answer,omitempty"`
}

type Test struct {
	ID        string          `json:"id"`
	UserID    string          `json:"user_id"`
	VisitID   string          `json:"visit_id,omitempty"`
	ProblemID string          `json:"problem_id,omitempty"`
	Name      string          `json:"name"`
	At        time.Time       `json:"at"`
	Completed bool            `json:"completed,omitempty"`
	Values    []TestParameter `json:"values"`
}

type TestParameter struct {
	Path      []string `json:"path"`
	Value     string   `json:"value"`
	Unit      string   `json:"unit,omitempty"`
	Reference string   `json:"reference,omitempty"`
}

type Medicine struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	VisitID   string     `json:"visit_id,omitempty"`
	Name      string     `json:"name"`
	Count     int        `json:"count"`
	Schedules []Schedule `json:"schedules"`
	CompletedOccurrences []string `json:"completed_occurrences,omitempty"`
}

type Schedule struct {
	Dose       string    `json:"dose"`
	Time       string    `json:"time"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Every      string    `json:"every"`
	Interval   int       `json:"interval,omitempty"`
	Weekdays   []int     `json:"weekdays,omitempty"`
	MonthDates []int     `json:"month_dates,omitempty"`
}

type Share struct {
	ID        string    `json:"id"`
	OwnerID   string    `json:"owner_id"`
	ViewerID  string    `json:"viewer_id"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}
