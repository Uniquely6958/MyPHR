package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
	_ "embed"
)

type Server struct {
	store               *Store
	registrationEnabled bool
}

func NewServer(store *Store, registrationEnabled ...bool) *Server {
	enabled := true
	if len(registrationEnabled) > 0 {
		enabled = registrationEnabled[0]
	}
	return &Server{store: store, registrationEnabled: enabled}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.home)
	mux.HandleFunc("/api/register", s.register)
	mux.HandleFunc("/api/config", s.config)
	mux.HandleFunc("/api/login", s.login)
	mux.HandleFunc("/api/logout", s.logout)
	mux.HandleFunc("/api/me", s.me)
	mux.HandleFunc("/api/problems", s.problems)
	mux.HandleFunc("/api/problems/", s.problem)
	mux.HandleFunc("/api/doctors", s.doctors)
	mux.HandleFunc("/api/doctors/", s.doctor)
	mux.HandleFunc("/api/visits", s.visits)
	mux.HandleFunc("/api/visits/", s.visit)
	mux.HandleFunc("/api/tests", s.tests)
	mux.HandleFunc("/api/tests/", s.test)
	mux.HandleFunc("/api/medicines", s.medicines)
	mux.HandleFunc("/api/medicines/", s.medicine)
	mux.HandleFunc("/api/calendar", s.calendar)
	mux.HandleFunc("/api/shares", s.shares)
	mux.HandleFunc("/api/shares/", s.share)
	mux.HandleFunc("/api/shared/", s.sharedRecords)
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	source := string(indexHTML)
	start := strings.Index(source, "<script>")
	end := strings.Index(source, "</script>")
	scriptPolicy := "'self'"
	if start >= 0 && end > start {
		script := source[start+len("<script>") : end]
		hash := sha256.Sum256([]byte(script))
		scriptPolicy += " 'sha256-" + base64.StdEncoding.EncodeToString(hash[:]) + "'"
	}
	csp := "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src " + scriptPolicy + "; form-action 'self'; frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", csp)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

//go:embed web/index.html
var indexHTML []byte

func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"registration_enabled": s.registrationEnabled})
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { methodNotAllowed(w); return }
	if !s.registrationEnabled {
		http.Error(w, "account registration is disabled", http.StatusForbidden)
		return
	}
	var in struct { Name string `json:"name"`; Username string `json:"username"`; Password string `json:"password"` }
	if err := readJSON(w, r, &in); err != nil { badRequest(w, err); return }
	in.Name, in.Username = cleanText(in.Name, 120), strings.ToLower(cleanText(in.Username, 80))
	if err := required(in.Name, "name"); err != nil { badRequest(w, err); return }
	if err := required(in.Username, "username"); err != nil { badRequest(w, err); return }
	if len(in.Password) < 12 || len(in.Password) > 1024 { badRequest(w, fmt.Errorf("password must be between 12 and 1024 characters")); return }
	salt, err := randomBytes(16)
	if err != nil { serverError(w, err); return }
	id, err := newUUID()
	if err != nil { serverError(w, err); return }
	user := User{ID:id, Name:in.Name, Username:in.Username, PasswordSalt:base64.RawStdEncoding.EncodeToString(salt), PasswordHash:passwordHash(in.Password,salt), CreatedAt:time.Now().UTC()}
	err = s.store.update(func(db *Database) error {
		for _, existing := range db.Users {
			if existing.Username == user.Username { return fmt.Errorf("username is already registered") }
		}
		db.Users[user.ID] = user
		return nil
	})
	if err != nil { conflictOrError(w, err); return }
	if err := s.createSession(w, r, user.ID); err != nil { serverError(w, err); return }
	writeJSON(w, http.StatusCreated, publicUser(user, ""))
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { methodNotAllowed(w); return }
	var in struct { Username string `json:"username"`; Password string `json:"password"` }
	if err := readJSON(w, r, &in); err != nil { badRequest(w, err); return }
	var user User
	err := s.store.view(func(db Database) error {
		for _, candidate := range db.Users { if candidate.Username == strings.ToLower(in.Username) { user = candidate; return nil } }
		return errNotFound
	})
	if err != nil { user = User{PasswordSalt:base64.RawStdEncoding.EncodeToString(make([]byte,16)),PasswordHash:strings.Repeat("0",64)} }
	salt, _ := base64.RawStdEncoding.DecodeString(user.PasswordSalt)
	got := passwordHash(in.Password, salt)
	if err != nil || subtle.ConstantTimeCompare([]byte(got), []byte(user.PasswordHash)) != 1 { authFailed(w); return }
	if err := s.createSession(w, r, user.ID); err != nil { serverError(w, err); return }
	writeJSON(w, http.StatusOK, publicUser(user, ""))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { methodNotAllowed(w); return }
	_, ok := s.session(w, r, true)
	if !ok { unauthorized(w); return }
	if err := s.store.update(func(db *Database) error { delete(db.Sessions, sessionToken(r)); return nil }); err != nil { serverError(w, err); return }
	http.SetCookie(w, &http.Cookie{Name:"myphr_session", Value:"", Path:"/", HttpOnly:true, Secure:secureRequest(r), SameSite:http.SameSiteStrictMode, MaxAge:-1})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet { methodNotAllowed(w); return }
	session, ok := s.session(w,r,false); if !ok { unauthorized(w); return }
	var user User
	var pending []Share
	var active []Share
	_ = s.store.view(func(db Database) error {
		user = db.Users[session.UserID]
		for _, share := range db.Shares {
			if share.OwnerID == user.ID && share.Status == "pending" { pending = append(pending, share) }
			if share.ViewerID == user.ID && share.Status == "accepted" { active = append(active, share) }
		}
		return nil
	})
	writeJSON(w,http.StatusOK,map[string]any{"user":publicUser(user,user.ID),"csrf_token":session.CSRFToken,"pending_shares":pending,"shared_with_me":active})
}

func (s *Server) problems(w http.ResponseWriter, r *http.Request) {
	session, ok := s.session(w,r,r.Method != http.MethodGet); if !ok { unauthorized(w); return }
	switch r.Method {
	case http.MethodGet:
		active := r.URL.Query().Get("archived") != "true"
		result := make([]Problem, 0)
		_ = s.store.view(func(db Database) error { for _, p := range db.Problems { if p.UserID == session.UserID && p.Resolved != active { result=append(result,p) } }; sort.Slice(result,func(i,j int)bool{return result[i].CreatedAt.After(result[j].CreatedAt)}); return nil })
		writeJSON(w,http.StatusOK,result)
	case http.MethodPost:
		var p Problem
		if err:=readJSON(w,r,&p); err!=nil {badRequest(w,err);return}
		p.Title=cleanText(p.Title,200); if err:=required(p.Title,"title");err!=nil{badRequest(w,err);return}
		p.Tags=cleanTags(p.Tags); p.Entries=[]ProblemEntry{{At:time.Now().UTC(),Text:cleanText(p.EntriesText(),4000)}}
		p.UserID=session.UserID; p.CreatedAt=time.Now().UTC()
		id,err:=newUUID(); if err!=nil{serverError(w,err);return}; p.ID=id
		if p.Entries[0].Text=="" {p.Entries=nil}
		if err:=s.store.update(func(db *Database)error{db.Problems[p.ID]=p;return nil});err!=nil{serverError(w,err);return}
		writeJSON(w,http.StatusCreated,p)
	default: methodNotAllowed(w)
	}
}

func (p Problem) EntriesText() string { if len(p.Entries)>0{return p.Entries[0].Text}; return "" }

func (s *Server) problem(w http.ResponseWriter,r *http.Request) {
	session,ok:=s.session(w,r,r.Method!=http.MethodGet);if !ok{unauthorized(w);return}
	id:=strings.TrimPrefix(r.URL.Path,"/api/problems/")
	if id==""||strings.Contains(id,"/"){http.NotFound(w,r);return}
	switch r.Method {
	case http.MethodPost:
		var in struct{ Text string `json:"text"`; Resolved *bool `json:"resolved"` }
		if err:=readJSON(w,r,&in);err!=nil{badRequest(w,err);return}
		var updated Problem
		err:=s.store.update(func(db *Database)error{p,ok:=db.Problems[id];if !ok||p.UserID!=session.UserID{return errNotFound};if in.Resolved!=nil{p.Resolved=*in.Resolved};if strings.TrimSpace(in.Text)!=""{p.Entries=append(p.Entries,ProblemEntry{At:time.Now().UTC(),Text:cleanText(in.Text,4000)})};db.Problems[id]=p;updated=p;return nil})
		if err!=nil{notFound(w);return};writeJSON(w,http.StatusOK,updated)
	default:methodNotAllowed(w)
	}
}

func (s *Server) doctors(w http.ResponseWriter,r *http.Request) {
	session,ok:=s.session(w,r,r.Method!=http.MethodGet);if !ok{unauthorized(w);return}
	switch r.Method {
	case http.MethodGet:
		result:=make([]Doctor,0)
		_ = s.store.view(func(db Database)error{for _,d:=range db.Doctors{if d.UserID==session.UserID{result=append(result,d)}};sort.Slice(result,func(i,j int)bool{return strings.ToLower(result[i].Name)<strings.ToLower(result[j].Name)});return nil})
		writeJSON(w,http.StatusOK,result)
	case http.MethodPost:
		var d Doctor;if err:=readJSON(w,r,&d);err!=nil{badRequest(w,err);return}
		d.Name=cleanText(d.Name,160);d.Address=cleanText(d.Address,400);d.Phone=cleanText(d.Phone,80)
		if err:=required(d.Name,"doctor name");err!=nil{badRequest(w,err);return}
		id,err:=newUUID();if err!=nil{serverError(w,err);return};d.ID=id;d.UserID=session.UserID
		if err:=s.store.update(func(db *Database)error{db.Doctors[d.ID]=d;return nil});err!=nil{serverError(w,err);return}
		writeJSON(w,http.StatusCreated,d)
	default:methodNotAllowed(w)
	}
}

func (s *Server) doctor(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodPost{methodNotAllowed(w);return}
	session,ok:=s.session(w,r,true);if !ok{unauthorized(w);return}
	id:=strings.TrimPrefix(r.URL.Path,"/api/doctors/");if id==""||strings.Contains(id,"/"){http.NotFound(w,r);return}
	var update Doctor;if err:=readJSON(w,r,&update);err!=nil{badRequest(w,err);return}
	update.Name=cleanText(update.Name,160);update.Address=cleanText(update.Address,400);update.Phone=cleanText(update.Phone,80)
	if err:=required(update.Name,"doctor name");err!=nil{badRequest(w,err);return}
	var saved Doctor
	err:=s.store.update(func(db *Database)error{
		current,ok:=db.Doctors[id];if !ok||current.UserID!=session.UserID{return errNotFound}
		oldName:=current.Name
		current.Name,current.Address,current.Phone=update.Name,update.Address,update.Phone
		db.Doctors[id]=current;saved=current
		for visitID,v:=range db.Visits{
			if v.UserID==session.UserID&&(v.DoctorID==id||(v.DoctorID==""&&strings.EqualFold(v.Doctor,oldName))){
				v.DoctorID=id;v.Doctor=current.Name;db.Visits[visitID]=v
			}
		}
		return nil
	})
	if err==errNotFound{notFound(w);return};if err!=nil{serverError(w,err);return}
	writeJSON(w,http.StatusOK,saved)
}

func (s *Server) visits(w http.ResponseWriter,r *http.Request) {
	session,ok:=s.session(w,r,r.Method!=http.MethodGet);if !ok{unauthorized(w);return}
	switch r.Method{
	case http.MethodGet:
		result:=make([]Visit,0);_ = s.store.view(func(db Database)error{for _,v:=range db.Visits{if v.UserID==session.UserID{result=append(result,v)}};sort.Slice(result,func(i,j int)bool{return result[i].At.After(result[j].At)});return nil});writeJSON(w,http.StatusOK,result)
	case http.MethodPost:
		var v Visit;if err:=readJSON(w,r,&v);err!=nil{badRequest(w,err);return}
		v.Doctor=cleanText(v.Doctor,160);v.DoctorID=cleanText(v.DoctorID,80)
		if v.At.IsZero(){v.At=time.Now().UTC()}
		if len(v.ProblemIDs)>100||len(v.Questions)>100{badRequest(w,fmt.Errorf("visits can include at most 100 related problems and 100 questions"));return}
		v.Notes=cleanText(v.Notes,6000);for i:=range v.Questions{v.Questions[i].Text=cleanText(v.Questions[i].Text,500);v.Questions[i].Answer=cleanText(v.Questions[i].Answer,2000)}
		id,err:=newUUID();if err!=nil{serverError(w,err);return};v.ID=id;v.UserID=session.UserID
		err=s.store.update(func(db *Database)error{
			if v.DoctorID!=""{d,ok:=db.Doctors[v.DoctorID];if !ok||d.UserID!=session.UserID{return fmt.Errorf("doctor is not yours")};v.Doctor=d.Name
			}else if err:=required(v.Doctor,"doctor");err!=nil{return err}
			for _,pid:=range v.ProblemIDs{p,ok:=db.Problems[pid];if !ok||p.UserID!=session.UserID{return fmt.Errorf("problem %s is not yours",pid)}}
			db.Visits[id]=v;return nil
		})
		if err!=nil{badRequest(w,err);return};writeJSON(w,http.StatusCreated,v)
	default:methodNotAllowed(w)
	}
}

func (s *Server) visit(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodPost{methodNotAllowed(w);return}
	session,ok:=s.session(w,r,true);if !ok{unauthorized(w);return}
	id:=strings.TrimPrefix(r.URL.Path,"/api/visits/");if id==""||strings.Contains(id,"/"){http.NotFound(w,r);return}
	var in struct{Notes *string `json:"notes"`;Questions *[]Question `json:"questions"`;Completed *bool `json:"completed"`}
	if err:=readJSON(w,r,&in);err!=nil{badRequest(w,err);return}
	if in.Notes==nil&&in.Questions==nil&&in.Completed==nil{badRequest(w,fmt.Errorf("visit updates are required"));return}
	if in.Notes!=nil{*in.Notes=cleanText(*in.Notes,6000)}
	if in.Questions!=nil{for i:=range *in.Questions{(*in.Questions)[i].Text=cleanText((*in.Questions)[i].Text,500);(*in.Questions)[i].Answer=cleanText((*in.Questions)[i].Answer,2000)}}
	var updated Visit
	err:=s.store.update(func(db *Database)error{
		v,ok:=db.Visits[id];if !ok||v.UserID!=session.UserID{return errNotFound}
		if in.Notes!=nil{v.Notes=*in.Notes}
		if in.Questions!=nil{v.Questions=*in.Questions}
		if in.Completed!=nil{v.Completed=*in.Completed}
		db.Visits[id]=v;updated=v;return nil
	})
	if err!=nil{notFound(w);return}
	writeJSON(w,http.StatusOK,updated)
}

func (s *Server) tests(w http.ResponseWriter,r *http.Request) {
	session,ok:=s.session(w,r,r.Method!=http.MethodGet);if !ok{unauthorized(w);return}
	switch r.Method{
	case http.MethodGet:
		result:=make([]Test,0);_ = s.store.view(func(db Database)error{for _,t:=range db.Tests{if t.UserID==session.UserID{result=append(result,t)}};sort.Slice(result,func(i,j int)bool{return result[i].At.After(result[j].At)});return nil});writeJSON(w,http.StatusOK,result)
	case http.MethodPost:
		var t Test;if err:=readJSON(w,r,&t);err!=nil{badRequest(w,err);return};t.Name=cleanText(t.Name,160);if err:=required(t.Name,"test name");err!=nil{badRequest(w,err);return};if t.At.IsZero(){t.At=time.Now().UTC()}
		if len(t.Values)>300{badRequest(w,fmt.Errorf("a test can have at most 300 parameters"));return}
		for i:=range t.Values{
			if len(t.Values[i].Path)<1||len(t.Values[i].Path)>3{badRequest(w,fmt.Errorf("each test parameter path must have one to three levels"));return}
			for j:=range t.Values[i].Path{t.Values[i].Path[j]=cleanText(t.Values[i].Path[j],100);if t.Values[i].Path[j]==""{badRequest(w,fmt.Errorf("test parameter path parts cannot be empty"));return}}
			t.Values[i].Value=cleanText(t.Values[i].Value,200);if t.Values[i].Value==""{badRequest(w,fmt.Errorf("test parameter result is required"));return}
			t.Values[i].Reference=cleanText(t.Values[i].Reference,200)
		}
		id,err:=newUUID();if err!=nil{serverError(w,err);return};t.ID=id;t.UserID=session.UserID;t.Completed=len(t.Values)>0;if t.Values==nil{t.Values=make([]TestParameter,0)}
		err=s.store.update(func(db *Database)error{if t.VisitID!=""{v,ok:=db.Visits[t.VisitID];if !ok||v.UserID!=session.UserID{return fmt.Errorf("visit is not yours")}};if t.ProblemID!=""{p,ok:=db.Problems[t.ProblemID];if !ok||p.UserID!=session.UserID{return fmt.Errorf("problem is not yours")}};db.Tests[id]=t;return nil})
		if err!=nil{badRequest(w,err);return};writeJSON(w,http.StatusCreated,t)
	default:methodNotAllowed(w)
	}
}

func (s *Server) test(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodPost{methodNotAllowed(w);return}
	session,ok:=s.session(w,r,true);if !ok{unauthorized(w);return}
	id:=strings.TrimPrefix(r.URL.Path,"/api/tests/");if id==""||strings.Contains(id,"/"){http.NotFound(w,r);return}
	var in struct{Completed *bool `json:"completed"`}
	if err:=readJSON(w,r,&in);err!=nil{badRequest(w,err);return}
	if in.Completed==nil{badRequest(w,fmt.Errorf("completed status is required"));return}
	var updated Test
	err:=s.store.update(func(db *Database)error{t,ok:=db.Tests[id];if !ok||t.UserID!=session.UserID{return errNotFound};t.Completed=*in.Completed;db.Tests[id]=t;updated=t;return nil})
	if err!=nil{notFound(w);return}
	writeJSON(w,http.StatusOK,updated)
}

func (s *Server) medicines(w http.ResponseWriter,r *http.Request) {
	session,ok:=s.session(w,r,r.Method!=http.MethodGet);if !ok{unauthorized(w);return}
	switch r.Method{
	case http.MethodGet:
		result:=make([]Medicine,0);_ = s.store.view(func(db Database)error{for _,m:=range db.Medicines{if m.UserID==session.UserID{m.Count=medicineCount(m.Schedules);result=append(result,m)}};return nil});writeJSON(w,http.StatusOK,result)
	case http.MethodPost:
		var m Medicine;if err:=readJSON(w,r,&m);err!=nil{badRequest(w,err);return};m.Name=cleanText(m.Name,160);if err:=required(m.Name,"medicine name");err!=nil{badRequest(w,err);return};if len(m.Schedules)==0||len(m.Schedules)>32{badRequest(w,fmt.Errorf("a medicine needs between 1 and 32 schedules"));return}
		for _,sc:=range m.Schedules{
			if sc.Every!="day"&&sc.Every!="week"&&sc.Every!="month"{badRequest(w,fmt.Errorf("schedule every must be day, week, or month"));return}
			if sc.Start.IsZero()||sc.End.Before(sc.Start){badRequest(w,fmt.Errorf("schedule needs a valid start and end date"));return}
			if sc.End.After(sc.Start.AddDate(10,0,0)){badRequest(w,fmt.Errorf("schedule duration cannot exceed 10 years"));return}
			if sc.Interval<0||sc.Interval>365{badRequest(w,fmt.Errorf("schedule interval must be between 1 and 365"));return}
			if _,err:=time.Parse("15:04",sc.Time);err!=nil{badRequest(w,fmt.Errorf("schedule time must use HH:MM"));return}
			for _,day:=range sc.Weekdays{if day<0||day>6{badRequest(w,fmt.Errorf("weekday values must be between 0 and 6"));return}}
			for _,day:=range sc.MonthDates{if day<1||day>31{badRequest(w,fmt.Errorf("month date values must be between 1 and 31"));return}}
		}
		id,err:=newUUID();if err!=nil{serverError(w,err);return};m.ID=id;m.UserID=session.UserID;m.Count=medicineCount(m.Schedules)
		err=s.store.update(func(db *Database)error{if m.VisitID!=""{v,ok:=db.Visits[m.VisitID];if !ok||v.UserID!=session.UserID{return fmt.Errorf("visit is not yours")}};db.Medicines[id]=m;return nil})
		if err!=nil{badRequest(w,err);return};writeJSON(w,http.StatusCreated,m)
	default:methodNotAllowed(w)
	}
}

func (s *Server) medicine(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodPost{methodNotAllowed(w);return}
	session,ok:=s.session(w,r,true);if !ok{unauthorized(w);return}
	id:=strings.TrimPrefix(r.URL.Path,"/api/medicines/");if id==""||strings.Contains(id,"/"){http.NotFound(w,r);return}
	var in struct{Date string `json:"date"`;ScheduleIndex *int `json:"schedule_index"`;Completed *bool `json:"completed"`}
	if err:=readJSON(w,r,&in);err!=nil{badRequest(w,err);return}
	day,err:=time.Parse("2006-01-02",in.Date);if err!=nil{badRequest(w,fmt.Errorf("a valid occurrence date is required"));return}
	if in.ScheduleIndex==nil||in.Completed==nil{badRequest(w,fmt.Errorf("schedule index and completed status are required"));return}
	var updated Medicine
	err=s.store.update(func(db *Database)error{
		m,ok:=db.Medicines[id];if !ok||m.UserID!=session.UserID{return errNotFound}
		index:=*in.ScheduleIndex
		if index<0||index>=len(m.Schedules)||!scheduleOn(m.Schedules[index],day){return fmt.Errorf("occurrence is not in this medicine's schedule")}
		occurrence:=fmt.Sprintf("%d:%s",index,day.Format("2006-01-02"))
		found:=false
		for i,value:=range m.CompletedOccurrences{if value==occurrence{found=true;if !*in.Completed{m.CompletedOccurrences=append(m.CompletedOccurrences[:i],m.CompletedOccurrences[i+1:]...)};break}}
		if *in.Completed&&!found{m.CompletedOccurrences=append(m.CompletedOccurrences,occurrence)}
		m.Count=medicineCount(m.Schedules);db.Medicines[id]=m;updated=m;return nil
	})
	if err==errNotFound{notFound(w);return};if err!=nil{badRequest(w,err);return}
	writeJSON(w,http.StatusOK,updated)
}

func (s *Server) calendar(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodGet{methodNotAllowed(w);return};session,ok:=s.session(w,r,false);if !ok{unauthorized(w);return}
	from,err:=time.Parse("2006-01-02",r.URL.Query().Get("from"));if err!=nil{from=time.Now().UTC().Truncate(24*time.Hour)}
	to,err:=time.Parse("2006-01-02",r.URL.Query().Get("to"));if err!=nil{to=from.AddDate(0,0,7)}
	if to.Before(from)||to.Sub(from)>366*24*time.Hour{badRequest(w,fmt.Errorf("calendar range must be at most one year"));return}
	events := make([]map[string]any, 0)
	err=s.store.view(func(db Database)error{
		for _,v:=range db.Visits{if v.UserID==session.UserID&&!v.At.Before(from)&&v.At.Before(to.AddDate(0,0,1)){events=append(events,map[string]any{"type":"appointment","at":v.At,"title":v.Doctor,"id":v.ID,"completed":v.Completed,"notes":v.Notes,"questions":v.Questions})}}
		for _,t:=range db.Tests{if t.UserID==session.UserID&&!t.At.Before(from)&&t.At.Before(to.AddDate(0,0,1)){events=append(events,map[string]any{"type":"test","at":t.At,"title":t.Name,"id":t.ID,"completed":t.Completed||len(t.Values)>0,"has_results":len(t.Values)>0,"values":t.Values})}}
		for _,m:=range db.Medicines{if m.UserID!=session.UserID{continue};for index,sc:=range m.Schedules{for d:=from;!d.After(to);d=d.AddDate(0,0,1){if scheduleOn(sc,d){occurrence:=fmt.Sprintf("%d:%s",index,d.Format("2006-01-02"));completed:=false;for _,value:=range m.CompletedOccurrences{if value==occurrence{completed=true;break}};events=append(events,map[string]any{"type":"medicine","at":d.Format("2006-01-02")+"T"+sc.Time+":00Z","title":m.Name,"dose":sc.Dose,"id":m.ID,"schedule_index":index,"occurrence_date":d.Format("2006-01-02"),"completed":completed})}}}}
		return nil
	})
	if err!=nil{serverError(w,err);return};sort.Slice(events,func(i,j int)bool{return eventTime(events[i]["at"]).Before(eventTime(events[j]["at"]))});writeJSON(w,http.StatusOK,events)
}

func (s *Server) shares(w http.ResponseWriter,r *http.Request) {
	session,ok:=s.session(w,r,r.Method!=http.MethodGet);if !ok{unauthorized(w);return}
	switch r.Method {
	case http.MethodGet:
		result:=make([]map[string]any,0);_ = s.store.view(func(db Database)error{for _,sh:=range db.Shares{if sh.OwnerID==session.UserID||sh.ViewerID==session.UserID{other:=db.Users[sh.OwnerID];if sh.OwnerID==session.UserID{other=db.Users[sh.ViewerID]};result=append(result,map[string]any{"share":sh,"user":publicUser(other,"")})}};return nil});writeJSON(w,http.StatusOK,result)
	case http.MethodPost:
		var in struct{PublicID string `json:"public_id"`};if err:=readJSON(w,r,&in);err!=nil{badRequest(w,err);return};if in.PublicID==session.UserID{badRequest(w,fmt.Errorf("cannot request your own records"));return}
		id,err:=newUUID();if err!=nil{serverError(w,err);return};share:=Share{ID:id,OwnerID:in.PublicID,ViewerID:session.UserID,Status:"pending",CreatedAt:time.Now().UTC()}
		err=s.store.update(func(db *Database)error{if _,ok:=db.Users[in.PublicID];!ok{return errNotFound};for _,old:=range db.Shares{if old.OwnerID==share.OwnerID&&old.ViewerID==share.ViewerID&&(old.Status=="pending"||old.Status=="accepted"){return fmt.Errorf("a request or share already exists")}};db.Shares[id]=share;return nil})
		if err!=nil{if err==errNotFound{notFound(w)}else{conflictOrError(w,err)};return};writeJSON(w,http.StatusCreated,share)
	default:methodNotAllowed(w)
	}
}

func (s *Server) share(w http.ResponseWriter,r *http.Request) {
	session,ok:=s.session(w,r,true);if !ok{unauthorized(w);return}
	id:=strings.TrimPrefix(r.URL.Path,"/api/shares/");if id==""||strings.Contains(id,"/"){http.NotFound(w,r);return}
	var in struct{Action string `json:"action"`};if err:=readJSON(w,r,&in);err!=nil{badRequest(w,err);return}
	err:=s.store.update(func(db *Database)error{sh,ok:=db.Shares[id];if !ok{return errNotFound};switch in.Action{case "accept":if sh.OwnerID!=session.UserID||sh.Status!="pending"{return fmt.Errorf("request cannot be accepted")};sh.Status="accepted";case "reject":if sh.OwnerID!=session.UserID||sh.Status!="pending"{return fmt.Errorf("request cannot be rejected")};sh.Status="rejected";case "revoke":if sh.OwnerID!=session.UserID||sh.Status!="accepted"{return fmt.Errorf("share cannot be revoked")};sh.Status="revoked";default:return fmt.Errorf("action must be accept, reject, or revoke")};db.Shares[id]=sh;return nil})
	if err==errNotFound{notFound(w);return}
	if err!=nil{conflictOrError(w,err);return};w.WriteHeader(http.StatusNoContent)
}

func (s *Server) sharedRecords(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodGet{methodNotAllowed(w);return}
	session,ok:=s.session(w,r,false);if !ok{unauthorized(w);return}
	parts:=strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path,"/api/shared/"),"/"),"/");if len(parts)!=2{http.NotFound(w,r);return}
	ownerID,kind:=parts[0],parts[1]
	var result any
	err:=s.store.view(func(db Database)error{
		allowed:=false
		for _,sh:=range db.Shares{if sh.OwnerID==ownerID&&sh.ViewerID==session.UserID&&sh.Status=="accepted"{allowed=true;break}}
		if !allowed{return errForbidden}
		switch kind{
		case "problems":out:=make([]Problem,0);for _,p:=range db.Problems{if p.UserID==ownerID{out=append(out,p)}};result=out
		case "visits":out:=make([]Visit,0);for _,v:=range db.Visits{if v.UserID==ownerID{out=append(out,v)}};result=out
		case "tests":out:=make([]Test,0);for _,v:=range db.Tests{if v.UserID==ownerID{out=append(out,v)}};result=out
		case "medicines":out:=make([]Medicine,0);for _,v:=range db.Medicines{if v.UserID==ownerID{out=append(out,v)}};result=out
		default:return errNotFound
		}
		return nil
	})
	if err==errForbidden{http.Error(w,"sharing access is not active",http.StatusForbidden)}
	if err==errNotFound{notFound(w);return}
	if err==nil{writeJSON(w,http.StatusOK,result)}
}

func (s *Server) createSession(w http.ResponseWriter,r *http.Request,userID string)error{
	token,err:=randomBytes(32);if err!=nil{return err};csrf,err:=randomBytes(32);if err!=nil{return err}
	tokenText:=base64.RawURLEncoding.EncodeToString(token);session:=Session{UserID:userID,CSRFToken:base64.RawURLEncoding.EncodeToString(csrf),ExpiresAt:time.Now().Add(24*time.Hour)}
	if err:=s.store.update(func(db *Database)error{db.Sessions[tokenText]=session;return nil});err!=nil{return err}
	http.SetCookie(w,&http.Cookie{Name:"myphr_session",Value:tokenText,Path:"/",HttpOnly:true,Secure:secureRequest(r),SameSite:http.SameSiteStrictMode,Expires:session.ExpiresAt})
	w.Header().Set("X-CSRF-Token",session.CSRFToken)
	return nil
}

func secureRequest(r *http.Request)bool{return r.TLS!=nil||os.Getenv("COOKIE_SECURE")=="true"}
func sessionToken(r *http.Request)string{c,err:=r.Cookie("myphr_session");if err!=nil{return ""};return c.Value}

func (s *Server) session(w http.ResponseWriter,r *http.Request,write bool)(Session,bool){
	token:=sessionToken(r);if token==""{return Session{},false}
	var session Session;_ = s.store.view(func(db Database)error{session=db.Sessions[token];return nil})
	if session.UserID==""||time.Now().After(session.ExpiresAt){return Session{},false}
	if write&&r.Method!=http.MethodGet&&r.Method!=http.MethodHead&&subtle.ConstantTimeCompare([]byte(session.CSRFToken),[]byte(r.Header.Get("X-CSRF-Token")))!=1{http.Error(w,"invalid CSRF token",http.StatusForbidden);return Session{},false}
	return session,true
}

func publicUser(user User, selfID string)map[string]any{
	result:=map[string]any{"id":user.ID,"name":user.Name}
	if user.ID==selfID{result["public_id"]=user.ID;result["username"]=user.Username}
	return result
}

func passwordHash(password string,salt []byte)string{
	// PBKDF2-HMAC-SHA256 with a fixed work factor for this MVP.
	const iterations=310000
	const blockSize=64
	key:=[]byte(password)
	if len(key)>blockSize{sum:=sha256.Sum256(key);key=sum[:]}
	var innerPad,outerPad [blockSize]byte
	for i:=0;i<blockSize;i++{var b byte;if i<len(key){b=key[i]};innerPad[i]=b^0x36;outerPad[i]=b^0x5c}
	inner,outer:=sha256.New(),sha256.New()
	var innerDigest,u,result [sha256.Size]byte
	mac:=func(data []byte,dst *[sha256.Size]byte){
		inner.Reset();_,_=inner.Write(innerPad[:]);_,_=inner.Write(data);inner.Sum(innerDigest[:0])
		outer.Reset();_,_=outer.Write(outerPad[:]);_,_=outer.Write(innerDigest[:]);outer.Sum(dst[:0])
	}
	input:=make([]byte,len(salt)+4);copy(input,salt);input[len(salt)+3]=1
	mac(input,&u);result=u
	for i:=1;i<iterations;i++{mac(u[:],&u);for j:=range result{result[j]^=u[j]}}
	return hex.EncodeToString(result[:])
}

func randomBytes(n int)([]byte,error){b:=make([]byte,n);_,err:=rand.Read(b);return b,err}
func newUUID()(string,error){b,err:=randomBytes(16);if err!=nil{return "",err};b[6]=(b[6]&0x0f)|0x40;b[8]=(b[8]&0x3f)|0x80;return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",b[0:4],b[4:6],b[6:8],b[8:10],b[10:16]),nil}

func cleanTags(tags []string)[]string{out:=make([]string,0,len(tags));seen:=map[string]bool{};for _,tag:=range tags{tag=cleanText(tag,40);key:=strings.ToLower(tag);if tag!=""&&!seen[key]&&len(out)<20{out=append(out,tag);seen[key]=true}};return out}

func medicineCount(schedules []Schedule)int{
	total:=0
	for _,s:=range schedules{
		start:=s.Start.UTC().Truncate(24*time.Hour);end:=s.End.UTC().Truncate(24*time.Hour);if end.Before(start){continue}
		interval:=s.Interval;if interval<1{interval=1}
		for d:=start;!d.After(end);d=d.AddDate(0,0,1){if scheduleOn(s,d){total++}}
	}
	return total
}

func scheduleOn(s Schedule,d time.Time)bool{
	start:=s.Start.UTC().Truncate(24*time.Hour);d=d.UTC().Truncate(24*time.Hour)
	if d.Before(start)||d.After(s.End.UTC().Truncate(24*time.Hour)){return false}
	interval:=s.Interval;if interval<1{interval=1}
	switch s.Every{
	case "day":return int(d.Sub(start).Hours()/24)%interval==0
	case "week":if len(s.Weekdays)>0{for _,day:=range s.Weekdays{if int(d.Weekday())==day{return int(d.Sub(start).Hours()/(24*7))%interval==0}};return false};return int(d.Sub(start).Hours()/(24*7))%interval==0
	case "month":if len(s.MonthDates)>0{for _,day:=range s.MonthDates{if d.Day()==day{return int((d.Year()-start.Year())*12+int(d.Month()-start.Month()))%interval==0}};return false};return d.Day()==start.Day()&&int((d.Year()-start.Year())*12+int(d.Month()-start.Month()))%interval==0
	default:return false
	}
}

func eventTime(value any) time.Time {
	switch at := value.(type) {
	case time.Time:
		return at
	case string:
		parsed, _ := time.Parse(time.RFC3339, at)
		return parsed
	default:
		return time.Time{}
	}
}

func methodNotAllowed(w http.ResponseWriter){http.Error(w,"method not allowed",http.StatusMethodNotAllowed)}
func unauthorized(w http.ResponseWriter){http.Error(w,"authentication required",http.StatusUnauthorized)}
func authFailed(w http.ResponseWriter){http.Error(w,"invalid username or password",http.StatusUnauthorized)}
func notFound(w http.ResponseWriter){http.Error(w,"not found",http.StatusNotFound)}
func badRequest(w http.ResponseWriter,err error){http.Error(w,err.Error(),http.StatusBadRequest)}
func serverError(w http.ResponseWriter,err error){http.Error(w,"internal server error",http.StatusInternalServerError);log.Printf("request failed: %v",err)}
func conflictOrError(w http.ResponseWriter,err error){if strings.Contains(err.Error(),"already")||strings.Contains(err.Error(),"cannot")||strings.Contains(err.Error(),"must"){http.Error(w,err.Error(),http.StatusConflict);return};serverError(w,err)}

