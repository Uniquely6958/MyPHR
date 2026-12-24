package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	addr := env("ADDR", "127.0.0.1:8080")
	dataDir := env("DATA_DIR", "./data")
	keyText := os.Getenv("PHR_ENCRYPTION_KEY")
	if keyText == "" {
		log.Fatal("PHR_ENCRYPTION_KEY is required; generate a private key with: openssl rand -base64 32 | tr -d '=\\n'")
	}
	key, err := base64.RawStdEncoding.DecodeString(keyText)
	if err != nil || len(key) != 32 {
		log.Fatal("PHR_ENCRYPTION_KEY must be a base64-encoded 32-byte key")
	}

	store, err := NewStore(filepath.Join(dataDir, "records.enc"), key)
	if err != nil {
		log.Fatal(err)
	}
	registrationEnabled, err := strconv.ParseBool(env("ALLOW_REGISTRATION", "true"))
	if err != nil {
		log.Fatal("ALLOW_REGISTRATION must be true or false")
	}
	server := NewServer(store, registrationEnabled)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("MyPHR listening on %s", addr)
	log.Fatal(httpServer.ListenAndServe())
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

var errNotFound = errors.New("not found")
var errForbidden = errors.New("forbidden")

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("encode response: %v", err)
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return errors.New("request body must contain exactly one JSON value")
		}
		return err
	}
	return nil
}

func cleanText(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) > max {
		return value[:max]
	}
	return value
}

func required(value string, name string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", name)
	}
	return nil
}
