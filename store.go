package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

type Store struct {
	mu   sync.RWMutex
	path string
	aead cipher.AEAD
	db   Database
}

func NewStore(path string, key []byte) (*Store, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create encryption cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create encryption mode: %w", err)
	}
	s := &Store{path: path, aead: aead, db: emptyDatabase()}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read data store: %w", err)
	}
	if len(data) < aead.NonceSize() {
		return nil, errors.New("encrypted data store is truncated")
	}
	plain, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], []byte("myphr-store-v1"))
	if err != nil {
		return nil, fmt.Errorf("decrypt data store (check PHR_ENCRYPTION_KEY): %w", err)
	}
	if err := json.Unmarshal(plain, &s.db); err != nil {
		return nil, fmt.Errorf("decode data store: %w", err)
	}
	normalizeDatabase(&s.db)
	return s, nil
}

func emptyDatabase() Database {
	return Database{
		Users: make(map[string]User), Sessions: make(map[string]Session),
		Problems: make(map[string]Problem), Doctors: make(map[string]Doctor), Visits: make(map[string]Visit),
		Tests: make(map[string]Test), Medicines: make(map[string]Medicine),
		Shares: make(map[string]Share),
	}
}

func normalizeDatabase(db *Database) {
	defaults := emptyDatabase()
	if db.Users == nil { db.Users = defaults.Users }
	if db.Sessions == nil { db.Sessions = defaults.Sessions }
	if db.Problems == nil { db.Problems = defaults.Problems }
	if db.Doctors == nil { db.Doctors = defaults.Doctors }
	if db.Visits == nil { db.Visits = defaults.Visits }
	if db.Tests == nil { db.Tests = defaults.Tests }
	if db.Medicines == nil { db.Medicines = defaults.Medicines }
	if db.Shares == nil { db.Shares = defaults.Shares }
}

func (s *Store) update(fn func(*Database) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	encoded, err := json.Marshal(s.db)
	if err != nil {
		return fmt.Errorf("copy data store: %w", err)
	}
	next := emptyDatabase()
	if err := json.Unmarshal(encoded, &next); err != nil {
		return fmt.Errorf("copy data store: %w", err)
	}
	if err := fn(&next); err != nil {
		return err
	}
	plain, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("encode data store: %w", err)
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate encryption nonce: %w", err)
	}
	data := append(nonce, s.aead.Seal(nil, nonce, plain, []byte("myphr-store-v1"))...)
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	temp, err := os.CreateTemp(filepath.Dir(s.path), ".records-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary data store: %w", err)
	}
	tempName := temp.Name()
	ok := false
	defer func() {
		_ = temp.Close()
		if !ok {
			_ = os.Remove(tempName)
		}
	}()
	if err := temp.Chmod(0600); err != nil {
		return fmt.Errorf("secure temporary data store: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		return fmt.Errorf("write data store: %w", err)
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("sync data store: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close data store: %w", err)
	}
	if err := os.Rename(tempName, s.path); err != nil {
		return fmt.Errorf("replace data store: %w", err)
	}
	s.db = next
	dir, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return fmt.Errorf("open data directory for sync: %w", err)
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return fmt.Errorf("sync data directory: %w", err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("close data directory: %w", err)
	}
	ok = true
	return nil
}

func (s *Store) view(fn func(Database) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fn(s.db)
}

