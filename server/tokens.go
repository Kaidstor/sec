package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type TokenFile struct {
	path string

	mu     sync.RWMutex
	cached bool
	fi     os.FileInfo
	mtime  time.Time
	size   int64
	doc    tokensDoc
}

type tokenEntry struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	CreatedAt string `json:"createdAt"`
}

type tokensDoc struct {
	V      int          `json:"v"`
	Tokens []tokenEntry `json:"tokens"`
}

func NewTokenFile(dataDir string) *TokenFile {
	return &TokenFile{path: filepath.Join(dataDir, "tokens.json")}
}

func (t *TokenFile) load() (tokensDoc, error) {
	data, err := os.ReadFile(t.path)
	if errors.Is(err, os.ErrNotExist) {
		return tokensDoc{V: 1}, nil
	}
	if err != nil {
		return tokensDoc{}, err
	}
	var doc tokensDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return tokensDoc{}, fmt.Errorf("%s: %w", t.path, err)
	}
	return doc, nil
}

// loadCached caches parsed tokens.json keyed by (inode, mtime, size) so
// out-of-process `token add/rm` via os.Rename is picked up immediately even
// on coarse-mtime filesystems. Callers must not mutate the returned slice.
func (t *TokenFile) loadCached() (tokensDoc, error) {
	fi, err := os.Stat(t.path)
	if errors.Is(err, os.ErrNotExist) {
		t.mu.RLock()
		wasCached := t.cached
		t.mu.RUnlock()
		if wasCached {
			t.mu.Lock()
			t.cached = false
			t.fi = nil
			t.doc = tokensDoc{}
			t.mu.Unlock()
		}
		return tokensDoc{V: 1}, nil
	}
	if err != nil {
		return tokensDoc{}, err
	}

	t.mu.RLock()
	if t.cached && t.fi != nil && os.SameFile(t.fi, fi) && fi.ModTime().Equal(t.mtime) && fi.Size() == t.size {
		doc := t.doc
		t.mu.RUnlock()
		return doc, nil
	}
	t.mu.RUnlock()

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cached && t.fi != nil && os.SameFile(t.fi, fi) && fi.ModTime().Equal(t.mtime) && fi.Size() == t.size {
		return t.doc, nil
	}
	f, err := os.Open(t.path)
	if errors.Is(err, os.ErrNotExist) {
		t.cached = false
		t.fi = nil
		t.doc = tokensDoc{}
		return tokensDoc{V: 1}, nil
	}
	if err != nil {
		return tokensDoc{}, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return tokensDoc{}, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return tokensDoc{}, err
	}
	var doc tokensDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return tokensDoc{}, fmt.Errorf("%s: %w", t.path, err)
	}
	t.cached = true
	t.fi = ffi
	t.mtime = ffi.ModTime()
	t.size = ffi.Size()
	t.doc = doc
	return doc, nil
}

func (t *TokenFile) save(doc tokensDoc) error {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(t.path, data); err != nil {
		return err
	}
	t.mu.Lock()
	t.cached = false
	t.fi = nil
	t.doc = tokensDoc{}
	t.mu.Unlock()
	return nil
}

func (t *TokenFile) Issue(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, " \t\n") {
		return "", errors.New("имя токена — одно слово без пробелов")
	}
	doc, err := t.load()
	if err != nil {
		return "", err
	}
	for _, e := range doc.Tokens {
		if e.Name == name {
			return "", fmt.Errorf("токен %q уже есть (отозвать: token rm %s)", name, name)
		}
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := "sst_" + base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(token))
	doc.V = 1
	doc.Tokens = append(doc.Tokens, tokenEntry{
		Name:      name,
		SHA256:    hex.EncodeToString(sum[:]),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err := t.save(doc); err != nil {
		return "", err
	}
	return token, nil
}

// Verify: сравнение по sha256 в константное время; совпадение не прерывает
// перебор, чтобы время не зависело от позиции.
func (t *TokenFile) Verify(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	doc, err := t.loadCached()
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	got := []byte(hex.EncodeToString(sum[:]))
	name, found := "", false
	for _, e := range doc.Tokens {
		if subtle.ConstantTimeCompare(got, []byte(e.SHA256)) == 1 {
			name, found = e.Name, true
		}
	}
	return name, found
}

func (t *TokenFile) Remove(name string) error {
	doc, err := t.load()
	if err != nil {
		return err
	}
	kept := make([]tokenEntry, 0, len(doc.Tokens))
	found := false
	for _, e := range doc.Tokens {
		if e.Name == name {
			found = true
			continue
		}
		kept = append(kept, e)
	}
	if !found {
		return fmt.Errorf("токена %q нет", name)
	}
	doc.Tokens = kept
	return t.save(doc)
}

func (t *TokenFile) List() ([]tokenEntry, error) {
	doc, err := t.load()
	return doc.Tokens, err
}
