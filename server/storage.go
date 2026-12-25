package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var ErrQuotaExceeded = errors.New("quota exceeded")

type SecretRecord struct {
	V         int       `json:"v"`
	ID        string    `json:"id"`
	Blob      []byte    `json:"blob,omitempty"`
	Once      bool      `json:"once"`
	TokenName string    `json:"tokenName"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Claims    int       `json:"claims"`
}

// secretMeta omits Blob so json.Unmarshal skips base64 decoding when scanning
// legacy <hash>.json files on startup.
type secretMeta struct {
	V         int       `json:"v"`
	ID        string    `json:"id"`
	Once      bool      `json:"once"`
	TokenName string    `json:"tokenName"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Claims    int       `json:"claims"`
}

type indexEntry struct {
	rec    SecretRecord
	legacy bool
}

type Storage struct {
	dir   string
	mu    sync.Mutex
	index map[string]indexEntry
	now   func() time.Time
}

func NewStorage(dir string) (*Storage, error) {
	for _, sub := range []string{"secrets", "claimed"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	st := &Storage{
		dir:   dir,
		index: make(map[string]indexEntry),
		now:   func() time.Time { return time.Now().UTC() },
	}
	if err := st.loadIndex(); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *Storage) loadIndex() error {
	secretsDir := filepath.Join(s.dir, "secrets")
	entries, err := os.ReadDir(secretsDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		p := filepath.Join(secretsDir, name)
		switch {
		case strings.HasSuffix(name, ".meta.json"):
			hash := strings.TrimSuffix(name, ".meta.json")
			rec, err := readMeta(p)
			if err != nil {
				continue
			}
			// Crash between Claim(once) renaming .blob and removing .meta.json leaves an orphan meta file.
			if _, err := os.Stat(s.blobPath(hash)); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					_ = os.Remove(p)
				}
				continue
			}
			s.index[hash] = indexEntry{rec: rec, legacy: false}
		case strings.HasSuffix(name, ".json"):
			hash := strings.TrimSuffix(name, ".json")
			// .json sorts before .meta.json; a subsequent .meta.json entry overwrites this if both exist.
			if _, exists := s.index[hash]; exists {
				continue
			}
			rec, err := readMeta(p)
			if err != nil {
				continue
			}
			s.index[hash] = indexEntry{rec: rec, legacy: true}
		}
	}
	return nil
}

// hashID: имя файла — sha256(id), а не сам id: листинг каталога не является
// списком действующих URL, а path traversal исключён на уровне имени.
func hashID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

func (s *Storage) metaPath(hash string) string {
	return filepath.Join(s.dir, "secrets", hash+".meta.json")
}

func (s *Storage) blobPath(hash string) string {
	return filepath.Join(s.dir, "secrets", hash+".blob")
}

func (s *Storage) legacyPath(hash string) string {
	return filepath.Join(s.dir, "secrets", hash+".json")
}

func (s *Storage) path(id string) string {
	return s.metaPath(hashID(id))
}

func writeTempFile(dir, pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := writeTempFile(filepath.Dir(path), filepath.Base(path)+".*.tmp", data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func readMeta(path string) (SecretRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return SecretRecord{}, err
	}
	var m secretMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return SecretRecord{}, err
	}
	return SecretRecord{
		V:         m.V,
		ID:        m.ID,
		Once:      m.Once,
		TokenName: m.TokenName,
		CreatedAt: m.CreatedAt,
		ExpiresAt: m.ExpiresAt,
		Claims:    m.Claims,
	}, nil
}

func readRecord(path string) (SecretRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return SecretRecord{}, err
	}
	var rec SecretRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return SecretRecord{}, err
	}
	return rec, nil
}

func (s *Storage) countActiveLocked(tokenName string, now time.Time) int {
	active := 0
	for _, e := range s.index {
		if e.rec.TokenName == tokenName && e.rec.ExpiresAt.After(now) {
			active++
		}
	}
	return active
}

func (s *Storage) removeFilesLocked(hash string, legacy bool) bool {
	if legacy {
		return os.Remove(s.legacyPath(hash)) == nil
	}
	// Remove .meta.json before .blob so a crash mid-delete never resurrects the record on restart.
	err := os.Remove(s.metaPath(hash))
	_ = os.Remove(s.blobPath(hash))
	return err == nil
}

func (s *Storage) Save(rec SecretRecord) error {
	_, err := s.SaveWithQuota(rec, 0)
	return err
}

func (s *Storage) SaveWithQuota(rec SecretRecord, maxActive int) (int, error) {
	hash := hashID(rec.ID)
	meta := rec
	meta.Blob = nil
	metaData, err := json.Marshal(meta)
	if err != nil {
		return 0, err
	}

	if maxActive > 0 {
		s.mu.Lock()
		active := s.countActiveLocked(rec.TokenName, s.now())
		s.mu.Unlock()
		if active >= maxActive {
			return active, ErrQuotaExceeded
		}
	}

	tmpBlob, err := writeTempFile(filepath.Join(s.dir, "secrets"), hash+".blob.*.tmp", rec.Blob)
	if err != nil {
		return 0, err
	}

	s.mu.Lock()
	if maxActive > 0 {
		if active := s.countActiveLocked(rec.TokenName, s.now()); active >= maxActive {
			s.mu.Unlock()
			_ = os.Remove(tmpBlob)
			return active, ErrQuotaExceeded
		}
	}

	blobPath := s.blobPath(hash)
	if err := os.Rename(tmpBlob, blobPath); err != nil {
		s.mu.Unlock()
		_ = os.Remove(tmpBlob)
		return 0, err
	}
	if err := writeFileAtomic(s.metaPath(hash), metaData); err != nil {
		_ = os.Remove(blobPath)
		s.mu.Unlock()
		return 0, err
	}
	if prev, exists := s.index[hash]; exists && prev.legacy {
		_ = os.Remove(s.legacyPath(hash))
	}
	s.index[hash] = indexEntry{rec: meta, legacy: false}
	s.mu.Unlock()
	return 0, nil
}

// Claim: для once атомарный клейм — os.Rename в claimed/: первый победил,
// проигравший (в том числе второй контейнер над тем же volume в момент деплоя)
// получает ENOENT. Если ответ получателю не дописался — секрет всё равно сгорел.
func (s *Storage) Claim(id string) (SecretRecord, bool) {
	hash := hashID(id)

	s.mu.Lock()
	entry, ok := s.index[hash]
	if !ok {
		s.mu.Unlock()
		return SecretRecord{}, false
	}
	now := s.now()
	if !entry.rec.ExpiresAt.After(now) {
		delete(s.index, hash)
		s.removeFilesLocked(hash, entry.legacy)
		s.mu.Unlock()
		return SecretRecord{}, false
	}

	rec := entry.rec
	rec.Claims++

	if rec.Once {
		srcPath := s.blobPath(hash)
		if entry.legacy {
			srcPath = s.legacyPath(hash)
		}
		claimedPath := filepath.Join(s.dir, "claimed",
			fmt.Sprintf("%s.%d", filepath.Base(srcPath), now.UnixNano()))
		if err := os.Rename(srcPath, claimedPath); err != nil {
			delete(s.index, hash)
			if !entry.legacy {
				_ = os.Remove(s.metaPath(hash))
			}
			s.mu.Unlock()
			return SecretRecord{}, false
		}
		if !entry.legacy {
			_ = os.Remove(s.metaPath(hash))
		}
		delete(s.index, hash)
		s.mu.Unlock()

		// падение между rename и Remove доберёт reaper по возрасту файла
		defer func() { _ = os.Remove(claimedPath) }()
		if entry.legacy {
			full, err := readRecord(claimedPath)
			if err != nil {
				return SecretRecord{}, false
			}
			rec.Blob = full.Blob
		} else {
			blob, err := os.ReadFile(claimedPath)
			if err != nil {
				return SecretRecord{}, false
			}
			rec.Blob = blob
		}
		return rec, true
	}

	entry.rec = rec
	s.index[hash] = entry

	if !entry.legacy {
		if metaData, err := json.Marshal(rec); err == nil {
			_ = writeFileAtomic(s.metaPath(hash), metaData)
		}
		blobPath := s.blobPath(hash)
		s.mu.Unlock()

		blob, err := os.ReadFile(blobPath)
		if err != nil {
			return SecretRecord{}, false
		}
		rec.Blob = blob
		return rec, true
	}

	legacyPath := s.legacyPath(hash)
	blobPath := s.blobPath(hash)
	s.mu.Unlock()

	full, err := readRecord(legacyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// A concurrent claim may have just migrated legacy .json to .blob.
			blob, berr := os.ReadFile(blobPath)
			if berr != nil {
				return SecretRecord{}, false
			}
			rec.Blob = blob
			return rec, true
		}
		return SecretRecord{}, false
	}

	if tmpBlob, err := writeTempFile(filepath.Join(s.dir, "secrets"), hash+".blob.*.tmp", full.Blob); err == nil {
		s.mu.Lock()
		if cur, ok := s.index[hash]; ok && cur.legacy {
			if err := os.Rename(tmpBlob, blobPath); err == nil {
				if metaData, err := json.Marshal(cur.rec); err == nil {
					if err := writeFileAtomic(s.metaPath(hash), metaData); err == nil {
						cur.legacy = false
						s.index[hash] = cur
						_ = os.Remove(legacyPath)
					} else {
						_ = os.Remove(blobPath)
					}
				} else {
					_ = os.Remove(blobPath)
				}
			} else {
				_ = os.Remove(tmpBlob)
			}
		} else {
			_ = os.Remove(tmpBlob)
		}
		s.mu.Unlock()
	}

	rec.Blob = full.Blob
	return rec, true
}

func (s *Storage) List(tokenName string) ([]SecretRecord, error) {
	s.mu.Lock()
	now := s.now()
	var out []SecretRecord
	for _, entry := range s.index {
		if entry.rec.TokenName != tokenName || !entry.rec.ExpiresAt.After(now) {
			continue
		}
		out = append(out, entry.rec)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *Storage) Delete(id, tokenName string) bool {
	hash := hashID(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.index[hash]
	if !ok || entry.rec.TokenName != tokenName {
		return false
	}
	delete(s.index, hash)
	return s.removeFilesLocked(hash, entry.legacy)
}

func (s *Storage) Reap() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()

	for hash, entry := range s.index {
		if !entry.rec.ExpiresAt.After(now) {
			delete(s.index, hash)
			s.removeFilesLocked(hash, entry.legacy)
		}
	}

	secretsDir := filepath.Join(s.dir, "secrets")
	if entries, err := os.ReadDir(secretsDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			p := filepath.Join(secretsDir, name)
			switch {
			case strings.HasSuffix(name, ".tmp"):
				if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime().UTC()) > time.Hour {
					_ = os.Remove(p)
				}
			case strings.HasSuffix(name, ".blob"):
				hash := strings.TrimSuffix(name, ".blob")
				if _, ok := s.index[hash]; !ok {
					if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime().UTC()) > time.Hour {
						_ = os.Remove(p)
					}
				}
			case strings.HasSuffix(name, ".meta.json"):
				hash := strings.TrimSuffix(name, ".meta.json")
				if _, ok := s.index[hash]; !ok {
					if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime().UTC()) > time.Hour {
						_ = os.Remove(p)
					}
				}
			case strings.HasSuffix(name, ".json"):
				hash := strings.TrimSuffix(name, ".json")
				if entry, ok := s.index[hash]; !ok || !entry.legacy {
					if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime().UTC()) > time.Hour {
						_ = os.Remove(p)
					}
				}
			}
		}
	}

	claimedDir := filepath.Join(s.dir, "claimed")
	if entries, err := os.ReadDir(claimedDir); err == nil {
		for _, e := range entries {
			if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime().UTC()) > time.Hour {
				_ = os.Remove(filepath.Join(claimedDir, e.Name()))
			}
		}
	}
}

func (s *Storage) StartReaper(every time.Duration, stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				s.Reap()
			case <-stop:
				return
			}
		}
	}()
}
