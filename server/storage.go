package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	dir     string
	mu      sync.Mutex
	index   map[string]indexEntry
	byToken map[string]map[string]struct{}
	now     func() time.Time
}

func NewStorage(dir string) (*Storage, error) {
	for _, sub := range []string{"secrets", "claimed"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	st := &Storage{
		dir:     dir,
		index:   make(map[string]indexEntry),
		byToken: make(map[string]map[string]struct{}),
		now:     func() time.Time { return time.Now().UTC() },
	}
	if err := st.loadIndex(); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *Storage) putIndexLocked(hash string, entry indexEntry) {
	if prev, ok := s.index[hash]; ok && prev.rec.TokenName != entry.rec.TokenName {
		if set := s.byToken[prev.rec.TokenName]; set != nil {
			delete(set, hash)
			if len(set) == 0 {
				delete(s.byToken, prev.rec.TokenName)
			}
		}
	}
	s.index[hash] = entry
	set := s.byToken[entry.rec.TokenName]
	if set == nil {
		set = make(map[string]struct{})
		s.byToken[entry.rec.TokenName] = set
	}
	set[hash] = struct{}{}
}

func (s *Storage) deleteIndexLocked(hash string) (indexEntry, bool) {
	entry, ok := s.index[hash]
	if !ok {
		return indexEntry{}, false
	}
	delete(s.index, hash)
	if set := s.byToken[entry.rec.TokenName]; set != nil {
		delete(set, hash)
		if len(set) == 0 {
			delete(s.byToken, entry.rec.TokenName)
		}
	}
	return entry, true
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
			s.putIndexLocked(hash, indexEntry{rec: rec, legacy: false})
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
			s.putIndexLocked(hash, indexEntry{rec: rec, legacy: true})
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
	for hash := range s.byToken[tokenName] {
		if e, ok := s.index[hash]; ok && e.rec.ExpiresAt.After(now) {
			active++
		}
	}
	return active
}

func (s *Storage) removeFiles(hash string, legacy bool) bool {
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

	secretsDir := filepath.Join(s.dir, "secrets")
	tmpBlob, err := writeTempFile(secretsDir, hash+".blob.*.tmp", rec.Blob)
	if err != nil {
		return 0, err
	}
	tmpMeta, err := writeTempFile(secretsDir, hash+".meta.*.tmp", metaData)
	if err != nil {
		_ = os.Remove(tmpBlob)
		return 0, err
	}

	s.mu.Lock()
	if maxActive > 0 {
		if active := s.countActiveLocked(rec.TokenName, s.now()); active >= maxActive {
			s.mu.Unlock()
			_ = os.Remove(tmpBlob)
			_ = os.Remove(tmpMeta)
			return active, ErrQuotaExceeded
		}
	}

	blobPath := s.blobPath(hash)
	if err := os.Rename(tmpBlob, blobPath); err != nil {
		s.mu.Unlock()
		_ = os.Remove(tmpBlob)
		_ = os.Remove(tmpMeta)
		return 0, err
	}
	if err := os.Rename(tmpMeta, s.metaPath(hash)); err != nil {
		s.mu.Unlock()
		_ = os.Remove(blobPath)
		_ = os.Remove(tmpMeta)
		return 0, err
	}
	removeLegacy := false
	if prev, exists := s.index[hash]; exists && prev.legacy {
		removeLegacy = true
	}
	s.putIndexLocked(hash, indexEntry{rec: meta, legacy: false})
	s.mu.Unlock()

	if removeLegacy {
		_ = os.Remove(s.legacyPath(hash))
	}
	return 0, nil
}

type removeOnCloseFile struct {
	*os.File
	path string
}

func (f *removeOnCloseFile) Close() error {
	err := f.File.Close()
	_ = os.Remove(f.path)
	return err
}

// ClaimStream отдаёт метаданные и поток байтов блоба без загрузки 8 МиБ в RAM.
// Вызывающий обязан закрыть ReadCloser.
func (s *Storage) ClaimStream(id string) (SecretRecord, io.ReadCloser, bool) {
	hash := hashID(id)

	s.mu.Lock()
	entry, ok := s.index[hash]
	if !ok {
		s.mu.Unlock()
		return SecretRecord{}, nil, false
	}
	now := s.now()
	if !entry.rec.ExpiresAt.After(now) {
		s.deleteIndexLocked(hash)
		s.mu.Unlock()
		s.removeFiles(hash, entry.legacy)
		return SecretRecord{}, nil, false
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
			s.deleteIndexLocked(hash)
			s.mu.Unlock()
			if !entry.legacy {
				_ = os.Remove(s.metaPath(hash))
			}
			return SecretRecord{}, nil, false
		}
		s.deleteIndexLocked(hash)
		s.mu.Unlock()

		if !entry.legacy {
			_ = os.Remove(s.metaPath(hash))
			f, err := os.Open(claimedPath)
			if err != nil {
				_ = os.Remove(claimedPath)
				return SecretRecord{}, nil, false
			}
			return rec, &removeOnCloseFile{File: f, path: claimedPath}, true
		}

		// legacy .json: читаем и сразу удаляем файл
		defer func() { _ = os.Remove(claimedPath) }()
		full, err := readRecord(claimedPath)
		if err != nil {
			return SecretRecord{}, nil, false
		}
		return rec, io.NopCloser(bytes.NewReader(full.Blob)), true
	}

	entry.rec = rec
	s.index[hash] = entry

	if !entry.legacy {
		metaPath := s.metaPath(hash)
		blobPath := s.blobPath(hash)
		s.mu.Unlock()

		if metaData, err := json.Marshal(rec); err == nil {
			_ = writeFileAtomic(metaPath, metaData)
		}
		f, err := os.Open(blobPath)
		if err != nil {
			return SecretRecord{}, nil, false
		}
		return rec, f, true
	}

	legacyPath := s.legacyPath(hash)
	blobPath := s.blobPath(hash)
	s.mu.Unlock()

	full, err := readRecord(legacyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			f, berr := os.Open(blobPath)
			if berr != nil {
				return SecretRecord{}, nil, false
			}
			return rec, f, true
		}
		return SecretRecord{}, nil, false
	}

	if tmpBlob, err := writeTempFile(filepath.Join(s.dir, "secrets"), hash+".blob.*.tmp", full.Blob); err == nil {
		var tmpMeta string
		var metaErr error
		s.mu.Lock()
		cur, exists := s.index[hash]
		s.mu.Unlock()
		if exists && cur.legacy {
			var metaData []byte
			metaData, metaErr = json.Marshal(cur.rec)
			if metaErr == nil {
				tmpMeta, metaErr = writeTempFile(filepath.Join(s.dir, "secrets"), hash+".meta.*.tmp", metaData)
			}
		}
		s.mu.Lock()
		removeLegacy := false
		if cur2, ok := s.index[hash]; ok && cur2.legacy && metaErr == nil && tmpMeta != "" {
			if err := os.Rename(tmpBlob, blobPath); err == nil {
				if err := os.Rename(tmpMeta, s.metaPath(hash)); err == nil {
					cur2.legacy = false
					s.index[hash] = cur2
					removeLegacy = true
				} else {
					_ = os.Remove(blobPath)
					_ = os.Remove(tmpMeta)
				}
			} else {
				_ = os.Remove(tmpBlob)
				_ = os.Remove(tmpMeta)
			}
		} else {
			_ = os.Remove(tmpBlob)
			if tmpMeta != "" {
				_ = os.Remove(tmpMeta)
			}
		}
		s.mu.Unlock()
		if removeLegacy {
			_ = os.Remove(legacyPath)
		}
	}

	return rec, io.NopCloser(bytes.NewReader(full.Blob)), true
}

// Claim: для once атомарный клейм — os.Rename в claimed/: первый победил,
// проигравший (в том числе второй контейнер над тем же volume в момент деплоя)
// получает ENOENT. Если ответ получателю не дописался — секрет всё равно сгорел.
func (s *Storage) Claim(id string) (SecretRecord, bool) {
	rec, rc, ok := s.ClaimStream(id)
	if !ok {
		return SecretRecord{}, false
	}
	defer rc.Close()
	blob, err := io.ReadAll(rc)
	if err != nil {
		return SecretRecord{}, false
	}
	rec.Blob = blob
	return rec, true
}

func (s *Storage) List(tokenName string) ([]SecretRecord, error) {
	s.mu.Lock()
	now := s.now()
	hashes := s.byToken[tokenName]
	out := make([]SecretRecord, 0, len(hashes))
	for hash := range hashes {
		entry, ok := s.index[hash]
		if !ok || !entry.rec.ExpiresAt.After(now) {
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
	entry, ok := s.index[hash]
	if !ok || entry.rec.TokenName != tokenName {
		s.mu.Unlock()
		return false
	}
	s.deleteIndexLocked(hash)
	s.mu.Unlock()
	return s.removeFiles(hash, entry.legacy)
}

func (s *Storage) Reap() {
	type expiredItem struct {
		hash   string
		legacy bool
	}
	s.mu.Lock()
	now := s.now()
	var expired []expiredItem
	for hash, entry := range s.index {
		if !entry.rec.ExpiresAt.After(now) {
			s.deleteIndexLocked(hash)
			expired = append(expired, expiredItem{hash: hash, legacy: entry.legacy})
		}
	}
	s.mu.Unlock()

	for _, item := range expired {
		s.removeFiles(item.hash, item.legacy)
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
				if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime().UTC()) > time.Hour {
					hash := strings.TrimSuffix(name, ".blob")
					s.mu.Lock()
					_, ok := s.index[hash]
					s.mu.Unlock()
					if !ok {
						_ = os.Remove(p)
					}
				}
			case strings.HasSuffix(name, ".meta.json"):
				if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime().UTC()) > time.Hour {
					hash := strings.TrimSuffix(name, ".meta.json")
					s.mu.Lock()
					_, ok := s.index[hash]
					s.mu.Unlock()
					if !ok {
						_ = os.Remove(p)
					}
				}
			case strings.HasSuffix(name, ".json"):
				if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime().UTC()) > time.Hour {
					hash := strings.TrimSuffix(name, ".json")
					s.mu.Lock()
					entry, ok := s.index[hash]
					s.mu.Unlock()
					if !ok || !entry.legacy {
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
