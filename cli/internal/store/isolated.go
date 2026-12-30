package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// DefaultPathStrict returns the platform default store path, ignoring SEC_STORE.
// Returns an error if the user's home directory cannot be resolved (fail-closed).
func DefaultPathStrict() (string, error) {
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" && runtime.GOOS == "windows" {
		base = os.Getenv("LOCALAPPDATA")
	}
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", fmt.Errorf("не удалось определить домашний каталог для проверки изоляции: %w", err)
		}
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "sec", "store.enc"), nil
}

// DefaultDirsStrict returns the default sec data/config directories that
// isolated synthetic generators must never target. Fails closed if home
// directory resolution fails.
func DefaultDirsStrict() ([]string, error) {
	defStore, err := DefaultPathStrict()
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil, fmt.Errorf("не удалось определить домашний каталог для проверки изоляции: %w", err)
	}

	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		c := filepath.Clean(p)
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}

	add(filepath.Dir(defStore))
	add(filepath.Join(home, ".local", "share", "sec"))
	add(filepath.Join(home, ".sec"))
	add(filepath.Join(home, ".config", "sec"))
	if p := os.Getenv("XDG_DATA_HOME"); p != "" {
		add(filepath.Join(p, "sec"))
	}
	if p := os.Getenv("XDG_CONFIG_HOME"); p != "" {
		add(filepath.Join(p, "sec"))
	}
	if runtime.GOOS == "windows" {
		if p := os.Getenv("LOCALAPPDATA"); p != "" {
			add(filepath.Join(p, "sec"))
		}
		if p := os.Getenv("APPDATA"); p != "" {
			add(filepath.Join(p, "sec"))
		}
	}
	return out, nil
}

// CreateIsolated writes a brand-new SQLite (SECSTOR3) store at path using the
// caller-supplied 32-byte key with an atomic no-clobber install (hard link).
// It NEVER overwrites an existing file or symlink, NEVER removes pre-existing
// sidecars, NEVER reads SEC_STORE, NEVER touches the process-global session,
// and NEVER accesses the OS keyring or key file.
func CreateIsolated(path string, st *Store, key []byte) error {
	if path == "" {
		return errors.New("путь к изолированному хранилищу не задан")
	}
	if len(key) != 32 {
		return errors.New("мастер-ключ должен быть длиной 32 байта")
	}
	if st == nil {
		return errors.New("пустая модель хранилища")
	}
	if err := ensureNoExistingTarget(path); err != nil {
		return err
	}

	parentDir := filepath.Dir(path)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return err
	}

	// Stage the database inside a private temporary subdirectory on the same
	// filesystem so building the DB cannot touch any sibling files at path.
	stageDir, err := os.MkdirTemp(parentDir, ".sec-isolated-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)
	if !isWindows {
		if err := os.Chmod(stageDir, 0o700); err != nil {
			return err
		}
	}

	stagedPath := filepath.Join(stageDir, "store.enc")
	tmp, err := buildSQLite(stagedPath, st, key)
	if err != nil {
		return err
	}

	// Atomic no-clobber install: os.Link fails with EEXIST if path (or a
	// symlink at path) already exists, closing the TOCTOU window that
	// os.Rename would leave open.
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("отказ перезаписывать существующий файл %s (no-clobber)", path)
		}
		return fmt.Errorf("установка изолированного хранилища %s: %w", path, err)
	}
	return syncDir(parentDir)
}

// MatchesIsolated opens an isolated SQLite store at path using the explicit
// 32-byte key (without touching SEC_STORE, Keychain, or the global session)
// and checks whether its canonical portable representation matches expected
// byte-for-byte.
func MatchesIsolated(path string, key []byte, expected *Store) (bool, error) {
	if len(key) != 32 {
		return false, errors.New("мастер-ключ должен быть длиной 32 байта")
	}
	if expected == nil {
		return false, errors.New("пустая модель хранилища")
	}
	d, err := openSQL(path, false)
	if err != nil {
		return false, err
	}
	defer d.close()
	if err := d.begin(false); err != nil {
		return false, err
	}
	got, err := d.readCatalog(key)
	if err != nil {
		return false, err
	}
	if err := d.preload(got, PreloadOptions{IncludeHistory: true, IncludeRedo: true}); err != nil {
		return false, err
	}
	return samePortable(expected, got)
}

func ensureNoExistingTarget(path string) error {
	for _, sfx := range []string{"", "-wal", "-shm", "-journal", ".lock"} {
		candidate := path + sfx
		_, err := os.Lstat(candidate)
		if err == nil {
			return fmt.Errorf("отказ перезаписывать существующий файл %s (no-clobber)", candidate)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("проверка целевого пути %s: %w", candidate, err)
		}
	}
	return nil
}
