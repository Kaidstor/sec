package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/kaidstor/sec/internal/store"
)

const statusFileVersion = 1

// BackupRecord stores non-sensitive metadata about the latest backup created.
// It never contains plaintext secret values, keys, or passphrases.
type BackupRecord struct {
	Timestamp string `json:"timestamp"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"sizeBytes"`
	Projects  int    `json:"projects"`
	Entries   int    `json:"entries"`
}

// VerifyRecord stores non-sensitive metadata about an isolated restore
// verification run. It never contains secret values, keys, or passphrases.
type VerifyRecord struct {
	Timestamp         string   `json:"timestamp"`
	File              string   `json:"file"`
	SHA256            string   `json:"sha256,omitempty"`
	SizeBytes         int64    `json:"sizeBytes,omitempty"`
	OK                bool     `json:"ok"`
	Projects          int      `json:"projects"`
	Entries           int      `json:"entries"`
	ReadableEntries   int      `json:"readableEntries"`
	UnreadableEntries int      `json:"unreadableEntries"`
	FileSecrets       int      `json:"fileSecrets"`
	Anomalies         []string `json:"anomalies,omitempty"`
	Error             string   `json:"error,omitempty"`
}

// StatusFile is persisted next to the store in backup-status.json.
type StatusFile struct {
	Version        int           `json:"version"`
	LastBackup     *BackupRecord `json:"lastBackup,omitempty"`
	LastVerify     *VerifyRecord `json:"lastVerify,omitempty"`
	LastVerifiedOK *VerifyRecord `json:"lastVerifiedOk,omitempty"`
}

// BackupSummary adds computed age fields to BackupRecord for CLI output.
type BackupSummary struct {
	BackupRecord
	AgeSeconds int64  `json:"ageSeconds"`
	Age        string `json:"age"`
}

// VerifySummary adds computed age fields to VerifyRecord for CLI output.
type VerifySummary struct {
	VerifyRecord
	AgeSeconds int64  `json:"ageSeconds"`
	Age        string `json:"age"`
}

// StatusSummary is the user/JSON-facing view returned by `sec backup status`.
type StatusSummary struct {
	StatusPath           string         `json:"statusPath"`
	LatestBackupVerified bool           `json:"latestBackupVerified"`
	LastBackup           *BackupSummary `json:"lastBackup,omitempty"`
	LastVerify           *VerifySummary `json:"lastVerify,omitempty"`
	LastVerifiedOK       *VerifySummary `json:"lastVerifiedOk,omitempty"`
}

// StatusPath returns the store-local metadata file path next to store.Path().
func StatusPath() string {
	return filepath.Join(filepath.Dir(store.Path()), "backup-status.json")
}

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// LoadStatus reads a StatusFile from path. A missing file returns an empty
// StatusFile and nil error.
func LoadStatus(path string) (*StatusFile, error) {
	sf := &StatusFile{Version: statusFileVersion}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return sf, nil
	}
	if err != nil {
		return sf, err
	}
	var got StatusFile
	if err := json.Unmarshal(data, &got); err != nil {
		return sf, fmt.Errorf("повреждён файл статуса бэкапов %s: %w", path, err)
	}
	if got.Version > statusFileVersion {
		return sf, fmt.Errorf("неподдерживаемая версия файла статуса бэкапов: %d", got.Version)
	}
	if got.Version == 0 {
		got.Version = statusFileVersion
	}
	return &got, nil
}

// SaveStatus writes sf atomically with 0600 permissions.
func SaveStatus(path string, sf *StatusFile) error {
	if sf == nil {
		sf = &StatusFile{Version: statusFileVersion}
	}
	sf.Version = statusFileVersion
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			return cleanup(err)
		}
	}
	if _, err := f.Write(data); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// RecordBackup updates LastBackup in the status file at path.
func RecordBackup(path string, rec BackupRecord) error {
	sf, _ := LoadStatus(path)
	sf.LastBackup = &rec
	return SaveStatus(path, sf)
}

// RecordVerify updates LastVerify (and LastVerifiedOK when rec.OK is true).
func RecordVerify(path string, rec VerifyRecord) error {
	sf, _ := LoadStatus(path)
	sf.LastVerify = &rec
	if rec.OK {
		okCopy := rec
		sf.LastVerifiedOK = &okCopy
	}
	return SaveStatus(path, sf)
}

// BuildStatusSummary builds a human- and JSON-friendly summary at the given time.
func BuildStatusSummary(statusPath string, sf *StatusFile, now time.Time) StatusSummary {
	out := StatusSummary{StatusPath: statusPath}
	if sf == nil {
		return out
	}
	if sf.LastBackup != nil {
		ageSec, ageStr := computeAge(sf.LastBackup.Timestamp, now)
		out.LastBackup = &BackupSummary{
			BackupRecord: *sf.LastBackup,
			AgeSeconds:   ageSec,
			Age:          ageStr,
		}
	}
	if sf.LastVerify != nil {
		ageSec, ageStr := computeAge(sf.LastVerify.Timestamp, now)
		out.LastVerify = &VerifySummary{
			VerifyRecord: *sf.LastVerify,
			AgeSeconds:   ageSec,
			Age:          ageStr,
		}
	}
	if sf.LastVerifiedOK != nil {
		ageSec, ageStr := computeAge(sf.LastVerifiedOK.Timestamp, now)
		out.LastVerifiedOK = &VerifySummary{
			VerifyRecord: *sf.LastVerifiedOK,
			AgeSeconds:   ageSec,
			Age:          ageStr,
		}
	}
	if sf.LastBackup != nil && sf.LastVerifiedOK != nil &&
		sf.LastBackup.SHA256 != "" && sf.LastBackup.SHA256 == sf.LastVerifiedOK.SHA256 {
		out.LatestBackupVerified = true
	}
	return out
}

func computeAge(ts string, now time.Time) (int64, string) {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return 0, "неизвестно"
	}
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	return int64(d.Seconds()), FormatAge(d)
}

// FormatAge formats a non-negative duration into a concise age string.
func FormatAge(d time.Duration) string {
	if d < time.Minute {
		return "только что"
	}
	if d < time.Hour {
		return fmt.Sprintf("%d мин назад", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%d ч назад", int(d.Hours()))
	}
	return fmt.Sprintf("%d дн. назад", int(d.Hours()/24))
}
