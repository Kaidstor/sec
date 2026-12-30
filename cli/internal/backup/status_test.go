package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStatusTrackingAndSummary(t *testing.T) {
	dir := t.TempDir()
	statusPath := filepath.Join(dir, "backup-status.json")

	t0 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(30 * time.Minute)
	t2 := t0.Add(2 * time.Hour)
	now := t0.Add(5 * time.Hour)

	if err := RecordBackup(statusPath, BackupRecord{
		Timestamp: t0.Format(time.RFC3339),
		File:      filepath.Join(dir, "bak-1.enc"),
		SHA256:    "aaaaaaaaaaaaaaaa",
		SizeBytes: 2048,
		Projects:  3,
		Entries:   12,
	}); err != nil {
		t.Fatalf("RecordBackup: %v", err)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(statusPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("права backup-status.json = %o, ожидалось 0600", fi.Mode().Perm())
		}
	}

	sf, err := LoadStatus(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := BuildStatusSummary(statusPath, sf, now)
	if sum.LatestBackupVerified {
		t.Fatal("бэкап ещё не проверялся, latestBackupVerified должен быть false")
	}
	if sum.LastBackup == nil || sum.LastBackup.AgeSeconds != 5*3600 || sum.LastBackup.Age != "5 ч назад" {
		t.Fatalf("неожиданный LastBackup: %+v", sum.LastBackup)
	}

	// Passing restore verification matching latest backup hash.
	if err := RecordVerify(statusPath, VerifyRecord{
		Timestamp:       t1.Format(time.RFC3339),
		File:            filepath.Join(dir, "bak-1.enc"),
		SHA256:          "aaaaaaaaaaaaaaaa",
		SizeBytes:       2048,
		OK:              true,
		Projects:        3,
		Entries:         12,
		ReadableEntries: 12,
		FileSecrets:     2,
	}); err != nil {
		t.Fatalf("RecordVerify ok: %v", err)
	}
	sf, err = LoadStatus(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	sum = BuildStatusSummary(statusPath, sf, now)
	if !sum.LatestBackupVerified {
		t.Fatal("после успешной проверки latestBackupVerified должен быть true")
	}
	if sum.LastVerifiedOK == nil || !sum.LastVerifiedOK.OK || sum.LastVerifiedOK.Entries != 12 {
		t.Fatalf("неожиданный LastVerifiedOK: %+v", sum.LastVerifiedOK)
	}

	// A subsequent failed verify must update LastVerify while preserving LastVerifiedOK.
	if err := RecordVerify(statusPath, VerifyRecord{
		Timestamp: t2.Format(time.RFC3339),
		File:      filepath.Join(dir, "bak-tampered.enc"),
		SHA256:    "bbbbbbbbbbbbbbbb",
		SizeBytes: 2048,
		OK:        false,
		Error:     "не удалось расшифровать бэкап",
	}); err != nil {
		t.Fatalf("RecordVerify fail: %v", err)
	}
	sf, err = LoadStatus(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	sum = BuildStatusSummary(statusPath, sf, now)
	if sum.LastVerify == nil || sum.LastVerify.OK {
		t.Fatalf("последняя попытка должна быть FAIL: %+v", sum.LastVerify)
	}
	if sum.LastVerifiedOK == nil || !sum.LastVerifiedOK.OK || sum.LastVerifiedOK.SHA256 != "aaaaaaaaaaaaaaaa" {
		t.Fatalf("последняя успешная проверка должна сохраниться: %+v", sum.LastVerifiedOK)
	}
	if sum.LastVerify.Age != "3 ч назад" {
		t.Errorf("неожиданный возраст LastVerify: %q", sum.LastVerify.Age)
	}

	raw, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "passphrase") {
		t.Error("status-файл не должен хранить passphrase")
	}
}

func TestRecordPreservesMalformedAndFutureVersionStatus(t *testing.T) {
	cases := []struct {
		name    string
		content []byte
	}{
		{"malformed", []byte("{not-valid-json")},
		{"future_version", []byte(`{"version":99,"lastVerifiedOk":{"ok":true,"entries":42}}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "backup-status.json")
			if err := os.WriteFile(p, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := RecordBackup(p, BackupRecord{Timestamp: "2026-12-30T10:00:00Z", File: "bak.enc", SHA256: "aa"}); err == nil {
				t.Fatal("RecordBackup обязан вернуть ошибку на повреждённом/новом файле")
			}
			if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, tc.content) {
				t.Fatalf("RecordBackup перезаписал файл: err=%v got=%q", err, got)
			}
			if err := RecordVerify(p, VerifyRecord{Timestamp: "2026-12-30T10:05:00Z", File: "bak.enc", OK: true}); err == nil {
				t.Fatal("RecordVerify обязан вернуть ошибку на повреждённом/новом файле")
			}
			if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, tc.content) {
				t.Fatalf("RecordVerify перезаписал файл: err=%v got=%q", err, got)
			}
		})
	}
}

func TestRecordBackupAndVerifyConcurrent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "backup-status.json")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			errs <- RecordBackup(p, BackupRecord{
				Timestamp: "2026-12-30T10:00:00Z",
				File:      "bak.enc",
				SHA256:    "aaaaaaaaaaaaaaaa",
				SizeBytes: 1024,
				Projects:  3,
				Entries:   10,
			})
		}()
		go func() {
			defer wg.Done()
			errs <- RecordVerify(p, VerifyRecord{
				Timestamp:       "2026-12-30T10:01:00Z",
				File:            "bak.enc",
				SHA256:          "aaaaaaaaaaaaaaaa",
				SizeBytes:       1024,
				OK:              true,
				Projects:        3,
				Entries:         10,
				ReadableEntries: 10,
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("конкурентная запись статуса завершилась ошибкой: %v", err)
		}
	}
	sf, err := LoadStatus(p)
	if err != nil {
		t.Fatalf("LoadStatus: %v", err)
	}
	if sf.LastBackup == nil || sf.LastVerify == nil || sf.LastVerifiedOK == nil {
		t.Fatalf("потеряно одно из обновлений при конкурентной записи: %+v", sf)
	}
}
