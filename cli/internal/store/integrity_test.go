package store

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateIsolatedNoClobber(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x42}, 32)
	existing := filepath.Join(dir, "existing.enc")
	want := []byte("DO-NOT-CLOBBER-SENTINEL")
	if err := os.WriteFile(existing, want, 0o600); err != nil {
		t.Fatal(err)
	}

	st := &Store{Version: 2, Projects: map[string]map[string]Secret{
		"demo": {"K": {Val: Text("v"), UpdatedAt: "2026-01-01T00:00:00Z"}},
	}}
	if err := CreateIsolated(existing, st, key); err == nil {
		t.Fatal("CreateIsolated обязан отказать на существующем файле")
	}
	got, err := os.ReadFile(existing)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("содержимое существующего файла изменилось: err=%v got=%q", err, got)
	}
}

func TestInspectIntegrityDetectsCorruptionWithoutLeakingValues(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store.enc")
	key := bytes.Repeat([]byte{0x5a}, 32)

	const (
		secretA   = "SENTINEL-ALPHA-SECRET-VALUE-9911"
		secretB   = "SENTINEL-BETA-SECRET-VALUE-8822-EXTRA"
		secretH   = "SENTINEL-HIST-SECRET-VALUE-7733-HISTORY-VER"
		secretPEM = "-----BEGIN SENTINEL PEM-----\nSUPER-SECRET-PEM-BODY\n-----END SENTINEL PEM-----"
	)
	binRaw := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33}
	binB64 := base64.StdEncoding.EncodeToString(binRaw)

	st := &Store{
		Version: 2,
		Projects: map[string]map[string]Secret{
			"app": {
				"ALPHA": {
					Val:       Text(secretA),
					UpdatedAt: "2026-01-01T00:00:00Z",
					History:   []Version{{Val: Text(secretH), UpdatedAt: "2025-12-31T00:00:00Z"}},
				},
				"BETA": {
					Val:       Text(secretB),
					UpdatedAt: "2026-01-01T00:00:00Z",
				},
				"CERT_PEM": {
					Val:       Text(secretPEM),
					UpdatedAt: "2026-01-01T00:00:00Z",
					Meta:      &Meta{Kind: "file", Filename: "cert.pem"},
				},
				"KEY_BIN": {
					Val:       Text(binB64),
					Enc:       EncB64,
					UpdatedAt: "2026-01-01T00:00:00Z",
					Meta:      &Meta{Kind: "file", Filename: "key.bin"},
				},
			},
			"web": {
				"ALPHA_LINK": {
					Val:       Text(""),
					Ref:       "app/ALPHA",
					UpdatedAt: "2026-01-01T00:00:00Z",
				},
			},
		},
	}

	if err := CreateIsolated(storePath, st, key); err != nil {
		t.Fatalf("CreateIsolated: %v", err)
	}

	// 1. Healthy store passes completely and leaks zero secret values.
	cleanRep := InspectIntegrityAt(storePath, key, "env")
	if !cleanRep.OK {
		t.Fatalf("здоровый стор должен пройти проверку: %+v", cleanRep)
	}
	if cleanRep.Projects != 2 || cleanRep.Entries != 5 || cleanRep.ReadableEntries != 5 || cleanRep.UnreadableEntries != 0 ||
		cleanRep.FileSecrets.Total != 2 || cleanRep.FileSecrets.Readable != 2 || cleanRep.FileSecrets.Binary != 1 || cleanRep.FileSecrets.Text != 1 ||
		cleanRep.HistoryVersions != 1 || cleanRep.OrphanPayloads != 0 {
		t.Fatalf("неожиданные счётчики здорового стора: %+v", cleanRep)
	}
	assertNoSecretLeaked(t, cleanRep, secretA, secretB, secretH, secretPEM, binB64)

	// 2. Corrupt ciphertext of secretA (by exact ciphertext length), delete
	// payload of secretB, and inject an orphan payload row.
	db, err := sql.Open("sqlite", "file:"+storePath+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Tamper ciphertext of ALPHA (len = nonce 24 + tag 16 + len(secretA)).
	var alphaID string
	var alphaBlob []byte
	if err := db.QueryRow("SELECT id, blob FROM sec_payload WHERE length(blob) = ?", 24+16+len(secretA)).Scan(&alphaID, &alphaBlob); err != nil {
		t.Fatalf("find ALPHA payload: %v", err)
	}
	alphaBlob[len(alphaBlob)-1] ^= 0xff
	if _, err := db.Exec("UPDATE sec_payload SET blob = ? WHERE id = ?", alphaBlob, alphaID); err != nil {
		t.Fatal(err)
	}
	// Delete payload of BETA.
	res, err := db.Exec("DELETE FROM sec_payload WHERE length(blob) = ?", 24+16+len(secretB))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("expected 1 deleted BETA payload, got %d", n)
	}
	// Insert an orphan payload row.
	if _, err := db.Exec("INSERT INTO sec_payload(id, blob) VALUES ('orphan-id-1', X'deadbeef')"); err != nil {
		t.Fatal(err)
	}

	badRep := InspectIntegrityAt(storePath, key, "env")
	if badRep.OK {
		t.Fatal("повреждённый стор не должен проходить проверку целостности")
	}
	// ALPHA (tampered), BETA (missing), and web/ALPHA_LINK (points to tampered ALPHA) are unreadable.
	if badRep.UnreadableEntries != 3 || badRep.ReadableEntries != 2 {
		t.Fatalf("ожидалось readable=2 unreadable=3, получено readable=%d unreadable=%d (%+v)",
			badRep.ReadableEntries, badRep.UnreadableEntries, badRep.Anomalies)
	}
	if badRep.OrphanPayloads != 1 {
		t.Fatalf("ожидался 1 orphan payload, получено %d", badRep.OrphanPayloads)
	}

	codes := map[string]bool{}
	for _, a := range badRep.Anomalies {
		codes[a.Code] = true
	}
	for _, wantCode := range []string{"decrypt_failed", "missing_payload", "broken_link_target", "orphan_payload"} {
		if !codes[wantCode] {
			t.Errorf("в аномалиях отсутствует код %q: %+v", wantCode, badRep.Anomalies)
		}
	}
	assertNoSecretLeaked(t, badRep, secretA, secretB, secretH, secretPEM, binB64)
}

func assertNoSecretLeaked(t *testing.T, rep IntegrityReport, secrets ...string) {
	t.Helper()
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, sec := range secrets {
		if strings.Contains(s, sec) {
			t.Fatalf("отчёт целостности утёк секретное значение!")
		}
	}
}
