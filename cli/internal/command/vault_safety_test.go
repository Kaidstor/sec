package command

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFixtureCLIGuardsAndNoClobber(t *testing.T) {
	dir := cliEnv(t)

	// 1. Even with SEC_STORE set by cliEnv, `sec fixture` without explicit --store must refuse.
	if r := secProc(t, "", "fixture", "--json"); r.code == 0 {
		t.Fatalf("fixture без --store обязан отказать, а не брать SEC_STORE из env: %+v", r)
	}

	// 2. Non-empty file at non-standard path must be rejected and bytes preserved.
	customFile := filepath.Join(dir, "custom-vault", "vault.enc")
	if err := os.MkdirAll(filepath.Dir(customFile), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := []byte("CUSTOM-NONEMPTY-SYNTHETIC-VAULT-BYTES\n\x00\xfe")
	if err := os.WriteFile(customFile, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := secProc(t, "", "fixture", "--store", customFile, "--json"); r.code == 0 {
		t.Fatalf("fixture обязан отказать в перезаписи существующего файла: %+v", r)
	}
	if got, err := os.ReadFile(customFile); err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("существующий файл был изменён: err=%v", err)
	}

	// 3. Symlink pointing to the non-empty file must be rejected and target bytes preserved.
	symlinkFile := filepath.Join(dir, "vault-link.enc")
	if err := os.Symlink(customFile, symlinkFile); err != nil {
		t.Fatal(err)
	}
	if r := secProc(t, "", "fixture", "--store", symlinkFile, "--json"); r.code == 0 {
		t.Fatalf("fixture обязан отказать в перезаписи через симлинк: %+v", r)
	}
	if got, err := os.ReadFile(customFile); err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("целевой файл симлинка был изменён: err=%v", err)
	}

	// 4. Empty SEC_KEY must refuse without creating file or touching Keychain.
	brandNew := filepath.Join(dir, "fresh", "store.enc")
	t.Setenv("SEC_KEY", "")
	if r := secProc(t, "", "fixture", "--store", brandNew, "--json"); r.code == 0 {
		t.Fatalf("fixture с пустым SEC_KEY обязан отказать: %+v", r)
	}
	if _, err := os.Lstat(brandNew); !os.IsNotExist(err) {
		t.Fatal("файл не должен создаваться при отказе изоляции")
	}
}

func TestVaultSafetyEndToEnd(t *testing.T) {
	dir := cliEnv(t)
	storePath := filepath.Join(dir, "isolated-vault.enc")
	t.Setenv("SEC_STORE", storePath)
	const testPass = "synthetic-test-passphrase-12345"
	t.Setenv("SEC_PASSPHRASE", testPass)

	// 1. Generate synthetic vault via CLI.
	r := secProc(t, "", "fixture", "--store", storePath, "--projects", "3", "--entries", "6", "--files", "2", "--history", "2", "--seed", "7", "--json")
	if r.code != 0 {
		t.Fatalf("fixture: %+v", r)
	}
	env := decodeEnvelope(t, r.stdout)
	fdata := env["data"].(map[string]any)
	if fdata["projects"] != float64(3) || fdata["entries"] != float64(9) || fdata["fileSecrets"] != float64(2) {
		t.Fatalf("неожиданная сводка fixture: %v", fdata)
	}

	// Add a known sentinel secret so we can prove zero value leakage across all reports.
	const sentinelVal = "TOP-SECRET-SYNTHETIC-SENTINEL-DO-NOT-LEAK-42"
	if r := secProc(t, sentinelVal, "set", "synth-app-01/SENTINEL_KEY"); r.code != 0 {
		t.Fatalf("set sentinel: %+v", r)
	}

	// 2. Integrity report on healthy store.
	r = secProc(t, "", "check", "--integrity", "--json")
	if r.code != 0 {
		t.Fatalf("check --integrity: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, sentinelVal, testPass)
	ic := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if ic["ok"] != true || ic["projects"] != float64(3) || ic["entries"] != float64(10) ||
		ic["readableEntries"] != float64(10) || ic["unreadableEntries"] != float64(0) {
		t.Fatalf("неожиданный integrity report: %v", ic)
	}

	// 3. Create backup.
	bakPath := filepath.Join(dir, "vault-backup.enc")
	r = secProc(t, "", "backup", "--file", bakPath, "--json")
	if r.code != 0 {
		t.Fatalf("backup: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, sentinelVal, testPass)

	// Capture active vault bytes and mtime before isolated restore verification.
	beforeBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	beforeStat, err := os.Stat(storePath)
	if err != nil {
		t.Fatal(err)
	}

	// 4. Isolated restore verify on valid backup.
	r = secProc(t, "", "backup", "verify", bakPath, "--json")
	if r.code != 0 {
		t.Fatalf("backup verify valid: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, sentinelVal, testPass)
	vr := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if vr["ok"] != true || vr["countsMatch"] != true || vr["isolatedTempCleaned"] != true {
		t.Fatalf("неожиданный результат backup verify: %v", vr)
	}
	vint := vr["integrity"].(map[string]any)
	if vint["store"] == storePath {
		t.Fatalf("backup verify не должен проверять активное хранилище напрямую: %v", vint["store"])
	}
	// Verify active vault was completely untouched.
	afterBytes, err := os.ReadFile(storePath)
	if err != nil || !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("активное хранилище изменилось после backup verify")
	}
	afterStat, err := os.Stat(storePath)
	if err != nil || !afterStat.ModTime().Equal(beforeStat.ModTime()) {
		t.Fatalf("mtime активного хранилища изменился после backup verify")
	}

	// 5. Status shows verified latest backup.
	r = secProc(t, "", "backup", "status", "--json")
	if r.code != 0 {
		t.Fatalf("backup status: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, sentinelVal, testPass)
	stData := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if stData["latestBackupVerified"] != true {
		t.Fatalf("ожидалось latestBackupVerified=true: %v", stData)
	}

	// 6. Tampered backup must fail isolated verify and leave active vault untouched.
	tamperedPath := filepath.Join(dir, "vault-backup-tampered.enc")
	rawBak, err := os.ReadFile(bakPath)
	if err != nil {
		t.Fatal(err)
	}
	rawBak[len(rawBak)-1] ^= 0xff
	if err := os.WriteFile(tamperedPath, rawBak, 0o600); err != nil {
		t.Fatal(err)
	}
	r = secProc(t, "", "backup", "verify", tamperedPath, "--json")
	if r.code == 0 {
		t.Fatalf("подменённый бэкап не должен проходить verify: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, sentinelVal, testPass)
	afterTamperBytes, err := os.ReadFile(storePath)
	if err != nil || !bytes.Equal(beforeBytes, afterTamperBytes) {
		t.Fatal("активное хранилище изменилось после неудачного backup verify")
	}

	// 7. Status now shows failed latest verify while preserving last successful verified restore.
	r = secProc(t, "", "backup", "status", "--json")
	if r.code != 0 {
		t.Fatalf("backup status after fail: %+v", r)
	}
	stData = decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	lastV := stData["lastVerify"].(map[string]any)
	lastOK := stData["lastVerifiedOk"].(map[string]any)
	if lastV["ok"] != false || lastOK["ok"] != true {
		t.Fatalf("ожидалось lastVerify.ok=false и lastVerifiedOk.ok=true: %v", stData)
	}
	statusBytes, err := os.ReadFile(filepath.Join(dir, "backup-status.json"))
	if err != nil {
		t.Fatal(err)
	}
	assertNoLeaks(t, string(statusBytes), sentinelVal, testPass)

	// 8. Corrupt one payload in isolated store; `sec check --integrity` must exit non-zero without leaking values.
	db, err := sql.Open("sqlite", "file:"+storePath+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec("DELETE FROM sec_payload WHERE length(blob) = ?", 24+16+len(sentinelVal))
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("ожидалось удаление 1 payload, удалено %d", n)
	}

	r = secProc(t, "", "check", "--integrity", "--json")
	if r.code == 0 {
		t.Fatalf("повреждённый стор обязан вернуть ненулевой код выхода: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, sentinelVal, testPass)
	var badEnv struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &badEnv); err != nil {
		t.Fatalf("json parse: %v (%s)", err, r.stdout)
	}
	if badEnv.Data["ok"] != false || badEnv.Data["unreadableEntries"].(float64) < 1 {
		t.Fatalf("ожидалась аномалия целостности: %v", badEnv.Data)
	}
}

func assertNoLeaks(t *testing.T, text string, forbidden ...string) {
	t.Helper()
	for _, s := range forbidden {
		if strings.Contains(text, s) {
			t.Fatalf("обнаружена утечка чувствительных данных в выводе")
		}
	}
}
