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

func isolatedCLIEnv(t *testing.T) string {
	t.Helper()
	dir := cliEnv(t)
	t.Setenv("SEC_NO_AGENT", "1")
	return dir
}

func sliceStrings(t *testing.T, v any) []string {
	t.Helper()
	raw, ok := v.([]any)
	if !ok {
		t.Fatalf("ожидался []any, получено %T (%v)", v, v)
	}
	out := make([]string, len(raw))
	for i, it := range raw {
		out[i] = it.(string)
	}
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRestoreDryRunPlanIsolationAndErrors(t *testing.T) {
	dir := isolatedCLIEnv(t)
	const (
		pass          = "synthetic-dry-run-passphrase-99"
		canarySame    = "CANARY-SAME-VALUE-0001"
		canaryOld     = "CANARY-CURRENT-OLD-0002"
		canaryNew     = "CANARY-BACKUP-NEW-0003"
		canaryAdded   = "CANARY-BACKUP-ADDED-0004"
		canaryParent  = "CANARY-PARENT-LINK-0005"
		canaryOwnLink = "CANARY-CURRENT-OWN-0006"
		canaryLocal   = "CANARY-LOCAL-ONLY-0007"
	)
	allCanaries := []string{pass, canarySame, canaryOld, canaryNew, canaryAdded, canaryParent, canaryOwnLink, canaryLocal}
	t.Setenv("SEC_PASSPHRASE", pass)

	// 1. Build source store and create verified backup with `sec backup --file ... --verify`.
	srcDir := filepath.Join(dir, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEC_STORE", filepath.Join(srcDir, "store.enc"))
	for _, tc := range [][2]string{
		{"app/UNCHANGED", canarySame},
		{"app/UPDATED", canaryNew},
		{"app/ADDED", canaryAdded},
		{"shared/PARENT", canaryParent},
	} {
		if r := secProc(t, tc[1], "set", tc[0]); r.code != 0 {
			t.Fatalf("set %s: %+v", tc[0], r)
		}
	}
	if r := secProc(t, "", "link", "app/LINK_CONFLICT", "shared/PARENT"); r.code != 0 {
		t.Fatalf("link: %+v", r)
	}

	bakPath := filepath.Join(dir, "verified-backup.enc")
	r := secProc(t, "", "backup", "--file", bakPath, "--verify", "--json")
	if r.code != 0 {
		t.Fatalf("backup --verify: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, allCanaries...)
	bdata := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if bdata["verified"] != true {
		t.Fatalf("ожидалось verified=true: %v", bdata)
	}
	bver := bdata["verification"].(map[string]any)
	if bver["ok"] != true || bver["countsMatch"] != true || bver["modelMatch"] != true || bver["isolatedTempCleaned"] != true {
		t.Fatalf("неожиданный блок verification: %v", bver)
	}

	// Verify backup status recorded both backup and verify.
	r = secProc(t, "", "backup", "status", "--json")
	if r.code != 0 {
		t.Fatalf("backup status: %+v", r)
	}
	stData := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if stData["latestBackupVerified"] != true {
		t.Fatalf("backup --verify обязан обновить lastVerify / latestBackupVerified: %v", stData)
	}
	if lastV, ok := stData["lastVerify"].(map[string]any); !ok || lastV["ok"] != true {
		t.Fatalf("ожидался lastVerify.ok=true: %v", stData)
	}

	// 2. Build active target store with conflicting/local/unchanged keys.
	curDir := filepath.Join(dir, "cur")
	if err := os.MkdirAll(curDir, 0o700); err != nil {
		t.Fatal(err)
	}
	curStore := filepath.Join(curDir, "store.enc")
	t.Setenv("SEC_STORE", curStore)
	for _, tc := range [][2]string{
		{"app/UNCHANGED", canarySame},
		{"app/UPDATED", canaryOld},
		{"app/LOCAL_ONLY", canaryLocal},
		{"shared/PARENT", canaryParent},
		{"app/LINK_CONFLICT", canaryOwnLink},
	} {
		if r := secProc(t, tc[1], "set", tc[0]); r.code != 0 {
			t.Fatalf("cur set %s: %+v", tc[0], r)
		}
	}

	beforeBytes, err := os.ReadFile(curStore)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(curDir, "audit.jsonl")
	beforeAudit, _ := os.ReadFile(auditPath)

	// 3. Dry-run merge (--json and --human).
	r = secProc(t, "", "restore", "--file", bakPath, "--dry-run", "--json")
	if r.code != 0 {
		t.Fatalf("restore --dry-run merge json: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, allCanaries...)
	md := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if md["dryRun"] != true || md["mode"] != "merge" || md["ok"] != true || md["currentStore"] != "present" {
		t.Fatalf("неожиданная шапка merge dry-run: %v", md)
	}
	mplan := md["plan"].(map[string]any)
	if !equalStringSlices(sliceStrings(t, mplan["added"]), []string{"app/ADDED"}) ||
		!equalStringSlices(sliceStrings(t, mplan["updated"]), []string{"app/UPDATED"}) ||
		!equalStringSlices(sliceStrings(t, mplan["skipped"]), []string{"app/LINK_CONFLICT"}) ||
		!equalStringSlices(sliceStrings(t, mplan["removed"]), []string{}) ||
		mplan["unchanged"] != float64(2) {
		t.Fatalf("неверный план merge dry-run: %v", mplan)
	}

	rh := secProc(t, "", "restore", "--file", bakPath, "--dry-run", "--human")
	if rh.code != 0 {
		t.Fatalf("restore --dry-run merge human: %+v", rh)
	}
	assertNoLeaks(t, rh.stdout+rh.stderr, allCanaries...)
	if !strings.Contains(rh.stdout, "app/ADDED") || !strings.Contains(rh.stdout, "app/UPDATED") || !strings.Contains(rh.stdout, "app/LINK_CONFLICT") {
		t.Fatalf("human-вывод merge dry-run не содержит ожидаемых ключей:\n%s", rh.stdout)
	}

	// 4. Dry-run --replace (--json and --human).
	r = secProc(t, "", "restore", "--file", bakPath, "--dry-run", "--replace", "--json")
	if r.code != 0 {
		t.Fatalf("restore --dry-run replace json: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, allCanaries...)
	rd := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if rd["mode"] != "replace" || rd["ok"] != true || rd["currentStore"] != "present" {
		t.Fatalf("неожиданная шапка replace dry-run: %v", rd)
	}
	rplan := rd["plan"].(map[string]any)
	if !equalStringSlices(sliceStrings(t, rplan["added"]), []string{"app/ADDED"}) ||
		!equalStringSlices(sliceStrings(t, rplan["updated"]), []string{"app/LINK_CONFLICT", "app/UPDATED"}) ||
		!equalStringSlices(sliceStrings(t, rplan["removed"]), []string{"app/LOCAL_ONLY"}) ||
		!equalStringSlices(sliceStrings(t, rplan["skipped"]), []string{}) ||
		rplan["unchanged"] != float64(2) {
		t.Fatalf("неверный план replace dry-run: %v", rplan)
	}

	rh = secProc(t, "", "restore", "--file", bakPath, "--dry-run", "--replace", "--human")
	if rh.code != 0 {
		t.Fatalf("restore --dry-run replace human: %+v", rh)
	}
	assertNoLeaks(t, rh.stdout+rh.stderr, allCanaries...)
	if !strings.Contains(rh.stdout, "app/LOCAL_ONLY") {
		t.Fatalf("human-вывод replace dry-run не показывает удаляемый ключ:\n%s", rh.stdout)
	}

	// Active store bytes and audit.jsonl must be completely unchanged.
	afterBytes, err := os.ReadFile(curStore)
	if err != nil || !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatal("рабочий стор изменился после restore --dry-run")
	}
	afterAudit, _ := os.ReadFile(auditPath)
	if !bytes.Equal(beforeAudit, afterAudit) {
		t.Fatal("audit.jsonl изменился после restore --dry-run")
	}

	// 5. Clean machine (non-existent SEC_STORE, no SEC_KEY) -> exit 0, currentStore="absent".
	cleanDir := filepath.Join(dir, "clean-machine")
	cleanStore := filepath.Join(cleanDir, "store.enc")
	t.Setenv("SEC_STORE", cleanStore)
	t.Setenv("SEC_KEY", "")
	r = secProc(t, "", "restore", "--file", bakPath, "--dry-run", "--json")
	if r.code != 0 {
		t.Fatalf("restore --dry-run на чистой машине должен возвращать 0: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, allCanaries...)
	cd := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if cd["currentStore"] != "absent" || cd["ok"] != true {
		t.Fatalf("ожидалось currentStore=absent и ok=true: %v", cd)
	}
	if _, err := os.Stat(cleanStore); !os.IsNotExist(err) {
		t.Fatal("restore --dry-run не должен создавать отсутствующий SEC_STORE")
	}

	// 6. Unavailable current store (unreadable/corrupt existing file) -> exit 0 with warning.
	badCur := filepath.Join(dir, "unreadable-cur", "store.enc")
	if err := os.MkdirAll(filepath.Dir(badCur), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badCur, []byte("not-a-valid-store"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEC_STORE", badCur)
	t.Setenv("SEC_KEY", strings.Repeat("cd", 32))
	r = secProc(t, "", "restore", "--file", bakPath, "--dry-run", "--json")
	if r.code != 0 {
		t.Fatalf("restore --dry-run при недоступном текущем сторе должен возвращать 0: %+v", r)
	}
	unavailEnv := decodeEnvelope(t, r.stdout)
	ud := unavailEnv["data"].(map[string]any)
	if ud["currentStore"] != "unavailable" || ud["ok"] != true {
		t.Fatalf("ожидалось currentStore=unavailable и ok=true: %v", ud)
	}
	if w, ok := unavailEnv["warning"].([]any); !ok || len(w) == 0 {
		t.Fatalf("ожидалось предупреждение при недоступном текущем сторе: %v", unavailEnv)
	}

	// 7. Wrong passphrase and corrupted backup -> exit 2, error.kind="auth".
	t.Setenv("SEC_STORE", curStore)
	t.Setenv("SEC_PASSPHRASE", "wrong-passphrase-12345")
	r = secProc(t, "", "restore", "--file", bakPath, "--dry-run", "--json")
	if r.code != 2 {
		t.Fatalf("неверная passphrase должна вернуть код 2: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, allCanaries...)
	var errEnv struct {
		Error *struct {
			Kind string `json:"kind"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &errEnv); err != nil || errEnv.Error == nil || errEnv.Error.Kind != "auth" {
		t.Fatalf("ожидалась ошибка kind=auth при неверной passphrase: %s", r.stdout)
	}

	t.Setenv("SEC_PASSPHRASE", pass)
	corruptBak := filepath.Join(dir, "corrupt-backup.enc")
	raw, err := os.ReadFile(bakPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(corruptBak, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r = secProc(t, "", "restore", "--file", corruptBak, "--dry-run", "--json")
	if r.code != 2 {
		t.Fatalf("битый бэкап должен вернуть код 2: %+v", r)
	}
	errEnv.Error = nil
	if err := json.Unmarshal([]byte(r.stdout), &errEnv); err != nil || errEnv.Error == nil || errEnv.Error.Kind != "auth" {
		t.Fatalf("ожидалась ошибка kind=auth на битом файле: %s", r.stdout)
	}
}

func TestDoctorVerifyPayloadsDetectsCorruptionWithoutLeaks(t *testing.T) {
	dir := isolatedCLIEnv(t)
	storePath := filepath.Join(dir, "doctor-vault.enc")
	t.Setenv("SEC_STORE", storePath)

	r := secProc(t, "", "fixture", "--store", storePath, "--projects", "2", "--entries", "4", "--files", "2", "--history", "1", "--seed", "11", "--json")
	if r.code != 0 {
		t.Fatalf("fixture: %+v", r)
	}
	const canary = "DOCTOR-PAYLOAD-CANARY-SECRET-VALUE-999"
	if r := secProc(t, canary, "set", "synth-app-01/CANARY"); r.code != 0 {
		t.Fatalf("set canary: %+v", r)
	}

	// Healthy store: `sec doctor --verify-payloads` exits 0 with integrity.ok=true.
	r = secProc(t, "", "doctor", "--verify-payloads", "--json")
	if r.code != 0 {
		t.Fatalf("doctor --verify-payloads на здоровом сторе: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, canary)
	okData := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if okData["problems"] != float64(0) {
		t.Fatalf("ожидалось 0 проблем: %v", okData)
	}
	okInt, ok := okData["integrity"].(map[string]any)
	if !ok || okInt["ok"] != true {
		t.Fatalf("ожидался integrity.ok=true: %v", okData)
	}

	// Corrupt one payload in SQLite by flipping its last ciphertext byte.
	db, err := sql.Open("sqlite", "file:"+storePath+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	var pid string
	var blob []byte
	if err := db.QueryRow("SELECT id, blob FROM sec_payload WHERE length(blob) = ?", 24+16+len(canary)).Scan(&pid, &blob); err != nil {
		db.Close()
		t.Fatalf("поиск payload канарейки: %v", err)
	}
	blob[len(blob)-1] ^= 0xff
	if _, err := db.Exec("UPDATE sec_payload SET blob = ? WHERE id = ?", blob, pid); err != nil {
		db.Close()
		t.Fatalf("повреждение payload: %v", err)
	}
	db.Close()

	// Without --verify-payloads, fast catalog-only `sec doctor` does not decrypt payloads.
	r = secProc(t, "", "doctor", "--json")
	if r.code != 0 {
		t.Fatalf("обычный doctor без --verify-payloads не должен расшифровывать payload: %+v", r)
	}
	fastData := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if _, hasInt := fastData["integrity"]; hasInt {
		t.Fatalf("обычный doctor не должен возвращать блок integrity: %v", fastData)
	}

	// With --verify-payloads, doctor catches the corrupted payload and leaks nothing.
	r = secProc(t, "", "doctor", "--verify-payloads", "--json")
	if r.code != 1 {
		t.Fatalf("doctor --verify-payloads на повреждённом payload обязан вернуть код 1: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, canary)
	var badEnv struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &badEnv); err != nil {
		t.Fatalf("json parse: %v (%s)", err, r.stdout)
	}
	if badEnv.Data["problems"].(float64) < 1 {
		t.Fatalf("ожидалось problems >= 1: %v", badEnv.Data)
	}
	badInt := badEnv.Data["integrity"].(map[string]any)
	if badInt["ok"] != false || badInt["unreadableEntries"].(float64) < 1 {
		t.Fatalf("ожидалось integrity.ok=false и unreadableEntries>=1: %v", badInt)
	}
}

func TestBackupVerifyFlagFailureReportsAnomaliesWithoutLeaks(t *testing.T) {
	dir := isolatedCLIEnv(t)
	const (
		pass   = "synthetic-verify-fail-pass-12345"
		canary = "CANARY-BROKEN-LINK-STORE-SECRET-777"
	)
	t.Setenv("SEC_PASSPHRASE", pass)

	if r := secProc(t, canary, "set", "app/KEEP"); r.code != 0 {
		t.Fatalf("set KEEP: %+v", r)
	}
	if r := secProc(t, "temp-target-val", "set", "app/TARGET"); r.code != 0 {
		t.Fatalf("set TARGET: %+v", r)
	}
	if r := secProc(t, "", "link", "app/BROKEN", "app/TARGET"); r.code != 0 {
		t.Fatalf("link: %+v", r)
	}
	// Remove target so app/BROKEN becomes a dangling link; backup succeeds, isolated verify must fail.
	if r := secProc(t, "", "rm", "app/TARGET"); r.code != 0 {
		t.Fatalf("rm TARGET: %+v", r)
	}

	bakPath := filepath.Join(dir, "broken-link-backup.enc")
	r := secProc(t, "", "backup", "--file", bakPath, "--verify", "--json")
	if r.code != 1 {
		t.Fatalf("backup --verify с битой ссылкой обязан вернуть код 1: %+v", r)
	}
	assertNoLeaks(t, r.stdout+r.stderr, canary, pass)

	var env struct {
		Exit    int            `json:"exit"`
		Data    map[string]any `json:"data"`
		Warning []string       `json:"warning"`
		Error   any            `json:"error"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &env); err != nil {
		t.Fatalf("json parse: %v (%s)", err, r.stdout)
	}
	if env.Exit != 1 || env.Error != nil {
		t.Fatalf("ожидались exit=1 и error=null: %+v", env)
	}
	if env.Data["verified"] != false {
		t.Fatalf("ожидалось data.verified=false: %v", env.Data)
	}
	ver := env.Data["verification"].(map[string]any)
	if ver["ok"] != false {
		t.Fatalf("ожидалось verification.ok=false: %v", ver)
	}
	integ := ver["integrity"].(map[string]any)
	anomalies, ok := integ["anomalies"].([]any)
	if !ok || len(anomalies) == 0 {
		t.Fatalf("ожидался непустой список data.verification.integrity.anomalies: %v", integ)
	}

	r = secProc(t, "", "backup", "status", "--json")
	if r.code != 0 {
		t.Fatalf("backup status: %+v", r)
	}
	stData := decodeEnvelope(t, r.stdout)["data"].(map[string]any)
	if stData["lastBackup"] == nil {
		t.Fatalf("ожидался сохранённый lastBackup: %v", stData)
	}
	lastV := stData["lastVerify"].(map[string]any)
	if lastV["ok"] != false || stData["latestBackupVerified"] != false {
		t.Fatalf("ожидались lastVerify.ok=false и latestBackupVerified=false: %v", stData)
	}
	statusBytes, err := os.ReadFile(filepath.Join(dir, "backup-status.json"))
	if err != nil {
		t.Fatal(err)
	}
	assertNoLeaks(t, string(statusBytes), canary, pass)
}

func assertNoLeaks(t *testing.T, text string, forbidden ...string) {
	t.Helper()
	for _, s := range forbidden {
		if strings.Contains(text, s) {
			t.Fatalf("обнаружена утечка чувствительных данных в выводе")
		}
	}
}
