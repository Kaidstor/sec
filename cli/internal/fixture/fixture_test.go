package fixture

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kaidstor/sec/internal/store"
)

const testKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestValidateIsolatedRejectsUnsafeTargets(t *testing.T) {
	dir := t.TempDir()
	// Point XDG_DATA_HOME into t.TempDir() so we test default-dir rejection
	// without ever referencing or touching the real user vault.
	fakeXDG := filepath.Join(dir, "xdg-data")
	t.Setenv("XDG_DATA_HOME", fakeXDG)
	if err := os.MkdirAll(filepath.Join(fakeXDG, "sec"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Empty store path must be rejected.
	if _, _, err := ValidateIsolated("", testKeyHex); err == nil {
		t.Fatal("ожидался отказ на пустом пути")
	}

	// Empty or malformed SEC_KEY must be rejected (never falls back to Keychain).
	fresh := filepath.Join(dir, "isolated", "store.enc")
	if _, _, err := ValidateIsolated(fresh, ""); err == nil {
		t.Fatal("ожидался отказ при пустом SEC_KEY")
	}
	if _, _, err := ValidateIsolated(fresh, "deadbeef"); err == nil {
		t.Fatal("ожидался отказ при некорректном SEC_KEY")
	}

	// Default store path (under XDG_DATA_HOME/sec) must be rejected.
	defTarget := filepath.Join(fakeXDG, "sec", "store.enc")
	if _, _, err := ValidateIsolated(defTarget, testKeyHex); err == nil {
		t.Fatal("ожидался отказ на пути хранилища по умолчанию")
	}

	// Case-variant paths into the default sec directory must be rejected on
	// case-insensitive filesystems (macOS APFS / Windows NTFS).
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		caseTarget := filepath.Join(fakeXDG, "SEC", "new-vault.enc")
		if _, _, err := ValidateIsolated(caseTarget, testKeyHex); err == nil {
			t.Fatal("ожидался отказ на пути с другим регистром в рабочий каталог")
		}
		nestedCaseTarget := filepath.Join(fakeXDG, "SeC", "nested", "vault.enc")
		if _, _, err := ValidateIsolated(nestedCaseTarget, testKeyHex); err == nil {
			t.Fatal("ожидался отказ на вложенном пути с другим регистром в рабочий каталог")
		}
	}

	// Negative --file-bytes must be rejected rather than silently defaulting.
	negTarget := filepath.Join(dir, "neg-bytes", "store.enc")
	if _, err := Generate(Options{StorePath: negTarget, KeyHex: testKeyHex, FileSecrets: 1, FileBytes: -1}); err == nil {
		t.Fatal("ожидался отказ при отрицательном FileBytes")
	}
	if _, err := os.Lstat(negTarget); !os.IsNotExist(err) {
		t.Fatal("файл не должен создаваться при отрицательном FileBytes")
	}

	// Symlinked directory pointing into the default sec dir must be rejected.
	linkToDef := filepath.Join(dir, "link-to-default")
	if err := os.Symlink(filepath.Join(fakeXDG, "sec"), linkToDef); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ValidateIsolated(filepath.Join(linkToDef, "new.enc"), testKeyHex); err == nil {
		t.Fatal("ожидался отказ при записи в рабочий каталог через симлинк")
	}

	// Symlink loop must fail closed.
	loopA := filepath.Join(dir, "loopA")
	loopB := filepath.Join(dir, "loopB")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ValidateIsolated(filepath.Join(loopA, "store.enc"), testKeyHex); err == nil {
		t.Fatal("ожидался fail-closed отказ на зацикленном симлинке")
	}
}

func TestGenerateNoClobberCustomPathAndSymlink(t *testing.T) {
	dir := t.TempDir()
	customDir := filepath.Join(dir, "custom-user-vault")
	if err := os.MkdirAll(customDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := []byte("SYNTHETIC-EXISTING-VAULT-BYTES-MUST-SURVIVE-INTACT\x00\xff\x01")
	customFile := filepath.Join(customDir, "my-real-looking.enc")
	if err := os.WriteFile(customFile, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Direct target at non-standard path must be rejected; bytes untouched.
	if _, err := Generate(Options{StorePath: customFile, KeyHex: testKeyHex}); err == nil {
		t.Fatal("ожидался отказ no-clobber на существующем файле в нестандартном каталоге")
	}
	got, err := os.ReadFile(customFile)
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("байты существующего файла изменились: err=%v got=%q", err, got)
	}

	// 2. Direct symlink pointing to the non-empty file must be rejected; bytes untouched.
	fileLink := filepath.Join(dir, "vault-symlink.enc")
	if err := os.Symlink(customFile, fileLink); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(Options{StorePath: fileLink, KeyHex: testKeyHex}); err == nil {
		t.Fatal("ожидался отказ no-clobber через симлинк на существующий файл")
	}
	got, err = os.ReadFile(customFile)
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("байты файла за симлинком изменились: err=%v got=%q", err, got)
	}

	// 3. Symlinked directory pointing to customDir must also reject existing file inside.
	dirLink := filepath.Join(dir, "dir-symlink")
	if err := os.Symlink(customDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(Options{StorePath: filepath.Join(dirLink, "my-real-looking.enc"), KeyHex: testKeyHex}); err == nil {
		t.Fatal("ожидался отказ no-clobber через симлинк каталога")
	}
	got, err = os.ReadFile(customFile)
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("байты файла за симлинком каталога изменились: err=%v got=%q", err, got)
	}

	// 4. Dangling symlink at target path must also be rejected without following it.
	danglingTarget := filepath.Join(dir, "nonexistent-target.enc")
	danglingLink := filepath.Join(dir, "dangling.enc")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(Options{StorePath: danglingLink, KeyHex: testKeyHex}); err == nil {
		t.Fatal("ожидался отказ на висячем симлинке")
	}
	if _, err := os.Lstat(danglingTarget); !os.IsNotExist(err) {
		t.Fatal("генератор не должен создавать файл по висячему симлинку")
	}
}

func TestGenerateReproducibleAndIsolated(t *testing.T) {
	dir := t.TempDir()
	storeA := filepath.Join(dir, "a", "store.enc")
	storeB := filepath.Join(dir, "b", "store.enc")

	opts := Options{
		KeyHex:       testKeyHex,
		Projects:     3,
		Entries:      7,
		FileSecrets:  2,
		FileBytes:    512,
		History:      2,
		IncludeLinks: true,
		Seed:         42,
	}
	opts.StorePath = storeA
	resA, err := Generate(opts)
	if err != nil {
		t.Fatalf("Generate A: %v", err)
	}
	opts.StorePath = storeB
	resB, err := Generate(opts)
	if err != nil {
		t.Fatalf("Generate B: %v", err)
	}

	if resA.Projects != 3 || resA.RegularEntries != 7 || resA.FileSecrets != 2 ||
		resA.TextFiles != 1 || resA.BinaryFiles != 1 || resA.LinkEntries != 1 ||
		resA.HistoryVersions != 2 || resA.Entries != 10 {
		t.Fatalf("неожиданная сводка генератора: %+v", resA)
	}
	if resA.Projects != resB.Projects || resA.Entries != resB.Entries ||
		resA.FileSecrets != resB.FileSecrets || resA.HistoryVersions != resB.HistoryVersions {
		t.Fatalf("разные результаты для одинакового seed: A=%+v B=%+v", resA, resB)
	}

	key, _ := hex.DecodeString(testKeyHex)
	rep := store.InspectIntegrityAt(storeA, key, "env")
	if !rep.OK {
		t.Fatalf("сгенерированный стор не прошёл проверку целостности: %+v", rep)
	}
	if rep.Projects != 3 || rep.Entries != 10 || rep.ReadableEntries != 10 || rep.UnreadableEntries != 0 ||
		rep.FileSecrets.Total != 2 || rep.FileSecrets.Readable != 2 || rep.FileSecrets.Binary != 1 || rep.FileSecrets.Text != 1 ||
		rep.LinkEntries != 1 || rep.BrokenLinks != 0 || rep.HistoryVersions != 2 {
		t.Fatalf("неожиданный отчёт целостности: %+v", rep)
	}
	if strings.Contains(rep.Store, ".local/share/sec") {
		t.Fatalf("путь стора не изолирован: %s", rep.Store)
	}
}
