package command

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kaidstor/sec/internal/store"
)

// Файловые секреты (PEM-ключи) многострочные — построчный матчинг их никогда
// не найдёт, scan обязан искать их по тексту целиком.
func TestScanReaderMultiline(t *testing.T) {
	pem := "-----BEGIN KEY-----\nAAAA\nBBBB\n-----END KEY-----\n"
	values := map[string][]string{
		pem:                        {"app/TLS_KEY"},
		"single-line-secret-value": {"app/TOKEN"},
	}
	text := "header\n" + pem + "tail single-line-secret-value\n"

	leaks := scanReader("t.txt", strings.NewReader(text), values)
	got := map[string]string{}
	for _, l := range leaks {
		got[l.loc] = strings.Join(l.refs, ",")
	}
	if got["t.txt:2"] != "app/TLS_KEY" {
		t.Errorf("многострочный секрет со строки 2 не найден: %v", got)
	}
	if got["t.txt:6"] != "app/TOKEN" {
		t.Errorf("однострочный секрет на строке 6 не найден: %v", got)
	}
}

// Вставленный без финального перевода строки файл — тоже утечка.
func TestScanReaderMultilineNoTrailingNewline(t *testing.T) {
	pem := "-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n"
	leaks := scanReader("x", strings.NewReader("-----BEGIN KEY-----\nAAAA\n-----END KEY-----"),
		map[string][]string{pem: {"app/KEY"}})
	if len(leaks) != 1 || leaks[0].loc != "x:1" {
		t.Errorf("ожидалась одна утечка x:1, получено %+v", leaks)
	}
}

// Бинарный секрет в сторе лежит base64, а на диск утекает исходными байтами —
// scanData обязан находить сами байты, в том числе внутри бинарного файла
// (построчный текстовый скан такой файл пропускает целиком).
func TestScanDataBinary(t *testing.T) {
	raw := string([]byte{0x30, 0x82, 0x00, 0x01, 0xFF, 0xFE, 0x42, 0x99})
	bins := map[string][]string{raw: {"keys/P12"}}

	leaked := append([]byte("мусор до "), append([]byte(raw), []byte(" и после")...)...)
	leaks := scanData("keys.p12", leaked, nil, bins)
	if len(leaks) != 1 || leaks[0].loc != "keys.p12" || leaks[0].refs[0] != "keys/P12" {
		t.Errorf("бинарная утечка не найдена: %+v", leaks)
	}

	if leaks := scanData("clean.bin", []byte{0x00, 0x01, 0x02}, nil, bins); len(leaks) != 0 {
		t.Errorf("ложное срабатывание на чистом бинарнике: %+v", leaks)
	}
}

// Текстовый файл сканируется и на текстовые значения, и на бинарные байты
// (бинарь могли вклеить глубже первых 512 байт «текста»).
func TestScanDataMixed(t *testing.T) {
	raw := string([]byte{0xC3, 0x28, 0x00, 0x01}) // невалидный UTF-8 + NUL
	values := map[string][]string{"plain-secret-value": {"app/TOKEN"}}
	bins := map[string][]string{raw: {"keys/BLOB"}}

	data := []byte(strings.Repeat("padding line\n", 50) + "x plain-secret-value y\n" + raw)
	leaks := scanData("mix.txt", data, values, bins)
	got := map[string]bool{}
	for _, l := range leaks {
		got[strings.Join(l.refs, ",")] = true
	}
	if !got["keys/BLOB"] || !got["app/TOKEN"] {
		t.Errorf("ожидались обе утечки (текстовая и бинарная): %+v", leaks)
	}
}

// collectBinaryValues декодирует base64 и учитывает историю (~prev).
func TestCollectBinaryValues(t *testing.T) {
	raw, old := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}, []byte{0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9, 0xF8}
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	st := &store.Store{Projects: map[string]map[string]store.Secret{
		"keys": {
			"P12": {Val: store.Text(b64(raw)), Enc: store.EncB64,
				History: []store.Version{{Val: store.Text(b64(old)), Enc: store.EncB64, UpdatedAt: "2026-01-01T00:00:00Z"}}},
			"TXT": {Val: store.Text("просто текстовое значение")},
		},
	}}
	bins, b64s := collectBinaryValues(st, storeScope{minLen: 4})
	if len(bins) != 1 || bins[string(raw)] == nil {
		t.Errorf("ожидались только текущие сырые байты: %v ключей", len(bins))
	}
	if len(b64s) != 1 || b64s[b64(raw)][0] != "keys/P12" {
		t.Errorf("ожидался base64 текущего ключа: %+v", b64s)
	}
	bins, _ = collectBinaryValues(st, storeScope{minLen: 4, withHistory: true})
	if len(bins) != 2 || bins[string(old)][0] != "keys/P12~prev" {
		t.Errorf("история должна попадать с ~prev: %+v", refsOf(bins))
	}
	if bins, b64s := collectBinaryValues(st, storeScope{minLen: 100, withHistory: true}); len(bins) != 0 || len(b64s) != 0 {
		t.Errorf("короче minLen — отбрасывается: %v / %v", refsOf(bins), refsOf(b64s))
	}
}

// kind: config — не секрет, а настройка: в scan/redact она даёт ложные
// срабатывания на каждом втором файле проекта. Вернуть в поиск — --include-config.
func TestCollectStoreValuesSkipsConfig(t *testing.T) {
	st := &store.Store{Projects: map[string]map[string]store.Secret{
		"whois": {
			"API_TOKEN": {Val: store.Text("supersecretvalue123")},
			"PROVIDERS": {Val: store.Text("whoxy,ripe,domaintools"), Meta: &store.Meta{Kind: store.KindConfig}},
		},
	}}
	values, skips := collectStoreValues(st, storeScope{minLen: 8})
	if _, found := values["whoxy,ripe,domaintools"]; found {
		t.Error("конфиг не должен искаться как секрет")
	}
	if _, found := values["supersecretvalue123"]; !found {
		t.Error("обычный секрет должен остаться в поиске")
	}
	if skips.config != 1 {
		t.Errorf("пропущенные конфиги считаются отдельно: %+v", skips)
	}

	values, skips = collectStoreValues(st, storeScope{minLen: 8, includeConfig: true})
	if _, found := values["whoxy,ripe,domaintools"]; !found || skips.config != 0 {
		t.Errorf("--include-config должен возвращать конфиг в поиск: %+v", skips)
	}
}

func refsOf(m map[string][]string) [][]string {
	var out [][]string
	for _, refs := range m {
		out = append(out, refs)
	}
	return out
}

func TestScanStagedBinariesBatch(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git не найден")
	}
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	raw := []byte{0x30, 0x82, 0x00, 0x01, 0xFF, 0xFE, 0x42, 0x99}
	_ = os.WriteFile(filepath.Join(dir, "clean.bin"), []byte{0x00, 0x01, 0x02, 0x03}, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "leaked.bin"), append([]byte("head"), raw...), 0o600)
	runGit("add", "clean.bin", "leaked.bin")

	t.Chdir(dir)
	sm := newScanMatcher(nil, map[string][]string{string(raw): {"keys/P12"}}, nil)
	leaks := sm.scanStagedBinaries()
	if len(leaks) != 1 || leaks[0].loc != "leaked.bin" || leaks[0].refs[0] != "keys/P12" {
		t.Fatalf("ожидалась одна бинарная утечка в leaked.bin, получено: %+v", leaks)
	}
}

func TestScanMultilineDuplicateRefsAndBinaryBase64(t *testing.T) {
	pemA := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----"
	pemB := pemA + "\n"
	pemC := pemA + "\r\n"
	raw := []byte{0x30, 0x82, 0x01, 0x02, 0xFF, 0xEE, 0xDD, 0xCC}
	b64 := base64.StdEncoding.EncodeToString(raw)

	sm := newScanMatcher(
		map[string][]string{pemA: {"a/PEM"}, pemB: {"b/PEM"}, pemC: {"c/PEM"}},
		map[string][]string{string(raw): {"keys/P12"}},
		map[string][]string{b64: {"keys/P12"}},
	)
	text := "header\n" + pemA + "\nk8s: " + b64 + "\n"
	leaks := sm.scanData("secret.yaml", []byte(text))

	var allRefs []string
	for _, l := range leaks {
		allRefs = append(allRefs, l.refs...)
	}
	got := strings.Join(dedupe(allRefs), ",")
	for _, want := range []string{"a/PEM", "b/PEM", "c/PEM", "keys/P12"} {
		if !strings.Contains(got, want) {
			t.Errorf("в утечках потерян %s: got=%q (%+v)", want, got, leaks)
		}
	}
}
