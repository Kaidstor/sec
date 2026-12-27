package command

// Скан на утечку: ищет сохранённые значения секретов в файлах/тексте/диффе,
// чтобы поймать секрет до того, как он уедет в git-коммит, лог или чат.
// Печатает только место находки и имя ключа — само значение никогда.
// Ненулевой код при находках делает его пригодным как pre-commit хук / CI-гейт.
//
//	sec scan path/ file.env         просканировать файлы и каталоги
//	sec scan -                      просканировать stdin
//	sec scan --staged               просканировать git diff --cached (добавленные строки)

import (
	"github.com/kaidstor/sec/internal/store"

	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const scanMaxFileBytes = 8 << 20 // не читаем файлы крупнее 8 МБ

type leak struct {
	loc  string // path:line или "stdin:line"
	refs []string
}

// scanLeak — находка в data конверта: место и имена ключей, без значений.
type scanLeak struct {
	Loc  string   `json:"loc"`
	Refs []string `json:"refs"`
}

// maxRedactB64Bytes — потолок размера base64-значения бинарного секрета,
// включаемого в Ахо–Корасик redact: мелкие .p12/ключи (например, в k8s YAML)
// вычищаются, а многомегабайтные файлы не раздувают бор автомата.
const maxRedactB64Bytes = 64 << 10

// storeScope — что из стора берут в поиск scan и redact.
type storeScope struct {
	minLen        int
	withHistory   bool
	includeConfig bool // ключи kind: config — по умолчанию не ищем (это не секреты)
	maxBinaryB64  int  // если > 0: включать enc=b64 короче порога в текстовый поиск, остальные считать в skips.binary
}

// scanSkips — что и почему не попало в поиск (для сообщений в stderr).
type scanSkips struct{ short, config, binary int }

// collectStoreValues собирает карту «значение → ключи, которым оно принадлежит»
// из всех собственных секретов стора (ссылки пропускаются — значение у родителя,
// там и ищется). Значения короче minLen отбрасываются как шум, значения
// kind: config — как несекретные (это настройки: endpoint, размер кэша). При
// withHistory включаются и прошлые значения из истории (ref получает суффикс
// ~prev). Общий сбор для scan (поиск утечек) и redact (чистка текста).
func collectStoreValues(st *store.Store, sc storeScope) (map[string][]string, scanSkips) {
	values := map[string][]string{}
	var skips scanSkips
	add := func(v store.Value, enc, ref string) {
		if enc == store.EncB64 {
			if sc.maxBinaryB64 <= 0 {
				return // в scan бинарные секреты (сырые байты и base64) собирает collectBinaryValues
			}
			if v.Chars() > sc.maxBinaryB64 {
				skips.binary++
				return
			}
		}
		if v.Chars() < sc.minLen { // короткие отсеиваются по каталогу, без расшифровки
			skips.short++
			return
		}
		val := mustText(v)
		values[val] = append(values[val], ref)
	}
	for _, p := range store.SortedKeys(st.Projects) {
		for _, k := range store.SortedKeys(st.Projects[p]) {
			sec := st.Projects[p][k]
			if sec.Ref != "" {
				continue
			}
			if sec.IsConfig() && !sc.includeConfig {
				skips.config++
				continue
			}
			ref := p + "/" + k
			add(sec.Val, sec.Enc, ref)
			if sc.withHistory {
				for _, v := range sec.History {
					add(v.Val, v.Enc, ref+"~prev")
				}
			}
		}
	}
	return values, skips
}

// reportScanSkips печатает, что осталось за бортом поиска, и как это вернуть.
func reportScanSkips(skips scanSkips, minLen int) {
	if skips.short > 0 {
		warnf("пропущено значений короче %d символов: %d (искать всё: --min 1)", minLen, skips.short)
	}
	if skips.config > 0 {
		warnf("пропущено несекретных значений (kind: config): %d (искать и их: --include-config)", skips.config)
	}
	if skips.binary > 0 {
		warnf("пропущено крупных бинарных значений (>%d КиБ в base64): %d", maxRedactB64Bytes>>10, skips.binary)
	}
}

// collectBinaryValues — сырые байты и base64-представление бинарных секретов.
// Утёкший на диск файл ищется по сырым байтам, а вставленный в YAML/лог base64
// — отдельно через префиксный Ахо–Корасик с полной сверкой. Пределы maxRaw/maxB64
// (> 0) отсеивают по каталогу бинарники крупнее любой цели без расшифровки.
func collectBinaryValues(st *store.Store, sc storeScope) (bins, b64s map[string][]string) {
	return collectBinaryValuesBounded(st, sc, -1, -1)
}

func collectBinaryValuesBounded(st *store.Store, sc storeScope, maxRaw, maxB64 int) (bins, b64s map[string][]string) {
	bins = map[string][]string{}
	b64s = map[string][]string{}
	add := func(v store.Version, ref string) {
		if v.Enc != store.EncB64 {
			return
		}
		rawLen := v.Val.DecodedLen()
		b64Len := v.Val.Chars()
		needRaw := rawLen >= sc.minLen && (maxRaw < 0 || rawLen <= maxRaw)
		needB64 := b64Len >= sc.minLen && (maxB64 < 0 || b64Len <= maxB64)
		if !needRaw && !needB64 {
			return
		}
		text := mustText(v.Val)
		if needB64 {
			b64s[text] = append(b64s[text], ref)
		}
		if needRaw {
			if raw, err := base64.StdEncoding.DecodeString(text); err == nil {
				bins[string(raw)] = append(bins[string(raw)], ref)
			}
		}
	}
	for _, p := range store.SortedKeys(st.Projects) {
		for _, k := range store.SortedKeys(st.Projects[p]) {
			sec := st.Projects[p][k]
			if sec.Ref != "" {
				continue
			}
			if sec.IsConfig() && !sc.includeConfig {
				continue
			}
			ref := p + "/" + k
			add(store.Version{Val: sec.Val, Enc: sec.Enc}, ref)
			if sc.withHistory {
				for _, v := range sec.History {
					add(v, ref+"~prev")
				}
			}
		}
	}
	return bins, b64s
}

// binaryCatalogBounds оценивает по каталогу (без расшифровки), есть ли в сторе
// бинарные секреты и какой максимальный размер base64 понадобится загрузить под
// текущие цели сканирования.
func binaryCatalogBounds(st *store.Store, sc storeScope, maxRaw, maxB64 int) (hasAny bool, needMaxB64 int) {
	check := func(v store.Version) {
		if v.Enc != store.EncB64 {
			return
		}
		rawLen := v.Val.DecodedLen()
		b64Len := v.Val.Chars()
		if rawLen >= sc.minLen || b64Len >= sc.minLen {
			hasAny = true
		}
		needRaw := rawLen >= sc.minLen && (maxRaw < 0 || rawLen <= maxRaw)
		needB64 := b64Len >= sc.minLen && (maxB64 < 0 || b64Len <= maxB64)
		if (needRaw || needB64) && b64Len > needMaxB64 {
			needMaxB64 = b64Len
		}
	}
	for _, keys := range st.Projects {
		for _, sec := range keys {
			if sec.Ref != "" || (sec.IsConfig() && !sc.includeConfig) {
				continue
			}
			check(store.Version{Val: sec.Val, Enc: sec.Enc})
			if sc.withHistory {
				for _, v := range sec.History {
					check(v)
				}
			}
		}
	}
	return hasAny, needMaxB64
}

func scanCommand(args []string) int {
	fs := newFlagSet("scan")
	var staged bool
	var minLen int
	var withHistory, includeConfig bool
	fs.BoolVar(&staged, "staged", false, "сканировать git diff --cached (добавленные строки)")
	fs.IntVar(&minLen, "min", 8, "игнорировать значения короче N символов (шум)")
	fs.BoolVar(&withHistory, "history", false, "искать и прошлые значения из истории, не только текущие")
	fs.BoolVar(&includeConfig, "include-config", false, "искать и несекретные значения kind: config")
	// collectPositionals — чтобы флаги работали и после путей (sec scan src --min 4),
	// как в redact: иначе флаг уезжает в пути и падает «lstat --min».
	paths := collectPositionals(fs, args)

	scope := storeScope{minLen: minLen, withHistory: withHistory, includeConfig: includeConfig}

	var (
		stagedDiff       []byte
		stagedBatchPaths []string
		stagedFallPaths  []string
		isStdin          bool
		scanFiles        []string
		maxBinTarget     int
		maxB64Target     int
		err              error
	)

	// Цели собираем ДО store.Open, чтобы не держать снимок SQLite на время
	// обхода ФС или git; для stdin-пайпа размер заранее неизвестен и чтение
	// идёт строго ПОСЛЕ st.Close() (см. TestReadSnapshotClosedBeforeInput).
	switch {
	case staged:
		stagedDiff, err = exec.Command("git", "diff", "--cached", "-U0").Output()
		if err != nil {
			dieK(kindIO, "git diff --cached: %v (это git-репозиторий?)", err)
		}
		maxB64Target = maxDiffAddedLineLen(stagedDiff)
		stagedBatchPaths, stagedFallPaths, maxBinTarget = inspectStagedBinaries()
	case len(paths) == 1 && paths[0] == "-":
		isStdin = true
		if fi, serr := os.Stdin.Stat(); serr == nil && fi.Mode().IsRegular() {
			sz := fi.Size()
			if sz > scanMaxFileBytes {
				sz = scanMaxFileBytes
			}
			maxBinTarget = int(sz)
			maxB64Target = int(sz)
		} else {
			maxBinTarget = scanMaxFileBytes
			maxB64Target = scanMaxFileBytes
		}
	case len(paths) == 0:
		die("укажи пути, - для stdin или --staged")
	default:
		ownFiles := store.NewOwnFileMatcher()
		for _, root := range paths {
			filepath.WalkDir(root, func(path string, d os.DirEntry, werr error) error {
				if werr != nil {
					warnf("%s: %v", path, werr)
					return nil
				}
				if d.IsDir() {
					if d.Name() == ".git" || d.Name() == "node_modules" {
						return filepath.SkipDir
					}
					return nil
				}
				if ownFiles.Match(path) || strings.HasPrefix(d.Name(), "audit.jsonl") {
					return nil
				}
				fi, serr := d.Info()
				if serr != nil || fi.Size() > scanMaxFileBytes {
					return nil
				}
				if int(fi.Size()) > maxBinTarget {
					maxBinTarget = int(fi.Size())
				}
				scanFiles = append(scanFiles, path)
				return nil
			})
		}
		maxB64Target = maxBinTarget
	}

	st, _, _, err := store.Open(false)
	if err != nil {
		dieStore(err)
	}
	hasStoreBin, needMaxB64 := binaryCatalogBounds(st, scope, maxBinTarget, maxB64Target)
	preloadOpts := store.PreloadOptions{IncludeHistory: withHistory}
	if needMaxB64 == 0 {
		preloadOpts.SkipBinary = true
	} else {
		preloadOpts.MaxBinaryBytes = needMaxB64
	}
	if err := st.Preload(preloadOpts); err != nil {
		st.Close()
		dieStore(err)
	}

	values, skips := collectStoreValues(st, scope)
	bins, b64s := collectBinaryValuesBounded(st, scope, maxBinTarget, maxB64Target)
	st.Close() // дальше обход файлов, git и stdin — снимок стора не держим
	if len(values) == 0 && len(bins) == 0 && len(b64s) == 0 && !hasStoreBin {
		warnf("нет значений для поиска (все короче --min либо стор пуст)")
		emit(map[string]any{"leaks": []scanLeak{}})
		return 0
	}
	reportScanSkips(skips, minLen)

	matcher := newScanMatcher(values, bins, b64s)
	var leaks []leak

	if len(values) > 0 || len(bins) > 0 || len(b64s) > 0 {
		switch {
		case staged:
			leaks = append(matcher.scanStagedDiff(stagedDiff), matcher.scanStagedBlobs(stagedBatchPaths, stagedFallPaths)...)
		case isStdin:
			data, rerr := io.ReadAll(io.LimitReader(os.Stdin, scanMaxFileBytes))
			if rerr != nil {
				dieK(kindIO, "чтение stdin: %v", rerr)
			}
			leaks = matcher.scanData("stdin", data)
		default:
			for _, path := range scanFiles {
				leaks = append(leaks, matcher.scanFile(path)...)
			}
		}
	}

	found := make([]scanLeak, 0, len(leaks))
	for _, l := range leaks {
		found = append(found, scanLeak{l.loc, dedupe(l.refs)})
	}
	emit(map[string]any{"leaks": found})
	if len(leaks) == 0 {
		fmt.Fprintln(stdout, "утечек не найдено")
		return 0
	}
	for _, l := range found {
		fmt.Fprintf(stdout, "%s: %s\n", l.Loc, strings.Join(l.Refs, ", "))
	}
	warnf("найдены значения секретов в открытом виде — не коммить/не публикуй")
	return 1
}

type binPattern struct {
	raw  []byte
	refs []string
}

const binPrefixLen = 32

type prefixIndex struct {
	ac     *ahoCorasick
	groups [][]int
}

func buildPrefixIndex(pats []binPattern) prefixIndex {
	if len(pats) == 0 {
		return prefixIndex{}
	}
	byPref := make(map[string]int, len(pats))
	var prefs []string
	var groups [][]int
	for i, bp := range pats {
		if len(bp.raw) == 0 {
			continue
		}
		plen := len(bp.raw)
		if plen > binPrefixLen {
			plen = binPrefixLen
		}
		pref := string(bp.raw[:plen])
		if idx, ok := byPref[pref]; ok {
			groups[idx] = append(groups[idx], i)
		} else {
			byPref[pref] = len(prefs)
			prefs = append(prefs, pref)
			groups = append(groups, []int{i})
		}
	}
	return prefixIndex{ac: newAhoCorasick(prefs), groups: groups}
}

func matchBinBytes(data []byte, pats []binPattern, idx prefixIndex, onHit func(patIdx, pos int)) {
	if idx.ac == nil || len(data) == 0 {
		return
	}
	seen := make([]bool, len(pats))
	idx.ac.findAllBytes(data, func(m acMatch) {
		for _, pi := range idx.groups[m.pat] {
			if seen[pi] {
				continue
			}
			pat := pats[pi].raw
			if m.start+len(pat) <= len(data) && bytes.Equal(data[m.start:m.start+len(pat)], pat) {
				seen[pi] = true
				onHit(pi, m.start)
			}
		}
	})
}

func matchBinString(text string, pats []binPattern, idx prefixIndex, onHit func(patIdx, pos int)) {
	if idx.ac == nil || len(text) == 0 {
		return
	}
	seen := make([]bool, len(pats))
	idx.ac.findAll(text, func(m acMatch) {
		for _, pi := range idx.groups[m.pat] {
			if seen[pi] {
				continue
			}
			pat := pats[pi].raw
			if m.start+len(pat) <= len(text) && stringBytesEqual(text[m.start:m.start+len(pat)], pat) {
				seen[pi] = true
				onHit(pi, m.start)
			}
		}
	})
}

func stringBytesEqual(s string, b []byte) bool {
	if len(s) != len(b) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if s[i] != b[i] {
			return false
		}
	}
	return true
}

type scanMatcher struct {
	singleAC   *ahoCorasick
	singleRefs [][]string
	multiAC    *ahoCorasick
	multiRefs  [][]string
	bins       []binPattern
	binIdx     prefixIndex
	b64s       []binPattern
	b64Idx     prefixIndex
}

func newScanMatcher(values, bins, b64s map[string][]string) *scanMatcher {
	sm := &scanMatcher{}
	var singlePats []string
	multiByTrimmed := map[string][]string{}
	for _, v := range store.SortedKeys(values) {
		refs := values[v]
		if strings.ContainsRune(v, '\n') {
			if trimmed := strings.TrimRight(v, "\r\n"); trimmed != "" {
				multiByTrimmed[trimmed] = append(multiByTrimmed[trimmed], refs...)
			}
		} else if v != "" {
			singlePats = append(singlePats, v)
			sm.singleRefs = append(sm.singleRefs, refs)
		}
	}
	var multiPats []string
	for _, trimmed := range store.SortedKeys(multiByTrimmed) {
		multiPats = append(multiPats, trimmed)
		sm.multiRefs = append(sm.multiRefs, multiByTrimmed[trimmed])
	}
	sm.singleAC = newAhoCorasick(singlePats)
	sm.multiAC = newAhoCorasick(multiPats)
	if len(bins) > 0 {
		sm.bins = make([]binPattern, 0, len(bins))
		for _, raw := range store.SortedKeys(bins) {
			sm.bins = append(sm.bins, binPattern{raw: []byte(raw), refs: bins[raw]})
		}
		sm.binIdx = buildPrefixIndex(sm.bins)
	}
	if len(b64s) > 0 {
		sm.b64s = make([]binPattern, 0, len(b64s))
		for _, b64 := range store.SortedKeys(b64s) {
			sm.b64s = append(sm.b64s, binPattern{raw: []byte(b64), refs: b64s[b64]})
		}
		sm.b64Idx = buildPrefixIndex(sm.b64s)
	}
	return sm
}

func (sm *scanMatcher) scanFile(path string) []leak {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > scanMaxFileBytes {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return sm.scanData(path, data)
}

func scanData(name string, data []byte, values, bins map[string][]string) []leak {
	return newScanMatcher(values, bins, nil).scanData(name, data)
}

// scanData ищет утечки в содержимом: сырые байты бинарных секретов — по всему
// содержимому целиком (в любом файле, даже «текстовом» — бинарь мог быть вклеен
// глубже первых 512 байт), текстовые значения — построчно в текстовых файлах.
func (sm *scanMatcher) scanData(name string, data []byte) []leak {
	var out []leak
	if sm.binIdx.ac != nil {
		matchBinBytes(data, sm.bins, sm.binIdx, func(pi, _ int) {
			out = append(out, leak{name, sm.bins[pi].refs})
		})
	}
	head := data
	if len(head) > 512 {
		head = head[:512]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return out // бинарник — построчный текстовый скан не имеет смысла
	}
	if sm.b64Idx.ac != nil {
		matchBinBytes(data, sm.b64s, sm.b64Idx, func(pi, pos int) {
			line := 1 + bytes.Count(data[:pos], []byte{'\n'})
			out = append(out, leak{fmt.Sprintf("%s:%d", name, line), sm.b64s[pi].refs})
		})
	}
	if sm.singleAC != nil {
		line := 0
		rest := data
		for len(rest) > 0 {
			line++
			var seg []byte
			if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
				seg = rest[:nl]
				rest = rest[nl+1:]
			} else {
				seg = rest
				rest = nil
			}
			if len(seg) > 0 && seg[len(seg)-1] == '\r' {
				seg = seg[:len(seg)-1]
			}
			if hits := sm.matchLineBytes(seg); len(hits) > 0 {
				out = append(out, leak{fmt.Sprintf("%s:%d", name, line), hits})
			}
		}
	}
	if sm.multiAC != nil && len(data) > 0 {
		multiData := data
		if bytes.IndexByte(data, '\r') >= 0 {
			multiData = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		}
		out = append(out, sm.matchMultiBytes(multiData, func(l int) string {
			return fmt.Sprintf("%s:%d", name, l)
		})...)
	}
	return out
}

func (sm *scanMatcher) matchLine(text string) []string {
	if sm.singleAC == nil {
		return nil
	}
	var hits []string
	sm.singleAC.findAll(text, func(m acMatch) {
		hits = append(hits, sm.singleRefs[m.pat]...)
	})
	return hits
}

func (sm *scanMatcher) matchLineBytes(data []byte) []string {
	if sm.singleAC == nil || len(data) == 0 {
		return nil
	}
	var hits []string
	sm.singleAC.findAllBytes(data, func(m acMatch) {
		hits = append(hits, sm.singleRefs[m.pat]...)
	})
	return hits
}

func (sm *scanMatcher) matchMulti(text string, loc func(line int) string) []leak {
	if sm.multiAC == nil || len(text) == 0 {
		return nil
	}
	var out []leak
	seen := make([]bool, len(sm.multiRefs))
	sm.multiAC.findAll(text, func(m acMatch) {
		if seen[m.pat] {
			return
		}
		seen[m.pat] = true
		out = append(out, leak{loc(1 + strings.Count(text[:m.start], "\n")), sm.multiRefs[m.pat]})
	})
	return out
}

func (sm *scanMatcher) matchMultiBytes(data []byte, loc func(line int) string) []leak {
	if sm.multiAC == nil || len(data) == 0 {
		return nil
	}
	var out []leak
	seen := make([]bool, len(sm.multiRefs))
	sm.multiAC.findAllBytes(data, func(m acMatch) {
		if seen[m.pat] {
			return
		}
		seen[m.pat] = true
		out = append(out, leak{loc(1 + bytes.Count(data[:m.start], []byte{'\n'})), sm.multiRefs[m.pat]})
	})
	return out
}

func scanReader(name string, r io.Reader, values map[string][]string) []leak {
	return newScanMatcher(values, nil, nil).scanReader(name, r)
}

func (sm *scanMatcher) scanReader(name string, r io.Reader) []leak {
	if sm.singleAC == nil && sm.multiAC == nil {
		return nil
	}
	var out []leak
	var full strings.Builder // текст целиком — для многострочных значений
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if sm.multiAC != nil {
			full.WriteString(text)
			full.WriteByte('\n')
		}
		if hits := sm.matchLine(text); len(hits) > 0 {
			out = append(out, leak{fmt.Sprintf("%s:%d", name, line), hits})
		}
	}
	if sm.multiAC != nil {
		out = append(out, sm.matchMulti(full.String(), func(l int) string {
			return fmt.Sprintf("%s:%d", name, l)
		})...)
	}
	return out
}

func maxDiffAddedLineLen(out []byte) int {
	maxLen := 0
	rest := out
	for len(rest) > 0 {
		var line []byte
		if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
			line = rest[:nl]
			rest = rest[nl+1:]
		} else {
			line = rest
			rest = nil
		}
		if len(line) > 1 && line[0] == '+' && !bytes.HasPrefix(line, []byte("+++")) {
			if n := len(line) - 1; n > maxLen {
				maxLen = n
			}
		}
	}
	return maxLen
}

// inspectStagedBinaries собирает список застейдженных файлов и максимальный размер
// блобов (через лёгкий git cat-file --batch-check без чтения содержимого).
func inspectStagedBinaries() (batchPaths, fallbackPaths []string, maxSize int) {
	// -z: пути разделены NUL и не квотятся (иначе кириллица/пробелы приедут в кавычках)
	out, err := exec.Command("git", "diff", "--cached", "--name-only", "-z", "--diff-filter=d").Output()
	if err != nil {
		return nil, nil, 0
	}
	for _, path := range strings.Split(string(out), "\x00") {
		if path == "" {
			continue
		}
		if strings.ContainsAny(path, "\r\n") {
			fallbackPaths = append(fallbackPaths, path)
		} else {
			batchPaths = append(batchPaths, path)
		}
	}
	if len(fallbackPaths) > 0 {
		maxSize = scanMaxFileBytes
	}
	if len(batchPaths) == 0 {
		return batchPaths, fallbackPaths, maxSize
	}
	var in bytes.Buffer
	for _, path := range batchPaths {
		in.WriteByte(':')
		in.WriteString(path)
		in.WriteByte('\n')
	}
	cmd := exec.Command("git", "cat-file", "--batch-check")
	cmd.Stdin = &in
	checkOut, cerr := cmd.Output()
	if cerr != nil {
		return batchPaths, fallbackPaths, scanMaxFileBytes
	}
	for _, line := range strings.Split(string(checkOut), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasSuffix(line, " missing") || strings.HasSuffix(line, " ambiguous") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		sz, serr := strconv.ParseInt(fields[2], 10, 64)
		if serr != nil || sz <= 0 || sz > scanMaxFileBytes {
			continue
		}
		if int(sz) > maxSize {
			maxSize = int(sz)
		}
	}
	return batchPaths, fallbackPaths, maxSize
}

// scanStagedDiff сканирует добавленные строки из индекса git (то, что вот-вот
// уедет в коммит). Разбирает `git diff --cached -U0` по хедерам файлов.
// Подряд идущие добавленные строки склеиваются в блок — иначе многострочные
// (файловые) секреты не совпали бы ни с одной отдельной строкой диффа.
func (sm *scanMatcher) scanStagedDiff(out []byte) []leak {
	var leaks []leak
	file, line := "", 0
	var block []string // текущая пачка добавленных строк
	blockStart := 0
	flush := func() {
		if len(block) == 0 {
			return
		}
		if sm.multiAC != nil {
			f, start := file, blockStart
			leaks = append(leaks, sm.matchMulti(strings.Join(block, "\n"), func(l int) string {
				return fmt.Sprintf("%s:%d", f, start+l-1)
			})...)
		}
		block = nil
	}
	for _, raw := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(raw, "+++ b/"):
			flush()
			file = strings.TrimPrefix(raw, "+++ b/")
		case strings.HasPrefix(raw, "@@"):
			flush()
			// @@ -a,b +c,d @@ — берём стартовую строку нового файла
			if i := strings.Index(raw, "+"); i >= 0 {
				num := raw[i+1:]
				if j := strings.IndexAny(num, ", "); j >= 0 {
					num = num[:j]
				}
				fmt.Sscanf(num, "%d", &line)
			}
		case strings.HasPrefix(raw, "+") && !strings.HasPrefix(raw, "+++"):
			added := raw[1:]
			if sm.multiAC != nil {
				if len(block) == 0 {
					blockStart = line
				}
				block = append(block, added)
			}
			if hits := sm.matchLine(added); len(hits) > 0 {
				leaks = append(leaks, leak{fmt.Sprintf("%s:%d", file, line), hits})
			}
			if sm.b64Idx.ac != nil {
				matchBinString(added, sm.b64s, sm.b64Idx, func(pi, _ int) {
					leaks = append(leaks, leak{fmt.Sprintf("%s:%d", file, line), sm.b64s[pi].refs})
				})
			}
			line++
		default:
			flush()
		}
	}
	flush()
	return leaks
}

func (sm *scanMatcher) scanStagedBinaries() []leak {
	if sm.binIdx.ac == nil {
		return nil
	}
	batchPaths, fallbackPaths, _ := inspectStagedBinaries()
	return sm.scanStagedBlobs(batchPaths, fallbackPaths)
}

// scanStagedBlobs ищет сырые байты бинарных секретов в застейдженных блобах:
// в тексте diff содержимого бинарных файлов нет («Binary files differ»), поэтому
// все застейдженные блобы читаются одним вызовом `git cat-file --batch`.
func (sm *scanMatcher) scanStagedBlobs(batchPaths, fallbackPaths []string) []leak {
	if sm.binIdx.ac == nil {
		return nil
	}

	var leaks []leak
	matchBlob := func(path string, blob []byte) {
		matchBinBytes(blob, sm.bins, sm.binIdx, func(pi, _ int) {
			leaks = append(leaks, leak{path, sm.bins[pi].refs})
		})
	}

	if len(batchPaths) > 0 {
		var in bytes.Buffer
		for _, path := range batchPaths {
			in.WriteByte(':')
			in.WriteString(path)
			in.WriteByte('\n')
		}
		cmd := exec.Command("git", "cat-file", "--batch")
		cmd.Stdin = &in
		pipe, perr := cmd.StdoutPipe()
		if perr == nil && cmd.Start() == nil {
			br := bufio.NewReaderSize(pipe, 64*1024)
			aborted := false
			for _, path := range batchPaths {
				header, rerr := br.ReadString('\n')
				if rerr != nil {
					aborted = true
					break
				}
				header = strings.TrimRight(header, "\r\n")
				if strings.HasSuffix(header, " missing") || strings.HasSuffix(header, " ambiguous") {
					continue
				}
				fields := strings.Fields(header)
				if len(fields) < 3 {
					aborted = true
					break
				}
				size, serr := strconv.ParseInt(fields[2], 10, 64)
				if serr != nil || size < 0 {
					aborted = true
					break
				}
				if size > scanMaxFileBytes {
					if _, cerr := io.CopyN(io.Discard, br, size+1); cerr != nil {
						aborted = true
						break
					}
					continue
				}
				blob := make([]byte, size)
				if _, rerr := io.ReadFull(br, blob); rerr != nil {
					aborted = true
					break
				}
				if _, rerr := br.ReadByte(); rerr != nil { // завершающий '\n' записи batch
					aborted = true
					break
				}
				matchBlob(path, blob)
			}
			// Досрочный выход с невычитанным stdout заблокировал бы cmd.Wait на полном пайпе.
			if aborted && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		}
	}

	for _, path := range fallbackPaths {
		blob, berr := exec.Command("git", "show", ":"+path).Output()
		if berr != nil || len(blob) > scanMaxFileBytes {
			continue
		}
		matchBlob(path, blob)
	}
	return leaks
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
