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
// — отдельно через bytes.Contains без раздувания бора Ахо–Корасик.
func collectBinaryValues(st *store.Store, sc storeScope) (bins, b64s map[string][]string) {
	bins = map[string][]string{}
	b64s = map[string][]string{}
	add := func(v store.Version, ref string) {
		if v.Enc != store.EncB64 {
			return
		}
		needRaw := v.Val.DecodedLen() >= sc.minLen
		needB64 := v.Val.Chars() >= sc.minLen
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

	st, _, _, err := store.Open(false)
	if err != nil {
		dieStore(err)
	}
	if err := st.Preload(store.PreloadOptions{IncludeHistory: withHistory}); err != nil {
		dieStore(err)
	}

	scope := storeScope{minLen: minLen, withHistory: withHistory, includeConfig: includeConfig}
	values, skips := collectStoreValues(st, scope)
	bins, b64s := collectBinaryValues(st, scope)
	st.Close() // дальше обход файлов, git и stdin — снимок стора не держим
	if len(values) == 0 && len(bins) == 0 && len(b64s) == 0 {
		warnf("нет значений для поиска (все короче --min либо стор пуст)")
		emit(map[string]any{"leaks": []scanLeak{}})
		return 0
	}
	reportScanSkips(skips, minLen)

	matcher := newScanMatcher(values, bins, b64s)
	var leaks []leak

	switch {
	case staged:
		leaks = append(matcher.scanStaged(), matcher.scanStagedBinaries()...)
	case len(paths) == 1 && paths[0] == "-":
		data, rerr := io.ReadAll(io.LimitReader(os.Stdin, scanMaxFileBytes))
		if rerr != nil {
			dieK(kindIO, "чтение stdin: %v", rerr)
		}
		leaks = matcher.scanData("stdin", data)
	case len(paths) == 0:
		die("укажи пути, - для stdin или --staged")
	default:
		ownFiles := store.NewOwnFileMatcher()
		for _, root := range paths {
			filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					warnf("%s: %v", path, err)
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
				leaks = append(leaks, matcher.scanFile(path)...)
				return nil
			})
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

type scanMatcher struct {
	singleAC   *ahoCorasick
	singleRefs [][]string
	multiAC    *ahoCorasick
	multiRefs  [][]string
	bins       []binPattern
	b64s       []binPattern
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
	}
	if len(b64s) > 0 {
		sm.b64s = make([]binPattern, 0, len(b64s))
		for _, b64 := range store.SortedKeys(b64s) {
			sm.b64s = append(sm.b64s, binPattern{raw: []byte(b64), refs: b64s[b64]})
		}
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
	for _, bp := range sm.bins {
		if bytes.Contains(data, bp.raw) {
			out = append(out, leak{name, bp.refs})
		}
	}
	head := data
	if len(head) > 512 {
		head = head[:512]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return out // бинарник — построчный текстовый скан не имеет смысла
	}
	for _, bp := range sm.b64s {
		if idx := bytes.Index(data, bp.raw); idx >= 0 {
			line := 1 + bytes.Count(data[:idx], []byte{'\n'})
			out = append(out, leak{fmt.Sprintf("%s:%d", name, line), bp.refs})
		}
	}
	return append(out, sm.scanReader(name, bytes.NewReader(data))...)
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

// scanStaged сканирует добавленные строки из индекса git (то, что вот-вот
// уедет в коммит). Разбирает `git diff --cached -U0` по хедерам файлов.
// Подряд идущие добавленные строки склеиваются в блок — иначе многострочные
// (файловые) секреты не совпали бы ни с одной отдельной строкой диффа.
func (sm *scanMatcher) scanStaged() []leak {
	out, err := exec.Command("git", "diff", "--cached", "-U0").Output()
	if err != nil {
		dieK(kindIO, "git diff --cached: %v (это git-репозиторий?)", err)
	}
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
			if sm.multiAC != nil {
				if len(block) == 0 {
					blockStart = line
				}
				block = append(block, raw[1:])
			}
			if hits := sm.matchLine(raw[1:]); len(hits) > 0 {
				leaks = append(leaks, leak{fmt.Sprintf("%s:%d", file, line), hits})
			}
			for _, bp := range sm.b64s {
				if bytes.Contains([]byte(raw[1:]), bp.raw) {
					leaks = append(leaks, leak{fmt.Sprintf("%s:%d", file, line), bp.refs})
				}
			}
			line++
		default:
			flush()
		}
	}
	flush()
	return leaks
}

// scanStagedBinaries ищет сырые байты бинарных секретов в застейдженных блобах:
// в тексте diff содержимого бинарных файлов нет («Binary files differ»), поэтому
// все застейдженные блобы читаются одним вызовом `git cat-file --batch`.
func (sm *scanMatcher) scanStagedBinaries() []leak {
	if len(sm.bins) == 0 {
		return nil
	}
	// -z: пути разделены NUL и не квотятся (иначе кириллица/пробелы приедут в кавычках)
	out, err := exec.Command("git", "diff", "--cached", "--name-only", "-z", "--diff-filter=d").Output()
	if err != nil {
		return nil // сам diff уже отработал в scanStaged — здесь молча пропускаем
	}
	var batchPaths, fallbackPaths []string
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

	var leaks []leak
	matchBlob := func(path string, blob []byte) {
		for _, bp := range sm.bins {
			if bytes.Contains(blob, bp.raw) {
				leaks = append(leaks, leak{path, bp.refs})
			}
		}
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
