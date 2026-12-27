package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kaidstor/sec/internal/store"
)

// ---------------------------------------------------------------------------
// Журнал обращений: append-only JSONL рядом с хранилищем. Пишутся только
// имена ключей и метаданные операции — значения в журнал не попадают никогда.
// ---------------------------------------------------------------------------

type Entry struct {
	TS     string `json:"ts"`
	Op     string `json:"op"`
	Target string `json:"target"`
	Detail string `json:"detail,omitempty"`
	By     string `json:"by,omitempty"`
}

func auditPath() string {
	return filepath.Join(filepath.Dir(store.Path()), "audit.jsonl")
}

// Path — путь к файлу журнала обращений (рядом с хранилищем).
func Path() string { return auditPath() }

// auditMaxBytes — потолок текущего файла. Ограничение не про диск (журнал
// растёт медленно), а про чтение: Read() парсит файл целиком даже ради
// `sec log -n 20`, поэтому расти без предела ему нельзя.
const auditMaxBytes = 1 << 20

// KeepDays — сколько держать архивы ротации. Год с запасом: полный годовой
// отчёт должен собираться и в последний день года, когда свежий архив уже
// создан, а данные начала года лежат в предыдущем.
const KeepDays = 400

// archivePrefix/archiveSuffix — имя архива с датой ротации:
// audit-20260805-120000.jsonl. Лексикографический порядок имён совпадает с
// хронологическим — на этом держится склейка в ReadAll.
const archivePrefix = "audit-"
const archiveSuffix = ".jsonl"
const archiveTimeFormat = "20060102-150405"

var (
	callerOnce   sync.Once
	cachedCaller string
)

// Caller возвращает имя родительского процесса (кэшируется на время процесса).
func Caller() string {
	callerOnce.Do(func() { cachedCaller = caller() })
	return cachedCaller
}

// Record пишет запись best-effort: проблемы с журналом не роняют операцию.
func Record(op, target, detail string) {
	RecordWithCaller(op, target, detail, Caller())
}

// RecordWithCaller пишет запись с заранее определённым именем вызывающего процесса.
func RecordWithCaller(op, target, detail, by string) {
	data, err := json.Marshal(Entry{TS: store.Now(), Op: op, Target: target, Detail: detail, By: by})
	if err != nil {
		return
	}
	p := auditPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	if st, err := os.Stat(p); err == nil && st.Size() > auditMaxBytes {
		rotate(p, time.Now())
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sec: журнал обращений недоступен: %v\n", err)
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

// rotate уводит текущий журнал в архив с датой и подчищает архивы старше
// KeepDays. Ротация по размеру, а удаление по возрасту файла: внутри архива
// лежат записи ещё старше него, поэтому хранится всегда не меньше KeepDays.
func rotate(p string, now time.Time) {
	dir := filepath.Dir(p)
	arch := filepath.Join(dir, archivePrefix+now.Format(archiveTimeFormat)+archiveSuffix)
	if os.Rename(p, arch) != nil {
		return
	}
	for _, a := range Archives() {
		ts, ok := archiveTime(filepath.Base(a))
		if ok && now.Sub(ts) > KeepDays*24*time.Hour {
			_ = os.Remove(a)
		}
	}
}

// archiveTime достаёт дату ротации из имени архива.
func archiveTime(name string) (time.Time, bool) {
	s, ok := strings.CutPrefix(name, archivePrefix)
	if !ok {
		return time.Time{}, false
	}
	s, ok = strings.CutSuffix(s, archiveSuffix)
	if !ok {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation(archiveTimeFormat, s, time.Local)
	return t, err == nil
}

// Archives — пути архивов журнала от старых к свежим. Файл audit.jsonl.1
// остался от прежней схемы ротации: читаем его, но по возрасту не удаляем —
// даты в имени нет, а гадать по mtime ради одного легаси-файла не стоит.
func Archives() []string {
	dir := filepath.Dir(auditPath())
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		if _, ok := archiveTime(e.Name()); ok {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out) // имя содержит дату — лексикографический порядок и есть хронологический
	if legacy := auditPath() + ".1"; fileExists(legacy) {
		out = append([]string{legacy}, out...)
	}
	return out
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// Read — записи текущего файла. Быстрый путь для `sec log -n 20`: годовую
// историю ради двадцати последних строк парсить незачем.
func Read() []Entry {
	return parse(auditPath())
}

// MatchesFilter проверяет, подходит ли target записи под фильтр `sec log <filter>`.
func MatchesFilter(target, filter string) bool {
	if filter == "" {
		return true
	}
	return target == filter || strings.HasPrefix(target, filter+"/") || strings.HasPrefix(target, filter+"@")
}

// ReadTail читает текущий журнал с конца, декодируя строки до набора n
// подходящих под filter записей (при n <= 0 возвращает все подходящие).
func ReadTail(n int, filter string) []Entry {
	if n <= 0 {
		all := parse(auditPath())
		if filter == "" {
			return all
		}
		var out []Entry
		for _, e := range all {
			if MatchesFilter(e.Target, filter) {
				out = append(out, e)
			}
		}
		return out
	}
	return parseTail(auditPath(), n, filter)
}

func canPrefilter(filter string) bool {
	if filter == "" {
		return false
	}
	for i := 0; i < len(filter); i++ {
		c := filter[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return false
		}
	}
	return true
}

func parseTail(path string, n int, filter string) []Entry {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return nil
	}

	const chunkSize int64 = 16 * 1024
	pos := fi.Size()
	var carry []byte
	out := make([]Entry, 0, n)
	var filterBytes []byte
	if canPrefilter(filter) {
		filterBytes = []byte(filter)
	}

	processLine := func(line []byte) bool {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			return false
		}
		if len(filterBytes) > 0 && !bytes.Contains(line, filterBytes) {
			return false
		}
		var e Entry
		if json.Unmarshal(line, &e) == nil && MatchesFilter(e.Target, filter) {
			out = append(out, e)
			return len(out) >= n
		}
		return false
	}

	for pos > 0 && len(out) < n {
		sz := chunkSize
		if pos < sz {
			sz = pos
		}
		pos -= sz
		buf := make([]byte, sz+int64(len(carry)))
		nr, rerr := f.ReadAt(buf[:sz], pos)
		if nr == 0 && rerr != nil {
			break
		}
		copy(buf[nr:], carry)
		buf = buf[:nr+len(carry)]

		// При pos > 0 первый фрагмент до '\n' может быть оборванным — переносим его в carry.
		start := 0
		if pos > 0 {
			nl := bytes.IndexByte(buf, '\n')
			if nl < 0 {
				carry = buf
				continue
			}
			carry = append([]byte(nil), buf[:nl]...)
			start = nl + 1
		} else {
			carry = nil
		}

		end := len(buf)
		for end > start {
			nl := bytes.LastIndexByte(buf[start:end], '\n')
			var line []byte
			if nl < 0 {
				line = buf[start:end]
				end = start
			} else {
				line = buf[start+nl+1 : end]
				end = start + nl
			}
			if processLine(line) {
				break
			}
		}
	}

	if len(out) < n && len(carry) > 0 {
		processLine(carry)
	}

	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// ReadAllTail читает текущий журнал и архивы с конца (свежие первыми),
// останавливаясь после набора n подходящих записей (при n <= 0 — все).
func ReadAllTail(n int, filter string) []Entry {
	archives := Archives()
	if n <= 0 {
		var out []Entry
		for _, a := range archives {
			out = append(out, parseFiltered(a, filter)...)
		}
		return append(out, parseFiltered(auditPath(), filter)...)
	}
	files := make([]string, 0, len(archives)+1)
	files = append(files, auditPath())
	for i := len(archives) - 1; i >= 0; i-- {
		files = append(files, archives[i])
	}
	var chunks [][]Entry
	total := 0
	for _, p := range files {
		need := n - total
		if need <= 0 {
			break
		}
		part := parseTail(p, need, filter)
		if len(part) > 0 {
			chunks = append(chunks, part)
			total += len(part)
		}
	}
	if total == 0 {
		return nil
	}
	out := make([]Entry, 0, total)
	for i := len(chunks) - 1; i >= 0; i-- {
		out = append(out, chunks[i]...)
	}
	return out
}

// ReadAll — весь журнал, включая архивы, по возрастанию времени (`sec log --all`).
func ReadAll() []Entry {
	return ReadAllTail(0, "")
}

func parse(path string) []Entry {
	return parseFiltered(path, "")
}

func parseFiltered(path, filter string) []Entry {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var filterBytes []byte
	if canPrefilter(filter) {
		filterBytes = []byte(filter)
	}
	var out []Entry
	for len(data) > 0 {
		var line []byte
		if nl := bytes.IndexByte(data, '\n'); nl >= 0 {
			line = data[:nl]
			data = data[nl+1:]
		} else {
			line = data
			data = nil
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if len(filterBytes) > 0 && !bytes.Contains(line, filterBytes) {
			continue
		}
		var e Entry
		if json.Unmarshal(line, &e) == nil && MatchesFilter(e.Target, filter) {
			out = append(out, e)
		}
	}
	return out
}
