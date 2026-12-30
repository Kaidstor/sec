package command

// Несекретные метаданные ключа (meta) и отчёты по ротации (stale / doctor).
// Метаданные описывают ключ, а не значение: назначение, где крутить, как часто.
// Значения секретов здесь не участвуют.

import (
	"github.com/kaidstor/sec/internal/audit"
	"github.com/kaidstor/sec/internal/store"

	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// parseHumanDuration понимает интервалы вида "90d", "2w", а также стандартные
// go-длительности ("12h", "30m"). Дни/недели go сам не умеет.
func parseHumanDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("пустой интервал")
	}
	switch s[len(s)-1] {
	case 'd', 'D':
		n, err := strconv.Atoi(strings.TrimSpace(s[:len(s)-1]))
		if err != nil {
			return 0, fmt.Errorf("некорректный интервал %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	case 'w', 'W':
		n, err := strconv.Atoi(strings.TrimSpace(s[:len(s)-1]))
		if err != nil {
			return 0, fmt.Errorf("некорректный интервал %q", s)
		}
		return time.Duration(n) * 7 * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// resolveExpiresAt превращает "YYYY-MM-DD" или интервал ("30d") в RFC3339.
func resolveExpiresAt(s string) (string, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Format(time.RFC3339), nil
	}
	d, err := parseHumanDuration(s)
	if err != nil {
		return "", fmt.Errorf("не дата (YYYY-MM-DD) и не интервал: %q", s)
	}
	return time.Now().Add(d).Format(time.RFC3339), nil
}

// dueAt возвращает момент, к которому секрет пора ротировать, и его источник:
// явный ExpiresAt приоритетнее вычисленного из RotateEvery. ok=false — политики нет.
func dueAt(s store.Secret) (time.Time, string, bool) {
	if s.Meta == nil {
		return time.Time{}, "", false
	}
	if s.Meta.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, s.Meta.ExpiresAt); err == nil {
			return t, "expires", true
		}
	}
	if s.Meta.RotateEvery != "" {
		if d, err := parseHumanDuration(s.Meta.RotateEvery); err == nil {
			if base, err := time.Parse(time.RFC3339, s.UpdatedAt); err == nil {
				return base.Add(d), "rotate-every", true
			}
		}
	}
	return time.Time{}, "", false
}

func metaCommand(args []string) int {
	ref, rest := splitArgs(args)
	fs := newFlagSet("meta")
	var note, kind, rotateURL, rotateEvery, expires string
	var clear bool
	asJSON := jsonMode
	fs.StringVar(&note, "note", "", "описание/назначение (без секрета)")
	fs.StringVar(&kind, "kind", "", "тип: password|apikey|totp|file|config|env|...")
	fs.StringVar(&rotateURL, "rotate-url", "", "где крутить секрет")
	fs.StringVar(&rotateEvery, "rotate-every", "", "интервал ротации, напр. 90d")
	fs.StringVar(&expires, "expires", "", "дедлайн: дата YYYY-MM-DD или интервал от сейчас (30d)")
	fs.BoolVar(&clear, "clear", false, "снять все метаданные")
	_ = fs.Parse(rest)
	proj, key := resolveKeyRef(ref, fs, "sec meta <proj>/<KEY> [--note ... --kind ... --rotate-every 90d]")

	setf := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setf[f.Name] = true })
	mutating := clear || setf["note"] || setf["kind"] || setf["rotate-url"] || setf["rotate-every"] || setf["expires"]

	if !mutating {
		st, _, _, err := store.Open(false)
		if err != nil {
			dieStore(err)
		}
		if own, ok := st.Projects[proj][key]; ok { // собственный ключ (в т.ч. ссылка) — своя мета
			printMeta(proj, key, own, "", asJSON)
			return 0
		}
		sec, _, source, found := st.Lookup(proj, key) // унаследованный — мета родителя
		if !found {
			dieNotFound("нет %s/%s", proj, key)
		}
		if !asJSON {
			fmt.Fprintf(stdout, "%s/%s: метаданные наследуются из %s\n", proj, key, source)
		}
		printMeta(proj, key, sec, source, asJSON)
		return 0
	}

	st, _, _, err := store.Begin(false)
	if err != nil {
		dieStore(err)
	}
	defer st.Close()
	if _, ok := st.Projects[proj][key]; !ok {
		if _, org, source, found := st.Lookup(proj, key); found && org == store.OriginExtend {
			dieK(kindConflict, "%s/%s наследуется из %s — правь метаданные в родителе: sec meta %s", proj, key, source, st.DisplayRef(source))
		}
	}
	sec := mustSecret(st, proj, key)
	if clear {
		sec.Meta = nil
	} else {
		m := store.Meta{}
		if sec.Meta != nil {
			m = *sec.Meta
		}
		if setf["note"] {
			m.Note = note
		}
		if setf["kind"] {
			m.Kind = kind
		}
		if setf["rotate-url"] {
			m.RotateURL = rotateURL
		}
		if setf["rotate-every"] {
			if rotateEvery != "" {
				if _, err := parseHumanDuration(rotateEvery); err != nil {
					die("--rotate-every: %v", err)
				}
			}
			m.RotateEvery = rotateEvery
		}
		if setf["expires"] {
			if expires == "" {
				m.ExpiresAt = ""
			} else {
				v, err := resolveExpiresAt(expires)
				if err != nil {
					die("--expires: %v", err)
				}
				m.ExpiresAt = v
			}
		}
		if m == (store.Meta{}) {
			sec.Meta = nil
		} else {
			sec.Meta = &m
		}
	}
	st.Projects[proj][key] = sec
	if err := st.Commit(); err != nil {
		dieK(kindStore, "запись хранилища: %v", err)
	}
	audit.Record("meta", proj+"/"+key, "")
	printMeta(proj, key, sec, "", asJSON)
	return 0
}

// printMeta печатает метаданные ключа; from — откуда они унаследованы ("" —
// собственные).
func printMeta(proj, key string, sec store.Secret, from string, asJSON bool) {
	if asJSON {
		out := struct {
			Ref           string      `json:"ref"`
			Meta          *store.Meta `json:"meta"`
			InheritedFrom string      `json:"inheritedFrom,omitempty"`
		}{proj + "/" + key, sec.Meta, from}
		emit(out)
		return
	}
	if sec.Meta == nil {
		fmt.Fprintf(stdout, "%s/%s: метаданных нет\n", proj, key)
		return
	}
	m := sec.Meta
	fmt.Fprintf(stdout, "%s/%s\n", proj, key)
	if m.Kind != "" {
		fmt.Fprintf(stdout, "  тип:       %s\n", m.Kind)
	}
	if m.Note != "" {
		fmt.Fprintf(stdout, "  заметка:   %s\n", m.Note)
	}
	if m.RotateURL != "" {
		fmt.Fprintf(stdout, "  ротация:   %s\n", m.RotateURL)
	}
	if m.RotateEvery != "" {
		fmt.Fprintf(stdout, "  интервал:  %s\n", m.RotateEvery)
	}
	if due, src, ok := dueAt(sec); ok {
		status := "ок"
		if time.Now().After(due) {
			status = "ПРОСРОЧЕНО"
		}
		fmt.Fprintf(stdout, "  крутить до: %s (%s, %s)\n", fmtTime(due.Format(time.RFC3339)), src, status)
	}
}

// staleCommand перечисляет секреты, которые пора ротировать: просроченные по
// политике (expires / rotate-every) либо старше порога --older-than.
func staleCommand(args []string) int {
	service, rest := splitArgs(args)
	fs := newFlagSet("stale")
	var olderThan string
	fs.StringVar(&olderThan, "older-than", "", "порог возраста для ключей без политики, напр. 90d")
	_ = fs.Parse(rest)
	if service == "" {
		service = fs.Arg(0)
	}
	// svc@prod фильтрует профиль (svc@ — базовый набор); svc — все профили сервиса
	service, profile, explicitProf := splitProfile(service)
	checkProfile(profile)

	var threshold time.Duration
	if olderThan != "" {
		d, err := parseHumanDuration(olderThan)
		if err != nil {
			die("--older-than: %v", err)
		}
		threshold = d
	}

	st, _, _, err := store.Open(false)
	if err != nil {
		dieStore(err)
	}
	now := time.Now()

	type staleItem struct {
		Ref    string `json:"ref"`
		Reason string `json:"reason"`
		Age    string `json:"age"`
	}
	var items []staleItem
	for _, p := range store.SortedKeys(st.Projects) {
		base, prof := store.BaseAndProfile(p)
		if service != "" && base != service {
			continue
		}
		if explicitProf && prof != profile {
			continue
		}
		keys := st.Projects[p]
		for _, k := range store.SortedKeys(keys) {
			sec := keys[k]
			if sec.Ref != "" {
				continue // ссылка — ротируется у родителя
			}
			ref := p + "/" + k
			if due, src, ok := dueAt(sec); ok {
				if now.After(due) {
					items = append(items, staleItem{ref, "просрочено (" + src + ")", fmtSince(due, now) + " назад"})
				}
				continue // есть политика — порог по возрасту к нему не применяем
			}
			if threshold > 0 {
				if t, err := time.Parse(time.RFC3339, sec.UpdatedAt); err == nil && now.Sub(t) > threshold {
					items = append(items, staleItem{ref, "старше " + olderThan, fmtSince(t, now)})
				}
			}
		}
	}

	if items == nil {
		items = []staleItem{}
	}
	emit(items)
	if len(items) == 0 {
		fmt.Fprintln(stdout, "нечего ротировать")
		return 0
	}
	for _, it := range items {
		fmt.Fprintf(stdout, "%-36s %-24s %s\n", it.Ref, it.Reason, it.Age)
	}
	return 2 // ненулевой код — удобно как гейт в CI/скриптах
}

// fmtSince — грубый человекочитаемый возраст (дни).
func fmtSince(from, to time.Time) string {
	days := int(to.Sub(from).Hours() / 24)
	if days <= 0 {
		return "сегодня"
	}
	return fmt.Sprintf("%d дн.", days)
}

// doctorCommand — здоровье хранилища: права файла, бэкенд ключа, доступность
// журнала, дубли значений (по отпечатку), сколько ключей пора ротировать;
// с --verify-payloads дополнительно проверяет расшифровку и целостность всех
// payload, истории, redo и файловых секретов без раскрытия значений.
func doctorCommand(args []string) int {
	fs := newFlagSet("doctor")
	var verifyPayloads bool
	fs.BoolVar(&verifyPayloads, "verify-payloads", false, "проверить расшифровку и целостность всех payload, истории, redo и файловых секретов")
	_ = fs.Parse(args)

	problems := 0
	type check struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	checks := []check{}
	var integrityRep *store.IntegrityReport
	done := func() int {
		fmt.Fprintf(stdout, "итог: проблем — %d\n", problems)
		payload := map[string]any{"checks": checks, "problems": problems}
		if integrityRep != nil {
			payload["integrity"] = integrityRep
		}
		emit(payload)
		return boolToCode(problems > 0)
	}
	warn := func(format string, a ...any) {
		problems++
		checks = append(checks, check{false, fmt.Sprintf(format, a...)})
		fmt.Fprintf(stdout, "  ✗ "+format+"\n", a...)
	}
	okline := func(format string, a ...any) {
		checks = append(checks, check{true, fmt.Sprintf(format, a...)})
		fmt.Fprintf(stdout, "  ✓ "+format+"\n", a...)
	}

	// права файла хранилища: unix — POSIX 0600, Windows — DACL без широких групп
	// (реализации — perms_unix.go / perms_windows.go)
	// -wal/-shm — часть базы SQLite, права у них должны быть те же
	for _, p := range []string{store.Path(), store.Path() + "-wal", store.Path() + "-shm"} {
		if fi, err := os.Stat(p); err == nil {
			if msg, ok := storePermsStatus(p, fi); ok {
				okline("%s", msg)
			} else {
				warn("%s", msg)
			}
		}
	}
	// недособранные файлы: прерванная миграция/запись (зашифрованы, но место занимают)
	if left, _ := filepath.Glob(store.Path() + ".*.tmp"); len(left) > 0 {
		warn("остались временные файлы прерванной записи/миграции (зашифрованы, можно удалить): %s", strings.Join(left, ", "))
	}
	if baks, _ := filepath.Glob(store.Path() + ".v2-*.bak"); len(baks) > 0 {
		okline("копий прежнего формата после sec migrate: %d (удали, когда убедишься, что всё работает)", len(baks))
	}

	st, mkey, backend, err := store.Open(false)
	if err != nil {
		warn("хранилище недоступно: %v", err)
		return done()
	}
	defer st.Close()
	okline("мастер-ключ: бэкенд %s", backend)
	if st.Format() == "v2" {
		okline("формат SECSTOR2 — каждая команда читает стор целиком; ускорить: sec migrate")
	} else {
		okline("формат: %s", st.Format())
	}

	// доступность журнала на запись
	if f, err := os.OpenFile(audit.Path(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		_ = f.Close()
		okline("журнал доступен на запись")
	} else {
		warn("журнал недоступен: %v", err)
	}

	// дубли значений по отпечатку
	fps := map[string][]string{}
	total := 0
	for _, p := range store.SortedKeys(st.Projects) {
		for _, k := range store.SortedKeys(st.Projects[p]) {
			s := st.Projects[p][k]
			if s.Ref != "" {
				continue // ссылка — своего значения нет, дубли ищем у родителя
			}
			total++
			fp := s.Val.Fingerprint(mkey)
			fps[fp] = append(fps[fp], p+"/"+k)
		}
	}
	dups := 0
	for _, refs := range fps {
		if len(refs) > 1 {
			dups++
			warn("одинаковое значение у: %s", strings.Join(refs, ", "))
		}
	}
	if dups == 0 {
		okline("дублей значений нет (%d ключей)", total)
	}

	// сколько пора ротировать
	now := time.Now()
	stale := 0
	for _, p := range st.Projects {
		for _, sec := range p {
			if due, _, ok := dueAt(sec); ok && now.After(due) {
				stale++
			}
		}
	}
	if stale > 0 {
		warn("пора ротировать: %d (подробнее: sec stale)", stale)
	} else {
		okline("просроченных по политике нет")
	}

	if verifyPayloads {
		fmtName := st.Format()
		// закрываем открытый дескриптор до InspectIntegrity, чтобы в процессе не
		// было двух параллельных SQLite-дескрипторов одного файла (POSIX fcntl)
		st.Close()
		if fmtName == "none" {
			okline("целостность payload: хранилище ещё не создано (проверять нечего)")
		} else {
			rep := store.InspectIntegrity()
			integrityRep = &rep
			if rep.OK {
				okline("целостность payload: ok (%d записей, история: %d, redo: %d, файловых: %d)",
					rep.ReadableEntries, rep.HistoryVersions, rep.RedoVersions, rep.FileSecrets.Readable)
			} else {
				warn("целостность payload: ошибки (читаемых %d/%d, история: %d, redo: %d, файловых: %d/%d, аномалий: %d)",
					rep.ReadableEntries, rep.Entries, rep.HistoryVersions, rep.RedoVersions,
					rep.FileSecrets.Readable, rep.FileSecrets.Total, len(rep.Anomalies))
				for _, a := range rep.Anomalies {
					if a.Ref != "" {
						warn("payload [%s/%s] %s: %s", a.Scope, a.Code, a.Ref, a.Message)
					} else {
						warn("payload [%s/%s]: %s", a.Scope, a.Code, a.Message)
					}
				}
			}
		}
	}

	return done()
}

// applyMetaFlags навешивает note/kind на ключ при создании (set/gen), не
// затирая уже заданные метаданные. Пустые значения игнорируются.
func applyMetaFlags(keys map[string]store.Secret, key, note, kind string) {
	if note == "" && kind == "" {
		return
	}
	e := keys[key]
	m := store.Meta{}
	if e.Meta != nil {
		m = *e.Meta
	}
	if note != "" {
		m.Note = note
	}
	if kind != "" {
		m.Kind = kind
	}
	e.Meta = &m
	keys[key] = e
}

func timeNowAfter(t time.Time) bool { return time.Now().After(t) }

func boolToCode(b bool) int {
	if b {
		return 1
	}
	return 0
}
