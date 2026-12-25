package command

// Команды над проектом/стором целиком: ls / find / run / export / import /
// log / info.

import (
	"github.com/kaidstor/sec/internal/audit"
	"github.com/kaidstor/sec/internal/dotenv"
	"github.com/kaidstor/sec/internal/keyring"
	"github.com/kaidstor/sec/internal/store"

	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// emptyIfNil — пустой список вместо null в JSON.
func emptyIfNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

type lsKeyInfo struct {
	Key         string      `json:"key"`
	Ref         string      `json:"ref,omitempty"` // CLI-адрес родителя, если ключ — ссылка
	Enc         string      `json:"enc,omitempty"` // "b64" — бинарный (файловый) секрет
	UpdatedAt   string      `json:"updatedAt"`
	History     int         `json:"history"`
	Chars       int         `json:"chars"`
	Fingerprint string      `json:"fingerprint"`
	Meta        *store.Meta `json:"meta,omitempty"`
}

func indexProfiles(st *store.Store) (map[string][]string, map[string]bool) {
	byBase := map[string][]string{}
	multi := map[string]bool{}
	for p := range st.Projects {
		if b, prof := store.BaseAndProfile(p); prof != "" {
			byBase[b] = append(byBase[b], prof)
			multi[b] = true
		}
	}
	for b := range byBase {
		sort.Strings(byBase[b])
	}
	return byBase, multi
}

func buildLSJSON(st *store.Store, mkey []byte, service, profile string, explicitProf bool, filter string) any {
	profilesByBase, multi := indexProfiles(st)
	keep := func(name string) bool { return matchFilter(filter, name) }
	build := func(proj, keyFilter string) []lsKeyInfo {
		own := st.Projects[proj]
		out := make([]lsKeyInfo, 0, len(own))
		for _, k := range store.SortedKeys(own) {
			if !matchFilter(keyFilter, k) {
				continue
			}
			s := own[k]
			info := lsKeyInfo{Key: k, Enc: s.Enc, UpdatedAt: s.UpdatedAt, History: len(s.History), Meta: s.Meta}
			val := s.Val
			if s.Ref != "" { // ссылка — enc/отпечаток/длина считаем по значению родителя
				info.Ref = store.DisplayRefWith(s.Ref, multi)
				if r, _, ok := st.ResolveSecret(proj, k); ok {
					val, info.Enc = r.Val, r.Enc
				} else {
					val = store.Text("") // битая ссылка: длина 0 и отпечаток пустого, как раньше
				}
			}
			if info.Enc == store.EncB64 {
				info.Chars = val.DecodedLen() // размер исходных байт, а не длина base64-текста
			} else {
				info.Chars = val.Chars()
			}
			info.Fingerprint = val.Fingerprint(mkey)
			out = append(out, info)
		}
		return out
	}
	switch {
	case service == "":
		m := make(map[string][]lsKeyInfo, len(st.Projects))
		for p := range st.Projects {
			base, _ := store.BaseAndProfile(p)
			if !keep(base) {
				continue
			}
			m[p] = build(p, "")
		}
		return m
	case !explicitProf && len(profilesByBase[service]) > 0:
		profs := profilesByBase[service]
		m := make(map[string][]lsKeyInfo, len(profs))
		for _, prof := range profs {
			if !keep(prof) {
				continue
			}
			m[prof] = build(store.ProjKey(service, prof), "")
		}
		return m
	default:
		return build(store.ProjKey(service, profile), filter)
	}
}

func lsCommand(args []string) int {
	service, rest := splitArgs(args)
	fs := newFlagSet("ls")
	var long bool
	asJSON := jsonMode
	var filter string
	fs.BoolVar(&long, "l", false, "показать даты обновления / метаданные")
	fs.StringVar(&filter, "filter", "", "показать только совпавшие имена: подстрока без учёта регистра или glob (*_TOKEN)")
	fs.StringVar(&filter, "f", "", "то же, что --filter (короткая форма)")
	_ = fs.Parse(rest)
	if service == "" {
		service = fs.Arg(0)
	}
	// ls не применяет default из .sec: "sec ls svc" показывает профили сервиса,
	// конкретный профиль — svc@prof, базовый набор — svc@
	service, profile, explicitProf := splitProfile(service)
	checkProfile(profile)

	st, mkey, _, err := store.Open(false)
	if err != nil {
		dieStore(err)
	}

	if asJSON {
		emit(buildLSJSON(st, mkey, service, profile, explicitProf, filter))
		return 0
	}

	profilesByBase, multi := indexProfiles(st)

	// --filter отсекает имена того, что сейчас показываем: проекты, профили
	// или ключи. Поиск по всему стору разом — отдельная команда sec find.
	keep := func(name string) bool { return matchFilter(filter, name) }
	nothingFound := func() int {
		fmt.Fprintf(stdout, "ничего не найдено по фильтру %q (искать по всему хранилищу: sec find '%s')\n", filter, filter)
		return 0
	}

	// список сервисов: группируем service@profile под базовым сервисом
	if service == "" {
		if len(st.Projects) == 0 {
			fmt.Fprintln(stdout, "хранилище пусто")
			return 0
		}
		bases := map[string]struct{}{}
		for p := range st.Projects {
			b, _ := store.BaseAndProfile(p)
			bases[b] = struct{}{}
		}
		shown := 0
		for _, b := range store.SortedKeys(bases) {
			if !keep(b) {
				continue
			}
			shown++
			if profs := profilesByBase[b]; len(profs) > 0 {
				fmt.Fprintf(stdout, "%-24s профили: %s\n", b, strings.Join(profs, ", "))
			} else {
				fmt.Fprintf(stdout, "%-24s %d ключ(ей)\n", b, len(st.Projects[b]))
			}
		}
		if shown == 0 {
			return nothingFound()
		}
		return 0
	}

	// сервис без '@' и с профилями → показать профили (плюс базовый набор,
	// если он не пуст: без строки "svc@" его не видно за списком профилей)
	if !explicitProf {
		if profs := profilesByBase[service]; len(profs) > 0 {
			shown := 0
			if filter == "" && len(st.Projects[service]) > 0 {
				shown++
				fmt.Fprintf(stdout, "%-32s %d ключ(ей)\n", service+"@", len(st.Projects[service]))
			}
			for _, prof := range profs {
				if !keep(prof) {
					continue
				}
				shown++
				fmt.Fprintf(stdout, "%-32s %d ключ(ей)\n", store.ProjKey(service, prof), len(st.Projects[store.ProjKey(service, prof)]))
			}
			if shown == 0 {
				return nothingFound()
			}
			return 0
		}
	}

	// ключи конкретного проекта (service или service@profile), включая унаследованные
	sp := store.ProjKey(service, profile)
	eff := st.EffectiveKeys(sp)
	if len(eff) == 0 {
		dieNotFound("проект %q пуст или не существует (sec ls)", sp)
	}
	if parents := st.Extends[sp]; len(parents) > 0 {
		labels := make([]string, len(parents))
		for i, p := range parents {
			labels[i] = store.DisplayProjWith(p, multi)
		}
		fmt.Fprintf(stdout, "наследует (read-only): %s\n", strings.Join(labels, ", "))
	}
	shown := 0
	for _, k := range store.SortedKeys(eff) {
		if !keep(k) {
			continue
		}
		shown++
		_, org, source, _ := st.Lookup(sp, k)
		mark := ""
		switch org {
		case store.OriginRef:
			mark = "  → " + store.DisplayRefWith(source, multi)
		case store.OriginExtend:
			mark = "  ⤷ " + store.DisplayRefWith(source, multi)
		}
		if long {
			fmt.Fprintf(stdout, "%-32s %s%s\n", k, keyDetails(eff[k]), mark)
		} else {
			fmt.Fprintln(stdout, k+mark)
		}
	}
	if shown == 0 {
		return nothingFound()
	}
	return 0
}

// findCommand ищет ключи по всему хранилищу и печатает адреса совпавших
// (значений не показывает) — чтобы не листать стор целиком в поисках нужного.
// Шаблон: подстрока без учёта регистра либо glob (* и ?); со слэшем внутри
// («gidcaf/*TOKEN») левая часть матчится на проект (вместе с профилем:
// svc@prod, svc@*), правая — на ключ.
func findCommand(args []string) int {
	pat, rest := splitArgs(args)
	fs := newFlagSet("find")
	var long bool
	asJSON := jsonMode
	fs.BoolVar(&long, "l", false, "показать даты обновления / метаданные")
	_ = fs.Parse(rest)
	if pat == "" {
		pat = fs.Arg(0)
	}
	if pat == "" {
		die("укажи, что искать: sec find <шаблон> (подстрока или glob, напр. token, '*_URL', 'gidcaf/*')")
	}
	projPat, keyPat, scoped := strings.Cut(pat, "/")

	st, _, _, err := store.Open(false)
	if err != nil {
		dieStore(err)
	}

	type hit struct {
		Ref       string      `json:"ref"`     // адрес svc[@profile]/KEY
		Project   string      `json:"project"` // сервис без профиля
		Profile   string      `json:"profile,omitempty"`
		Key       string      `json:"key"`
		Link      string      `json:"link,omitempty"` // куда указывает ключ-ссылка
		UpdatedAt string      `json:"updatedAt"`
		History   int         `json:"history"`
		Meta      *store.Meta `json:"meta,omitempty"`
	}
	multi := st.MultiProfileBases()
	hits := []hit{}
	for _, p := range store.SortedKeys(st.Projects) {
		base, prof := store.BaseAndProfile(p)
		// матчим и по полному имени (svc@prod), и по базовому: glob "svc"
		// должен находить и svc, и svc@prod
		projHit := matchFilter(projPat, p) || matchFilter(projPat, base)
		if scoped && !projHit {
			continue
		}
		for _, k := range store.SortedKeys(st.Projects[p]) {
			switch {
			case scoped: // «проект/ключ» — ключ обязан совпасть со своей частью
				if !matchFilter(keyPat, k) {
					continue
				}
			case !projHit && !matchFilter(pat, k): // иначе хватает совпадения проекта или ключа
				continue
			}
			s := st.Projects[p][k]
			h := hit{Ref: store.DisplayRefWith(p+"/"+k, multi), Project: base, Profile: prof, Key: k,
				UpdatedAt: s.UpdatedAt, History: len(s.History), Meta: s.Meta}
			if s.Ref != "" {
				h.Link = store.DisplayRefWith(s.Ref, multi)
			}
			hits = append(hits, h)
		}
	}

	if len(hits) == 0 {
		if !asJSON {
			warnf("по %q ничего не нашлось (sec ls — весь список проектов)", pat)
		}
		emit(hits)
		return 1 // как у grep: пусто — ненулевой код, удобно как условие в скрипте
	}
	if asJSON {
		emit(hits)
		return 0
	}
	for _, h := range hits {
		mark := ""
		if h.Link != "" {
			mark = "  → " + h.Link
		}
		if long {
			s := st.Projects[store.ProjKey(h.Project, h.Profile)][h.Key]
			fmt.Fprintf(stdout, "%-40s %s%s\n", h.Ref, keyDetails(s), mark)
		} else {
			fmt.Fprintln(stdout, h.Ref+mark)
		}
	}
	return 0
}

// runCommand запускает команду с env-инъекцией секретов проекта — значения
// живут только в окружении дочернего процесса. Без --file процесс подменяет
// себя командой (exec); с --file остаётся ждать её, чтобы удалить
// материализованные файлы после выхода.
func runCommand(args []string) int {
	if jsonMode {
		return fail(2, kindUsage, "run отдаёт stdout запущенной команде — --json к нему не применим (флаг после -- уходит команде как есть)")
	}
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	head := args
	var tail []string
	if sep >= 0 {
		head, tail = args[:sep], args[sep+1:]
	}

	service, rest := splitArgs(head)
	fs := newFlagSet("run")
	var only string
	var verbose, includeFiles bool
	var mountSpecs stringList
	fs.StringVar(&only, "only", "", "инъектить только перечисленные ключи (через запятую)")
	fs.BoolVar(&verbose, "v", false, "показать имена инъектированных ключей")
	fs.BoolVar(&includeFiles, "include-files", false, "инжектить в env и файловые (kind: file) ключи — по умолчанию пропускаются")
	fs.Var(&mountSpecs, "file", "материализовать файловый секрет во временный файл: [ENV=]<KEY|proj/KEY>[:путь], путь уйдёт в env-переменную (повторяемый)")
	_ = fs.Parse(rest)
	if sep < 0 {
		die("нужен разделитель --: sec run [proj] [--only A,B] [--file KEY[:путь]] -- cmd args...")
	}
	if len(tail) == 0 {
		die("нет команды после --")
	}
	proj, _ := resolveServiceProj(service, fs)

	mounts, err := parseFileMounts(mountSpecs, proj)
	if err != nil {
		die("%v", err)
	}

	st, _, _, err := store.Open(false)
	if err != nil {
		dieStore(err)
	}
	keys := st.EffectiveKeys(proj) // собственные + унаследованные, ссылки разрешены
	if len(keys) == 0 && len(mounts) == 0 {
		dieNotFound("проект %q пуст или не существует (sec ls)", proj)
	}
	for _, m := range mounts {
		if m.proj == proj {
			delete(keys, m.key) // ключ уйдёт путём через --file — «пропущен» было бы шумом
		}
	}

	extra := selectKeys(keys, only, st.DisplayProj(proj), includeFiles)

	path, err := exec.LookPath(tail[0])
	if err != nil {
		die("команда не найдена: %s", tail[0])
	}

	var fenv map[string]string
	cleanup := func() {}
	if len(mounts) > 0 {
		fenv, cleanup, err = materializeMounts(st, mounts) // при ошибке прибирает за собой сам
		if err != nil {
			dieK(kindIO, "%v", err)
		}
	}
	st.Close() // команда может работать часами — снимок стора ей не нужен

	if len(mounts) == 0 {
		if verbose {
			fmt.Fprintf(os.Stderr, "[%s → env += %s]\n", proj, strings.Join(store.SortedKeys(extra), ", "))
		}
		audit.Record("run", proj, fmt.Sprintf("env += %s → %s", strings.Join(store.SortedKeys(extra), ","), tail[0]))
		code, err := execReplace(path, tail, mergedEnv(extra))
		if err != nil {
			dieK(kindIO, "exec %s: %v", tail[0], err)
		}
		return code // на unix недостижимо: exec замещает процесс (см. exec_<os>.go)
	}

	for k, v := range fenv {
		if _, clash := extra[k]; clash {
			warnf("env-ключ %s из стора перекрыт --file — в env уйдёт путь файла, не значение", k)
		}
		extra[k] = v // путь файла поверх одноимённого секрета: --file — явное намерение
	}
	if verbose {
		fmt.Fprintf(os.Stderr, "[%s → env += %s]\n", proj, strings.Join(store.SortedKeys(extra), ", "))
		for _, k := range store.SortedKeys(fenv) {
			fmt.Fprintf(os.Stderr, "[файл %s=%s — удалится после завершения]\n", k, fenv[k])
		}
	}
	audit.Record("run", proj, fmt.Sprintf("env += %s, файлы: %s → %s",
		strings.Join(store.SortedKeys(extra), ","), strings.Join(store.SortedKeys(fenv), ","), tail[0]))
	code, rerr := execSpawn(path, tail, mergedEnv(extra))
	cleanup()
	if rerr != nil {
		return fail(2, kindIO, "exec %s: %v", tail[0], rerr)
	}
	return code
}

// mergedEnv накладывает extra поверх текущего окружения без дублей
// (при дублях в envp что подхватится — не определено).
func mergedEnv(extra map[string]string) []string {
	seen := map[string]int{}
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if idx, ok := seen[k]; ok {
			out[idx] = kv
		} else {
			seen[k] = len(out)
			out = append(out, kv)
		}
	}
	for _, k := range store.SortedKeys(extra) {
		kv := k + "=" + extra[k]
		if idx, ok := seen[k]; ok {
			out[idx] = kv
		} else {
			seen[k] = len(out)
			out = append(out, kv)
		}
	}
	return out
}

func exportCommand(args []string) int {
	service, rest := splitArgs(args)
	fs := newFlagSet("export")
	var file string
	var includeFiles bool
	fs.StringVar(&file, "file", "", "путь к .env-файлу (обязателен)")
	fs.BoolVar(&includeFiles, "include-files", false, "писать в .env и файловые (kind: file) ключи — по умолчанию пропускаются")
	_ = fs.Parse(rest)
	proj, _ := resolveServiceProj(service, fs)
	if file == "" {
		die("export пишет только в файл (защита от утечки в вывод): sec export %s --file .env", proj)
	}

	st, _, _, err := store.Open(false)
	if err != nil {
		dieStore(err)
	}
	keys := st.EffectiveKeys(proj) // собственные + унаследованные, ссылки разрешены
	if len(keys) == 0 {
		dieNotFound("проект %q пуст или не существует (sec ls)", proj)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# сгенерировано sec из проекта %s — не коммитить\n", proj)
	var written, binSkipped, fileSkipped []string
	for _, k := range store.SortedKeys(keys) {
		switch {
		case keys[k].IsBinary(): // бинарный файл в .env не лезет — доставать get --out
			binSkipped = append(binSkipped, k)
		case !includeFiles && keys[k].IsFile(): // текстовый kind: file — не env-значение, а файл
			fileSkipped = append(fileSkipped, k)
		default:
			b.WriteString(dotenv.Line(k, mustText(keys[k].Val)) + "\n")
			written = append(written, k)
		}
	}
	if len(written) == 0 {
		die("в %s только файловые ключи — .env не из чего собрать (--include-files впишет текстовые; sec get %s/<KEY> --out <файл>)",
			proj, st.DisplayProj(proj))
	}
	st.Close() // запись может уйти по ssh — снимок стора не держим
	if err := writeSecretFile(file, []byte(b.String())); err != nil {
		dieK(kindIO, "запись %s: %v", file, err)
	}
	if len(binSkipped) > 0 {
		warnf("бинарные (файловые) ключи в .env не пишутся, пропущены: %s (sec get %s/<KEY> --out)",
			strings.Join(binSkipped, ", "), st.DisplayProj(proj))
	}
	if len(fileSkipped) > 0 {
		warnf("файловые (kind: file) ключи пропущены: %s (--include-files впишет; файлом: sec get %s/<KEY> --out)",
			strings.Join(fileSkipped, ", "), st.DisplayProj(proj))
	}
	audit.Record("export", proj, "→ "+file)
	fmt.Fprintf(stdout, "записан %s (0600): %s\n", file, strings.Join(written, ", "))
	emit(map[string]any{"project": proj, "file": file, "keys": written, "skippedBinary": emptyIfNil(binSkipped), "skippedFile": emptyIfNil(fileSkipped)})
	return 0
}

// looksLikeJSON — позиционный аргумент import это сам JSON, а не путь/проект.
func looksLikeJSON(arg string) bool {
	return strings.HasPrefix(strings.TrimLeft(arg, " \t\r\n\ufeff"), "{")
}

// looksLikePath — позиционный аргумент import похож на путь к файлу, а не на
// имя проекта: слэш, ведущая точка/тильда, либо такой файл реально есть рядом
// (`sec import prod.env` — имя проекта тоже валидное, решает наличие файла).
func looksLikePath(arg string) bool {
	if arg == "" {
		return false
	}
	if strings.ContainsAny(arg, "/\\") || strings.HasPrefix(arg, ".") || strings.HasPrefix(arg, "~") {
		return true
	}
	fi, err := os.Stat(arg)
	return err == nil && !fi.IsDir()
}

func importCommand(args []string) int {
	fs := newFlagSet("import")
	var file, inline string
	var fromInfisical, fromJSON, fromClipboard bool
	var ienv, path, projectID, token string
	fs.StringVar(&file, "file", "", "путь к файлу .env или JSON (умолч. .env; можно позиционно, '-' — stdin)")
	fs.BoolVar(&fromJSON, "from-json", false, "разбирать источник как JSON, не угадывая формат")
	fs.BoolVar(&fromClipboard, "clipboard", false, "источник — буфер обмена (.env или JSON)")
	fs.BoolVar(&fromInfisical, "from-infisical", false, "источник — Infisical (через их CLI), а не файл")
	fs.StringVar(&ienv, "infisical-env", "", "Infisical: окружение (умолч. — профиль адреса, иначе dev)")
	fs.StringVar(&path, "path", "/", "Infisical: путь к папке секретов")
	fs.StringVar(&projectID, "projectId", "", "Infisical: id проекта (иначе из .infisical.json в текущей папке)")
	fs.StringVar(&token, "token", "", "Infisical: сервис-токен/идентификатор (иначе текущий логин)")

	// позиционные: [proj] и/или источник (путь, "-" или сам JSON), в любом порядке
	var service string
	for _, a := range collectPositionals(fs, args) {
		switch {
		case looksLikeJSON(a):
			if inline != "" {
				die("JSON передан дважды")
			}
			inline = a
		case a == "-" || looksLikePath(a):
			if file != "" {
				die("файл указан дважды: %s и %s", file, a)
			}
			file = a
		case service == "":
			service = a
		default:
			die(`лишний аргумент %q: sec import [proj] [path/to/.env | - | '{"KEY":"…"}']`, a)
		}
	}
	sources := 0
	for _, given := range []bool{inline != "", file != "", fromClipboard} {
		if given {
			sources++
		}
	}
	if sources > 1 {
		die("источник указан несколько раз — выбери одно: файл, stdin, --clipboard или JSON аргументом")
	}
	target, secProfile := resolveProjP(service) // куда в sec: service либо service@profile

	if fromInfisical {
		if ienv == "" { // дефолт Infisical-окружения — sec-профиль, иначе dev
			if ienv = secProfile; ienv == "" {
				ienv = "dev"
			}
		}
		return importFromInfisical(target, ienv, path, projectID, token)
	}

	data, label, path := importSource(inline, file, fromClipboard, target)
	kv, warns := parseImport(data, fromJSON)
	for _, w := range warns {
		warnf("%s: %s", label, w)
	}
	if len(kv) == 0 {
		die("в %s не нашлось ни одной пары KEY=VALUE", label)
	}
	writeImported(target, kv, "из "+label)
	if path != "" {
		warnf("исходный файл остался на диске — удали, если больше не нужен: rm %s", path)
	}
	return 0
}

// importSource достаёт текст источника и его подпись для сообщений: JSON из
// аргумента, буфер обмена, stdin (явный "-" или пайп) либо файл (умолч. .env).
// Третий результат — путь к файлу, если источником был файл (иначе "").
func importSource(inline, file string, fromClipboard bool, service string) (data, label, path string) {
	switch {
	case inline != "":
		warnf("JSON пришёл аргументом — значения осели в истории shell и видны в ps;\n"+
			"    безопаснее пайпом: cat creds.json | sec import %s", service)
		return inline, "аргумента", ""
	case fromClipboard:
		s, err := clipboardRead()
		if err != nil {
			dieK(kindIO, "буфер обмена: %v", err)
		}
		if strings.TrimSpace(s) == "" {
			dieK(kindIO, "буфер обмена пуст")
		}
		return s, "буфера обмена", ""
	case file == "-" || (file == "" && stdinPiped()):
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			dieK(kindIO, "чтение stdin: %v", err)
		}
		return string(b), "stdin", ""
	default:
		if file == "" {
			file = ".env"
		}
		b, err := os.ReadFile(file)
		if err != nil {
			dieK(kindIO, "чтение %s: %v", file, err)
		}
		return string(b), file, file
	}
}

// parseImport выбирает формат источника: JSON, если попросили явно или текст
// начинается с '{', иначе .env-диалект.
func parseImport(data string, forceJSON bool) (map[string]string, []string) {
	if !forceJSON && !looksLikeJSON(data) {
		return dotenv.Parse(data)
	}
	kv, warns, err := dotenv.ParseJSON(data)
	if err != nil {
		die("%v", err)
	}
	return kv, warns
}

// writeImported вливает набор KEY=VALUE в проект (общее для import из .env и из
// Infisical): существующие значения уходят в историю, новые добавляются.
func writeImported(proj string, kv map[string]string, source string) (int, int) {
	st, mkey, _, err := store.Begin(true)
	if err != nil {
		dieStore(err)
	}
	defer st.Close()
	keys := st.Project(proj)
	added, updated, skipped := 0, 0, 0
	var written []string
	for k, v := range kv {
		if editBlock(st, proj, k) != "" { // ссылку/наследование не перетираем импортом
			warnf("%s/%s пропущен — ссылка/наследование (перебить: sec set %s/%s --override)", proj, k, proj, k)
			skipped++
			continue
		}
		if store.Put(keys, k, v) {
			updated++
		} else {
			added++
		}
		written = append(written, k)
	}
	if err := st.Commit(); err != nil {
		dieK(kindStore, "запись хранилища: %v", err)
	}
	audit.Record("import", proj, fmt.Sprintf("%s (новых %d, обновлено %d, пропущено %d)", source, added, updated, skipped))
	tail := ""
	if skipped > 0 {
		tail = fmt.Sprintf(", пропущено ссылок/наследования %d", skipped)
	}
	fmt.Fprintf(stdout, "импортировано в %s: %s (новых %d, обновлено %d%s)\n",
		proj, strings.Join(store.SortedKeys(kv), ", "), added, updated, tail)
	printDupeHints(st, mkey, proj, written...)
	sort.Strings(written)
	emit(map[string]any{"project": proj, "keys": emptyIfNil(written), "added": added, "updated": updated, "skipped": skipped})
	return added, updated
}

// logCommand показывает журнал обращений (значений там нет — только имена).
func logCommand(args []string) int {
	filter, rest := splitArgs(args)
	fs := newFlagSet("log")
	var n int
	var all bool
	asJSON := jsonMode
	fs.IntVar(&n, "n", 20, "сколько последних записей показать (0 — все)")
	fs.BoolVar(&all, "all", false, "искать и в архивах ротации, а не только в текущем файле")
	_ = fs.Parse(rest)
	if filter == "" {
		filter = fs.Arg(0)
	}

	// По умолчанию — только текущий файл с конца: годовую историю и тысячи
	// ранних строк ради двадцати последних парсить незачем.
	var entries []audit.Entry
	if !all {
		entries = audit.ReadTail(n, filter)
	} else {
		entries = audit.ReadAll()
		if filter != "" {
			var out []audit.Entry
			for _, e := range entries {
				if audit.MatchesFilter(e.Target, filter) {
					out = append(out, e)
				}
			}
			entries = out
		}
		if n > 0 && len(entries) > n {
			entries = entries[len(entries)-n:]
		}
	}
	if asJSON {
		if entries == nil {
			entries = []audit.Entry{}
		}
		emit(entries)
		return 0
	}
	if len(entries) == 0 {
		fmt.Fprintln(stdout, "журнал пуст")
		return 0
	}
	for _, e := range entries {
		line := fmt.Sprintf("%s  %-7s %-28s %-30s", fmtTime(e.TS), e.Op, e.Target, e.Detail)
		if e.By != "" {
			line += "← " + e.By
		}
		fmt.Fprintln(stdout, strings.TrimRight(line, " "))
	}
	return 0
}

// formatLabel — подпись формата стора для info/doctor.
func formatLabel(f string) string {
	switch f {
	case "v2":
		return ", формат SECSTOR2 — один файл; перевести: sec migrate"
	case "v3":
		return ", формат SQLite с шифрованием значений"
	}
	return ""
}

func infoCommand(args []string) int {
	fs := newFlagSet("info")
	asJSON := jsonMode
	_ = fs.Parse(args)

	out := struct {
		Store    string `json:"store"`
		Format   string `json:"format,omitempty"` // v2 — SECSTOR2 (один файл), v3 — SQLite, none — ещё не создан
		Size     int64  `json:"size"`
		Backend  string `json:"backend"`
		Audit    string `json:"audit"`
		Error    string `json:"error,omitempty"`
		Projects int    `json:"projects"`
		Keys     int    `json:"keys"`
	}{Store: store.Path(), Backend: "none", Audit: audit.Path()}
	if fi, err := os.Stat(store.Path()); err == nil {
		out.Size = fi.Size()
	}
	st, _, backend, err := store.Open(false)
	if err != nil {
		out.Error = err.Error()
	} else {
		out.Backend = backend
		out.Format = st.Format()
		out.Projects = len(st.Projects)
		for _, keys := range st.Projects {
			out.Keys += len(keys)
		}
		st.Close()
	}

	if asJSON {
		emit(out)
		return 0
	}
	fmt.Fprintf(stdout, "хранилище:   %s (%d байт%s)\n", out.Store, out.Size, formatLabel(out.Format))
	fmt.Fprintf(stdout, "журнал:      %s\n", out.Audit)
	if out.Error != "" {
		fmt.Fprintf(stdout, "мастер-ключ: %s\n", out.Error)
		return 0
	}
	switch out.Backend {
	case "keyring":
		fmt.Fprintf(stdout, "мастер-ключ: %s\n", keyring.OSName())
	case "env":
		fmt.Fprintln(stdout, "мастер-ключ: env SEC_KEY")
	case "file":
		fmt.Fprintf(stdout, "мастер-ключ: файл %s\n", keyring.FilePath())
	}
	fmt.Fprintf(stdout, "проектов:    %d, ключей: %d\n", out.Projects, out.Keys)
	return 0
}
