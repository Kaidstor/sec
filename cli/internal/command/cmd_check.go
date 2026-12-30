package command

// Манифест .sec и команда check. Формат .sec — директивы и/или голый список
// ключей (обратная совместимость):
//
//	# .sec для сервиса some-bot
//	project:  some-bot
//	profiles: commercial, max
//	default:  commercial
//	keys:     BOT_TOKEN, DB_PASSWORD, COMPANY_ID
//
// Профиль (profiles) — необязательная третья ось; default подставляется,
// когда адрес без '@'. `sec check` валидирует, что все keys заведены в
// соответствующем проекте (service либо service@profile), и годится как гейт.

import (
	"github.com/kaidstor/sec/internal/store"

	"fmt"
	"os"
	"strings"
)

type secConfig struct {
	Project  string
	Profiles []string
	Default  string
	Keys     []string
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseSecFile разбирает .sec: директивы project/profiles/default/keys плюс
// голые строки-ключи. Возвращает также предупреждения о некорректных строках.
func parseSecFile(text string) (secConfig, []string) {
	var c secConfig
	var warns []string
	for i, raw := range strings.Split(text, "\n") {
		line := raw
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "project":
				c.Project = strings.TrimSpace(v)
			case "default":
				c.Default = strings.TrimSpace(v)
			case "profiles":
				c.Profiles = append(c.Profiles, splitList(v)...)
			case "envs":
				warns = append(warns, fmt.Sprintf("строка %d: директива envs: переименована в profiles: — поправь .sec (значения не применены)", i+1))
			case "keys":
				c.Keys = append(c.Keys, splitList(v)...)
			default:
				warns = append(warns, fmt.Sprintf("строка %d: неизвестная директива %q", i+1, raw))
			}
			continue
		}
		c.Keys = append(c.Keys, line) // голый ключ (старый формат-список)
	}
	return c, warns
}

func loadSecConfig() (secConfig, bool) {
	data, err := os.ReadFile(".sec")
	if err != nil {
		return secConfig{}, false
	}
	c, _ := parseSecFile(string(data))
	return c, true
}

// secDefaultProfile — дефолтный профиль из .sec в текущей папке, если .sec
// есть и его project совпадает с сервисом (либо project не задан — тогда
// применяем к сервису по имени текущей папки). Иначе "".
func secDefaultProfile(service string) string {
	c, ok := loadSecConfig()
	if !ok || c.Default == "" {
		return ""
	}
	if c.Project != "" {
		if c.Project != service {
			return ""
		}
	} else if service != cwdProject() {
		return ""
	}
	return c.Default
}

func checkCommand(args []string) int {
	proj, rest := splitArgs(args)
	fs := newFlagSet("check")
	var file string
	var allProfiles, integrity bool
	fs.StringVar(&file, "file", ".sec", "манифест требуемых ключей")
	fs.BoolVar(&allProfiles, "all-profiles", false, "проверить все профили из profiles, а не только выбранный")
	fs.BoolVar(&integrity, "integrity", false, "проверить целостность хранилища без раскрытия значений")
	_ = fs.Parse(rest)
	if integrity {
		return integrityCheckCommand()
	}
	if proj == "" {
		proj = fs.Arg(0)
	}

	data, err := os.ReadFile(file)
	if err != nil {
		dieK(kindIO, "чтение %s: %v (создай список требуемых ключей, по одному на строку)", file, err)
	}
	cfg, warns := parseSecFile(string(data))
	for _, w := range warns {
		warnf("%s: %s", file, w)
	}
	// сервис: из аргумента (может нести @profile), иначе из .sec project,
	// иначе имя папки
	svcArg := proj
	if svcArg == "" {
		svcArg = cfg.Project
	}
	service, profile, explicit := splitProfile(svcArg)
	if service == "" {
		service = cwdProject()
	}
	if len(cfg.Keys) == 0 {
		die("в %s нет ни одного ключа", file)
	}

	// какие профили проверять
	if !explicit {
		profile = secDefaultProfile(service)
	}
	profiles := []string{profile}
	if allProfiles && len(cfg.Profiles) > 0 {
		profiles = cfg.Profiles
	}

	st, _, _, err := store.Open(false)
	if err != nil {
		dieStore(err)
	}
	missingTotal := 0
	type result struct {
		Project string   `json:"project"`
		Total   int      `json:"total"`
		Missing []string `json:"missing"`
	}
	results := []result{}
	for _, prof := range profiles {
		checkProfile(prof)
		sp := store.ProjKey(service, prof)
		keys := st.Projects[sp]
		missing := []string{}
		for _, k := range cfg.Keys {
			if strings.IndexByte(k, '/') >= 0 { // допускаем proj/KEY в списке
				continue
			}
			if _, ok := keys[k]; !ok {
				missing = append(missing, k)
			}
		}
		results = append(results, result{sp, len(cfg.Keys), missing})
		if len(missing) == 0 {
			fmt.Fprintf(stdout, "%s: все ключи на месте (%d)\n", sp, len(cfg.Keys))
		} else {
			missingTotal += len(missing)
			fmt.Fprintf(stdout, "%s: не хватает %d из %d — %s\n", sp, len(missing), len(cfg.Keys), strings.Join(missing, ", "))
		}
	}
	emit(map[string]any{"file": file, "results": results, "missing": missingTotal})
	if missingTotal > 0 {
		return 2
	}
	return 0
}

func integrityCheckCommand() int {
	rep := store.InspectIntegrity()
	printIntegrityReport(rep)
	emit(rep)
	if !rep.OK {
		return 1
	}
	return 0
}

func printIntegrityReport(rep store.IntegrityReport) {
	status := "OK"
	if !rep.OK {
		status = "FAIL"
	}
	fmt.Fprintf(stdout, "целостность хранилища: %s\n", status)
	fmt.Fprintf(stdout, "  хранилище:   %s\n", rep.Store)
	fmt.Fprintf(stdout, "  формат:      %s", rep.Format)
	if rep.SchemaVersion > 0 {
		fmt.Fprintf(stdout, " (схема v%d)", rep.SchemaVersion)
	}
	if rep.Backend != "" {
		fmt.Fprintf(stdout, ", ключ: %s", rep.Backend)
	}
	fmt.Fprintln(stdout)
	if rep.WALSizeBytes > 0 {
		fmt.Fprintf(stdout, "  размер:      %d байт (+WAL %d байт)\n", rep.SizeBytes, rep.WALSizeBytes)
	} else {
		fmt.Fprintf(stdout, "  размер:      %d байт\n", rep.SizeBytes)
	}
	if rep.SQLiteQuickCheck != "" {
		fmt.Fprintf(stdout, "  SQLite:      quick_check=%s\n", rep.SQLiteQuickCheck)
	}
	fmt.Fprintf(stdout, "  проектов:    %d\n", rep.Projects)
	fmt.Fprintf(stdout, "  записей:     %d (читаемых: %d, повреждённых/нечитаемых: %d; собственных: %d, ссылок: %d, битых ссылок: %d)\n",
		rep.Entries, rep.ReadableEntries, rep.UnreadableEntries, rep.OwnEntries, rep.LinkEntries, rep.BrokenLinks)
	fmt.Fprintf(stdout, "  файловые:    %d (читаемых: %d, повреждённых: %d; текст: %d, бинарных: %d, размер: %d байт)\n",
		rep.FileSecrets.Total, rep.FileSecrets.Readable, rep.FileSecrets.Unreadable,
		rep.FileSecrets.Text, rep.FileSecrets.Binary, rep.FileSecrets.TotalBytes)
	fmt.Fprintf(stdout, "  версии:      история %d, redo %d\n", rep.HistoryVersions, rep.RedoVersions)
	if rep.PayloadsExpected > 0 || rep.PayloadsPresent > 0 || rep.OrphanPayloads > 0 {
		fmt.Fprintf(stdout, "  payload:     ожидалось %d, в базе %d, лишних %d\n",
			rep.PayloadsExpected, rep.PayloadsPresent, rep.OrphanPayloads)
	}
	if len(rep.Anomalies) > 0 {
		fmt.Fprintf(stdout, "  аномалий:    %d\n", len(rep.Anomalies))
		for _, a := range rep.Anomalies {
			if a.Ref != "" {
				fmt.Fprintf(stdout, "    ✗ [%s/%s] %s: %s\n", a.Scope, a.Code, a.Ref, a.Message)
			} else {
				fmt.Fprintf(stdout, "    ✗ [%s/%s] %s\n", a.Scope, a.Code, a.Message)
			}
		}
	}
}
