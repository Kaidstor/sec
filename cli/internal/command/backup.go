package command

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kaidstor/sec/internal/audit"
	"github.com/kaidstor/sec/internal/backup"
	"github.com/kaidstor/sec/internal/store"
)

// Команды backup/restore: сериализуют стор и запечатывают его переносным
// блобом под passphrase. Крипто (Argon2id + XChaCha20) — в пакете
// internal/backup (backup.Seal / backup.Open); здесь только ввод passphrase,
// работа со стором и вывод.

// readPassphrase: env SEC_PASSPHRASE (для CI/скриптов) либо скрытый ввод.
func readPassphrase(confirm bool) (string, error) {
	if p := os.Getenv("SEC_PASSPHRASE"); p != "" {
		return p, nil
	}
	p1, err := readHidden("passphrase: ")
	if err != nil {
		return "", err
	}
	if len(p1) < 12 {
		return "", errors.New("passphrase короче 12 символов")
	}
	if confirm {
		p2, err := readHidden("повтори: ")
		if err != nil {
			return "", err
		}
		if p1 != p2 {
			return "", errors.New("passphrase не совпали")
		}
	}
	return p1, nil
}

func cleanAbsPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(p)
}

func backupCommand(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "verify":
			return backupVerifyCommand(args[1:])
		case "status":
			return backupStatusCommand(args[1:])
		}
	}

	fs := newFlagSet("backup")
	var file string
	var verify bool
	fs.StringVar(&file, "file", "", "куда записать бэкап (обязателен)")
	fs.BoolVar(&verify, "verify", false, "сразу прогнать изолированную проверку восстановления записанного бэкапа")
	_ = fs.Parse(args)
	if file == "" {
		die("укажи файл: sec backup --file sec-backup.enc  (или: sec backup verify <файл> | sec backup status)")
	}

	st, _, _, err := store.Open(false)
	if err != nil {
		dieStore(err)
	}
	// все значения из одного снимка; потерянный payload — отказ, а не неполный бэкап
	pt, err := store.MarshalPortable(st)
	if err != nil {
		dieK(kindStore, "бэкап не записан: %v", err)
	}
	defer clear(pt)
	st.Close() // ввод passphrase может длиться сколько угодно
	pass, err := readPassphrase(true)
	if err != nil {
		die("%v", err)
	}
	blob, err := backup.Seal(pt, pass)
	if err != nil {
		dieK(kindStore, "%v", err)
	}
	if err := os.WriteFile(file, blob, 0o600); err != nil {
		dieK(kindIO, "запись %s: %v", file, err)
	}
	total := 0
	for _, keys := range st.Projects {
		total += len(keys)
	}
	absFile := cleanAbsPath(file)
	sha := backup.SHA256Hex(blob)
	rec := backup.BackupRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		File:      absFile,
		SHA256:    sha,
		SizeBytes: int64(len(blob)),
		Projects:  len(st.Projects),
		Entries:   total,
	}
	if err := backup.RecordBackup(backup.StatusPath(), rec); err != nil {
		warnf("не удалось обновить статус бэкапа: %v", err)
	}
	audit.Record("backup", "*", "→ "+file)

	var vres *backupVerifyResult
	if verify {
		written, rerr := os.ReadFile(file)
		if rerr != nil {
			return fail(1, kindIO, "бэкап записан в %s, но не удалось прочитать его для проверки: %v", file, rerr)
		}
		v := verifyBackupIsolated(absFile, written, pass, time.Now().UTC())
		vres = &v
		recordBackupVerifyStatus(v)
		outcome := "ok"
		if !v.OK {
			outcome = "fail"
		}
		audit.Record("backup-verify", "*", fmt.Sprintf("%s (%s)", file, outcome))
		if !v.OK {
			printBackupVerifyResult(v)
			return fail(1, kindStore, "бэкап записан в %s, но не прошёл проверку восстановления: %s", file, v.Error)
		}
	}

	fmt.Fprintf(stdout, "бэкап записан: %s (%d проектов, %d ключей)\n", file, len(st.Projects), total)
	if vres != nil {
		printBackupVerifyResult(*vres)
	} else {
		fmt.Fprintln(stdout, "проверка на изолированной копии: sec backup verify "+file)
	}
	fmt.Fprintln(stdout, "восстановление на другой машине: sec restore --file "+file)
	payload := map[string]any{
		"file":      file,
		"projects":  len(st.Projects),
		"keys":      total,
		"sha256":    sha,
		"sizeBytes": len(blob),
	}
	if vres != nil {
		payload["verified"] = vres.OK
		payload["verification"] = vres
	}
	emit(payload)
	return 0
}

type backupVerifyResult struct {
	OK                  bool                   `json:"ok"`
	File                string                 `json:"file"`
	SHA256              string                 `json:"sha256"`
	SizeBytes           int64                  `json:"sizeBytes"`
	Timestamp           string                 `json:"timestamp"`
	IsolatedTempCleaned bool                   `json:"isolatedTempCleaned"`
	CountsMatch         bool                   `json:"countsMatch"`
	ModelMatch          bool                   `json:"modelMatch"`
	ExpectedProjects    int                    `json:"expectedProjects"`
	ExpectedEntries     int                    `json:"expectedEntries"`
	ExpectedFileSecrets int                    `json:"expectedFileSecrets"`
	Integrity           *store.IntegrityReport `json:"integrity,omitempty"`
	Error               string                 `json:"error,omitempty"`
}

type portableCounts struct {
	projects        int
	entries         int
	ownEntries      int
	linkEntries     int
	fileSecrets     int
	historyVersions int
	redoVersions    int
}

func countPortable(st *store.Store) portableCounts {
	c := portableCounts{projects: len(st.Projects)}
	for _, keys := range st.Projects {
		for _, s := range keys {
			c.entries++
			if s.Ref != "" {
				c.linkEntries++
			} else {
				c.ownEntries++
				if s.IsFile() {
					c.fileSecrets++
				}
			}
			c.historyVersions += len(s.History)
			c.redoVersions += len(s.RedoStack)
		}
	}
	return c
}

// verifyBackupIsolated decrypts and restores a backup blob into a freshly
// created isolated temporary directory using an ephemeral key, runs the full
// integrity check and model comparison on the restored copy, cleans up the
// temp directory, and returns a non-sensitive report without touching the
// active vault or OS Keychain.
func verifyBackupIsolated(absFile string, data []byte, pass string, now time.Time) backupVerifyResult {
	res := backupVerifyResult{
		File:      absFile,
		SHA256:    backup.SHA256Hex(data),
		SizeBytes: int64(len(data)),
		Timestamp: now.UTC().Format(time.RFC3339),
	}

	pt, err := backup.Open(data, pass)
	if err != nil {
		res.Error = "не удалось расшифровать бэкап (неверная passphrase или файл повреждён)"
		res.IsolatedTempCleaned = true
		return res
	}
	defer clear(pt)

	bak, err := store.ParsePortable(pt)
	if err != nil {
		res.Error = "содержимое бэкапа повреждено или не соответствует формату sec"
		res.IsolatedTempCleaned = true
		return res
	}
	return verifyParsedBackupIsolated(absFile, data, bak, now)
}

func verifyParsedBackupIsolated(absFile string, data []byte, bak *store.Store, now time.Time) backupVerifyResult {
	expected := countPortable(bak)
	res := backupVerifyResult{
		File:                absFile,
		SHA256:              backup.SHA256Hex(data),
		SizeBytes:           int64(len(data)),
		Timestamp:           now.UTC().Format(time.RFC3339),
		ExpectedProjects:    expected.projects,
		ExpectedEntries:     expected.entries,
		ExpectedFileSecrets: expected.fileSecrets,
	}

	tmpDir, err := os.MkdirTemp("", "sec-backup-verify-*")
	if err != nil {
		res.Error = fmt.Sprintf("не удалось создать временный каталог: %v", err)
		return res
	}
	_ = os.Chmod(tmpDir, 0o700)
	cleaned := false
	defer func() {
		if !cleaned {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	ephemeralKey := make([]byte, 32)
	if _, err := rand.Read(ephemeralKey); err != nil {
		res.Error = "не удалось сгенерировать временный ключ проверки"
		return res
	}
	defer clear(ephemeralKey)

	tmpStore := filepath.Join(tmpDir, "store.enc")
	if err := store.CreateIsolated(tmpStore, bak, ephemeralKey); err != nil {
		res.Error = fmt.Sprintf("изолированное восстановление не удалось: %v", err)
		return res
	}

	rep := store.InspectIntegrityAt(tmpStore, ephemeralKey, "ephemeral")
	res.Integrity = &rep
	if rep.OK {
		matched, merr := store.MatchesIsolated(tmpStore, ephemeralKey, bak)
		res.ModelMatch = merr == nil && matched
	}

	removeErr := os.RemoveAll(tmpDir)
	_, statErr := os.Stat(tmpDir)
	cleaned = removeErr == nil && errors.Is(statErr, os.ErrNotExist)
	res.IsolatedTempCleaned = cleaned

	res.CountsMatch = rep.Projects == expected.projects &&
		rep.Entries == expected.entries &&
		rep.OwnEntries == expected.ownEntries &&
		rep.LinkEntries == expected.linkEntries &&
		rep.FileSecrets.Total == expected.fileSecrets &&
		rep.HistoryVersions == expected.historyVersions &&
		rep.RedoVersions == expected.redoVersions

	switch {
	case !rep.OK || rep.UnreadableEntries > 0 || rep.BrokenLinks > 0:
		res.Error = "в восстановленной копии обнаружены аномалии целостности"
	case !res.CountsMatch:
		res.Error = "количество записей в восстановленной копии не совпало с бэкапом"
	case !res.ModelMatch:
		res.Error = "восстановленная модель хранилища не совпала с бэкапом"
	case !cleaned:
		res.Error = "не удалось полностью удалить временный каталог проверки"
	default:
		res.OK = true
	}
	return res
}

func recordBackupVerifyStatus(res backupVerifyResult) {
	vrec := backup.VerifyRecord{
		Timestamp: res.Timestamp,
		File:      res.File,
		SHA256:    res.SHA256,
		SizeBytes: res.SizeBytes,
		OK:        res.OK,
		Projects:  res.ExpectedProjects,
		Entries:   res.ExpectedEntries,
		Error:     res.Error,
	}
	if res.Integrity != nil {
		vrec.Projects = res.Integrity.Projects
		vrec.Entries = res.Integrity.Entries
		vrec.ReadableEntries = res.Integrity.ReadableEntries
		vrec.UnreadableEntries = res.Integrity.UnreadableEntries
		vrec.FileSecrets = res.Integrity.FileSecrets.Total
		for _, a := range res.Integrity.Anomalies {
			if a.Ref != "" {
				vrec.Anomalies = append(vrec.Anomalies, fmt.Sprintf("%s/%s:%s", a.Scope, a.Code, a.Ref))
			} else {
				vrec.Anomalies = append(vrec.Anomalies, fmt.Sprintf("%s/%s", a.Scope, a.Code))
			}
		}
	}
	if err := backup.RecordVerify(backup.StatusPath(), vrec); err != nil {
		warnf("не удалось обновить статус проверки бэкапа: %v", err)
	}
}

func backupVerifyCommand(args []string) int {
	posFile, rest := splitArgs(args)
	fs := newFlagSet("backup verify")
	var file string
	fs.StringVar(&file, "file", "", "файл бэкапа для изолированной проверки")
	_ = fs.Parse(rest)
	if file == "" {
		file = posFile
	}
	if file == "" {
		file = fs.Arg(0)
	}
	if file == "" {
		die("укажи файл бэкапа: sec backup verify <файл>")
	}

	data, err := os.ReadFile(file)
	if err != nil {
		dieK(kindIO, "чтение %s: %v", file, err)
	}
	pass, err := readPassphrase(false)
	if err != nil {
		die("%v", err)
	}

	absFile := cleanAbsPath(file)
	res := verifyBackupIsolated(absFile, data, pass, time.Now().UTC())
	recordBackupVerifyStatus(res)

	outcome := "ok"
	if !res.OK {
		outcome = "fail"
	}
	audit.Record("backup-verify", "*", fmt.Sprintf("%s (%s)", file, outcome))

	printBackupVerifyResult(res)
	emit(res)
	if !res.OK {
		return 1
	}
	return 0
}

func printBackupVerifyResult(res backupVerifyResult) {
	status := "OK"
	if !res.OK {
		status = "FAIL"
	}
	shaShort := res.SHA256
	if len(shaShort) > 12 {
		shaShort = shaShort[:12]
	}
	fmt.Fprintf(stdout, "изолированная проверка бэкапа: %s\n", status)
	fmt.Fprintf(stdout, "  файл:       %s (%d байт, sha256:%s)\n", res.File, res.SizeBytes, shaShort)
	if res.Integrity != nil {
		fmt.Fprintf(stdout, "  проектов:   %d (ожидалось %d)\n", res.Integrity.Projects, res.ExpectedProjects)
		fmt.Fprintf(stdout, "  записей:    %d (читаемых: %d, нечитаемых: %d, ожидалось %d)\n",
			res.Integrity.Entries, res.Integrity.ReadableEntries, res.Integrity.UnreadableEntries, res.ExpectedEntries)
		fmt.Fprintf(stdout, "  файловые:   %d (читаемых: %d, повреждённых: %d)\n",
			res.Integrity.FileSecrets.Total, res.Integrity.FileSecrets.Readable, res.Integrity.FileSecrets.Unreadable)
		if len(res.Integrity.Anomalies) > 0 {
			for _, a := range res.Integrity.Anomalies {
				if a.Ref != "" {
					fmt.Fprintf(stdout, "    ✗ [%s/%s] %s: %s\n", a.Scope, a.Code, a.Ref, a.Message)
				} else {
					fmt.Fprintf(stdout, "    ✗ [%s/%s] %s\n", a.Scope, a.Code, a.Message)
				}
			}
		}
	}
	if res.Error != "" {
		fmt.Fprintf(stdout, "  причина:    %s\n", res.Error)
	}
	if res.IsolatedTempCleaned {
		fmt.Fprintln(stdout, "  изоляция:   активное хранилище не затрагивалось, временная копия удалена")
	}
}

func backupStatusCommand(args []string) int {
	fs := newFlagSet("backup status")
	_ = fs.Parse(args)

	p := backup.StatusPath()
	sf, err := backup.LoadStatus(p)
	if err != nil {
		dieK(kindIO, "%v", err)
	}
	sum := backup.BuildStatusSummary(p, sf, time.Now().UTC())

	fmt.Fprintln(stdout, "статус бэкапов и проверок восстановления:")
	if sum.LastBackup == nil {
		fmt.Fprintln(stdout, "  последний бэкап:         нет данных")
	} else {
		shaShort := sum.LastBackup.SHA256
		if len(shaShort) > 12 {
			shaShort = shaShort[:12]
		}
		verifiedTag := "не проверен"
		if sum.LatestBackupVerified {
			verifiedTag = "проверен"
		}
		fmt.Fprintf(stdout, "  последний бэкап:         %s (%s) — %s [%s]\n",
			fmtTime(sum.LastBackup.Timestamp), sum.LastBackup.Age, sum.LastBackup.File, verifiedTag)
		fmt.Fprintf(stdout, "                           %d проектов, %d записей, %d байт, sha256:%s\n",
			sum.LastBackup.Projects, sum.LastBackup.Entries, sum.LastBackup.SizeBytes, shaShort)
	}

	if sum.LastVerify == nil {
		fmt.Fprintln(stdout, "  последняя проверка:      нет данных")
	} else {
		st := "OK"
		if !sum.LastVerify.OK {
			st = "FAIL"
		}
		fmt.Fprintf(stdout, "  последняя проверка:      %s — %s (%s) — %s\n",
			st, fmtTime(sum.LastVerify.Timestamp), sum.LastVerify.Age, sum.LastVerify.File)
		if sum.LastVerify.OK {
			fmt.Fprintf(stdout, "                           %d проектов, %d/%d записей читаемы, файловых: %d\n",
				sum.LastVerify.Projects, sum.LastVerify.ReadableEntries, sum.LastVerify.Entries, sum.LastVerify.FileSecrets)
		} else if sum.LastVerify.Error != "" {
			fmt.Fprintf(stdout, "                           причина: %s\n", sum.LastVerify.Error)
		}
	}

	if sum.LastVerifiedOK == nil {
		fmt.Fprintln(stdout, "  последняя успешная:      нет успешных проверок восстановления")
	} else if sum.LastVerify == nil || !sum.LastVerify.OK {
		fmt.Fprintf(stdout, "  последняя успешная:      OK — %s (%s) — %s (%d проектов, %d записей)\n",
			fmtTime(sum.LastVerifiedOK.Timestamp), sum.LastVerifiedOK.Age,
			sum.LastVerifiedOK.File, sum.LastVerifiedOK.Projects, sum.LastVerifiedOK.Entries)
	}

	emit(sum)
	return 0
}

func restoreCommand(args []string) int {
	fs := newFlagSet("restore")
	var file string
	var replace, dryRun bool
	fs.StringVar(&file, "file", "", "файл бэкапа (обязателен)")
	fs.BoolVar(&replace, "replace", false, "заменить хранилище целиком (по умолчанию — merge)")
	fs.BoolVar(&dryRun, "dry-run", false, "проверить бэкап на временной копии и показать план изменений без записи")
	_ = fs.Parse(args)
	if file == "" {
		die("укажи файл: sec restore --file sec-backup.enc")
	}

	data, err := os.ReadFile(file)
	if err != nil {
		dieK(kindIO, "чтение %s: %v", file, err)
	}
	pass, err := readPassphrase(false)
	if err != nil {
		die("%v", err)
	}
	pt, err := backup.Open(data, pass)
	if err != nil {
		dieK(kindAuth, "%v", err)
	}
	defer clear(pt)
	bak, err := store.ParsePortable(pt)
	if err != nil {
		dieK(kindIO, "бэкап %s: %v", file, err)
	}
	if dryRun {
		return restoreDryRun(file, data, bak, replace)
	}

	st, _, _, err := store.Begin(true)
	if err != nil {
		dieStore(err)
	}
	defer st.Close()
	mode := "merge"
	added, updated := 0, 0
	var skipped []string
	if replace {
		mode = "replace"
		st.Projects = bak.Projects
		st.Extends = bak.Extends // наследование пачек — часть стора, переносим вместе
		for _, keys := range bak.Projects {
			added += len(keys)
		}
	} else {
		// merge: значения из бэкапа побеждают, локальные уходят в историю
		added, updated, skipped = store.Merge(st, bak)
	}
	if err := st.Commit(); err != nil {
		dieK(kindStore, "запись хранилища: %v", err)
	}
	audit.Record("restore", "*", fmt.Sprintf("из %s (%s)", file, mode))
	warnMergeSkipped(skipped)
	if replace {
		fmt.Fprintf(stdout, "хранилище заменено из %s (%d ключей)\n", file, added)
	} else {
		fmt.Fprintf(stdout, "восстановлено из %s: новых %d, обновлено %d (старые значения в истории)\n", file, added, updated)
	}
	emit(map[string]any{"file": file, "mode": mode, "added": added, "updated": updated, "skipped": emptyIfNil(skipped)})
	return 0
}

type restorePlan struct {
	Added     []string `json:"added"`
	Updated   []string `json:"updated"`
	Removed   []string `json:"removed"`
	Skipped   []string `json:"skipped"`
	Unchanged int      `json:"unchanged"`
}

type restoreDryRunResult struct {
	DryRun       bool               `json:"dryRun"`
	File         string             `json:"file"`
	Mode         string             `json:"mode"`
	OK           bool               `json:"ok"`
	CurrentStore string             `json:"currentStore"` // present | absent | unavailable
	Verification backupVerifyResult `json:"verification"`
	Plan         *restorePlan       `json:"plan,omitempty"`
}

func restoreDryRun(file string, data []byte, bak *store.Store, replace bool) int {
	mode := "merge"
	if replace {
		mode = "replace"
	}

	vres := verifyParsedBackupIsolated(cleanAbsPath(file), data, bak, time.Now().UTC())

	curState := "absent"
	var plan *restorePlan
	if _, statErr := os.Stat(store.Path()); errors.Is(statErr, os.ErrNotExist) {
		curState = "absent"
		p := buildRestorePlan(nil, bak, nil, replace)
		plan = &p
	} else if statErr != nil {
		curState = "unavailable"
		warnf("текущее хранилище недоступно (%v) — показана только изолированная проверка бэкапа", statErr)
	} else {
		cur, mkey, _, oerr := store.Open(false)
		if oerr != nil {
			curState = "unavailable"
			warnf("текущее хранилище недоступно (%v) — показана только изолированная проверка бэкапа", oerr)
		} else {
			defer cur.Close()
			curState = "present"
			p := buildRestorePlan(cur, bak, mkey, replace)
			plan = &p
		}
	}

	res := restoreDryRunResult{
		DryRun:       true,
		File:         file,
		Mode:         mode,
		OK:           vres.OK,
		CurrentStore: curState,
		Verification: vres,
		Plan:         plan,
	}

	printRestoreDryRunResult(res)
	emit(res)
	if !res.OK {
		return 1
	}
	return 0
}

func buildRestorePlan(cur, bak *store.Store, mkey []byte, replace bool) restorePlan {
	plan := restorePlan{
		Added:   []string{},
		Updated: []string{},
		Removed: []string{},
		Skipped: []string{},
	}
	for _, p := range store.SortedKeys(bak.Projects) {
		bkeys := bak.Projects[p]
		var ckeys map[string]store.Secret
		if cur != nil {
			ckeys = cur.Projects[p]
		}
		for _, k := range store.SortedKeys(bkeys) {
			ref := p + "/" + k
			s := bkeys[k]
			c, exists := ckeys[k]
			if !exists {
				plan.Added = append(plan.Added, ref)
				continue
			}
			if s.Ref != "" || c.Ref != "" {
				switch {
				case s.Ref == c.Ref:
					plan.Unchanged++
				case !replace && s.Ref != "" && c.Ref == "":
					plan.Skipped = append(plan.Skipped, ref)
				default:
					plan.Updated = append(plan.Updated, ref)
				}
				continue
			}
			if c.Val.EqualValue(s.Val, mkey) && c.Enc == s.Enc {
				plan.Unchanged++
				continue
			}
			plan.Updated = append(plan.Updated, ref)
		}
	}
	if replace && cur != nil {
		for _, p := range store.SortedKeys(cur.Projects) {
			ckeys := cur.Projects[p]
			bkeys := bak.Projects[p]
			for _, k := range store.SortedKeys(ckeys) {
				if _, ok := bkeys[k]; !ok {
					plan.Removed = append(plan.Removed, p+"/"+k)
				}
			}
		}
	}
	return plan
}

func printRestoreDryRunResult(res restoreDryRunResult) {
	status := "OK"
	if !res.OK {
		status = "FAIL"
	}
	fmt.Fprintf(stdout, "пробное восстановление (dry-run, хранилище не изменено): %s\n", status)
	fmt.Fprintf(stdout, "  файл:          %s\n", res.File)
	fmt.Fprintf(stdout, "  режим:         %s\n", res.Mode)
	switch res.CurrentStore {
	case "present":
		fmt.Fprintln(stdout, "  текущий стор:  найден")
	case "absent":
		fmt.Fprintln(stdout, "  текущий стор:  отсутствует (новая машина)")
	default:
		fmt.Fprintln(stdout, "  текущий стор:  недоступен")
	}
	printBackupVerifyResult(res.Verification)
	if res.Plan != nil {
		p := res.Plan
		fmt.Fprintln(stdout, "  план применения:")
		if len(p.Added) > 0 {
			fmt.Fprintf(stdout, "    + добавить (%d):   %s\n", len(p.Added), strings.Join(p.Added, ", "))
		} else {
			fmt.Fprintln(stdout, "    + добавить:      0")
		}
		if len(p.Updated) > 0 {
			fmt.Fprintf(stdout, "    ~ обновить (%d):   %s\n", len(p.Updated), strings.Join(p.Updated, ", "))
		} else {
			fmt.Fprintln(stdout, "    ~ обновить:      0")
		}
		if res.Mode == "replace" {
			if len(p.Removed) > 0 {
				fmt.Fprintf(stdout, "    - удалить (%d):    %s\n", len(p.Removed), strings.Join(p.Removed, ", "))
			} else {
				fmt.Fprintln(stdout, "    - удалить:       0")
			}
		}
		if len(p.Skipped) > 0 {
			fmt.Fprintf(stdout, "    ! пропустить (%d): %s (входящие ссылки поверх собственных значений)\n", len(p.Skipped), strings.Join(p.Skipped, ", "))
		}
		fmt.Fprintf(stdout, "    = без изменений: %d\n", p.Unchanged)
	}
}

// warnMergeSkipped — входящие ссылки, не применённые поверх локальных
// собственных значений (см. store.Merge).
func warnMergeSkipped(skipped []string) {
	if len(skipped) > 0 {
		warnf("не применены входящие ссылки поверх собственных значений: %s (оставлены локальные; связать: sec link … --force)",
			strings.Join(skipped, ", "))
	}
}
