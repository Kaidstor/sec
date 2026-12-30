// Пакет command — CLI-слой sec: роутер (Run), usage, разбор <proj>/<KEY>,
// общие хелперы команд и сами обработчики команд (файлы cmd_*.go, а также
// backup/rekey/render/scan/sync/fingerprint/input). Доменную логику берёт из
// internal/{store,keyring,backup,totp,dotenv,audit,infisical}.
package command

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kaidstor/sec/internal/stats"
	"github.com/kaidstor/sec/internal/store"
)

var (
	keyRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	projRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	profileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// cwdProject — проект по умолчанию: имя текущей директории.
func cwdProject() string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	return strings.ToLower(filepathBase(wd))
}

func filepathBase(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// Адресация: профиль — часть адреса ("service@profile/KEY", как npm pkg@ver
// или ssh user@host), внутренний ключ стора совпадает с CLI-формой
// (store.ProjKey / store.BaseAndProfile).

func checkProfile(profile string) {
	if profile != "" && !profileRe.MatchString(profile) {
		die("некорректное имя профиля %q (a-z, 0-9, точка, дефис, подчёркивание)", profile)
	}
}

// splitProfile разбирает CLI-имя проекта "service[@profile]". explicit=true
// при любом '@': "svc@prod" — явный профиль, "svc@" — явно базовый набор
// (в обход default из .sec).
func splitProfile(name string) (base, profile string, explicit bool) {
	if b, p, ok := strings.Cut(name, "@"); ok {
		return b, p, true
	}
	return name, "", false
}

// resolveProjP разбирает CLI-имя проекта "service[@profile]" (пустое — имя
// текущей папки) во внутренний ключ. Без явного '@' подставляется default из
// .sec. Второй результат — применённый профиль.
func resolveProjP(service string) (string, string) {
	base, profile, explicit := splitProfile(service)
	if base == "" {
		if explicit {
			die("некорректный адрес %q — профиль пишется после проекта: <proj>@%s", service, profile)
		}
		base = cwdProject()
	}
	if !projRe.MatchString(base) {
		die("некорректное имя проекта %q (a-z, 0-9, точка, дефис, подчёркивание)", base)
	}
	if !explicit {
		profile = secDefaultProfile(base)
	}
	checkProfile(profile)
	return store.ProjKey(base, profile), profile
}

// resolveProj — resolveProjP без второго результата, для команд, работающих
// над проектом целиком (run/export/import/push/rm).
func resolveProj(service string) string {
	proj, _ := resolveProjP(service)
	return proj
}

// resolveRef разбирает "<service[@profile]>/<KEY>" либо просто "<KEY>" (тогда
// сервис — имя текущей директории) во внутренний адрес проект+ключ.
func resolveRef(ref string) (string, string) {
	proj, key, _ := resolveRefP(ref)
	return proj, key
}

// resolveRefP — как resolveRef, плюс применённый профиль (для команд, где
// второй адрес наследует профиль первого: mv/cp/link).
func resolveRefP(ref string) (string, string, string) {
	service, key, ok := strings.Cut(ref, "/")
	if !ok {
		service, key = "", ref
	}
	proj, profile := resolveProjP(service)
	if !keyRe.MatchString(key) {
		die("некорректное имя ключа %q (должно годиться как env-переменная: A-Z, 0-9, _)", key)
	}
	return proj, key, profile
}

// resolveRelProj — разбор второго адреса команды (назначение mv/cp, родитель
// link/extend): без явного '@' наследуется профиль prof первого адреса,
// "svc@" — явно базовый набор.
func resolveRelProj(service, prof string) string {
	base, profile, explicit := splitProfile(service)
	if !explicit {
		profile = prof
	}
	if base == "" {
		base = cwdProject()
	}
	if !projRe.MatchString(base) {
		die("некорректное имя проекта %q", base)
	}
	checkProfile(profile)
	return store.ProjKey(base, profile)
}

// resolveRelRef — resolveRelProj для полного адреса "<service[@profile]>/<KEY>".
func resolveRelRef(ref, prof string) (string, string) {
	service, key, ok := strings.Cut(ref, "/")
	if !ok {
		service, key = "", ref
	}
	proj := resolveRelProj(service, prof)
	if !keyRe.MatchString(key) {
		die("некорректное имя ключа %q (должно годиться как env-переменная: A-Z, 0-9, _)", key)
	}
	return proj, key
}

// resolveKeyRef — общий хвост команд над одним ключом (set/gen/get/history/
// undo/redo/forget/meta/otp/verify): берёт ref (первый позиционный или
// fs.Arg(0)) и возвращает внутренний проект+ключ. При отсутствии ref печатает
// usage и выходит.
func resolveKeyRef(ref string, fs *flag.FlagSet, usage string) (string, string) {
	if ref == "" {
		ref = fs.Arg(0)
	}
	if ref == "" {
		die("укажи ключ: %s", usage)
	}
	return resolveRef(ref)
}

// resolveServiceProj — общий хвост команд над проектом целиком (run/export/
// import/push): сервис из аргумента, иначе fs.Arg(0), иначе имя папки.
// Возвращает внутренний проект и применённый профиль.
func resolveServiceProj(service string, fs *flag.FlagSet) (string, string) {
	if service == "" {
		service = fs.Arg(0)
	}
	return resolveProjP(service)
}

// collectPositionals разбирает args, где позиционные аргументы и флаги идут
// вперемешку: по очереди снимает ведущие позиционные и скармливает остаток
// флагсету, пока не кончится. Нужно там, где позиционных несколько —
// стандартный flag останавливается на первом же (mv/cp/diff) — и там, где
// флаг стоит после позиционного (`sec deploy --sudo proj --to …`).
func collectPositionals(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			pos = append(pos, args[0])
			args = args[1:]
		}
		if len(args) == 0 {
			return pos
		}
		_ = fs.Parse(args)
		rest := fs.Args()
		// Голый "-" (stdin у scan/redact/import) flag за флаг не считает и
		// возвращает как есть — без этой проверки цикл бы не кончился.
		if len(rest) == len(args) {
			return append(pos, rest...)
		}
		args = rest
	}
}

// mustSecret достаёт секрет или выходит с «нет proj/key» — общий хвост команд
// над уже существующим ключом.
func mustSecret(st *store.Store, proj, key string) store.Secret {
	sec, ok := st.Projects[proj][key]
	if !ok {
		dieNotFound("нет %s/%s", proj, key)
	}
	return sec
}

// selectKeys собирает KEY→VALUE проекта: все ключи или только перечисленные в
// only (через запятую). Отсутствие запрошенного ключа — фатально (run/push).
// Бинарные (файловые) значения в env/Infisical не отдаются: без only — молча
// пропускаются с предупреждением, запрошенные явно — фатально. Текстовые
// файловые (kind: file) без includeFiles тоже пропускаются: env копируется
// каждому дочернему процессу и упирается в ARG_MAX — многокилобайтный PEM там
// не нужен, а нужен обычно путь (run --file). Явное имя в only — инжектится.
func selectKeys(keys map[string]store.Secret, only, projLabel string, includeFiles bool) map[string]string {
	out := map[string]string{}
	if only == "" {
		var binSkipped, fileSkipped []string
		for k, s := range keys {
			switch {
			case s.IsBinary():
				binSkipped = append(binSkipped, k)
			case !includeFiles && s.IsFile():
				fileSkipped = append(fileSkipped, k)
			default:
				out[k] = mustText(s.Val)
			}
		}
		if len(binSkipped) > 0 {
			sort.Strings(binSkipped)
			warnf("бинарные (файловые) ключи пропущены: %s (доставать: sec get %s/<KEY> --out <файл>)",
				strings.Join(binSkipped, ", "), projLabel)
		}
		if len(fileSkipped) > 0 {
			sort.Strings(fileSkipped)
			warnf("файловые (kind: file) ключи в env не инжектятся: %s (путь к файлу — run --file <KEY>; значение в env — --include-files или --only)",
				strings.Join(fileSkipped, ", "))
		}
		return out
	}
	var missing []string
	for _, k := range strings.Split(only, ",") {
		k = strings.TrimSpace(k)
		if s, ok := keys[k]; ok {
			if s.IsBinary() {
				die("%s/%s — бинарный (файловый) секрет, в env/Infisical не отдаётся: sec get %s/%s --out <файл>",
					projLabel, k, projLabel, k)
			}
			out[k] = mustText(s.Val)
		} else {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		die("в проекте %s нет ключей: %s", projLabel, strings.Join(missing, ", "))
	}
	return out
}

// defaultBareFlag подставляет def после голого -name/--name (без значения в
// хвосте или перед следующим флагом): стандартный flag у строковых флагов
// опциональных значений не умеет — «-out --peek» съел бы --peek как значение.
func defaultBareFlag(args []string, name, def string) []string {
	out := make([]string, 0, len(args)+1)
	for i, a := range args {
		out = append(out, a)
		if a == "-"+name || a == "--"+name {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				out = append(out, def)
			}
		}
	}
	return out
}

// splitArgs выделяет первый позиционный аргумент до флагов (как prod-db),
// чтобы работало и `cmd proj --flag`, и `cmd --flag proj`.
func splitArgs(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

const usage = `sec — локальные секреты для проектов, безопасные для работы с агентами:
значения не попадают в argv/историю/чат. Хранилище — локальная база SQLite,
где каталог и каждое значение отдельно зашифрованы XChaCha20-Poly1305 до
записи (прежний формат — один зашифрованный файл, sec migrate), мастер-ключ —
в системном хранилище ОС: macOS Keychain / Linux libsecret / Windows
Credential Manager (fallback: env SEC_KEY / файл).

Использование:
  sec set <proj>/<KEY>                 сохранить (скрытый ввод, дважды)
  sec set <proj>/<KEY> --clipboard     взять значение из буфера обмена
  sec capture [--path <proj>/<KEY>] [--clear]  сохранить буфер (по умолчанию в tmp/val)
  cat token.txt | sec set <proj>/<KEY> значение из stdin
  sec set <proj>/<KEY> --from-file <f> сохранить файл (сертификат/ключ; бинарные — в base64, лимит 4 МиБ)
  sec gen <proj>/<KEY> [--len 32]      сгенерировать и сохранить, не показывая
  sec get <proj>/<KEY> [--clip]        показать (или молча в буфер)
  sec get <proj>/<KEY> --peek          маска ab…yz + длина (безопасно для чата)
  sec get <proj>/<KEY> --fingerprint   отпечаток fp:… (безопасно для чата)
  sec get <proj>/<KEY> --prev 1        показать предыдущее значение
  sec get <proj>/<KEY> --once          показать и сразу удалить (одноразовая передача)
  sec get <proj>/<KEY> --out [файл]    записать значение в файл (файловые/бинарные);
                                       без пути — в текущую папку под исходным именем
  sec verify <proj>/<KEY>              сверить переданное значение с сохранённым
  sec history <proj>/<KEY>             версии значения (маскированно, до 5, +redo)
  sec undo <proj>/<KEY>                шаг назад по истории (redo вернёт вперёд)
  sec redo <proj>/<KEY>                вернуть значение, отменённое undo
  sec forget <proj>/<KEY>              стереть историю и redo (после ротации)
  sec meta <proj>/<KEY> [--note ...]   несекретные метаданные (назначение, ротация)
  sec otp <proj>/<KEY> [--clip]        TOTP/HOTP-код из сохранённого seed (RFC 6238/4226)
  sec ls [proj] [-l]                   список проектов / ключей (без значений)
  sec ls [proj] --filter <шаблон>      только совпавшие имена (подстрока/glob)
  sec find <шаблон> [-l]               найти ключи по всему хранилищу → proj/KEY
  sec diff <projA> <projB>             сравнить проекты по отпечаткам (без значений)
  sec diff <proj> <host>:/app/.env     сверить стор с env-файлом на хосте (или локальным)
  sec mv <proj>/<KEY> <p2>[/<KEY2>]    перенести/переименовать (без раскрытия)
  sec cp <proj>/<KEY> <p2>[/<KEY2>]    скопировать ключ (оригинал на месте)
  sec link <proj>/<KEY> <род>/<KEY2>   живая ссылка на чужое значение (менять — в родителе)
  sec unlink <proj>/<KEY>              снять ссылку (значение станет собственным)
  sec extend <proj> --from <род>       видеть все ключи родительской пачки read-only
  sec rm <proj>/<KEY>                  удалить ключ
  sec rm <proj> --all                  удалить проект целиком
  sec run [proj] [--only A,B] -- cmd   запустить cmd с env из проекта
  sec run [proj] --file <KEY> -- cmd   + файловый секрет во временный файл на время cmd
  sec export [proj] --file .env        записать .env (только в файл)
  sec deploy [proj] --to <host>:/путь  применить стор в env-файл на хосте (merge)
  sec import [proj] [path/to/.env|-]   импортировать ключи из .env (умолч. ./.env)
  sec import [proj] '{"KEY":"…"}'      импортировать из JSON (файл, stdin, буфер, аргумент)
  sec import [proj] --from-infisical   импортировать из Infisical (их CLI)
  sec push [proj] --to-infisical       отправить ключи проекта в Infisical
  sec check [proj] [--file .sec]       проверить, что заведены ключи из манифеста
  sec check --integrity                проверить целостность стора без раскрытия значений
  sec share <proj>/<KEY> [--ttl 24h]   одноразовая ссылка на секрет: шифруется локально,
                                       ключ — в URL-фрагменте, сервер видит только шифротекст
  sec share <proj> --all|--only A,B    пак: все/выбранные ключи проекта одной ссылкой
  sec share - | --file <путь>          поделиться значением со stdin / файлом с диска
  sec share ls | revoke <id|url>       активные ссылки / досрочно отозвать
  sec share setup <url>                подключить сервер ссылок (токен — скрытым вводом)
  sec share setup --shortener k4tr     укорачивать ссылки через k4tr (none — выключить)
  sec scan <path...|-|--staged>        найти сохранённые значения в файлах/диффе
  sec redact <path...|-> [--strict]    вычистить секреты из текста → stdout: значения стора
                                       и правила (поля *_TOKEN/*_PASSWORD, пароль в URI, PEM)
  sec render <tpl> --file <out>        шаблон с {{ secret "proj/KEY" }} → файл
  sec stale [proj] [--older-than 90d]  какие секреты пора ротировать
  sec doctor [--verify-payloads]       здоровье хранилища (права, дубли, ротация; --verify-payloads — полная проверка payload)
  sec backup --file <f> [--verify]     весь стор одним файлом под passphrase (--verify — сразу проверить восстановление)
  sec backup verify <f>                изолированная проверка восстановления бэкапа (без трогания стора)
  sec backup status                    сводка последнего бэкапа и последней успешной проверки восстановления
  sec restore --file <f> [--replace] [--dry-run]  восстановить (умолч. merge; --dry-run — проверка и план без записи)
  sec fixture --store <f> [...]        создать новое синтетическое тестовое хранилище (только изолированно)
  sec sync --file <blob>               синхронизация через общий passphrase-блоб
  sec rekey                            ротация мастер-ключа с перешифровкой стора
  sec migrate [--to-v2]                перевести стор SECSTOR2 в SQLite (--to-v2 — обратно)
  sec log [proj[/KEY]] [-n 20] [--all] журнал обращений (кто/когда/что, без значений)
  sec info                             путь к хранилищу, бэкенд ключа, статистика
  sec stats [--days 14]                что из CLI реально используется, а что ни разу
  sec skills install|status            агентский скилл sec у Claude/Codex (дальше обновляется сам)
  sec completion zsh|bash|fish         скрипт автодополнения для шелла
  sec version                          версия CLI и платформа

Если <proj> не указан (просто KEY или совсем пусто) — берётся имя текущей папки.

Профили: у одного сервиса может быть несколько наборов значений — например
разные компании/стенды. Профиль — часть адреса: <proj>@<profile> (как
pkg@version в npm) — и работает во всех командах над значениями:
  sec set some-bot@commercial/TOKEN        # значение профиля commercial
  sec run some-bot@max -- just start       # запустить профиль max
  sec ls some-bot                          # покажет профили
  sec diff some-bot@commercial some-bot@max  # сравнить два профиля
Профили можно объявить в .sec (project/profiles/default/keys); дефолт из .sec
подставляется, когда адрес без '@'; явная форма "some-bot@" — базовый набор
в обход дефолта. Сервисы без профилей работают как раньше.
У import/push профиль адреса задаёт профиль в sec, а окружение Infisical —
отдельный флаг --infisical-env.

Ссылки и наследование (общие значения между пачками/профилями):
  sec link app/DB_URL shared/DATABASE_URL   app/DB_URL = живое значение родителя
  sec extend app --from base                app видит все ключи base read-only
Ссылка резолвится в текущее значение родителя при чтении (get/run/export/…),
поэтому источник правды один. Редактировать значение в потомке нельзя — sec
подскажет, где родитель; sec unlink делает значение собственным, sec set
--override даёт проекту свой ключ поверх унаследованного. Родитель без '@'
берёт профиль потомка; свой профиль родителя — shared@prod/KEY, базовый
набор — shared@/KEY.

Флаги set:
  --clipboard   взять значение из буфера обмена
  --clear       очистить буфер после сохранения (вместе с --clipboard)
  --stdin       читать из stdin (включается и само, если stdin — пайп)

Файловые секреты (set --from-file, kind: file):
  Хранятся байт-в-байт (бинарные — base64, лимит 4 МиБ), помнят имя и права
  исходного файла. В env-инъекцию run/export по умолчанию НЕ попадают — env
  копируется каждому дочернему процессу и упирается в ARG_MAX; вернуть старое
  поведение: --include-files, либо явно --only <KEY>. Потребление:
    sec get <proj>/<KEY> --out [файл|каталог]   достать файлом (исходные права;
                                                без пути — ./<исходное имя>)
    sec run <proj> --file [ENV=]<KEY|proj2/KEY>[:путь] -- cmd
  --file кладёт секрет во временный файл 0600 (умолч. — приватный tmp-каталог,
  исходное имя), отдаёт путь в env-переменной ENV (умолч. — имя ключа) и
  удаляет файл после завершения команды. Голый KEY берётся из проекта запуска,
  proj2/KEY — из другой пачки (например tauri-keys). Флаг повторяемый:
    sec run sql-kai --file TAURI_SIGNING_PRIVATE_KEY=tauri-keys/APP_PEM -- ./release.sh

Флаги gen: --len N (умолч. 32), --symbols (добавить спецсимволы), --clip

Запись по ssh: --file (export/render) и --out (get) принимают scp-адрес
[user@]host:/путь — содержимое уходит на хост через stdin ssh, без временного
файла на локальном диске и без значений в argv:
  sec export api --file recon:/app/.env
  sec get api/CERT --out recon:/app/certs/server.p12
Хосты/алиасы — из ~/.ssh/config. Локальный путь с ':' пиши как ./имя:файла.

Сверка и применение env на хосте (diff/deploy) — для конфигов, которые живут
не только в sec: часть ключей там заводит CI или админ руками.
  sec diff whois whois:/app/.env.whois --sudo        что разошлось (только чтение)
  sec deploy whois --to whois:/app/.env.whois --sudo \
    --after 'cd /app && docker compose up whois -d'  применить и перезапустить
deploy по умолчанию МЕРЖИТ: обновляет только ключи, которые есть в сторе, а
чужие ключи файла, его порядок строк и комментарии не трогает. --replace
пересобирает файл целиком (с предупреждением, сколько ключей потеряется).
Перед записью показывается тот же diff и спрашивается подтверждение (--dry-run
— только показать, --yes — без вопросов), снимается бэкап <путь>.bak-<время>
(--no-backup отключает), после записи отпечатки сверяются заново. --sudo нужен
для root-овых конфигов: пароль вводится в ssh-сессии, через sec не проходит.
Флаги diff/deploy: --only A,B — ограничить набор ключей.

Виды значений (meta --kind): kind: file — не env-значение, а файл (см. выше);
kind: config — несекретная настройка (endpoint, размер кэша, список
провайдеров). Конфиг не считается утечкой в scan/redact (вернуть в поиск —
--include-config) и показывается открытым текстом в diff/deploy: отпечатка мало,
чтобы понять, что там сейчас стоит.

Формат хранилища (sec info покажет текущий):
  SQLite (новые сторы) — get/ls/find читают каталог и только нужное значение,
  а не весь стор. Снаружи видна лишь структура: число и размеры значений, но
  не имена и не содержимое. Рядом со store.enc живут store.enc-wal и -shm —
  часть базы: копировать стор только вместе с ними и не во время записи;
  переносить — sec backup. Удалённая версия исчезает логически, физически
  затёртой на диске её никто не гарантирует.
  SECSTOR2 (прежний) — читается как раньше; sec migrate переводит его в SQLite
  (копия прежнего файла — store.enc.v2-<время>.bak), sec migrate --to-v2 —
  обратно со всеми текущими данными (для отката на старый sec). Старый sec
  на базе SQLite откажет «не похоже на хранилище sec», ничего не создав.

Переменные окружения:
  SEC_STORE       путь к хранилищу (умолч. ~/.local/share/sec/store.enc,
                  Windows: %LOCALAPPDATA%\sec\store.enc)
  SEC_KEY         мастер-ключ hex64 — в обход системного хранилища (серверы/CI)
  SEC_KEY_FILE    путь к файлу мастер-ключа (умолч. ~/.config/sec/key,
                  Windows: %APPDATA%\sec\key)
  SEC_PASSPHRASE  passphrase для backup/restore без интерактива
  SEC_SHARE_URL   адрес сервера ссылок — поверх сохранённого (sec share setup)
  SEC_SHARE_TOKEN токен сервера ссылок — поверх сохранённого
  SEC_SHARE_SHORTENER  укорачиватель ссылок k4tr|none — поверх сохранённого

Общие флаги (в любом месте до --):
  --json          ответ любой команды — JSON-конвертом в stdout, отказы тоже:
                  {"v":1, "command", "exit", "data", "warning":[…], "error":{kind, message}}
                  Значение секрета попадает в data только у get (как и в тексте),
                  маски и отпечатки — как в тексте. Не работает у run: его stdout
                  принадлежит запущенной команде. Формат data — sec <cmd> --json
  --human         текст (по умолчанию)
  -h, --help      справка; флаги команды — sec <cmd> -h
error.kind: usage, not_found, store, config, conflict, io, network, auth, api,
cancelled, interrupted.

Коды выхода:
  0    сделано
  1    ответ «нет»: verify — не совпало, find — ничего не нашлось, scan — есть
       значения секретов, redact --strict — нашлись секреты не из стора,
       doctor — есть проблемы, deploy — не подтверждено
  2    ошибка аргументов, хранилища, файла, сети или сервера ссылок; у гейтов
       check / diff / stale — ещё и «не сходится» (не хватает ключей, есть
       различия, пора ротировать): причина — в data, error пуст
  3    нет ключа или проекта
  130  прервано Ctrl+C во время ввода
  run возвращает код запущенной команды. Код 4 (таймаут) sec не использует.

Ссылки-шаринг (sec share): значение шифруется локально (AES-256-GCM), на
сервер уходит только шифротекст; ключ расшифровки — во фрагменте URL, который
браузер серверу не отправляет. Ссылка по умолчанию одноразовая (--multi —
многоразовая) и живёт --ttl (1h…7d, умолч. 24h) — сгорает по первому из
событий. URL целиком = секрет: канал передачи выбирай как для пароля.
После sec share setup --shortener k4tr ссылка выглядит как https://k4tr.ru/<код>#<ключ>: в k4tr
уходит адрес без ключа, короткий адрес многоразовый и гаснет в срок ссылки.
`

// commandAliases приводит синонимы к каноническому имени — чтобы счётчик
// использования не считал ls и list разными командами.
var commandAliases = map[string]string{
	"generate": "gen", "move": "mv", "copy": "cp", "list": "ls", "search": "find",
	"-h": "help", "--help": "help", "-v": "version", "--version": "version",
}

// recordUsage отмечает запуск в локальном счётчике (см. sec stats).
func recordUsage(args []string) {
	cmd := args[0]
	if c, ok := commandAliases[cmd]; ok {
		cmd = c
	}
	if cmd == "fixture" || !knownCommands[cmd] { // неизвестное, fixture или скрытое (__complete) не считаем
		return
	}
	stats.Record(cmd, usedFlags(cmd, args[1:]), time.Now())
}

// usedFlags выбирает из аргументов только те флаги, что объявлены у этой
// команды, и возвращает их в каноническом написании. Фильтр по известному
// списку — не косметика: он гарантирует, что в файл счётчиков не попадёт ни
// одного байта, набранного пользователем свободно (значение флага, путь,
// заметка), сколько бы дефисов там ни оказалось.
func usedFlags(cmd string, args []string) []string {
	canon := map[string]string{}
	for _, f := range completionFlags[cmd] {
		canon[strings.TrimLeft(f, "-")] = f
	}
	if len(canon) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range args {
		if a == "--" {
			break // дальше аргументы чужой команды: sec run -- just dev --flag
		}
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=") // --ttl=3d
		f, ok := canon[name]
		if !ok || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

// Run — точка входа CLI: разбирает args (без имени программы), маршрутизирует
// команду и возвращает код выхода. main() из пакета main делегирует сюда.
func Run(args []string) int {
	defer stopSIGPIPE()
	cmdStdin = os.Stdin
	defer func() { cmdStdin = os.Stdin }()
	if code, ok := tryAgent(args); ok {
		return code
	}
	// скрытые __-команды зовёт шелл и сам sec: их argv — слова пользователя
	// (`sec ls --json<TAB>`), общие флаги оттуда вынимать нельзя
	asJSON := false
	if len(args) == 0 || !strings.HasPrefix(args[0], "__") {
		asJSON, args = splitGlobalFlags(args)
	}
	if len(args) == 0 {
		startOutput("help", asJSON)
		fmt.Fprint(stdout, usage)
		emit(map[string]string{"usage": usage})
		return finish(2)
	}
	cmd := args[0]
	if c, ok := commandAliases[cmd]; ok {
		cmd = c
	}
	startOutput(cmd, asJSON)
	recordUsage(args)
	// самолечение агентского скилла до switch: `sec run` замещает процесс
	// (syscall.Exec) и в пост-хук не вернулся бы; для fixture не трогаем окружение
	if args[0] != "fixture" {
		syncSkillsStale(args[0])
	}
	code := dispatch(args)
	store.CloseAll()
	return finish(code)
}

func dispatch(args []string) int {
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		emit(map[string]string{"usage": usage})
		return 0
	case "-v", "--version", "version":
		return versionCommand(args[1:])
	case "set":
		return setCommand(args[1:])
	case "capture":
		return captureCommand(args[1:])
	case "gen", "generate":
		return genCommand(args[1:])
	case "get":
		return getCommand(args[1:])
	case "mv", "move":
		return mvCommand(args[1:])
	case "link":
		return linkCommand(args[1:])
	case "unlink":
		return unlinkCommand(args[1:])
	case "extend":
		return extendCommand(args[1:])
	case "render":
		return renderCommand(args[1:])
	case "backup":
		return backupCommand(args[1:])
	case "restore":
		return restoreCommand(args[1:])
	case "fixture":
		return fixtureCommand(args[1:])
	case "history":
		return historyCommand(args[1:])
	case "undo":
		return undoCommand(args[1:])
	case "redo":
		return redoCommand(args[1:])
	case "forget":
		return forgetCommand(args[1:])
	case "otp":
		return otpCommand(args[1:])
	case "meta":
		return metaCommand(args[1:])
	case "stale":
		return staleCommand(args[1:])
	case "doctor":
		return doctorCommand(args[1:])
	case "diff":
		return diffCommand(args[1:])
	case "verify":
		return verifyCommand(args[1:])
	case "cp", "copy":
		return cpCommand(args[1:])
	case "check":
		return checkCommand(args[1:])
	case "scan":
		return scanCommand(args[1:])
	case "share":
		return shareCommand(args[1:])
	case "redact":
		return redactCommand(args[1:])
	case "rekey":
		return rekeyCommand(args[1:])
	case "migrate":
		return migrateCommand(args[1:])
	case "sync":
		return syncCommand(args[1:])
	case "__clearclip": // скрытый воркер отложенной очистки буфера (get --clear-after)
		return clearClipWorker(args[1:])
	case "completion":
		return completionCommand(args[1:])
	case "__complete": // скрытый бэкенд shell-дополнения (sec completion …)
		return completeCommand(args[1:])
	case "__worker": // скрытый персистентный NDJSON-воркер для быстрых чтений
		return workerCommand(args[1:])
	case "log":
		return logCommand(args[1:])
	case "ls", "list":
		return lsCommand(args[1:])
	case "find", "search":
		return findCommand(args[1:])
	case "rm":
		return rmCommand(args[1:])
	case "run":
		return runCommand(args[1:])
	case "export":
		return exportCommand(args[1:])
	case "deploy":
		return deployCommand(args[1:])
	case "import":
		return importCommand(args[1:])
	case "push":
		return pushCommand(args[1:])
	case "info":
		return infoCommand(args[1:])
	case "stats":
		return statsCommand(args[1:])
	case "skills":
		return skillsCommand(args[1:])
	default:
		return fail(2, kindUsage, "неизвестная команда %q (sec --help)", args[0])
	}
}
