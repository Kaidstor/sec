# sec app — desktop-клиент

Tauri-приложение поверх CLI `sec`: список и поиск секретов, копирование через
CLI и нативный бэкенд (значения в JS-слой не попадают), peek/история/undo-redo,
добавление и генерация, share-ссылки на один ключ и на пак целиком
(`--all`/`--only`), отзыв активных ссылок, переключаемые темы
(дизайн-система kai / sql-kai).

На macOS обычный `get --clip` читает значение через CLI и записывает его в
NSPasteboard из Rust вместе с `org.nspasteboard.ConcealedType`. Автоочистка,
OTP и специальные флаги используют CLI с прежней семантикой.

## Требования

- CLI `sec` в PATH или стандартных местах (`/opt/homebrew/bin`, `/usr/local/bin`,
  `~/go/bin`); путь можно переопределить env-переменной `SEC_BIN`.
- Для share — настроенный сервер ссылок (`sec share setup <url>` или
  `SEC_SHARE_URL`/`SEC_SHARE_TOKEN`).

## Быстрое сохранение

Скопируй значение и вызови `sec capture`. Команда обновит `tmp/val`, а прежнее
значение останется в истории (`sec undo tmp@/val`). Пустой буфер не перезаписывает
ключ. Для другого адреса передай `--path`, для очистки буфера после записи —
`--clear`.

```sh
sec capture
sec capture --path TOKEN              # tmp/TOKEN
sec capture --path bot@prod/TOKEN      # свой проект и профиль
```

На macOS в «Командах» (Shortcuts) создай команду с действием **Run Shell Script**
и назначь ей сочетание клавиш в сведениях о команде. Укажи полный путь к CLI,
например `/opt/homebrew/bin/sec capture`. В Raycast то же действие можно
вызвать через Script Command и назначить ему Hotkey в настройках Raycast.

Для ручного ввода открой `sec://add` из «Команд», Raycast или терминала.
В `path` можно указать проект и ключ для предзаполнения формы. Запись произойдёт
при нажатии «Сохранить».

```sh
open 'sec://add'
open 'sec://add?path=tmp/TOKEN'
open 'sec://add?path=bot%40prod%2FTOKEN'
```

## Разработка

```sh
pnpm install
pnpm tauri dev
```

Приложение наследует окружение процесса: для разработки на тестовом сторе —

```sh
SEC_STORE=/tmp/dev-store.enc SEC_KEY=<hex64> pnpm tauri dev
```

## Сборка

```sh
pnpm tauri build
```

На macOS `python3 scripts/benchmark-copy.py` сравнивает CLI/osascript с
нативным копированием на синтетическом сторе и отдельном именованном буфере.
Рабочие секреты и пользовательский буфер не используются.

Разбивка CLI / Keychain / SQLite / аудита / AppKit, исходные замеры и
презентация: [docs/performance](../docs/performance/README.md).

Иконки в `src-tauri/icons` сгенерированы `pnpm tauri icon` из мастер-PNG
(низкополигональный sky-замок с кольцом — семейный стиль со слоном sql-kai).

## Релиз

`./release.sh` — обёртка над общим `../../_release/tauri-release.sh`
(бамп версий, подписанная сборка app+dmg, нотаризация, тег `app-vX.Y.Z` —
линейка `vX.Y.Z` занята релизами CLI, — GitHub-релиз и автобамп каска
`sec-app` в homebrew-tap). Секреты — из sec:

```sh
NOTES="…" sec run sec-app \
  --file TAURI_SIGNING_PRIVATE_KEY=tauri-keys/SEC_APP_PEM -- ./release.sh [версия]
```

`APPLE_ID`/`APPLE_TEAM_ID` — в `.env` (образец: `.env.example`),
`APPLE_PASSWORD` доливает `sec run` (ссылка `sec-app/APPLE_PASSWORD`).
Установка у пользователя: `brew install --cask kaidstor/tap/sec-app`
(CLI `sec` приедет зависимостью), обновление — `brew upgrade --cask sec-app`.
