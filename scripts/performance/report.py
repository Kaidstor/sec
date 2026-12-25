#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Render the saved measurements into Markdown, SVG charts and an offline slide deck."""

import argparse
import csv
import html
import json
import pathlib
import re
import sqlite3

ROOT = pathlib.Path(__file__).resolve().parents[2]

LABELS = {
    "keyring": "Получение ключа",
    "process_runtime_exit": "Процесс: запуск, runtime, завершение",
    "audit_caller": "Аудит: определение caller через ps",
    "audit_write_other": "Аудит: сериализация и запись журнала",
    "catalog_json": "Разбор JSON каталога",
    "catalog_materialize": "Построение карт и ленивых значений",
    "catalog_decrypt": "Расшифровка каталога",
    "catalog_sql": "SQL: заголовок, метаданные, каталог",
    "catalog_other": "Остальная работа с каталогом",
    "payload_sql": "SQL: нужное значение по PRIMARY KEY",
    "payload_decrypt": "Расшифровка значения",
    "payload_verify": "Проверка длины и HMAC",
    "payload_other": "Остальная работа с payload",
    "sqlite_open": "Соединение SQLite и PRAGMA при открытии",
    "sqlite_begin": "BEGIN снимка",
    "store_close": "Закрытие снимка и соединения",
    "lookup": "Поиск ключа в Go map",
    "get_resolve": "Разбор адреса и профиля",
    "get_other": "Остальная работа get",
    "open_other": "Проверка формата и прочая работа Open",
    "cli_dispatch_output": "Диспетчеризация и JSON-вывод CLI",
    "rust_json": "Rust: разбор и проверка JSON",
    "native_clipboard": "NSPasteboard: текст + ConcealedType",
    "rust_other": "Остальная работа Rust-обёртки",
}
COLORS = ["#3b82f6", "#8b5cf6", "#f59e0b", "#14b8a6", "#ec4899", "#64748b", "#06b6d4", "#84cc16", "#f97316", "#a78bfa"]


def fmt(value, digits=2):
    return f"{value:.{digits}f}".replace(".", ",")


def svg_start(title, height):
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="{height}" viewBox="0 0 1000 {height}" role="img" aria-label="{html.escape(title)}">
<title>{html.escape(title)}</title><style>text{{font-family:system-ui,-apple-system,sans-serif;fill:var(--foreground,#172033)}}.muted{{fill:var(--muted-foreground,#667085)}}.line{{stroke:var(--border,#dce2ea)}}.back{{fill:var(--muted,#edf1f6)}}</style>
<rect width="1000" height="{height}" fill="var(--card,#ffffff)"/>
<text x="26" y="40" font-size="23" font-weight="700">{html.escape(title)}</text>'''


def comparisons_svg(comparisons):
    out = [svg_start("Три отдельных сравнения — коэффициенты не перемножаются", 690)]
    for i, c in enumerate(comparisons):
        y = 90 + i*195
        maxv = max(c["before"], c["after"])
        out.append(f'<text x="26" y="{y}" font-size="19" font-weight="650">{html.escape(c["title"])}</text>')
        for j, (label, value, color) in enumerate([(c["before_label"], c["before"], "#94a3b8"), (c["after_label"], c["after"], "#3b82f6")]):
            by = y + 20 + j*47
            w = value/maxv*565
            out.append(f'<text x="26" y="{by+22}" font-size="16">{html.escape(label)}</text><rect x="265" y="{by}" width="{w:.2f}" height="32" rx="5" fill="{color}"/><text x="{275+w:.2f}" y="{by+23}" font-size="17" font-weight="650">{fmt(value)} мс</text>')
        out.append(f'<text x="26" y="{y+145}" class="muted" font-size="15">{html.escape(c["note"])}</text>')
    out.append('</svg>')
    return "\n".join(out)


def breakdown_svg(groups, mean):
    out = [svg_start("На что уходит время: 726 ключей + временный Keychain", 650)]
    out.append(f'<text x="26" y="71" class="muted" font-size="16">Средние длительности этапов; инструментированный путь: {fmt(mean)} мс</text>')
    x = 26
    for i, (label, value) in enumerate(groups):
        w = value/mean*948
        out.append(f'<rect x="{x:.3f}" y="97" width="{w:.3f}" height="48" fill="{COLORS[i]}"/>')
        x += w
    assert abs(x-974) < 0.01
    for i, (label, value) in enumerate(groups):
        y = 185 + i*41
        out.append(f'<rect x="26" y="{y-13}" width="13" height="13" rx="3" fill="{COLORS[i]}"/><text x="52" y="{y}" font-size="17">{html.escape(label)}</text><text x="805" y="{y}" text-anchor="end" font-size="18" font-weight="650">{fmt(value)} мс</text><text x="967" y="{y}" text-anchor="end" class="muted" font-size="17">{fmt(value/mean*100,1)}%</text>')
    out.append('<text x="26" y="626" class="muted" font-size="14">Сумма средних складывается; медианы отдельных этапов складывать нельзя.</text></svg>')
    return "\n".join(out)


def scaling_svg(cases):
    selected = [("1 ключ", cases["env_small"]), ("726 ключей", cases["env_catalog726"]), ("726 ключей + 16 МиБ", cases["env_large16m"])]
    out = [svg_start("Размер значений и задержка адресного чтения", 480)]
    out.append('<text x="26" y="72" class="muted" font-size="16">Нативное чтение + копирование, env-ключ, 31 запуск. Столбец — p50, ус — p95.</text>')
    limit = max(c["summary"]["native"]["p95_ms"] for _, c in selected)*1.18
    base = 368
    for tick in range(0, int(limit)+1, 5):
        y = base-tick/limit*255
        out.append(f'<line x1="70" y1="{y:.1f}" x2="965" y2="{y:.1f}" class="line"/><text x="57" y="{y+5:.1f}" text-anchor="end" class="muted" font-size="14">{tick}</text>')
    for i, (label, c) in enumerate(selected):
        m = c["summary"]["native"]
        x = 150+i*292
        h = m["p50_ms"]/limit*255
        p95 = base-m["p95_ms"]/limit*255
        out.append(f'<rect x="{x}" y="{base-h:.2f}" width="150" height="{h:.2f}" fill="#3b82f6" rx="6"/><line x1="{x+75}" y1="{base-h:.2f}" x2="{x+75}" y2="{p95:.2f}" stroke="#64748b" stroke-width="2"/><line x1="{x+60}" y1="{p95:.2f}" x2="{x+90}" y2="{p95:.2f}" stroke="#64748b" stroke-width="2"/><text x="{x+75}" y="{base-h-10:.2f}" font-size="19" font-weight="650" text-anchor="middle">{fmt(m["p50_ms"])} мс</text><text x="{x+75}" y="401" text-anchor="middle" font-size="17">{label}</text><text x="{x+75}" y="428" text-anchor="middle" font-size="14" class="muted">p95 {fmt(m["p95_ms"])} мс</text>')
    out.append('<text x="26" y="465" class="muted" font-size="14">Небольшие различия между сериями включают шум и дрейф нагрузки; это не доказательство ускорения от больших данных.</text></svg>')
    return "\n".join(out)


def pipeline_svg(stages):
    nodes = [
        ("Клик и Tauri IPC", "Полный UI-путь ещё не замерен"),
        ("Процесс CLI / Go runtime", f'p50 {fmt(stages["process_runtime_exit"]["p50_ms"])} мс, включает завершение'),
        ("Получить мастер-ключ", f'p50 {fmt(stages["keyring"]["p50_ms"])} мс, security → Keychain'),
        ("Прочитать и разобрать каталог", f'JSON p50 {fmt(stages["catalog_json"]["p50_ms"])} мс'),
        ("Найти и прочитать значение", 'Go map → SELECT по PRIMARY KEY'),
        ("Записать аудит", f'ps p50 {fmt(stages["audit_caller"]["p50_ms"])} мс'),
        ("Нативный буфер", f'p50 {fmt(stages["native_clipboard"]["p50_ms"])} мс, текст + ConcealedType'),
        ("Подтверждение в интерфейсе", 'Значение секрета не передаётся в JavaScript'),
    ]
    out = [svg_start("Путь обычного копирования после оптимизаций", 720)]
    for i, (label, detail) in enumerate(nodes):
        y = 75+i*78
        if i:
            out.append(f'<path d="M500 {y-18} V{y-3} l-4 -5 m4 5 l4 -5" stroke="#94a3b8" fill="none" stroke-width="2"/>')
        out.append(f'<rect x="120" y="{y}" width="760" height="59" rx="10" class="back"/><text x="143" y="{y+24}" font-size="18" font-weight="650">{html.escape(label)}</text><text x="143" y="{y+46}" font-size="15" class="muted">{html.escape(detail)}</text>')
    out.append('</svg>')
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", type=pathlib.Path, required=True)
    ap.add_argument("--output-dir", type=pathlib.Path, default=ROOT / "docs/performance")
    args = ap.parse_args()
    d = json.loads(args.data.read_text())
    dest = args.output_dir
    dest.mkdir(parents=True, exist_ok=True)
    source = (ROOT / "cli/internal/store/sqlite.go").read_text()
    schema = re.search(r"const schemaSQL = `\n(.*?)`", source, re.S).group(1)
    with sqlite3.connect(":memory:") as db:
        db.executescript(schema)
        plans = {"sqlite_version": sqlite3.sqlite_version, "engine": "Python stdlib SQLite; schema copied from sqlite.go",
                 "plans": {query: [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query, params)]
                           for query, params in [("SELECT value FROM sec_meta WHERE name = 'store_id'", ()),
                                                 ("SELECT blob FROM sec_catalog WHERE id = 1", ()),
                                                 ("SELECT blob FROM sec_payload WHERE id = ?", ("synthetic-id",))]}}
    (dest / "data/query-plans.json").write_text(json.dumps(plans, ensure_ascii=False, indent=2) + "\n")
    g = json.loads((dest / "data/2026-10-24-gui.json").read_text())
    historic_native = json.loads((dest / "data/2026-10-24-native.json").read_text())
    cases = d["cases"]
    c = cases["keychain_catalog726"]
    env = cases["env_catalog726"]
    stages = c["stage_stats"]
    median = lambda case, kind="native": cases[case]["summary"][kind]["p50_ms"]
    current = c["summary"]["native"]
    comparisons = [
        {"title": "Хранилище: одинаковая синтетическая нагрузка 16 МиБ", "before": median("env_legacy16m"), "after": median("env_large16m"), "before_label": "SECSTOR2 → native", "after_label": "SQLite → native", "note": "31 запуск каждого варианта; env-ключ. Современный CLI читает оба формата, включая одинаковый нативный буфер."},
        {"title": "GUI: устранение лишних перерисовок React", "before": g["before"]["click_to_feedback_ms"], "after": g["after"]["p50_ms"], "before_label": "До (один клик)", "after_label": "После (p50, n=5)", "note": "Исторический браузерный тест: 726 строк, IPC имитирован задержкой 80 мс. Это не установленный WebView."},
        {"title": "Буфер: osascript → NSPasteboard, 726 ключей + Keychain", "before": median("keychain_catalog726", "cli_clipboard"), "after": median("keychain_catalog726"), "before_label": "CLI --clip / JXA", "after_label": "Rust → NSPasteboard", "note": "31 парный запуск, порядок чередуется. Оба варианта включают чтение секрета и получение ключа."},
    ]
    groups_spec = [
        ("Keychain через security", ["keyring"]),
        ("Запуск/runtime/завершение CLI", ["process_runtime_exit"]),
        ("Аудит: ps для имени caller", ["audit_caller"]),
        ("Каталог: JSON и Go-карты", ["catalog_json", "catalog_materialize"]),
        ("Соединение SQLite и BEGIN", ["sqlite_open", "sqlite_begin"]),
        ("Нативный NSPasteboard", ["native_clipboard"]),
        ("Аудит: запись и прочая работа", ["audit_write_other"]),
        ("SQL-чтение каталога и значения", ["catalog_sql", "payload_sql"]),
        ("Расшифровка каталога и значения", ["catalog_decrypt", "payload_decrypt"]),
    ]
    selected = set(k for _, keys in groups_spec for k in keys)
    groups = [(label, sum(stages[k]["mean_ms"] for k in keys)) for label, keys in groups_spec]
    groups.append(("Остальное, включая закрытие снимка", sum(v["mean_ms"] for k, v in stages.items() if k not in selected)))
    mean = c["summary"]["profiled_native"]["mean_ms"]
    assert abs(sum(v for _, v in groups)-mean) < 1e-5
    charts = {"comparisons.svg": comparisons_svg(comparisons), "breakdown.svg": breakdown_svg(groups, mean),
              "scaling.svg": scaling_svg(cases), "pipeline.svg": pipeline_svg(stages)}
    for name, content in charts.items():
        (dest / name).write_text(content + "\n")
    with (dest / "stage-summary.csv").open("w") as file:
        writer = csv.writer(file)
        writer.writerow(["case", "stage", "n", "p50_ms", "p95_ms", "mean_ms", "share_of_mean_percent"])
        for name, case in cases.items():
            for stage, s in case.get("stage_stats", {}).items():
                writer.writerow([name, stage, s["n"], s["p50_ms"], s["p95_ms"], s["mean_ms"], s["mean_ms"] / case["summary"]["profiled_native"]["mean_ms"]*100])
    rows = "\n".join(f'| {LABELS[k]} | {fmt(v["p50_ms"],4)} | {fmt(v["p95_ms"],4)} | {fmt(v["mean_ms"],4)} | {fmt(v["mean_ms"]/mean*100,2)}% |'
                       for k, v in sorted(stages.items(), key=lambda x:-x[1]["mean_ms"]))
    case_rows = "\n".join(f'| {name} | {fmt(case["summary"]["native"]["p50_ms"])} | {fmt(case["summary"]["native"]["p95_ms"])} | {case["summary"]["native"]["n"]} |' for name, case in cases.items())
    sql_median_sum = stages["catalog_sql"]["p50_ms"] + stages["payload_sql"]["p50_ms"]
    mermaid = f'''flowchart TD
    A["Клик в GUI"] --> B["Tauri IPC / spawn_blocking: отдельно не измерено"]
    B --> C["Процесс CLI и runtime: p50 {fmt(stages['process_runtime_exit']['p50_ms'])} мс, включая завершение"]
    C --> D["security → Keychain: p50 {fmt(stages['keyring']['p50_ms'])} мс"]
    D --> E["Каталог: SQL → AEAD → JSON → Go map"]
    E --> F["Go map: project/key → случайный payload id"]
    F --> G["SELECT по PRIMARY KEY → AEAD → HMAC"]
    G --> H["Аудит: ps p50 {fmt(stages['audit_caller']['p50_ms'])} мс + запись журнала"]
    H --> I["JSON через pipe → Rust; значение не попадает в JS"]
    I --> J["NSPasteboard + ConcealedType: p50 {fmt(stages['native_clipboard']['p50_ms'])} мс"]
    J --> K["Статус копирования → GUI"]
    style D fill:#dbeafe,color:#172033,stroke:#3b82f6
    style H fill:#fef3c7,color:#172033,stroke:#f59e0b
    style J fill:#ccfbf1,color:#172033,stroke:#14b8a6'''
    (dest / "pipeline.mmd").write_text(mermaid + "\n")
    optimization_mermaid = 'flowchart LR\n'
    for i, comparison in enumerate(comparisons):
        optimization_mermaid += f'''    subgraph G{i}["{comparison['title']}"]
        B{i}["До: {fmt(comparison['before'])} мс"] --> A{i}["После: {fmt(comparison['after'])} мс"]
    end
'''
    (dest / "optimizations.mmd").write_text(optimization_mermaid)
    text = f'''# Производительность sec: SQLite, GUI и нативный буфер

Дата: 25 октября 2026. Исходный HEAD: `{d['git_head']}` (GUI app-v1.4.2; CLI v1.3.0).

Сводка предназначена для возвращения к оптимизации: здесь отделены исторические результаты, новые замеры, ограничения и воспроизводимые команды. Продуктовый код в этой работе не менялся.

## Что сейчас занимает время

На **синтетических 726 ключах / 83 проектах / 45 версиях истории** чтение и нативное копирование с временным Keychain:

- p50 **{fmt(current['p50_ms'])} мс**, p95 **{fmt(current['p95_ms'])} мс**, n={current['n']}.
- Получение ключа через `/usr/bin/security`: p50 **{fmt(stages['keyring']['p50_ms'])} мс**.
- Запуск/runtime/завершение дочернего CLI: p50 **{fmt(stages['process_runtime_exit']['p50_ms'])} мс**. Это остаток `wall дочернего процесса − время внутри main`, а не чистая стоимость `exec`.
- Аудит запускает `ps -o comm= -p <ppid>` ради имени caller: p50 **{fmt(stages['audit_caller']['p50_ms'])} мс**. Это измеренный расход; никаких изменений аудита в этой работе нет.
- Разбор JSON каталога: p50 **{fmt(stages['catalog_json']['p50_ms'])} мс**. Нативный NSPasteboard: p50 **{fmt(stages['native_clipboard']['p50_ms'])} мс**.
- Сумма медиан SQL-частей каталога и значения — около **{fmt(sql_median_sum,3)} мс**; это ориентир масштаба, не медиана их суммы. SQLite уже ищет по первичным ключам.

Профильный прогон и обычный прогон — отдельные серии. Для общего p50 используется **сборка без таймеров**; для долей этапов — средние значения **сборки с таймерами**. Сумма средних этапов равна среднему профилируемого пути ({fmt(mean)} мс). Медианы и p95 отдельных этапов не складываются в итоговую медиану или p95.

![Разбивка текущего пути](breakdown.svg)

## Что мы изменили

| Изменение | До → после | Как читать результат |
|---|---|---|
| SQLite и ленивые значения, commit `9d20409`, CLI v1.3.0 | Исторический монолитный стор требовал загрузки всех значений; теперь каталог и значения зашифрованы отдельно, читается нужное значение | Исторические ≈447 МиБ / ≈2,5 с — контекст из исходного диалога, не новый сопоставимый замер |
| Повторяемое сравнение форматов в этой работе | SECSTOR2 **{fmt(median('env_legacy16m'))} → SQLite {fmt(median('env_large16m'))} мс**, ≈{fmt(median('env_legacy16m')/median('env_large16m'),1)}× | Одна синтетическая нагрузка 16 МиБ, env-ключ, современный CLI, одинаковый нативный буфер; n=31 каждого варианта |
| GUI-подписки Zustand / перерисовки React, commit `4cc8b28`, app-v1.4.1 | **{fmt(g['before']['click_to_feedback_ms'],1)} → {fmt(g['after']['p50_ms'],1)} мс**, отношение ≈{fmt(g['before']['click_to_feedback_ms']/g['after']['p50_ms'],1)}× | Браузерный тест на 726 строках и mock IPC 80 мс. До — один наблюдавшийся клик, после — p50 пяти кликов; это не полноценная парная статистика |
| Нативный буфер, commit `6324325`, app-v1.4.2 | Исторический одиночный env-ключ: **{fmt(historic_native['cli_p50_ms'])} → {fmt(historic_native['native_p50_ms'])} мс** | n=11, именованный буфер, прежний debug Rust harness; не смешивать с новой release-серией |
| Повтор буфера в этой работе, 726 ключей + env | **{fmt(median('env_catalog726','cli_clipboard'))} → {fmt(median('env_catalog726'))} мс**, ≈{fmt(median('env_catalog726','cli_clipboard')/median('env_catalog726'),1)}× | n=31 парных запусков, чередование порядка |
| Повтор буфера, 726 ключей + временный Keychain | **{fmt(median('keychain_catalog726','cli_clipboard'))} → {fmt(median('keychain_catalog726'))} мс**, ≈{fmt(median('keychain_catalog726','cli_clipboard')/median('keychain_catalog726'),1)}× | Тот же backend и данные у обоих вариантов; Keychain теперь занимает заметную часть общего времени |

**Единого замера «до всех изменений → после всех изменений» нет. Коэффициенты из разных строк нельзя перемножать.** Нативный harness не включает DOM-событие, Tauri IPC, очередь `spawn_blocking`, поиск бинаря и финальное обновление React. Общий коэффициент ускорения установленного приложения остаётся неизвестным.

Ранее в диалоге фигурировали 9–10 мс для одного синтетического ключа с мастер-ключом из env. Новые {fmt(current['p50_ms'])} мс относятся к 726 ключам и системному Keychain; это другие условия, а не замер регрессии между версиями приложения.

```mermaid
{optimization_mermaid}
```

![Отдельные сравнения](comparisons.svg)

## Текущая схема копирования

```mermaid
{mermaid}
```

Обычный `get <ref> --clip` в macOS GUI превращается в `get <ref> --json`, после чего Rust публикует текст и `org.nspasteboard.ConcealedType` в одном `NSPasteboardItem`. В JavaScript возвращается только статус. CLI, `--once`, `--clear-after`, дополнительные флаги и OTP сохраняют прежние пути. Пустые значения, Unicode, переводы строк, NUL, ошибки вывода и защитный тип покрыты существующими Rust-тестами.

Историческая архитектура: `SECSTOR2 = AEAD(весь JSON, включая все значения)` → `SQLite = AEAD(каталог) + отдельные AEAD(payload)`. WAL сохраняет согласованный снимок при конкурентных чтениях и изменениях; это причина выбора SQLite помимо скорости.

## Помогут ли дополнительные индексы

Запросы чтения уже адресные:

```sql
SELECT value FROM sec_meta WHERE name = 'store_id';
-- SEARCH sec_meta USING INDEX sqlite_autoindex_sec_meta_1 (name=?)
SELECT blob FROM sec_catalog WHERE id = 1;
-- SEARCH sec_catalog USING INTEGER PRIMARY KEY (rowid=?)
SELECT blob FROM sec_payload WHERE id = ?;
-- SEARCH sec_payload USING INDEX sqlite_autoindex_sec_payload_1 (id=?)
```

Планы проверены на той же схеме в отдельной SQLite in-memory базе, без обращения к рабочему хранилищу. `INTEGER PRIMARY KEY` использует rowid и не создаёт отдельного индекса в `PRAGMA index_list`. Имена проектов и ключей находятся внутри зашифрованного каталога; SQL-индекс по ним в текущей схеме создать нельзя. После расшифровки нужный ключ находится в Go map.

Повторный индекс на `sec_payload(id)` дублировал бы уже существующий. Он не устраняет Keychain, запуск процессов, `ps`, расшифровку или JSON-разбор.

## Размер каталога и значений

| Сценарий | p50 чтения + native, мс | p95, мс | n |
|---|---:|---:|---:|
{case_rows}

У каталога на 726 ключей **{d['fixtures']['catalog726']['catalog_cipher_bytes']} байт** шифротекста; после замены четырёх малых значений четырьмя файлами по 4 МиБ — **{d['fixtures']['large16m']['catalog_cipher_bytes']} байт**. Payload суммарно растёт с {d['fixtures']['catalog726']['payload_cipher_bytes']} до {d['fixtures']['large16m']['payload_cipher_bytes']} байт, но короткий `get` не читает чужие payload.

![Размер значений и задержка](scaling.svg)

Маленькая разница p50 между 726 ключами и 726 ключами с 16 МиБ данных включает шум планировщика и дрейф нагрузки. Она не означает, что увеличение размера стора ускоряет чтение. Серии выполнялись последовательно на рабочей машине, не в изолированной лаборатории.

## Полная разбивка по этапам

Только `keychain_catalog726`, профилируемая сборка; единицы — миллисекунды. Доля — отношение среднего этапа к среднему всего профилируемого пути.

| Этап | p50 | p95 | Среднее | Доля среднего |
|---|---:|---:|---:|---:|
{rows}

## Как воспроизвести

Требования: macOS, разблокированный пользовательский Keychain, Go, Rust/Cargo и зависимости, уже находящиеся в Cargo cache. Временный Rust harness собирается `--release --offline` с версиями из `app/src-tauri/Cargo.lock`. Go использует vendored SQLite из репозитория.

```sh
python3 scripts/performance/measure.py --samples 31 \\
  --output docs/performance/data/new-profile.json
python3 scripts/performance/report.py \\
  --data docs/performance/data/new-profile.json
```

Без любых записей в Keychain:

```sh
python3 scripts/performance/measure.py --samples 31 --skip-keychain \\
  --output /tmp/sec-env-profile.json
```

Генератор сводки использует `keychain_catalog726`, поэтому env-only файл предназначен для анализа/проверки harness, а не для замены полного отчёта.

Замер:

1. Генерирует случайный синтетический мастер-ключ только в памяти/окружении; значения детерминированные и вымышленные. Селекторы `SEC_*` вызывающего процесса удаляются.
2. Создаёт три временных стора: 1 ключ; 726 ключей / 83 проекта / 45 прошлых версий; тот же каталог с четырьмя файлами по 4 МиБ. Получается 771 payload в больших каталогах. Форма приближённая, не копия рабочего стора.
3. Компилирует обычный CLI и профильный вариант через `go build -overlay`. Исходники продукта на диске не меняются. Anchor-проверки прекращают запуск, если код изменился.
4. Меняет только буфер в CLI overlay на уникальный **именованный** NSPasteboard. Rust включает настоящий `native_clipboard.rs`; тестовый код не заменяет запись в AppKit заглушкой. Обычный пользовательский буфер не затрагивается.
5. Для Keychain создаёт ровно один временный `service=org.kaidstor.sec.perf.<UUID>, account=master`, записывает ключ через stdin `security -i`, проверяет чтение и удаление. Рабочий `service=sec` не используется; запросов к рабочим секретам нет.
6. Делает пять прогревочных пар перед каждой серией, затем {d['samples']} измерение. Порядок old/native чередуется. Профильный прогон выполняется отдельно; его накладные расходы и дрейф нагрузки не вычитаются из обычного замера.
7. p50 — медиана; p95 — nearest-rank (`ceil(0.95*n)-1`). Все сырые длительности сохраняются. Инструментированные вложенные интервалы вычитаются при построении непересекающихся этапов; для каждого запуска проверяется равенство суммы этапов общему времени.
8. `SEC_NO_USAGE=1` и `SEC_NO_SKILL_SYNC=1`: исключены счётчики использования и синхронизация скиллов. Аудит включён и пишет только во временный каталог. Это отличие от полного обычного запуска GUI.
9. Удаляет временные сторы, ключи, Go overlay и синтетическую запись Keychain. Итоговый JSON не содержит мастер-ключ, текст значений или содержимое Keychain. `cleanup` в данных подтверждает завершение.

Машина: **{d['machine']['cpu']}**, {d['machine']['memory_bytes']//(1<<30)} ГиБ RAM, `{d['machine']['os']}`. Время записи: `{d['measured_at']}`. Кэш ОС прогрет, purge не выполнялся. Первая холодная загрузка AppKit/SQLite/Keychain в результат не включена. Версии исходников дополнительно закреплены SHA-256 в JSON.

## Что делать, если вернёмся к ускорению

Это кандидаты для отдельного эксперимента, а не готовые обещания ускорения:

1. Разделить стоимость запуска `/usr/bin/security` и собственно чтения Keychain, сравнив текущий путь с нативным Security.framework на том же временном ключе. Нынешний замер охватывает их вместе. Не сохранять рабочий мастер-ключ в дополнительном кэше без отдельного решения.
2. Измерить способ определения caller без отдельного `ps`, сохранив смысл журнала. Сейчас `ps` — доказанный расход; реализация не менялась.
3. Если каталог продолжит расти — измерить дешифровку/JSON отдельно на новых размерах. Разбиение каталога или живущий процесс меняют модель хранения/жизненный цикл и требуют отдельного проектирования.
4. Для общего коэффициента снять реальный путь DOM → IPC → CLI → clipboard → React на изолированной тестовой сборке. Существующие результаты браузера и native harness не образуют такой сквозной тест.

**НЕ СДЕЛАНО:** полный клик установленного WebView; холодный кэш; физические read-byte/page-fault измерения; нативное чтение Security.framework; другие ОС; повтор тяжёлого 447-МиБ сценария; измерения рабочего хранилища. Они не нужны для текущей разбивки и здесь не заявляются выполненными.

## Артефакты

- [Презентация HTML, работает offline; стрелки ←/→, кнопка печати](presentation.html).
- [Сырые новые замеры](data/2026-10-25-profile.json), [CSV этапов](stage-summary.csv).
- Исторические первичные файлы: [GUI](data/2026-10-24-gui.json), [native](data/2026-10-24-native.json).
- Mermaid: [результаты отдельных оптимизаций](optimizations.mmd), [путь копирования](pipeline.mmd).
- SVG: [процесс](pipeline.svg), [сравнения](comparisons.svg), [разбивка](breakdown.svg), [масштабирование](scaling.svg).
- [Планы SQL-запросов на исходной схеме](data/query-plans.json).
- Исходники: [SQLite](../../cli/internal/store/sqlite.go), [получение ключа](../../cli/internal/keyring/keyring_darwin.go), [caller аудита](../../cli/internal/audit/caller_unix.go), [нативный буфер](../../app/src-tauri/src/native_clipboard.rs).
- Исходный диалог и исторический контекст: [T3 thread](t3-thread://v1/6443c63d-c856-4713-bbeb-e0c1447204cf). До-SQLite числа из сообщений 23 октября являются историческим наблюдением; сырые образцы того профиля здесь отсутствуют.
'''
    (dest / "README.md").write_text(text)
    payload = {"current": current, "stages": stages, "comparisons": comparisons, "cases": {name: case["summary"] for name, case in cases.items()}}
    payload_encoded = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    cards = "".join(f'<div class="metric"><strong>{fmt(x["before"]/x["after"],1)}×</strong><span>{html.escape(x["title"].split(":")[0])}</span><small>{fmt(x["before"],1)} → {fmt(x["after"],1)} мс</small></div>' for x in comparisons)
    stage_keychain = stages['keyring']['mean_ms']/mean*100
    page = f'''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>sec — результаты оптимизации, 25 октября 2026</title>
<style>
*{{box-sizing:border-box}}html,body{{margin:0;background:transparent;color:var(--foreground);font:15px/1.55 var(--font-sans)}}
nav{{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:16px}}nav .brand{{margin-right:auto;color:var(--muted-foreground);font-size:12px;letter-spacing:.1em}}button{{font:inherit;border:1px solid var(--border);border-radius:8px;background:var(--card);color:var(--foreground);padding:6px 11px;cursor:pointer}}button:focus-visible{{outline:3px solid #93c5fd;outline-offset:3px}}button:disabled{{opacity:.35;cursor:default}}.counter{{font-variant-numeric:tabular-nums;min-width:35px;text-align:center;color:var(--muted-foreground)}}
.slide{{background:var(--card);padding:26px;border-radius:var(--radius);margin-bottom:18px}}.slide[hidden]{{display:none}}.eyebrow{{font-size:12px;font-weight:700;letter-spacing:.1em;color:var(--accent);text-transform:uppercase}}h1,h2{{font-size:clamp(24px,4.2vw,34px);line-height:1.14;letter-spacing:-.035em;margin:12px 0 18px}}p{{margin:12px 0}}.lead{{font-size:17px;max-width:850px}}.muted,small{{color:var(--muted-foreground)}}.metrics{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:22px 0}}.metric{{border-left:3px solid #3b82f6;padding:3px 0 3px 13px;display:flex;flex-direction:column;gap:3px}}.metric strong{{font-size:32px;letter-spacing:-.03em;line-height:1.2}}.metric span{{font-weight:650}}.metric small{{font-size:12px}}
.callout{{background:var(--muted);border-radius:10px;padding:16px;margin:18px 0;font-size:14px}}figure{{margin:16px 0;min-width:0;overflow-x:auto}}figure svg{{width:100%;height:660px;display:block}}figure svg[height="650"]{{height:620px}}figure svg[height="480"]{{height:465px}}figure svg[height="720"]{{height:600px}}figcaption{{font-size:12px;color:var(--muted-foreground);margin-top:8px}}.twocol{{display:grid;grid-template-columns:1fr 1fr;gap:18px;min-width:0}}.twocol>*{{min-width:0}}.box{{background:var(--muted);padding:18px;border-radius:12px}}.box b{{display:block;margin-bottom:8px}}code,pre{{font-family:ui-monospace,SFMono-Regular,monospace}}code{{font-size:.88em}}pre{{background:var(--muted);padding:16px;border-radius:10px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;line-height:1.6}}details{{margin-top:16px}}summary{{cursor:pointer;font-weight:600}}a{{color:#2563eb}}.footer{{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;font-size:11px;color:var(--muted-foreground);margin-top:20px;border-top:1px solid var(--border);padding-top:12px}}ol{{padding-left:20px}}li{{margin:9px 0}}.large-number{{font-size:46px;line-height:1.1;letter-spacing:-.04em;font-weight:750}}.pill{{display:inline-block;border:1px solid var(--border);border-radius:20px;padding:3px 9px;font-size:12px;margin:2px}}
@media(max-width:800px){{figure svg{{height:480px}}figure svg[height="650"]{{height:450px}}figure svg[height="480"]{{height:350px}}figure svg[height="720"]{{height:480px}}.slide[data-slide="4"] .twocol{{grid-template-columns:1fr}}}}
@media(max-width:550px){{.slide{{padding:18px}}.metrics{{gap:6px}}.metric{{padding-left:8px}}.metric strong{{font-size:25px}}.metric span{{font-size:12px}}.metric small{{font-size:10px}}.twocol{{grid-template-columns:1fr}}nav .brand{{width:100%}}.large-number{{font-size:38px}}figure::before{{content:'График прокручивается ↔';display:block;font-size:11px;color:var(--muted-foreground);margin-bottom:8px}}figure svg{{min-width:750px}}figure svg[height="650"]{{height:500px}}figure svg[height="480"]{{height:365px}}figure svg[height="720"]{{height:550px}}}}
@media print{{nav{{display:none}}.slide[hidden]{{display:block!important}}.slide{{break-after:page;border-radius:0;padding:12mm;margin:0}}body{{font-size:12px}}details>*{{display:block}}@page{{size:A4 landscape;margin:8mm}}}}
</style></head><body>
<nav aria-label="Навигация презентации"><span class="brand">SEC · PERFORMANCE · 25 OCT 2026</span><button id="prev" aria-label="Предыдущий слайд">←</button><span class="counter" id="counter" aria-live="polite"></span><button id="next" aria-label="Следующий слайд">→</button><button id="all">Все слайды</button><button id="print">Печать / PDF</button></nav>
<main>
<section class="slide" data-slide="1"><div class="eyebrow">01 / результаты</div><h1>Три изменения.<br>Три отдельных сравнения.</h1><p class="lead">SQLite убрал чтение чужих значений. Точные подписки Zustand сократили перерисовки. NSPasteboard убрал запуск osascript.</p><div class="metrics">{cards}</div><figure>{charts['comparisons.svg']}<figcaption>Каждый график имеет собственную шкалу и условия. GUI: один клик до / медиана пяти после. Остальные сравнения: n=31 каждого варианта.</figcaption></figure><div class="callout"><b>Общий коэффициент ещё неизвестен.</b> Перемножать эти ускорения нельзя: разные участки, данные и окружение. Полный клик установленного WebView после всех изменений не замерен.</div><div class="footer"><span>CLI v1.3.0 · GUI v1.4.2</span><span>Синтетические данные · рабочий стор не открывался</span></div></section>
<section class="slide" data-slide="2" hidden><div class="eyebrow">02 / текущий профиль</div><h2>Теперь основное время — получение ключа.</h2><div class="twocol"><div class="box"><div class="large-number">{fmt(current['p50_ms'],1)} <small style="font-size:20px">мс</small></div><p>p50 чтения и нативного копирования<br><span class="muted">p95 {fmt(current['p95_ms'],1)} мс · 31 запуск без таймеров</span></p></div><div class="box"><div class="large-number">{fmt(stage_keychain,0)}<small style="font-size:20px">%</small></div><p>среднего профильного времени — Keychain<br><span class="muted">включает запуск security и чтение временного ключа</span></p></div></div><figure>{charts['breakdown.svg']}<figcaption>Разбивка получена отдельной сборкой с временными таймерами. Доли рассчитаны по средним; их сумма равна {fmt(mean)} мс. Они не складываются в p50 {fmt(current['p50_ms'])} мс обычной сборки.</figcaption></figure><div class="callout"><b>Найден ещё один внешний процесс:</b> аудит вызывает <code>ps</code> ради имени caller — p50 {fmt(stages['audit_caller']['p50_ms'])} мс. Это кандидат для будущего эксперимента; аудит здесь не меняли.</div><div class="footer"><span>83 проекта · 726 ключей · 45 прошлых версий</span><span>Синтетическая запись Keychain удалена после замера</span></div></section>
<section class="slide" data-slide="3" hidden><div class="eyebrow">03 / sqlite</div><h2>Ещё один индекс не уберёт оставшиеся расходы.</h2><p class="lead">Каталог читается по rowid, значение — по уже существующему PRIMARY KEY. Вместе SQL-чтение занимает порядка {fmt(sql_median_sum,2)} мс.</p><div class="twocol"><div class="box"><b>Уже адресный поиск</b><code>sec_catalog WHERE id = 1<br>→ INTEGER PRIMARY KEY<br><br>sec_payload WHERE id = ?<br>→ sqlite_autoindex_sec_payload_1</code></div><div class="box"><b>Индекс не ускоряет</b>запуск CLI, Keychain, внешний <code>ps</code>, расшифровку и разбор JSON. Имена скрыты внутри зашифрованного каталога; затем ключ находится в Go map.</div></div><figure>{charts['scaling.svg']}<figcaption>Большие payload увеличивают размер базы, но короткий get читает только выбранное значение. Разница между близкими p50 включает шум нагрузки.</figcaption></figure><div class="footer"><span>Тёплый кэш · env-ключ · нативный буфер</span><span>Схема и SQL проверены без рабочего хранилища</span></div></section>
<section class="slide" data-slide="4" hidden><div class="eyebrow">04 / воспроизводимость</div><h2>Следующий эксперимент теперь можно выбрать по цифрам.</h2><div class="twocol"><div><ol><li><b>Keychain:</b> разделить запуск security и чтение ключа; сравнить с нативным Security.framework.</li><li><b>Аудит:</b> проверить получение caller без отдельного ps, сохранив содержание журнала.</li><li><b>Сквозной GUI:</b> измерить DOM → IPC → CLI → clipboard → React на изолированной сборке.</li></ol><div class="callout">Без обещания нового ускорения: это направления проверки, а не внесённые изменения.</div><p><span class="pill">31 измерение</span><span class="pill">5 прогревов</span><span class="pill">Apple M2 Max</span><span class="pill">32 ГиБ</span><span class="pill">offline Rust build</span></p><pre>python3 scripts/performance/measure.py --samples 31 \
  --output docs/performance/data/new-profile.json
python3 scripts/performance/report.py \
  --data docs/performance/data/new-profile.json</pre><p class="muted">Без холодного кэша, полного WebView и физического счётчика чтений. Счётчики использования и синхронизация скиллов выключены. Обычный пользовательский буфер и рабочие секреты не затрагивались.</p></div><figure>{charts['pipeline.svg']}<figcaption>Схема соответствует сохранённому Mermaid source.</figcaption></figure></div><details><summary>Mermaid: исходный текст схемы</summary><pre>{html.escape(mermaid)}</pre></details><details><summary>Источник данных и контрольные условия</summary><pre>{html.escape(json.dumps({'git_head':d['git_head'],'measured_at':d['measured_at'],'machine':d['machine'],'cache':d['cache'],'flags':d['runtime_flags'],'cleanup':d['cleanup']},ensure_ascii=False,indent=2))}</pre></details><div class="footer"><span>docs/performance/README.md · stage-summary.csv · data/*.json</span><span>Все графики сохранены отдельными SVG</span></div></section>
</main><script id="results" type="application/json">{payload_encoded}</script>
<script>
const slides=[...document.querySelectorAll('.slide')];let index=0,all=false;
function show(){{slides.forEach((s,i)=>s.hidden=!all&&i!==index);document.querySelector('#counter').textContent=all?'Все':`${{index+1}} / ${{slides.length}}`;document.querySelector('#prev').disabled=all||index===0;document.querySelector('#next').disabled=all||index===slides.length-1;document.querySelector('#all').textContent=all?'По одному':'Все слайды';}}
document.querySelector('#prev').onclick=()=>{{index=Math.max(0,index-1);show()}};document.querySelector('#next').onclick=()=>{{index=Math.min(slides.length-1,index+1);show()}};document.querySelector('#all').onclick=()=>{{all=!all;show()}};document.querySelector('#print').onclick=()=>window.print();document.addEventListener('keydown',e=>{{if(e.target.closest('input,textarea,select')||all)return;if(e.key==='ArrowRight')document.querySelector('#next').click();if(e.key==='ArrowLeft')document.querySelector('#prev').click();}});show();
const result=JSON.parse(document.querySelector('#results').textContent);console.assert(slides.length===4,'four slides required');console.assert(result.current.n==={d['samples']},'expected full sample count');console.log(JSON.stringify({{slides:slides.length,svg:document.querySelectorAll('svg').length,externalResources:document.querySelectorAll('script[src],link[href],img[src^="http"]').length,units:'ms',currentSamples:result.current.n}}));
</script></body></html>'''
    defaults = {"--foreground": "#182235", "--muted-foreground": "#667085", "--card": "#fff",
                "--muted": "#eef2f7", "--border": "#dce2ea", "--accent": "#2563eb", "--radius": "16px",
                "--font-sans": "system-ui,-apple-system,sans-serif"}
    page = re.sub(r"var\((--[\w-]+)\)", lambda m: f"var({m[1]},{defaults[m[1]]})", page)
    (dest / "presentation.html").write_text(page)
    print(f"Generated Markdown, Mermaid, CSV, {len(charts)} SVG charts and HTML presentation in {dest}")


if __name__ == "__main__":
    main()
