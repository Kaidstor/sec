#!/usr/bin/env python3
"""Isolated macOS performance measurements; never opens the default sec store."""

import argparse
import hashlib
import json
import math
import os
import pathlib
import platform
import re
import shutil
import sqlite3
import statistics
import subprocess
import tempfile
import time
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
PREFIX = "SEC_PROFILE "


def run(args, *, env=None, cwd=None, input=None):
    result = subprocess.run(args, env=env, cwd=cwd, input=input, capture_output=True, text=True)
    if result.returncode:
        # Do not propagate arbitrary subprocess stdout/stderr: it may contain a value.
        diagnostic = result.stderr if len(args) > 1 and args[1] == "build" else ""
        raise RuntimeError(f"{pathlib.Path(args[0]).name} failed with exit {result.returncode}\n{diagnostic}")
    return result.stdout


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"instrumentation anchor changed: {old[:90]!r}")
    return source.replace(old, new, 1)


def imports(source, *names):
    for name in names:
        if f'\n\t"{name}"' not in source:
            source = source.replace("import (", f'import (\n\t"{name}"', 1)
    return source


HELPER = '''
func __secPerfSpan(label string) func() {
    started := time.Now()
    return func() { __secPerfReport(label, started) }
}
func __secPerfReport(label string, started time.Time) {
    fmt.Fprintf(os.Stderr, "SEC_PROFILE %s %.9f\\n", label, float64(time.Since(started).Nanoseconds())/1e6)
}
'''


def edit_function(source, signature, change):
    start = source.index(signature)
    end = source.find("\nfunc ", start + len(signature))
    if end == -1:
        end = len(source)
    return source[:start] + change(source[start:end]) + source[end:]


def profile_sources():
    sources = {}
    for name in ("main.go", "internal/keyring/keyring.go", "internal/store/sqlite.go",
                 "internal/store/session.go", "internal/store/store.go", "internal/command/router.go",
                 "internal/audit/audit.go", "internal/audit/caller_unix.go", "internal/command/cmd_secrets.go"):
        sources[name] = (ROOT / "cli" / name).read_text()
    sources["main.go"] = imports(sources["main.go"], "fmt", "time") + HELPER
    sources["main.go"] = replace_once(sources["main.go"],
        "func main() { os.Exit(command.Run(os.Args[1:])) }",
        'func main() { started := time.Now(); code := command.Run(os.Args[1:]); __secPerfReport("main.total", started); os.Exit(code) }')
    for name in ("internal/keyring/keyring.go", "internal/store/sqlite.go", "internal/command/cmd_secrets.go", "internal/audit/audit.go"):
        sources[name] = imports(sources[name], "fmt", "os", "time") + HELPER
    spans = {
        "internal/keyring/keyring.go": [("func Load(create bool) ([]byte, string, error) {", "keyring.load")],
        "internal/store/session.go": [
            ("func open(create, write bool) (st *Store, key []byte, backend string, err error) {", "store.open"),
            ("func (st *Store) Close() error {", "store.close")],
        "internal/store/sqlite.go": [
            ("func openSQL(p string, create bool) (*sqlStore, error) {", "sqlite.open"),
            ("func (d *sqlStore) begin(write bool) error {", "sqlite.begin"),
            ("func (d *sqlStore) readCatalog(key []byte) (*Store, error) {", "catalog.total"),
            ("func (d *sqlStore) load(v Value) (string, error) {", "payload.total")],
        "internal/command/cmd_secrets.go": [("func getCommand(args []string) int {", "get.total")],
        "internal/command/router.go": [("func resolveKeyRef(ref string, fs *flag.FlagSet, usage string) (string, string) {", "get.resolve")],
        "internal/store/store.go": [("func (st *Store) Lookup(proj, key string) (sec Secret, org Origin, source string, ok bool) {", "store.lookup")],
        "internal/audit/audit.go": [("func Record(op, target, detail string) {", "audit.total")],
        "internal/audit/caller_unix.go": [("func caller() string {", "audit.caller")],
    }
    for name, entries in spans.items():
        for signature, label in entries:
            sources[name] = replace_once(sources[name], signature,
                signature + f'\n\tdefer __secPerfSpan("{label}")()')

    def catalog(s):
        s = replace_once(s, "\tvar ver, app int64", "\t__step := time.Now()\n\tvar ver, app int64")
        for anchor, label in [
            ('\tpt, err := openBox(key, d.aad("catalog", ""), blob)', "catalog.sql"),
            ("\tvar cat catalog", "catalog.decrypt"),
            ("\td.key = key", "catalog.json"),
            ("\treturn st, nil", "catalog.materialize")]:
            s = replace_once(s, anchor, f'\t__secPerfReport("{label}", __step)\n\t__step = time.Now()\n' + anchor)
        return s

    def payload(s):
        s = replace_once(s, "\tvar blob []byte", "\t__step := time.Now()\n\tvar blob []byte")
        for anchor, label in [
            ('\tpt, err := openBox(d.key, d.aad("payload", v.id), blob)', "payload.sql"),
            ("\tif len(pt) != v.info.Len", "payload.decrypt"),
            ("\treturn string(pt), nil", "payload.verify")]:
            s = replace_once(s, anchor, f'\t__secPerfReport("{label}", __step)\n\t__step = time.Now()\n' + anchor)
        return s

    sources["internal/store/sqlite.go"] = edit_function(sources["internal/store/sqlite.go"],
        "func (d *sqlStore) readCatalog(", catalog)
    sources["internal/store/sqlite.go"] = edit_function(sources["internal/store/sqlite.go"],
        "func (d *sqlStore) load(", payload)
    sources["internal/store/session.go"] = imports(sources["internal/store/session.go"], "time")
    return sources


def stats(values):
    values = sorted(values)
    return {"n": len(values), "p50_ms": statistics.median(values),
            "p95_ms": values[math.ceil(len(values)*0.95)-1], "mean_ms": statistics.mean(values),
            "min_ms": values[0], "max_ms": values[-1]}


def partition(sample):
    trace = {}
    for entry in sample["trace"]:
        trace[entry["stage"]] = trace.get(entry["stage"], 0) + entry["ms"]
    t = lambda name: trace.get(name, 0)
    pieces = {
        "process_runtime_exit": sample["cli_process_ms"] - t("main.total"),
        "cli_dispatch_output": t("main.total") - t("get.total"),
        "get_other": t("get.total") - sum(t(x) for x in ("store.open", "payload.total", "store.close", "audit.total", "store.lookup", "get.resolve")),
        "get_resolve": t("get.resolve"), "lookup": t("store.lookup"),
        "audit_caller": t("audit.caller"), "audit_write_other": t("audit.total") - t("audit.caller"),
        "open_other": t("store.open") - t("keyring.load") - t("sqlite.open") - t("sqlite.begin") - t("catalog.total"),
        "keyring": t("keyring.load"), "sqlite_open": t("sqlite.open"), "sqlite_begin": t("sqlite.begin"),
        "catalog_sql": t("catalog.sql"), "catalog_decrypt": t("catalog.decrypt"),
        "catalog_json": t("catalog.json"), "catalog_materialize": t("catalog.materialize"),
        "catalog_other": t("catalog.total") - sum(t("catalog."+x) for x in ("sql", "decrypt", "json", "materialize")),
        "payload_sql": t("payload.sql"), "payload_decrypt": t("payload.decrypt"), "payload_verify": t("payload.verify"),
        "payload_other": t("payload.total") - sum(t("payload."+x) for x in ("sql", "decrypt", "verify")),
        "store_close": t("store.close"), "rust_json": sample["json_parse_ms"],
        "native_clipboard": sample["clipboard_ms"], "rust_other": sample["rust_other_ms"],
    }
    assert abs(sum(pieces.values()) - sample["wall_ms"]) < 0.00001
    assert all(v >= -0.0001 for v in pieces.values()), pieces
    return pieces


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=31)
    ap.add_argument("--output", type=pathlib.Path, required=True)
    ap.add_argument("--skip-keychain", action="store_true", help="do not create even an isolated temporary Keychain item")
    args = ap.parse_args()
    assert platform.system() == "Darwin", "macOS required"
    assert args.samples >= 5
    work = pathlib.Path(tempfile.mkdtemp(prefix="sec-performance-"))
    helper_dir = pathlib.Path(tempfile.mkdtemp(prefix="sec-performance-", dir=ROOT / "cli"))
    service = "org.kaidstor.sec.perf." + uuid.uuid4().hex
    board = "org.kaidstor.sec.perf." + uuid.uuid4().hex
    synthetic_key = os.urandom(32).hex()
    env = os.environ.copy()
    # Never inherit a caller's sec selector, store, backend or file injection.
    for name in list(env):
        if name.startswith("SEC_"):
            del env[name]
    env.update(SEC_KEY=synthetic_key, SEC_KEYRING_SERVICE=service,
               SEC_KEY_FILE=str(work / "unused-key"), XDG_CONFIG_HOME=str(work / "config"),
               XDG_DATA_HOME=str(work / "data"), SEC_NO_SKILL_SYNC="1", SEC_NO_USAGE="1")
    keychain_created = False
    try:
        print("Building isolated CLI and profiling overlay", flush=True)
        base = (ROOT / "cli/internal/command/input_unix.go").read_text()
        patched = replace_once(base, "$.NSPasteboard.generalPasteboard",
                               "$.NSPasteboard.pasteboardWithName(" + json.dumps(board) + ")")
        replacements = {}
        def overlay_file(name, data):
            target = work / name.replace("/", "_")
            target.write_text(data)
            replacements[str(ROOT / "cli" / name)] = str(target)
        overlay_file("internal/command/input_unix.go", patched)
        overlay = work / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replacements}))
        binary = work / "sec"
        run(["go", "build", "-overlay", str(overlay), "-o", str(binary), "."], cwd=ROOT / "cli")
        for name, data in profile_sources().items():
            overlay_file(name, data)
        overlay.write_text(json.dumps({"Replace": replacements}))
        profiled = work / "sec-profiled"
        run(["go", "build", "-overlay", str(overlay), "-o", str(profiled), "."], cwd=ROOT / "cli")
        fixture_go = helper_dir / "main.go"
        fixture_go.write_text((HERE / "fixture.go").read_text().replace("//go:build ignore\n", ""))
        fixture = work / "fixture"
        run(["go", "build", "-o", str(fixture), str(fixture_go)], cwd=ROOT / "cli")
        print("Building release-mode Rust harness using the production native module", flush=True)
        rust = work / "rust"
        (rust / "src").mkdir(parents=True)
        cargo = '''[package]
name = "sec-performance-harness"
version = "0.0.0"
edition = "2021"
[dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"
objc2 = "0.6"
objc2-app-kit = { version = "0.3", default-features = false, features = ["NSPasteboard", "NSPasteboardItem"] }
objc2-foundation = { version = "0.3", default-features = false, features = ["NSArray", "NSString"] }
'''
        (rust / "Cargo.toml").write_text(cargo)
        lib = (ROOT / "app/src-tauri/src/lib.rs").read_text()
        helpers = lib[lib.index("fn clean_stderr("):lib.index("#[tauri::command]", lib.index("fn clean_stderr("))]
        native = (HERE / "native.rs").read_text().replace("// @APP_HELPERS@", helpers)
        native = native.replace("@NATIVE_SOURCE@", str(ROOT / "app/src-tauri/src/native_clipboard.rs"))
        (rust / "src/main.rs").write_text(native)
        # Reuse installed versions and caches; no dependency resolution over the network.
        shutil.copyfile(ROOT / "app/src-tauri/Cargo.lock", rust / "Cargo.lock")
        run(["cargo", "build", "--release", "--offline", "--manifest-path", str(rust / "Cargo.toml"),
             "--target-dir", str(ROOT / "app/src-tauri/target")])
        harness = ROOT / "app/src-tauri/target/release/sec-performance-harness"
        fixtures = {}
        for name, keys, large in [("small", 1, False), ("catalog726", 726, False), ("large16m", 726, True)]:
            p = work / (name + ".enc")
            fixture_env = env | {"SEC_STORE": str(p), "SEC_PERF_KEYS": str(keys), "SEC_PERF_LARGE": str(int(large))}
            run([str(fixture)], env=fixture_env, cwd=work)
            with sqlite3.connect(p) as db:
                details = {"keys": keys, "projects": 1 if keys == 1 else 83, "history": 0 if keys == 1 else 45,
                           "payloads": db.execute("SELECT COUNT(*) FROM sec_payload").fetchone()[0],
                           "catalog_cipher_bytes": db.execute("SELECT length(blob) FROM sec_catalog").fetchone()[0],
                           "payload_cipher_bytes": db.execute("SELECT SUM(length(blob)) FROM sec_payload").fetchone()[0]}
            details["file_bytes"] = p.stat().st_size
            fixtures[name] = {"path": p, "details": details}
        if not args.skip_keychain:
            print("Creating a UUID-scoped synthetic Keychain item", flush=True)
            # Mark before attempting creation so finally also cleans up a partially successful call.
            keychain_created = True
            run(["security", "-i"], input=f'add-generic-password -s {service} -a master -w {synthetic_key}\n')
            found = run(["security", "find-generic-password", "-s", service, "-a", "master", "-w"]).strip()
            assert found == synthetic_key
        result = {"schema_version": 1, "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                  "git_head": run(["git", "rev-parse", "HEAD"], cwd=ROOT).strip(),
                  "machine": {"os": platform.platform(), "cpu": run(["sysctl", "-n", "machdep.cpu.brand_string"]).strip(),
                              "memory_bytes": int(run(["sysctl", "-n", "hw.memsize"]))},
                  "tools": {"go": run(["go", "version"]).strip(), "rust": run(["rustc", "--version"]).strip()},
                  "samples": args.samples, "warmup_pairs": 5, "cache": "warm OS cache; no cache purge",
                  "fixture_seed": "deterministic content, random synthetic key and payload IDs", "keychain": "temporary UUID service" if keychain_created else "not measured",
                  "runtime_flags": {"SEC_NO_USAGE": "1", "SEC_NO_SKILL_SYNC": "1"},
                  "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                    for p in [ROOT / "cli/main.go", ROOT / "cli/internal/store/sqlite.go",
                                              ROOT / "cli/internal/keyring/keyring_darwin.go", ROOT / "app/src-tauri/src/native_clipboard.rs",
                                              ROOT / "cli/internal/audit/audit.go", ROOT / "cli/internal/audit/caller_unix.go"]},
                  "fixtures": {name: f["details"] for name, f in fixtures.items()}, "cases": {}}
        cases = [("env_small", "small", "env"), ("env_catalog726", "catalog726", "env"),
                 ("env_large16m", "large16m", "env")]
        if keychain_created:
            cases.append(("keychain_catalog726", "catalog726", "keychain"))
        for label, name, backend in cases:
            print("Measuring " + label, flush=True)
            case_env = env | {"SEC_STORE": str(fixtures[name]["path"])}
            if backend == "keychain":
                del case_env["SEC_KEY"]
            data = json.loads(run([str(harness), str(binary), board, "paired", str(args.samples)], env=case_env, cwd=work))
            profile = json.loads(run([str(harness), str(profiled), board, "profile", str(args.samples)], env=case_env, cwd=work))["native"]
            if backend == "keychain":
                assert not (work / "unused-key").exists(), "Keychain silently fell back to a file"
            stages = [partition(row) for row in profile]
            data["profiled_native"] = profile
            data["stage_stats"] = {k: stats([row[k] for row in stages]) for k in stages[0]}
            data["summary"] = {"native": stats([row["wall_ms"] for row in data["native"]]),
                               "cli_clipboard": stats([row["wall_ms"] for row in data["cli_clipboard"]]),
                               "profiled_native": stats([row["wall_ms"] for row in profile])}
            result["cases"][label] = data
        print("Comparing SECSTOR2/SQLite with the same 16 MiB synthetic fixture", flush=True)
        legacy = work / "large-v2.enc"
        shutil.copyfile(fixtures["large16m"]["path"], legacy)
        legacy_env = env | {"SEC_STORE": str(legacy)}
        run([str(binary), "migrate", "--to-v2"], env=legacy_env, cwd=work)
        assert legacy.read_bytes()[:8] == b"SECSTOR2"
        data = json.loads(run([str(harness), str(binary), board, "native", str(args.samples)], env=legacy_env, cwd=work))
        data["summary"] = {"native": stats([row["wall_ms"] for row in data["native"]])}
        result["cases"]["env_legacy16m"] = data
        result["cleanup"] = {"synthetic_store_removed": True, "synthetic_keychain_item_removed": not keychain_created}
    finally:
        try:
            if keychain_created:
                run(["security", "delete-generic-password", "-s", service, "-a", "master"])
                check = subprocess.run(["security", "find-generic-password", "-s", service, "-a", "master", "-w"], capture_output=True)
                assert check.returncode != 0, "synthetic Keychain item was not deleted"
                if "result" in locals():
                    result["cleanup"]["synthetic_keychain_item_removed"] = True
        finally:
            shutil.rmtree(helper_dir)
            shutil.rmtree(work)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    assert synthetic_key not in encoded, "synthetic key must not enter the report"
    args.output.write_text(encoded)
    for name, data in result["cases"].items():
        print(name, json.dumps(data["summary"]))
    print("Saved " + str(args.output))


if __name__ == "__main__":
    main()
