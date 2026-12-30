# Vault Safety, Synthetic Fixtures, and Restore Verification

This guide covers safe isolated testing with synthetic vaults, non-disclosing store integrity checks, isolated backup restore verification, and backup/verification status tracking.

> **Never test or experiment against the user's real vault or OS Keychain.** Always use a fresh temporary directory with explicit `SEC_STORE` and `SEC_KEY`.

## 1. Synthetic test vault generator (`sec fixture` / `internal/fixture`)

`sec fixture` (backed by Go package [`cli/internal/fixture`](../cli/internal/fixture/fixture.go)) generates a reproducible synthetic SQLite (`SECSTOR3`) vault with configurable projects, entries, history versions, links, and file secrets (both PEM text `kind: file` and binary `enc: b64`).

### Hard isolation & no-clobber guarantees

- **Explicit `--store` required**: `sec fixture` never implicitly falls back to `SEC_STORE` or the platform default store path.
- **Default paths rejected (fail-closed)**: any target resolving (directly or through symlinks) to the default store path or inside `~/.local/share/sec`, `~/.sec`, `~/.config/sec`, `$XDG_DATA_HOME/sec`, `$XDG_CONFIG_HOME/sec`, `%LOCALAPPDATA%\sec`, or `%APPDATA%\sec` is refused. Any path-resolution error fails closed.
- **Strict no-clobber**: overwriting an existing file, symlink (including dangling symlinks), or sidecar (`-wal`, `-shm`, `-journal`, `.lock`) is refused. Installation uses an atomic hard-link (`os.Link`) from a private staging directory so pre-existing files at arbitrary custom paths cannot be overwritten.
- **Explicit `SEC_KEY` required**: requires a 64-character hex `SEC_KEY` in the environment and never touches macOS Keychain, Linux Secret Service, Windows Credential Manager, or key files.

### CLI usage

```sh
TMP=$(mktemp -d)
KEY=$(openssl rand -hex 32)

SEC_KEY="$KEY" sec fixture \
  --store "$TMP/store.enc" \
  --projects 4 \
  --entries 20 \
  --files 4 \
  --file-bytes 2048 \
  --history 3 \
  --seed 42
```

Flags:

| Flag | Default | Description |
| --- | --- | --- |
| `--store <path>` | *(required)* | Explicit path for the new isolated vault file (must not exist) |
| `--projects N` | `3` | Number of synthetic projects (`synth-app-01`, …) |
| `--entries N` | `12` | Number of regular synthetic entries |
| `--files N` | `2` | Number of file-secret entries (alternating text PEM + binary `b64`) |
| `--file-bytes N` | `1024` | Size of each generated file secret in bytes (up to 4 MiB) |
| `--history N` | `2` | Number of regular entries with a synthetic history version |
| `--no-links` | `false` | Skip synthetic `link` / `extend` relationships |
| `--seed N` | `1` | Deterministic seed for reproducible fixture content |
| `--json` | `false` | Emit structured JSON envelope |

### Go package usage

```go
res, err := fixture.Generate(fixture.Options{
    StorePath:    filepath.Join(t.TempDir(), "store.enc"),
    KeyHex:       syntheticHex64Key,
    Projects:     3,
    Entries:      12,
    FileSecrets:  2,
    FileBytes:    1024,
    History:      2,
    IncludeLinks: true,
    Seed:         1,
})
```

For macOS clipboard/SQLite latency benchmarks, the dedicated performance harness remains in [`scripts/performance/fixture.go`](../scripts/performance/fixture.go).

## 2. Integrity report without exposing values (`sec check --integrity`)

```sh
SEC_STORE="$TMP/store.enc" SEC_KEY="$KEY" sec check --integrity [--json]
```

What it verifies:

- Store format (`v3` SQLite / `v2` SECSTOR2), schema version, key backend, file size (and `-wal` size).
- SQLite `PRAGMA quick_check` structural health.
- Catalog decryption and JSON validity.
- Every encrypted payload (current values, history, redo): AEAD tag authentication, catalog length and HMAC-SHA-256 verification.
- File-secret blobs: counts of total/text/binary/readable/unreadable file secrets and decoded byte totals; binary (`enc: b64`) payloads are verified for valid base64.
- Link resolution (`broken_link`, `broken_link_target`) and orphan/missing payload detection (`orphan_payload`, `missing_payload`).

Safety & exit codes:

- Plaintext buffers are verified in memory and immediately zeroed (`clear`); no secret values ever appear in stdout, stderr, JSON, or anomaly messages.
- Exit `0`: store is intact (`ok: true`, zero anomalies).
- Exit `1`: one or more integrity anomalies detected (`ok: false`, full report in `data`).

For a combined operational + payload check, run:

```sh
SEC_STORE="$TMP/store.enc" SEC_KEY="$KEY" sec doctor --verify-payloads [--json]
```

Without `--verify-payloads`, `sec doctor` keeps its fast catalog-only check; with the flag, it additionally runs `store.InspectIntegrity()` over all payloads, history, redo, and file-secret base64 data without exposing any secret values.

## 3. Isolated restore verification (`sec backup verify`, `sec backup --verify`, `sec restore --dry-run`)

```sh
SEC_STORE="$TMP/store.enc" SEC_KEY="$KEY" SEC_PASSPHRASE="$PASS" \
  sec backup verify "$TMP/backup.enc" [--json]
```

You can also verify a freshly written backup immediately in one step (reusing the passphrase in memory without a second prompt):

```sh
SEC_STORE="$TMP/store.enc" SEC_KEY="$KEY" SEC_PASSPHRASE="$PASS" \
  sec backup --file "$TMP/backup.enc" --verify [--json]
```

Or preview and verify a restore without modifying the active store or writing to `audit.jsonl`:

```sh
SEC_STORE="$TMP/store.enc" SEC_KEY="$KEY" SEC_PASSPHRASE="$PASS" \
  sec restore --file "$TMP/backup.enc" --dry-run [--replace] [--json]
```

`restore --dry-run` runs the same isolated temporary-SQLite restore verification (integrity + canonical model match) and, when the current store is present, prints a non-disclosing diff plan (`added`, `updated`, `removed` for `--replace`, `skipped` for incoming links over own values in `merge`, and `unchanged`). On a clean machine without an existing store (`currentStore: "absent"`) or when the current store cannot be opened (`currentStore: "unavailable"` with a warning), it still validates the backup and exits `0` if valid.

How isolated verification works:

1. Reads and hashes (`sha256`, byte size) the backup blob and decrypts it with the passphrase (`SEC_PASSPHRASE` or hidden prompt).
2. Parses the portable payload and records expected project/entry/file-secret/history/redo counts.
3. Creates a fresh private `0700` temporary directory (`sec-backup-verify-*`) and an ephemeral random 32-byte key in memory — **never touching the active vault, its lockfile, or the OS Keychain**.
4. Restores the backup into a brand-new isolated SQLite vault inside the temporary directory (`store.CreateIsolated`).
5. Runs `store.InspectIntegrityAt` and canonical model comparison (`store.MatchesIsolated`) on the restored copy and verifies that all counts match and zero entries or blobs are unreadable.
6. Deletes the temporary directory and confirms cleanup (`isolatedTempCleaned: true`).
7. For `backup verify` and `backup --verify`, updates non-sensitive verification status in `backup-status.json` next to `store.Path()`.

Exit codes (without ever printing secret values or passphrases):

- `backup verify` / `backup --verify`: `0` on pass, `1` on verification failure (tampering, wrong passphrase, count/model mismatch, or integrity anomalies).
- `restore --dry-run`: `0` on pass, `2` (`auth`/`io`) on wrong passphrase, tampered ciphertext, or malformed portable JSON, and `1` when post-parse isolated verification fails (`ok: false`).

## 4. Backup & last-verified-restore status (`sec backup status`)

```sh
SEC_STORE="$TMP/store.enc" sec backup status [--json]
```

`sec backup --file <f>` and `sec backup verify <f>` record non-sensitive metadata in `backup-status.json` (`0600`) next to the store file (alongside `audit.jsonl` and `usage.json`):

- Latest backup: timestamp, age, file path, byte size, SHA-256 hash, project/entry counts, and whether its SHA-256 matches the last successful restore verification (`latestBackupVerified`).
- Latest verification attempt: pass/fail, timestamp, age, file path, readable/total counts, file-secret count, safe error/anomaly codes.
- Last successful restore verification (`lastVerifiedOk`): preserved even if a later verification attempt fails.

No secret values, keys, or passphrases are ever written to `backup-status.json`.

## Complete isolated smoke workflow

```sh
TMP=$(mktemp -d)
KEY=$(openssl rand -hex 32)
PASS="synthetic-smoke-passphrase-12345"

# 1. Create synthetic vault (explicit --store, no-clobber, explicit SEC_KEY)
SEC_KEY="$KEY" sec fixture --store "$TMP/store.enc" --projects 3 --entries 8 --files 2

# 2. Check store integrity without exposing values
SEC_STORE="$TMP/store.enc" SEC_KEY="$KEY" sec check --integrity --json

# 3. Create encrypted backup
SEC_STORE="$TMP/store.enc" SEC_KEY="$KEY" SEC_PASSPHRASE="$PASS" \
  sec backup --file "$TMP/vault.bak.enc"

# 4. Verify restore on a separate isolated temporary copy
SEC_STORE="$TMP/store.enc" SEC_KEY="$KEY" SEC_PASSPHRASE="$PASS" \
  sec backup verify "$TMP/vault.bak.enc" --json

# 5. Inspect backup and last-verified-restore status
SEC_STORE="$TMP/store.enc" sec backup status --json

rm -rf "$TMP"
```
