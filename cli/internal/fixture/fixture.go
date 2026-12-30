package fixture

// Standard synthetic test vault generator with a hard isolation guard and
// strict no-clobber semantics. Generates deterministic, non-sensitive
// synthetic vaults only as a brand-new file at an explicit isolated path.
// Never targets default sec paths/directories, never overwrites existing files
// or symlinks, never implicitly reads SEC_STORE, and never accesses OS
// Keychain or key files.

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/kaidstor/sec/internal/store"
)

const (
	defaultProjects   = 3
	defaultEntries    = 12
	defaultFiles      = 2
	defaultFileBytes  = 1024
	defaultHistory    = 2
	defaultSeed       = int64(1)
	maxFileSecretSize = 4 << 20 // 4 MiB, matches sec's --from-file limit
	fixedTimestamp    = "2026-01-01T00:00:00Z"
	fixedHistoryTime  = "2025-12-31T00:00:00Z"
)

// Options configures synthetic vault generation.
// Overwriting existing files is intentionally unsupported (strict no-clobber).
type Options struct {
	StorePath    string // required: explicit new isolated store path (never default store, never existing file)
	KeyHex       string // required: explicit 64-char hex master key (never Keychain/file)
	Projects     int    // number of projects (default 3)
	Entries      int    // number of regular entries across projects (default 12)
	FileSecrets  int    // number of file-secret entries (mix of PEM text and binary b64; default 2)
	FileBytes    int    // payload size in bytes per file secret (default 1024)
	History      int    // number of regular entries with a history version (default 2)
	IncludeLinks bool   // add a synthetic link + extend when Projects >= 2 and Entries >= 1
	Seed         int64  // deterministic PRNG seed (default 1)
}

// Result is a non-sensitive summary of the generated synthetic vault.
type Result struct {
	StorePath       string `json:"store"`
	Projects        int    `json:"projects"`
	Entries         int    `json:"entries"`
	RegularEntries  int    `json:"regularEntries"`
	FileSecrets     int    `json:"fileSecrets"`
	BinaryFiles     int    `json:"binaryFiles"`
	TextFiles       int    `json:"textFiles"`
	LinkEntries     int    `json:"linkEntries"`
	HistoryVersions int    `json:"historyVersions"`
	Seed            int64  `json:"seed"`
}

// ValidateIsolated enforces that storePath is an explicit, brand-new isolated
// file outside default sec directories (even through symlinks) and that keyHex
// is an explicit 32-byte hex master key. Fails closed on any path resolution
// error. Returns the canonical target path and decoded 32-byte key.
func ValidateIsolated(storePath, keyHex string) (string, []byte, error) {
	storePath = strings.TrimSpace(storePath)
	if storePath == "" {
		return "", nil, errors.New("изоляция: путь к хранилищу не задан (укажи явный --store во временном каталоге)")
	}

	// Reject any existing file, directory, or symlink at the raw target path
	// (including dangling symlinks) before resolving symlinks.
	if err := checkPathDoesNotExist(storePath); err != nil {
		return "", nil, err
	}

	absTarget, err := canonicalPathStrict(storePath)
	if err != nil {
		return "", nil, fmt.Errorf("изоляция: не удалось проверить путь %q: %w", storePath, err)
	}
	if err := checkPathDoesNotExist(absTarget); err != nil {
		return "", nil, err
	}

	// Reject default store path and all default sec directories (fail-closed).
	defStoreRaw, err := store.DefaultPathStrict()
	if err != nil {
		return "", nil, fmt.Errorf("изоляция: %w", err)
	}
	defStore, err := canonicalPathStrict(defStoreRaw)
	if err != nil {
		return "", nil, fmt.Errorf("изоляция: не удалось проверить путь рабочего хранилища: %w", err)
	}
	if samePath(absTarget, defStore) {
		return "", nil, errors.New("изоляция: отказ работать с путём рабочего хранилища по умолчанию")
	}

	defDirs, err := store.DefaultDirsStrict()
	if err != nil {
		return "", nil, fmt.Errorf("изоляция: %w", err)
	}
	for _, dir := range defDirs {
		canonDir, cerr := canonicalPathStrict(dir)
		if cerr != nil {
			return "", nil, fmt.Errorf("изоляция: не удалось проверить защищённый каталог %s: %w", dir, cerr)
		}
		if sameOrWithin(absTarget, canonDir) {
			return "", nil, fmt.Errorf("изоляция: отказ создавать синтетическое хранилище внутри рабочего каталога %s", dir)
		}
	}

	// Reject sidecars at either the raw or canonical target path.
	for _, base := range []string{storePath, absTarget} {
		for _, sfx := range []string{"-wal", "-shm", "-journal", ".lock"} {
			if err := checkPathDoesNotExist(base + sfx); err != nil {
				return "", nil, err
			}
		}
	}

	keyHex = strings.TrimSpace(keyHex)
	if keyHex == "" {
		return "", nil, errors.New("изоляция: SEC_KEY не задан (синтетический генератор не использует Keychain или файл ключа)")
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return "", nil, errors.New("изоляция: SEC_KEY должен быть строкой из 64 hex-символов (32 байта)")
	}
	return absTarget, key, nil
}

func checkPathDoesNotExist(p string) error {
	_, err := os.Lstat(p)
	if err == nil {
		return fmt.Errorf("изоляция: отказ перезаписывать существующий файл или ссылку %s (no-clobber)", p)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("изоляция: не удалось проверить путь %s: %w", p, err)
	}
	return nil
}

// Generate creates a reproducible synthetic SQLite sec store as a brand-new
// file according to opts. Existing files are never overwritten.
func Generate(opts Options) (Result, error) {
	targetPath, key, err := ValidateIsolated(opts.StorePath, opts.KeyHex)
	if err != nil {
		return Result{}, err
	}
	if opts.Projects < 0 || opts.Entries < 0 || opts.FileSecrets < 0 || opts.FileBytes < 0 || opts.History < 0 {
		return Result{}, errors.New("параметры генерации не могут быть отрицательными")
	}
	if opts.Projects == 0 {
		opts.Projects = defaultProjects
	}
	if opts.Entries == 0 && opts.FileSecrets == 0 {
		opts.Entries = defaultEntries
		opts.FileSecrets = defaultFiles
		if opts.History == 0 {
			opts.History = defaultHistory
		}
	}
	if opts.FileSecrets > 0 {
		if opts.FileBytes <= 0 {
			opts.FileBytes = defaultFileBytes
		}
		if opts.FileBytes > maxFileSecretSize {
			return Result{}, fmt.Errorf("размер файлового секрета %d превышает лимит %d байт", opts.FileBytes, maxFileSecretSize)
		}
	}
	if opts.Seed == 0 {
		opts.Seed = defaultSeed
	}

	// Deterministic non-cryptographic PRNG: strictly for reproducible synthetic fixture data.
	rng := rand.New(rand.NewSource(opts.Seed))
	st := &store.Store{
		Version:  2,
		Projects: make(map[string]map[string]store.Secret, opts.Projects),
	}

	projectNames := make([]string, opts.Projects)
	for i := 0; i < opts.Projects; i++ {
		projectNames[i] = fmt.Sprintf("synth-app-%02d", i+1)
	}

	res := Result{
		StorePath: targetPath,
		Seed:      opts.Seed,
	}

	var firstRef string
	for i := 0; i < opts.Entries; i++ {
		proj := projectNames[i%opts.Projects]
		keyName := fmt.Sprintf("SYNTH_SECRET_%04d", i+1)
		if firstRef == "" {
			firstRef = proj + "/" + keyName
		}
		val := fmt.Sprintf("synthetic-val-s%d-%04d-%016x", opts.Seed, i+1, rng.Uint64())
		sec := store.Secret{
			Val:       store.Text(val),
			UpdatedAt: fixedTimestamp,
			Meta: &store.Meta{
				Kind: "apikey",
				Note: fmt.Sprintf("synthetic fixture entry %d", i+1),
			},
		}
		if i < opts.History {
			histVal := fmt.Sprintf("synthetic-prev-s%d-%04d-%016x", opts.Seed, i+1, rng.Uint64())
			sec.History = []store.Version{{
				Val:       store.Text(histVal),
				UpdatedAt: fixedHistoryTime,
			}}
			res.HistoryVersions++
		}
		st.Project(proj)[keyName] = sec
		res.RegularEntries++
	}

	for i := 0; i < opts.FileSecrets; i++ {
		proj := projectNames[i%opts.Projects]
		keyName := fmt.Sprintf("SYNTH_FILE_%02d", i+1)
		if i%2 == 0 {
			content := syntheticTextFile(rng, i+1, opts.FileBytes)
			st.Project(proj)[keyName] = store.Secret{
				Val:       store.Text(content),
				UpdatedAt: fixedTimestamp,
				Meta: &store.Meta{
					Kind:     "file",
					Filename: fmt.Sprintf("synth-cert-%02d.pem", i+1),
					FileMode: "0600",
					Note:     "synthetic PEM file fixture",
				},
			}
			res.TextFiles++
		} else {
			raw := make([]byte, opts.FileBytes)
			for j := range raw {
				raw[j] = byte(rng.Intn(256))
			}
			st.Project(proj)[keyName] = store.Secret{
				Val:       store.Text(base64.StdEncoding.EncodeToString(raw)),
				Enc:       store.EncB64,
				UpdatedAt: fixedTimestamp,
				Meta: &store.Meta{
					Kind:     "file",
					Filename: fmt.Sprintf("synth-blob-%02d.bin", i+1),
					FileMode: "0600",
					Note:     "synthetic binary file fixture",
				},
			}
			res.BinaryFiles++
		}
		res.FileSecrets++
	}

	if opts.IncludeLinks && opts.Projects >= 2 && firstRef != "" {
		st.Project(projectNames[1])["SYNTH_LINK_01"] = store.Secret{
			Val:       store.Text(""),
			Ref:       firstRef,
			UpdatedAt: fixedTimestamp,
			Meta: &store.Meta{
				Note: "synthetic link fixture",
			},
		}
		st.AddExtend(projectNames[1], projectNames[0])
		res.LinkEntries++
	}

	res.Projects = len(st.Projects)
	for _, keys := range st.Projects {
		res.Entries += len(keys)
	}

	if err := store.CreateIsolated(targetPath, st, key); err != nil {
		return Result{}, err
	}
	return res, nil
}

func syntheticTextFile(rng *rand.Rand, idx, size int) string {
	header := fmt.Sprintf("-----BEGIN SYNTHETIC FIXTURE %02d-----\n", idx)
	footer := fmt.Sprintf("-----END SYNTHETIC FIXTURE %02d-----\n", idx)
	if size <= len(header)+len(footer) {
		return strings.Repeat("S", size)
	}
	bodyLen := size - len(header) - len(footer)
	var b strings.Builder
	b.Grow(size)
	b.WriteString(header)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	col := 0
	for i := 0; i < bodyLen; i++ {
		if col == 64 && i < bodyLen-1 {
			b.WriteByte('\n')
			col = 0
			continue
		}
		b.WriteByte(alphabet[rng.Intn(len(alphabet))])
		col++
	}
	if col > 0 && b.Len() < size-len(footer) {
		b.WriteByte('\n')
	}
	b.WriteString(footer)
	s := b.String()
	if len(s) > size {
		return s[:size]
	}
	if len(s) < size {
		return s + strings.Repeat("=", size-len(s))
	}
	return s
}

// canonicalPathStrict returns a cleaned absolute path, resolving symlinks on
// the longest existing ancestor. Any error other than os.ErrNotExist fails
// closed (e.g. broken symlink loop, permission denied, non-directory parent).
func canonicalPathStrict(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	resolved, err := filepath.EvalSymlinks(abs)
	if err == nil {
		return filepath.Clean(resolved), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			out := resolved
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
}

func normPathForCompare(p string) string {
	c := filepath.Clean(p)
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return strings.ToLower(c)
	}
	return c
}

func samePath(a, b string) bool {
	return normPathForCompare(a) == normPathForCompare(b)
}

func sameOrWithin(target, dir string) bool {
	rel, err := filepath.Rel(normPathForCompare(dir), normPathForCompare(target))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
