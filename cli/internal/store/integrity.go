package store

import (
	"bytes"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/kaidstor/sec/internal/keyring"
)

// IntegrityAnomaly describes a single non-sensitive integrity issue found in a
// store. It never contains plaintext secret values, keys, or passphrases.
type IntegrityAnomaly struct {
	Scope   string `json:"scope"`         // store | entry | file_secret | link | history | redo | payload
	Ref     string `json:"ref,omitempty"` // proj/KEY (never a secret value)
	Code    string `json:"code"`          // machine-readable static code
	Message string `json:"message"`       // safe human-readable summary
}

// FileSecretIntegrity summarizes file-secret blobs (binary enc=b64 and text kind=file).
type FileSecretIntegrity struct {
	Total      int   `json:"total"`
	Binary     int   `json:"binary"`
	Text       int   `json:"text"`
	Readable   int   `json:"readable"`
	Unreadable int   `json:"unreadable"`
	TotalBytes int64 `json:"totalBytes"`
}

// IntegrityReport is the full non-sensitive integrity report of a sec store.
// Secret values are never stored, returned, or formatted anywhere in this report.
type IntegrityReport struct {
	OK                bool                `json:"ok"`
	Store             string              `json:"store"`
	Format            string              `json:"format"` // v3 | v2 | none | unknown
	SchemaVersion     int                 `json:"schemaVersion,omitempty"`
	Backend           string              `json:"backend,omitempty"`
	SizeBytes         int64               `json:"sizeBytes"`
	WALSizeBytes      int64               `json:"walSizeBytes,omitempty"`
	SQLiteQuickCheck  string              `json:"sqliteQuickCheck,omitempty"`
	Projects          int                 `json:"projects"`
	Entries           int                 `json:"entries"`
	OwnEntries        int                 `json:"ownEntries"`
	LinkEntries       int                 `json:"linkEntries"`
	BrokenLinks       int                 `json:"brokenLinks"`
	ReadableEntries   int                 `json:"readableEntries"`
	UnreadableEntries int                 `json:"unreadableEntries"`
	HistoryVersions   int                 `json:"historyVersions"`
	RedoVersions      int                 `json:"redoVersions"`
	PayloadsExpected  int                 `json:"payloadsExpected,omitempty"`
	PayloadsPresent   int                 `json:"payloadsPresent,omitempty"`
	OrphanPayloads    int                 `json:"orphanPayloads,omitempty"`
	FileSecrets       FileSecretIntegrity `json:"fileSecrets"`
	Anomalies         []IntegrityAnomaly  `json:"anomalies"`
}

// InspectIntegrity inspects the active store configured by Path() and keyring.
// It never creates a new master key and never exposes plaintext secret values.
func InspectIntegrity() IntegrityReport {
	p := Path()
	rep := IntegrityReport{
		Store:     p,
		Format:    "none",
		Anomalies: []IntegrityAnomaly{},
	}
	fi, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		rep.addAnomaly("store", "", "store_missing", "файл хранилища не найден")
		return rep
	}
	if err != nil {
		rep.addAnomaly("store", "", "store_stat_failed", fmt.Sprintf("не удалось прочитать метаданные файла: %v", err))
		return rep
	}
	rep.SizeBytes = fi.Size()

	key, backend, err := keyring.Load(false)
	if err != nil {
		rep.addAnomaly("store", "", "key_unavailable", fmt.Sprintf("мастер-ключ недоступен: %v", err))
		return rep
	}
	pendingFn := func() []byte {
		k, perr := keyring.LoadPending(backend, p+".rekey-key")
		if perr != nil {
			return nil
		}
		return k
	}
	return inspectIntegrityAt(p, key, backend, pendingFn)
}

// InspectIntegrityAt inspects an isolated store file at path using an explicit
// 32-byte key. It never touches SEC_STORE, Keychain, or the global session.
func InspectIntegrityAt(path string, key []byte, backend string) IntegrityReport {
	if len(key) != 32 {
		rep := IntegrityReport{
			Store:     path,
			Format:    "unknown",
			Backend:   backend,
			Anomalies: []IntegrityAnomaly{},
		}
		rep.addAnomaly("store", "", "invalid_key", "некорректная длина мастер-ключа")
		return rep
	}
	return inspectIntegrityAt(path, key, backend, nil)
}

func (r *IntegrityReport) addAnomaly(scope, ref, code, msg string) {
	r.Anomalies = append(r.Anomalies, IntegrityAnomaly{
		Scope:   scope,
		Ref:     ref,
		Code:    code,
		Message: msg,
	})
}

func inspectIntegrityAt(storePath string, key []byte, backend string, pendingFn func() []byte) IntegrityReport {
	rep := IntegrityReport{
		Store:     storePath,
		Format:    "none",
		Backend:   backend,
		Anomalies: []IntegrityAnomaly{},
	}

	fi, err := os.Stat(storePath)
	if errors.Is(err, os.ErrNotExist) {
		rep.addAnomaly("store", "", "store_missing", "файл хранилища не найден")
		return rep
	}
	if err != nil {
		rep.addAnomaly("store", "", "store_stat_failed", fmt.Sprintf("ошибка доступа к файлу хранилища: %v", err))
		return rep
	}
	rep.SizeBytes = fi.Size()
	if wfi, werr := os.Stat(storePath + "-wal"); werr == nil {
		rep.WALSizeBytes = wfi.Size()
	}

	f, err := os.Open(storePath)
	if err != nil {
		rep.addAnomaly("store", "", "store_open_failed", fmt.Sprintf("не удалось открыть файл хранилища: %v", err))
		return rep
	}
	head := make([]byte, len(sqliteMagic))
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	_ = f.Close()

	switch {
	case bytes.Equal(head, []byte(sqliteMagic)):
		rep.Format = "v3"
		inspectSQLiteStore(&rep, storePath, key, pendingFn)
	case len(head) >= len(legacyMagic) && string(head[:len(legacyMagic)]) == legacyMagic:
		rep.Format = "v2"
		inspectLegacyStore(&rep, storePath, key, pendingFn)
	default:
		rep.Format = "unknown"
		rep.addAnomaly("store", "", "unknown_format", "файл не похож на хранилище sec")
	}

	rep.OK = len(rep.Anomalies) == 0 && rep.UnreadableEntries == 0 && rep.BrokenLinks == 0
	return rep
}

type payloadCheck struct {
	ok           bool
	code         string
	decodedBytes int64
}

type payloadExpect struct {
	info    valueInfo
	wantB64 bool
}

func inspectSQLiteStore(rep *IntegrityReport, storePath string, key []byte, pendingFn func() []byte) {
	d, err := openSQL(storePath, false)
	if err != nil {
		rep.addAnomaly("store", "", "sqlite_open_failed", "не удалось открыть SQLite-хранилище")
		return
	}
	defer d.close()

	if err := d.begin(false); err != nil {
		rep.addAnomaly("store", "", "sqlite_begin_failed", "не удалось начать снимок чтения SQLite")
		return
	}

	// PRAGMA quick_check verifies SQLite structural B-tree integrity.
	var qc string
	if err := d.conn.QueryRowContext(bg, "PRAGMA quick_check").Scan(&qc); err != nil {
		rep.SQLiteQuickCheck = "error"
		rep.addAnomaly("store", "", "sqlite_corrupt", "SQLite quick_check завершился ошибкой")
		return
	}
	rep.SQLiteQuickCheck = qc
	if qc != "ok" {
		rep.addAnomaly("store", "", "sqlite_corrupt", "SQLite quick_check обнаружил повреждение базы")
	}

	st, err := d.readCatalog(key)
	if errors.Is(err, errBadKey) && pendingFn != nil {
		if pk := pendingFn(); pk != nil {
			if pst, perr := d.readCatalog(pk); perr == nil {
				st = pst
				err = nil
			}
		}
	}
	if err != nil {
		rep.addAnomaly("store", "", "catalog_unreadable", "не удалось расшифровать или разобрать каталог хранилища")
		return
	}
	rep.SchemaVersion = st.Version

	// Pass 1: collect every unique payload ID referenced by the catalog.
	expected := make(map[string]payloadExpect)
	registerVal := func(v Value, enc string) {
		if v.id == "" {
			return
		}
		ex := expected[v.id]
		ex.info = v.info
		if enc == EncB64 {
			ex.wantB64 = true
		}
		expected[v.id] = ex
	}
	for _, keys := range st.Projects {
		for _, s := range keys {
			if s.Ref == "" {
				registerVal(s.Val, s.Enc)
			}
			for _, h := range s.History {
				registerVal(h.Val, h.Enc)
			}
			for _, r := range s.RedoStack {
				registerVal(r.Val, r.Enc)
			}
		}
	}
	rep.PayloadsExpected = len(expected)

	// Stream sec_payload rows one at a time, decrypt + verify HMAC + optional
	// base64 validity, and wipe plaintext immediately before moving on.
	aead, err := d.aeadFor(d.key)
	if err != nil {
		rep.addAnomaly("store", "", "cipher_init_failed", "не удалось инициализировать шифр проверки")
		return
	}
	mac := newHMAC(d.key)
	var sumBuf [32]byte
	results := make(map[string]payloadCheck, len(expected))

	rows, err := d.conn.QueryContext(bg, "SELECT id, blob FROM sec_payload")
	if err != nil {
		rep.addAnomaly("store", "", "payload_query_failed", "не удалось прочитать таблицу payload")
		return
	}
	present := 0
	orphans := 0
	for rows.Next() {
		var id string
		var blob []byte
		if err := rows.Scan(&id, &blob); err != nil {
			rows.Close()
			rep.addAnomaly("store", "", "payload_scan_failed", "ошибка чтения строки payload")
			return
		}
		present++
		ex, referenced := expected[id]
		if !referenced {
			orphans++
			continue
		}
		results[id] = verifyEncryptedPayload(aead, mac, sumBuf[:0], d.aad("payload", id), blob, ex)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		rep.addAnomaly("store", "", "payload_scan_failed", "ошибка итерации таблицы payload")
		return
	}
	_ = rows.Close()

	rep.PayloadsPresent = present
	rep.OrphanPayloads = orphans
	if orphans > 0 {
		rep.addAnomaly("payload", "", "orphan_payload", fmt.Sprintf("обнаружены неиспользуемые payload: %d", orphans))
	}

	// Mark referenced payloads missing from sec_payload.
	for id := range expected {
		if _, seen := results[id]; !seen {
			results[id] = payloadCheck{ok: false, code: "missing_payload"}
		}
	}

	// Pass 2: evaluate every entry, file secret, link, history, and redo version.
	verifyValue := func(v Value, enc string) payloadCheck {
		if v.id == "" {
			return payloadCheck{ok: true, decodedBytes: 0}
		}
		if res, ok := results[v.id]; ok {
			return res
		}
		return payloadCheck{ok: false, code: "missing_payload"}
	}
	evaluateStoreEntries(rep, st, verifyValue)
}

func verifyEncryptedPayload(aead interface {
	NonceSize() int
	Overhead() int
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}, mac interface {
	Reset()
	Write([]byte) (int, error)
	Sum([]byte) []byte
}, sumBuf, aad, blob []byte, ex payloadExpect) payloadCheck {
	if len(blob) < aead.NonceSize()+aead.Overhead() {
		return payloadCheck{ok: false, code: "decrypt_failed"}
	}
	n := aead.NonceSize()
	pt, err := aead.Open(nil, blob[:n], blob[n:], aad)
	if err != nil {
		return payloadCheck{ok: false, code: "decrypt_failed"}
	}
	defer clear(pt)

	mac.Reset()
	_, _ = mac.Write(pt)
	sum := mac.Sum(sumBuf[:0])
	if len(pt) != ex.info.Len || !hmac.Equal(sum, ex.info.Sum) {
		return payloadCheck{ok: false, code: "checksum_mismatch"}
	}
	if ex.wantB64 {
		dec := make([]byte, base64.StdEncoding.DecodedLen(len(pt)))
		defer clear(dec)
		dn, berr := base64.StdEncoding.Decode(dec, pt)
		if berr != nil {
			return payloadCheck{ok: false, code: "corrupt_base64"}
		}
		return payloadCheck{ok: true, decodedBytes: int64(dn)}
	}
	return payloadCheck{ok: true, decodedBytes: int64(len(pt))}
}

func inspectLegacyStore(rep *IntegrityReport, storePath string, key []byte, pendingFn func() []byte) {
	data, err := os.ReadFile(storePath)
	if err != nil {
		rep.addAnomaly("store", "", "store_read_failed", "не удалось прочитать файл хранилища")
		return
	}
	pt, err := legacyDecrypt(key, data)
	if errors.Is(err, errBadKey) && pendingFn != nil {
		if pk := pendingFn(); pk != nil {
			if ppt, perr := legacyDecrypt(pk, data); perr == nil {
				pt = ppt
				err = nil
			}
		}
	}
	if err != nil {
		rep.addAnomaly("store", "", "decrypt_failed", "не удалось расшифровать хранилище SECSTOR2")
		return
	}
	defer clear(pt)

	st, err := ParsePortable(pt)
	if err != nil {
		rep.addAnomaly("store", "", "catalog_unreadable", "содержимое хранилища SECSTOR2 повреждено")
		return
	}
	rep.SchemaVersion = st.Version

	verifyInMem := func(v Value, enc string) payloadCheck {
		if !v.loaded {
			return payloadCheck{ok: false, code: "missing_payload"}
		}
		if enc == EncB64 {
			dec, berr := base64.StdEncoding.DecodeString(v.text)
			if berr != nil {
				return payloadCheck{ok: false, code: "corrupt_base64"}
			}
			n := int64(len(dec))
			clear(dec)
			return payloadCheck{ok: true, decodedBytes: n}
		}
		return payloadCheck{ok: true, decodedBytes: int64(len(v.text))}
	}
	evaluateStoreEntries(rep, st, verifyInMem)
}

func evaluateStoreEntries(rep *IntegrityReport, st *Store, checkVal func(Value, string) payloadCheck) {
	rep.Projects = len(st.Projects)
	for _, p := range SortedKeys(st.Projects) {
		keys := st.Projects[p]
		for _, k := range SortedKeys(keys) {
			s := keys[k]
			ref := p + "/" + k
			rep.Entries++

			entryOK := true
			if s.Ref != "" {
				rep.LinkEntries++
				target, _, ok := st.ResolveSecret(p, k)
				if !ok {
					rep.BrokenLinks++
					entryOK = false
					rep.addAnomaly("link", ref, "broken_link", "ссылка указывает на отсутствующий или зацикленный ключ")
				} else {
					res := checkVal(target.Val, target.Enc)
					if !res.ok {
						entryOK = false
						rep.addAnomaly("link", ref, "broken_link_target", anomalyMessage(res.code))
					}
				}
			} else {
				rep.OwnEntries++
				res := checkVal(s.Val, s.Enc)
				if !res.ok {
					entryOK = false
					scope := "entry"
					if s.IsFile() {
						scope = "file_secret"
					}
					rep.addAnomaly(scope, ref, res.code, anomalyMessage(res.code))
				}
				if s.IsFile() {
					rep.FileSecrets.Total++
					if s.IsBinary() {
						rep.FileSecrets.Binary++
					} else {
						rep.FileSecrets.Text++
					}
					if res.ok {
						rep.FileSecrets.Readable++
						rep.FileSecrets.TotalBytes += res.decodedBytes
					} else {
						rep.FileSecrets.Unreadable++
					}
				}
			}

			for i, h := range s.History {
				rep.HistoryVersions++
				if hres := checkVal(h.Val, h.Enc); !hres.ok {
					entryOK = false
					rep.addAnomaly("history", fmt.Sprintf("%s#%d", ref, i+1), hres.code, anomalyMessage(hres.code))
				}
			}
			for i, r := range s.RedoStack {
				rep.RedoVersions++
				if rres := checkVal(r.Val, r.Enc); !rres.ok {
					entryOK = false
					rep.addAnomaly("redo", fmt.Sprintf("%s#%d", ref, i+1), rres.code, anomalyMessage(rres.code))
				}
			}

			if entryOK {
				rep.ReadableEntries++
			} else {
				rep.UnreadableEntries++
			}
		}
	}
}

func anomalyMessage(code string) string {
	switch code {
	case "missing_payload":
		return "отсутствует зашифрованный payload в хранилище"
	case "decrypt_failed":
		return "не удалось расшифровать payload (повреждён или подменён)"
	case "checksum_mismatch":
		return "payload не совпал с контрольной суммой каталога"
	case "corrupt_base64":
		return "бинарный файловый секрет содержит некорректный base64"
	default:
		return "ошибка целостности записи"
	}
}
