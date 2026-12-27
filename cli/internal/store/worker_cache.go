package store

import (
	"bytes"
	"errors"
	"io"
	"os"

	"github.com/kaidstor/sec/internal/keyring"
)

// ErrWorkerFallback сигнализирует воркеру отдать запрос обычному CLI
// (стора ещё нет, формат SECSTOR2 и т.п.).
var ErrWorkerFallback = errors.New("worker fallback")

// WorkerCache держит постоянное SQLite-соединение, мастер-ключ и кэш
// расшифрованного каталога для `sec __worker`. Между запросами транзакция
// никогда не остаётся открытой, чтобы не блокировать WAL checkpoint.
type WorkerCache struct {
	path        string
	key         []byte
	backend     string
	db          *sqlStore
	fileID      fileIdentity
	dataVersion int64
	store       *Store
	gen         uint64
}

func (c *WorkerCache) resetDB() {
	if c.db != nil {
		_ = c.db.close()
		c.db = nil
	}
	c.store = nil
	c.dataVersion = 0
}

// Close закрывает постоянное SQLite-соединение и сбрасывает кэш.
func (c *WorkerCache) Close() error {
	var err error
	if c.db != nil {
		err = c.db.close()
		c.db = nil
	}
	c.store = nil
	c.dataVersion = 0
	return err
}

func isSQLiteFile(p string) (bool, error) {
	f, err := os.Open(p)
	if err != nil {
		return false, err
	}
	defer f.Close()
	head := make([]byte, len(sqliteMagic))
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return false, err
	}
	return n == len(sqliteMagic) && bytes.Equal(head, []byte(sqliteMagic)), nil
}

func (c *WorkerCache) reloadCatalog() (*Store, error) {
	st, err := c.db.readCatalog(c.key)
	if !errors.Is(err, errBadKey) {
		return st, err
	}
	// После `sec rekey` в другом процессе мастер-ключ мог смениться — перечитываем его один раз.
	newKey, newBackend, kerr := keyring.Load(false)
	if kerr != nil {
		return nil, err
	}
	if st2, err2 := c.db.readCatalog(newKey); err2 == nil {
		c.key, c.backend = newKey, newBackend
		return st2, nil
	}
	if pk, perr := keyring.LoadPending(newBackend, c.path+".rekey-key"); perr == nil && pk != nil {
		if st3, err3 := c.db.readCatalog(pk); err3 == nil {
			c.key, c.backend = pk, newBackend
			return st3, nil
		}
	}
	return nil, err
}

// WithSnapshot открывает короткий читательский снимок SQLite, проверяет
// актуальность кэша каталога по inode и PRAGMA data_version, вызывает fn
// и гарантированно закрывает транзакцию (ROLLBACK) до возврата.
func (c *WorkerCache) WithSnapshot(fn func(st *Store, key []byte, gen uint64) error) error {
	err, retried := c.runSnapshot(fn, false)
	if retried {
		return err
	}
	if errors.Is(err, errMissingPayload) {
		// Между PRAGMA data_version и SELECT payload писатель мог удалить payload;
		// перечитываем каталог один раз.
		c.store = nil
		err, _ = c.runSnapshot(fn, true)
	}
	return err
}

func (c *WorkerCache) runSnapshot(fn func(st *Store, key []byte, gen uint64) error, forceReload bool) (error, bool) {
	p := Path()
	if p != c.path {
		c.resetDB()
		c.path = p
	}
	fi, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		c.resetDB()
		return ErrWorkerFallback, true
	}
	if err != nil {
		c.resetDB()
		return err, true
	}
	fid := fileIDOf(fi)

	if c.db == nil || fid != c.fileID {
		ok, ferr := isSQLiteFile(p)
		if errors.Is(ferr, os.ErrNotExist) {
			c.resetDB()
			return ErrWorkerFallback, true
		}
		if ferr != nil {
			c.resetDB()
			return ferr, true
		}
		if !ok {
			c.resetDB()
			return ErrWorkerFallback, true
		}
		c.resetDB()
		d, oerr := openSQL(p, false)
		if oerr != nil {
			return oerr, true
		}
		c.db = d
		c.fileID = fid
	}

	if c.key == nil {
		key, backend, kerr := keyring.Load(false)
		if kerr != nil {
			return kerr, true
		}
		c.key, c.backend = key, backend
	}

	if err := c.db.begin(false); err != nil {
		if errors.Is(err, errNotSQLite) {
			c.resetDB()
			return ErrWorkerFallback, true
		}
		return err, true
	}
	defer func() {
		if c.db != nil && c.db.inTx {
			_, _ = c.db.conn.ExecContext(bg, "ROLLBACK")
			c.db.inTx = false
		}
	}()

	var dv int64
	if err := c.db.conn.QueryRowContext(bg, "PRAGMA data_version").Scan(&dv); err != nil {
		se := sqlErr("data_version", err)
		if errors.Is(se, errNotSQLite) {
			c.resetDB()
			return ErrWorkerFallback, true
		}
		return se, true
	}

	reloaded := false
	if forceReload || c.store == nil || dv != c.dataVersion {
		st, cerr := c.reloadCatalog()
		if cerr != nil {
			if errors.Is(cerr, errNotSQLite) {
				c.resetDB()
				return ErrWorkerFallback, true
			}
			return cerr, true
		}
		c.store = st
		c.dataVersion = dv
		c.gen++
		reloaded = true
	}

	return fn(c.store, c.key, c.gen), reloaded
}

// WithWrite выполняет запись в SQLite-стор через постоянное соединение и
// закэшированный мастер-ключ, удерживая файловую блокировку store.enc.lock
// и BEGIN IMMEDIATE на время транзакции. Если файла стора ещё нет или он в
// формате SECSTOR2 — возвращает ErrWorkerFallback.
func (c *WorkerCache) WithWrite(fn func(st *Store, key []byte) (changed bool, err error)) error {
	p := Path()
	if p != c.path {
		c.resetDB()
		c.path = p
	}
	lock, err := acquireLockFile(p + ".lock")
	if err != nil {
		return err
	}
	defer releaseLockFile(lock)

	fi, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		c.resetDB()
		return ErrWorkerFallback
	}
	if err != nil {
		c.resetDB()
		return err
	}
	fid := fileIDOf(fi)

	if c.db == nil || fid != c.fileID {
		ok, ferr := isSQLiteFile(p)
		if errors.Is(ferr, os.ErrNotExist) {
			c.resetDB()
			return ErrWorkerFallback
		}
		if ferr != nil {
			c.resetDB()
			return ferr
		}
		if !ok {
			c.resetDB()
			return ErrWorkerFallback
		}
		c.resetDB()
		d, oerr := openSQL(p, false)
		if oerr != nil {
			return oerr
		}
		c.db = d
		c.fileID = fid
	}

	if c.key == nil {
		key, backend, kerr := keyring.Load(false)
		if kerr != nil {
			return kerr
		}
		c.key, c.backend = key, backend
	}

	if err := c.db.begin(true); err != nil {
		if errors.Is(err, errNotSQLite) {
			c.resetDB()
			return ErrWorkerFallback
		}
		return err
	}
	defer func() {
		if c.db != nil && c.db.inTx {
			_, _ = c.db.conn.ExecContext(bg, "ROLLBACK")
			c.db.inTx = false
		}
	}()

	var dv int64
	if err := c.db.conn.QueryRowContext(bg, "PRAGMA data_version").Scan(&dv); err != nil {
		se := sqlErr("data_version", err)
		if errors.Is(se, errNotSQLite) {
			c.resetDB()
			return ErrWorkerFallback
		}
		return se
	}
	if c.store == nil || dv != c.dataVersion {
		st, cerr := c.reloadCatalog()
		if cerr != nil {
			if errors.Is(cerr, errNotSQLite) {
				c.resetDB()
				return ErrWorkerFallback
			}
			return cerr
		}
		c.store = st
		c.dataVersion = dv
		c.gen++
	}

	changed, err := fn(c.store, c.key)
	if err != nil {
		c.store = nil // fn могла частично изменить карту до ошибки
		return err
	}
	if !changed {
		return nil
	}
	if err := c.db.commit(c.store, c.key, false); err != nil {
		c.store = nil
		return err
	}
	// После коммита сбрасываем кэш каталога, чтобы следующий запрос получил
	// свежие lazy Value с актуальными payload id из базы (~1 мс).
	c.store = nil
	c.gen++
	return nil
}
