package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testStorage(t *testing.T) *Storage {
	t.Helper()
	st, err := NewStorage(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func testRecord(id string, once bool, ttl time.Duration) SecretRecord {
	now := time.Now().UTC()
	return SecretRecord{
		V: 1, ID: id, Blob: []byte("secshare\x01fake-nonce12fake-ciphertext"),
		Once: once, TokenName: "kai", CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
}

func TestClaimOnce(t *testing.T) {
	st := testStorage(t)
	if err := st.Save(testRecord("abc123", true, time.Hour)); err != nil {
		t.Fatal(err)
	}
	rec, ok := st.Claim("abc123")
	if !ok || string(rec.Blob) == "" || rec.Claims != 1 {
		t.Fatalf("первый клейм: ok=%v claims=%d", ok, rec.Claims)
	}
	if _, ok := st.Claim("abc123"); ok {
		t.Fatal("повторный клейм одноразового прошёл")
	}
}

func TestClaimMulti(t *testing.T) {
	st := testStorage(t)
	if err := st.Save(testRecord("abc123", false, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Claim("abc123"); !ok {
		t.Fatal("первый клейм не прошёл")
	}
	rec, ok := st.Claim("abc123")
	if !ok || rec.Claims != 2 {
		t.Fatalf("второй клейм multi: ok=%v claims=%d, want true/2", ok, rec.Claims)
	}
}

// Гонка double-claim: 32 горутины бьются за одноразовый секрет — победить
// обязана ровно одна.
func TestClaimOnceRace(t *testing.T) {
	st := testStorage(t)
	if err := st.Save(testRecord("race1", true, time.Hour)); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, ok := st.Claim("race1"); ok {
				wins.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("побед %d, want 1", wins.Load())
	}
}

func TestClaimExpired(t *testing.T) {
	st := testStorage(t)
	if err := st.Save(testRecord("old1", false, time.Hour)); err != nil {
		t.Fatal(err)
	}
	st.now = func() time.Time { return time.Now().UTC().Add(2 * time.Hour) }
	if _, ok := st.Claim("old1"); ok {
		t.Fatal("протухший секрет выдан")
	}
	if _, err := os.Stat(st.path("old1")); !os.IsNotExist(err) {
		t.Fatal("протухший файл не удалён при клейме")
	}
}

func TestListOwnerAndDelete(t *testing.T) {
	st := testStorage(t)
	mine := testRecord("mine1", true, time.Hour)
	other := testRecord("other1", true, time.Hour)
	other.TokenName = "someone"
	if err := st.Save(mine); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(other); err != nil {
		t.Fatal(err)
	}

	recs, err := st.List("kai")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].ID != "mine1" {
		t.Fatalf("List(kai) = %+v, want только mine1", recs)
	}
	if recs[0].Blob != nil {
		t.Fatal("List отдаёт блобы")
	}

	if st.Delete("mine1", "someone") {
		t.Fatal("чужая запись удалена")
	}
	if !st.Delete("mine1", "kai") {
		t.Fatal("своя запись не удалена")
	}
	if st.Delete("mine1", "kai") {
		t.Fatal("повторный Delete прошёл")
	}
}

func TestReap(t *testing.T) {
	st := testStorage(t)
	if err := st.Save(testRecord("fresh", false, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(testRecord("stale", false, time.Minute)); err != nil {
		t.Fatal(err)
	}
	// зависший файл клейма и осиротевший tmp «из прошлого»
	old := filepath.Join(st.dir, "claimed", "leftover")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}

	st.now = func() time.Time { return time.Now().UTC().Add(30 * time.Minute) }
	st.Reap()

	if _, err := os.Stat(st.path("fresh")); err != nil {
		t.Fatal("живой секрет удалён reaper-ом")
	}
	if _, err := os.Stat(st.path("stale")); !os.IsNotExist(err) {
		t.Fatal("протухший секрет пережил reaper")
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("зависший файл клейма пережил reaper")
	}
}

func writeLegacyFile(t *testing.T, dir string, rec SecretRecord) string {
	t.Helper()
	secretsDir := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(secretsDir, hashID(rec.ID)+".json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLegacyJSONCompat(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	onceRec := SecretRecord{
		V: 1, ID: "legOnce", Blob: []byte("secshare\x01once-payload-bytes"),
		Once: true, TokenName: "kai", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	multiRec := SecretRecord{
		V: 1, ID: "legMulti", Blob: []byte("secshare\x01multi-payload-bytes"),
		Once: false, TokenName: "kai", CreatedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour),
	}
	delRec := SecretRecord{
		V: 1, ID: "legDel", Blob: []byte("secshare\x01del-payload-bytes"),
		Once: true, TokenName: "kai", CreatedAt: now.Add(2 * time.Second), ExpiresAt: now.Add(time.Hour),
	}
	expRec := SecretRecord{
		V: 1, ID: "legExp", Blob: []byte("secshare\x01expired-payload"),
		Once: false, TokenName: "kai", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
	}

	oncePath := writeLegacyFile(t, dir, onceRec)
	multiPath := writeLegacyFile(t, dir, multiRec)
	delPath := writeLegacyFile(t, dir, delRec)
	expPath := writeLegacyFile(t, dir, expRec)

	st, err := NewStorage(dir)
	if err != nil {
		t.Fatal(err)
	}

	recs, err := st.List("kai")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Fatalf("List(kai) = %d записей, want 3", len(recs))
	}
	for _, r := range recs {
		if r.Blob != nil {
			t.Fatalf("List вернул Blob для legacy %s", r.ID)
		}
	}

	gotOnce, ok := st.Claim("legOnce")
	if !ok || !bytes.Equal(gotOnce.Blob, onceRec.Blob) || gotOnce.Claims != 1 {
		t.Fatalf("Claim(legOnce): ok=%v claims=%d", ok, gotOnce.Claims)
	}
	if _, ok := st.Claim("legOnce"); ok {
		t.Fatal("повторный Claim(legOnce) прошёл")
	}
	if _, err := os.Stat(oncePath); !os.IsNotExist(err) {
		t.Fatal("legacy once .json не удалён после клейма")
	}

	gotM1, ok := st.Claim("legMulti")
	if !ok || !bytes.Equal(gotM1.Blob, multiRec.Blob) || gotM1.Claims != 1 {
		t.Fatalf("Claim1(legMulti): ok=%v claims=%d", ok, gotM1.Claims)
	}
	gotM2, ok := st.Claim("legMulti")
	if !ok || !bytes.Equal(gotM2.Blob, multiRec.Blob) || gotM2.Claims != 2 {
		t.Fatalf("Claim2(legMulti): ok=%v claims=%d", ok, gotM2.Claims)
	}
	if _, err := os.Stat(multiPath); !os.IsNotExist(err) {
		t.Fatal("legacy multi .json не мигрирован")
	}

	if !st.Delete("legDel", "kai") {
		t.Fatal("Delete(legDel) вернул false")
	}
	if _, err := os.Stat(delPath); !os.IsNotExist(err) {
		t.Fatal("legacy del .json не удалён")
	}

	st.Reap()
	if _, err := os.Stat(expPath); !os.IsNotExist(err) {
		t.Fatal("протухший legacy .json пережил Reap")
	}

	st2, err := NewStorage(dir)
	if err != nil {
		t.Fatal(err)
	}
	recs2, err := st2.List("kai")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs2) != 1 || recs2[0].ID != "legMulti" || recs2[0].Claims != 2 {
		t.Fatalf("после рестарта List = %+v, want legMulti с claims=2", recs2)
	}
}

func TestSaveWithQuotaConcurrent(t *testing.T) {
	st := testStorage(t)
	const limit = 10
	const total = 32

	var okCount, quotaCount, otherErrCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < total; i++ {
		wg.Add(1)
		id := fmt.Sprintf("q%02d", i)
		go func() {
			defer wg.Done()
			<-start
			_, err := st.SaveWithQuota(testRecord(id, true, time.Hour), limit)
			switch {
			case err == nil:
				okCount.Add(1)
			case errors.Is(err, ErrQuotaExceeded):
				quotaCount.Add(1)
			default:
				otherErrCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if okCount.Load() != limit || quotaCount.Load() != total-limit || otherErrCount.Load() != 0 {
		t.Fatalf("ok=%d quota=%d other=%d, want %d/%d/0",
			okCount.Load(), quotaCount.Load(), otherErrCount.Load(), limit, total-limit)
	}
	recs, err := st.List("kai")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != limit {
		t.Fatalf("List = %d, want %d", len(recs), limit)
	}
	entries, err := os.ReadDir(filepath.Join(st.dir, "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != limit*2 {
		t.Fatalf("файлов в secrets/ = %d, want %d (без осиротевших .tmp/.blob)", len(entries), limit*2)
	}
}

func TestClaimMultiDoesNotRewriteBlob(t *testing.T) {
	st := testStorage(t)
	raw := append([]byte("secshare\x01"), bytes.Repeat([]byte{0xAB}, 64<<10)...)
	rec := testRecord("multiImm", false, time.Hour)
	rec.Blob = raw
	if err := st.Save(rec); err != nil {
		t.Fatal(err)
	}

	hash := hashID("multiImm")
	metaBytes, err := os.ReadFile(st.metaPath(hash))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(metaBytes), `"blob"`) {
		t.Fatalf(".meta.json содержит поле blob: %s", string(metaBytes))
	}
	diskBlob, err := os.ReadFile(st.blobPath(hash))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(diskBlob, raw) {
		t.Fatal(".blob на диске не совпадает с сырыми байтами")
	}

	before, err := os.Stat(st.blobPath(hash))
	if err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 5; i++ {
		got, ok := st.Claim("multiImm")
		if !ok || got.Claims != i || !bytes.Equal(got.Blob, raw) {
			t.Fatalf("Claim %d: ok=%v claims=%d len=%d", i, ok, got.Claims, len(got.Blob))
		}
	}

	after, err := os.Stat(st.blobPath(hash))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf(".blob был перезаписан при multi-клейме: before=%v after=%v", before.ModTime(), after.ModTime())
	}

	st2, err := NewStorage(st.dir)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := st2.List("kai")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Claims != 5 {
		t.Fatalf("после рестарта claims = %+v, want 5", recs)
	}
}

func TestClaimOnceRemovesBothFilesAndRestartRecovery(t *testing.T) {
	st := testStorage(t)
	if err := st.Save(testRecord("clean1", true, time.Hour)); err != nil {
		t.Fatal(err)
	}
	hash := hashID("clean1")
	if _, ok := st.Claim("clean1"); !ok {
		t.Fatal("Claim(clean1) не прошёл")
	}
	for _, p := range []string{st.metaPath(hash), st.blobPath(hash)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("файл %s остался после once-клейма", filepath.Base(p))
		}
	}

	// Осиротевший .meta.json без .blob (падение между rename .blob и remove .meta.json)
	if err := st.Save(testRecord("orphan1", true, time.Hour)); err != nil {
		t.Fatal(err)
	}
	oh := hashID("orphan1")
	if err := os.Remove(st.blobPath(oh)); err != nil {
		t.Fatal(err)
	}
	st2, err := NewStorage(st.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(st2.metaPath(oh)); !os.IsNotExist(err) {
		t.Fatal("осиротевший .meta.json не удалён при старте")
	}
	if recs, _ := st2.List("kai"); len(recs) != 0 {
		t.Fatalf("осиротевшая запись попала в индекс: %+v", recs)
	}
}

func setupMultiMBStorage(b *testing.B, count int, blobBytes int) *Storage {
	b.Helper()
	st, err := NewStorage(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	payload := append([]byte("secshare\x01"), make([]byte, blobBytes-9)...)
	now := time.Now().UTC()
	for i := 0; i < count; i++ {
		rec := SecretRecord{
			V: 1, ID: fmt.Sprintf("bench%03d", i), Blob: payload,
			Once: false, TokenName: "kai", CreatedAt: now.Add(time.Duration(i) * time.Second),
			ExpiresAt: now.Add(time.Hour),
		}
		if err := st.Save(rec); err != nil {
			b.Fatal(err)
		}
	}
	return st
}

func BenchmarkListMultiMB(b *testing.B) {
	st := setupMultiMBStorage(b, 20, 2<<20)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		recs, err := st.List("kai")
		if err != nil || len(recs) != 20 {
			b.Fatalf("List: len=%d err=%v", len(recs), err)
		}
	}
}

func BenchmarkReapMultiMB(b *testing.B) {
	st := setupMultiMBStorage(b, 20, 2<<20)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st.Reap()
	}
}

func BenchmarkClaimMultiMB(b *testing.B) {
	st := setupMultiMBStorage(b, 1, 4<<20)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec, ok := st.Claim("bench000")
		if !ok || len(rec.Blob) != 4<<20 {
			b.Fatalf("Claim: ok=%v len=%d", ok, len(rec.Blob))
		}
	}
}
