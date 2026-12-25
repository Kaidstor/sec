package main

import (
	"os"
	"strings"
	"sync"
	"testing"
)

func TestTokenIssueVerify(t *testing.T) {
	tf := NewTokenFile(t.TempDir())
	token, err := tf.Issue("kai")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, "sst_") {
		t.Fatalf("неожиданный формат токена %q", token)
	}
	name, ok := tf.Verify(token)
	if !ok || name != "kai" {
		t.Fatalf("Verify = (%q, %v), want (kai, true)", name, ok)
	}
	if _, ok := tf.Verify("sst_wrong"); ok {
		t.Fatal("чужой токен прошёл проверку")
	}
	if _, ok := tf.Verify(""); ok {
		t.Fatal("пустой токен прошёл проверку")
	}
}

func TestTokenFileHoldsOnlyHash(t *testing.T) {
	tf := NewTokenFile(t.TempDir())
	token, err := tf.Issue("kai")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(tf.path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), token) {
		t.Fatal("значение токена попало в tokens.json")
	}
}

func TestTokenDuplicateAndRemove(t *testing.T) {
	tf := NewTokenFile(t.TempDir())
	token, err := tf.Issue("kai")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tf.Issue("kai"); err == nil {
		t.Fatal("повторный Issue с тем же именем должен падать")
	}
	if err := tf.Remove("kai"); err != nil {
		t.Fatal(err)
	}
	if _, ok := tf.Verify(token); ok {
		t.Fatal("отозванный токен всё ещё проходит")
	}
	if err := tf.Remove("kai"); err == nil {
		t.Fatal("Remove несуществующего должен падать")
	}
}

func TestTokenCachePicksUpExternalChanges(t *testing.T) {
	dir := t.TempDir()
	reader := NewTokenFile(dir)
	writer := NewTokenFile(dir)

	tok1, err := writer.Issue("alice")
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := reader.Verify(tok1); !ok || name != "alice" {
		t.Fatalf("Verify(alice) = (%q, %v)", name, ok)
	}

	// Second Verify hits cache, then out-of-process Issue/Remove via writer must invalidate it immediately.
	if name, ok := reader.Verify(tok1); !ok || name != "alice" {
		t.Fatalf("cached Verify(alice) = (%q, %v)", name, ok)
	}

	tok2, err := writer.Issue("bob")
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := reader.Verify(tok2); !ok || name != "bob" {
		t.Fatalf("Verify(bob) after external Issue = (%q, %v)", name, ok)
	}

	if err := writer.Remove("alice"); err != nil {
		t.Fatal(err)
	}
	if _, ok := reader.Verify(tok1); ok {
		t.Fatal("отозванный извне токен прошёл через кэш")
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if name, ok := reader.Verify(tok2); !ok || name != "bob" {
					t.Errorf("concurrent Verify(bob) = (%q, %v)", name, ok)
				}
			}
		}()
	}
	wg.Wait()
}
