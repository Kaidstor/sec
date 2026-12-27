package command

import (
	"strings"
	"testing"
)

func TestAhoCorasickOverlapsAndPriority(t *testing.T) {
	// buildReplacements сортирует по убыванию длины, затем лексикографически.
	values := map[string][]string{
		"abcdefgh":          {"a/SHORT"},
		"abcdefgh_and_more": {"a/LONG"},
		"123456789012":      {"b/LONGER"},
		"abcdef1234":        {"b/OVERLAP"},
		"aaa":               {"c/REP"},
		"секрет_утф8":       {"d/UTF8"},
	}
	repls := buildReplacements(values, false)
	pats := make([]string, len(repls))
	for i, rp := range repls {
		pats[i] = rp.value
	}
	ac := newAhoCorasick(pats)

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"no match", "clean line without secrets", "clean line without secrets"},
		{"contained prefix", "v=abcdefgh_and_more!", "v=[redacted:a/LONG]!"},
		{"partial overlap longest wins", "x=abcdef123456789012", "x=abcdef[redacted:b/LONGER]"},
		{"repeated same pattern leftmost", "aaaaa", "[redacted:c/REP]aa"},
		{"utf8 and multiple disjoint", "a=abcdefgh b=секрет_утф8", "a=[redacted:a/SHORT] b=[redacted:d/UTF8]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hit := map[string]bool{}
			got := ac.replaceAll(tc.in, repls, hit)
			if got != tc.want {
				t.Errorf("replaceAll(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestAhoCorasickPlaceholderNotReMatched(t *testing.T) {
	values := map[string][]string{
		"redacted":       {"a/WORD"},
		"secret_payload": {"a/SEC"},
	}
	repls := buildReplacements(values, false)
	pats := make([]string, len(repls))
	for i, rp := range repls {
		pats[i] = rp.value
	}
	ac := newAhoCorasick(pats)
	hit := map[string]bool{}
	got := ac.replaceAll("x=secret_payload", repls, hit)
	if got != "x=[redacted:a/SEC]" {
		t.Fatalf("плейсхолдер не должен перематчиваться другим секретом: %q", got)
	}
	if hit["a/WORD"] {
		t.Error("a/WORD не должен был сработать")
	}
}

func TestAhoCorasickLargeOverlappingChain(t *testing.T) {
	// Длинная цепочка перекрытий в одной строке: проверка корректности и отсутствия O(M²).
	values := map[string][]string{
		"abcd": {"p/A"},
		"cdef": {"p/B"},
		"efgh": {"p/C"},
		"ghab": {"p/D"},
	}
	repls := buildReplacements(values, false)
	pats := make([]string, len(repls))
	for i, rp := range repls {
		pats[i] = rp.value
	}
	ac := newAhoCorasick(pats)
	in := strings.Repeat("abcdefgh", 2000)
	hit := map[string]bool{}
	got := ac.replaceAll(in, repls, hit)
	// Все паттерны длины 4: по лексикографическому порядку побеждает "abcd" (idx 0),
	// затем "efgh" (idx 2) — каждое повторение "abcdefgh" заменяется целиком.
	want := strings.Repeat("[redacted:p/A][redacted:p/C]", 2000)
	if got != want {
		t.Fatalf("chain mismatch: len=%d want=%d prefix=%q", len(got), len(want), got[:min(80, len(got))])
	}
}
