package command

// Подсказка «такое значение уже есть» после set/gen/import: свежезаписанные
// ключи сверяются с остальным стором по отпечаткам (значения не раскрываются),
// на совпадение печатается готовая команда sec link. Дубль не запрещается —
// подсказка уходит в stderr и на код выхода не влияет.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kaidstor/sec/internal/store"
)

type dupeEntry struct{ proj, key, addr, updatedAt string }

// dupeHints — по строке на каждое значение из written, уже лежащее в сторе под
// другим адресом. Группа одинаковых значений внутри одной записи (import
// пачкой) даёт одну строку, а не пару зеркальных.
func dupeHints(st *store.Store, mkey []byte, proj string, written []string) []string {
	if len(written) == 0 {
		return nil
	}
	// Enc входит в ключ группы: текст, совпавший с base64-представлением
	// бинарного файла, — не дубль.
	projKeys := st.Projects[proj]
	targetFPs := make(map[string]bool, len(written))
	fpOf := make(map[string]string, len(written))
	for _, k := range written {
		s, ok := projKeys[k]
		if !ok || s.Ref != "" {
			continue
		}
		fp := s.Enc + "\x00" + s.Val.Fingerprint(mkey)
		fpOf[proj+"/"+k] = fp
		targetFPs[fp] = true
	}
	if len(targetFPs) == 0 {
		return nil
	}

	groups := make(map[string][]dupeEntry, len(targetFPs))
	for p, keys := range st.Projects {
		for k, s := range keys {
			if s.Ref != "" {
				continue // у ссылки нет собственного значения
			}
			fp := s.Enc + "\x00" + s.Val.Fingerprint(mkey)
			if !targetFPs[fp] {
				continue
			}
			groups[fp] = append(groups[fp], dupeEntry{proj: p, key: k, addr: p + "/" + k, updatedAt: s.UpdatedAt})
		}
	}

	var hints []string
	var multi map[string]bool
	covered := map[string]bool{}
	sortedWritten := append([]string(nil), written...)
	sort.Strings(sortedWritten)
	for _, k := range sortedWritten {
		self := proj + "/" + k
		if covered[self] {
			continue
		}
		fp, ok := fpOf[self]
		if !ok {
			continue
		}
		group := groups[fp]
		if len(group) < 2 {
			continue
		}
		if multi == nil {
			multi = st.MultiProfileBases()
		}
		sort.Slice(group, func(i, j int) bool {
			if group[i].proj != group[j].proj {
				return group[i].proj < group[j].proj
			}
			return group[i].key < group[j].key
		})
		var others []dupeEntry
		var shown []string
		for _, e := range group {
			covered[e.addr] = true
			if e.addr == self {
				continue
			}
			others = append(others, e)
			shown = append(shown, store.DisplayRefWith(e.addr, multi))
		}
		sort.Slice(others, func(i, j int) bool { return others[i].updatedAt < others[j].updatedAt })
		selfDisp := store.DisplayRefWith(self, multi)
		hint := fmt.Sprintf("значение %s уже есть в %s", selfDisp, strings.Join(shown, ", "))
		if cmd := linkHintCmd(selfDisp, others); cmd != "" {
			hint += " — вместо копии можно ссылку: " + cmd
		} else {
			hint += " — вместо копии можно ссылку (sec link)"
		}
		hints = append(hints, hint)
	}
	return hints
}

// linkHintCmd собирает копипастную команду sec link на старейшего кандидата в
// родители (он и есть «оригинал»). Адрес родителя — кратчайшей формой: равный
// профиль наследуется от ключа и опускается, чужой — svc@prof, базовый набор
// при ключе с профилем — svc@.
func linkHintCmd(self string, candidates []dupeEntry) string {
	if len(candidates) == 0 {
		return ""
	}
	selfProj, _, _ := strings.Cut(self, "/")
	_, prof := store.BaseAndProfile(selfProj)
	pProj, pKey, _ := strings.Cut(candidates[0].addr, "/")
	pSvc, pProf := store.BaseAndProfile(pProj)
	parent := pProj
	switch {
	case pProf == prof:
		parent = pSvc
	case pProf == "":
		parent = pSvc + "@"
	}
	return "sec link " + self + " " + parent + "/" + pKey + " --force"
}

// printDupeHints — обёртка для команд записи: печатает подсказки в stderr.
func printDupeHints(st *store.Store, mkey []byte, proj string, written ...string) {
	for _, h := range dupeHints(st, mkey, proj, written) {
		warnf("%s", h)
	}
}
