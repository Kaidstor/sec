package command

import (
	"sort"
	"strings"
)

type acEdge struct {
	b    byte
	next int32
}

type acNode struct {
	edges []acEdge
	fail  int32
	out   int32 // индекс паттерна или -1
	dict  int32 // ближайшее состояние по fail-цепочке с out >= 0, или -1
}

type acMatch struct {
	start int
	end   int
	pat   int
}

// ahoCorasick — компактный многопаттерновый автомат по байтам.
// Корень держит прямую таблицу [256]int32 (O(1) для несовпадающих байтов),
// внутренние узлы — компактный список рёбер.
type ahoCorasick struct {
	root   [256]int32
	nodes  []acNode
	patLen []int
}

func newAhoCorasick(patterns []string) *ahoCorasick {
	if len(patterns) == 0 {
		return nil
	}
	ac := &ahoCorasick{
		nodes:  []acNode{{out: -1, dict: -1}},
		patLen: make([]int, len(patterns)),
	}
	hasAny := false
	for idx, pat := range patterns {
		if len(pat) == 0 {
			continue
		}
		hasAny = true
		ac.patLen[idx] = len(pat)
		s := int32(0)
		for i := 0; i < len(pat); i++ {
			b := pat[i]
			if s == 0 {
				next := ac.root[b]
				if next == 0 {
					next = int32(len(ac.nodes))
					ac.nodes = append(ac.nodes, acNode{out: -1, dict: -1})
					ac.root[b] = next
				}
				s = next
			} else {
				next := ac.gotoChild(s, b)
				if next == 0 {
					next = int32(len(ac.nodes))
					ac.nodes = append(ac.nodes, acNode{out: -1, dict: -1})
					ac.nodes[s].edges = append(ac.nodes[s].edges, acEdge{b: b, next: next})
				}
				s = next
			}
		}
		if ac.nodes[s].out == -1 {
			ac.nodes[s].out = int32(idx)
		}
	}
	if !hasAny {
		return nil
	}

	q := make([]int32, 0, len(ac.nodes))
	for b := 0; b < 256; b++ {
		if c := ac.root[b]; c != 0 {
			ac.nodes[c].fail = 0
			ac.nodes[c].dict = -1
			q = append(q, c)
		}
	}
	for head := 0; head < len(q); head++ {
		u := q[head]
		for _, e := range ac.nodes[u].edges {
			v := e.next
			f := ac.nodes[u].fail
			for f != 0 {
				if nf := ac.gotoChild(f, e.b); nf != 0 {
					f = nf
					break
				}
				f = ac.nodes[f].fail
			}
			if f == 0 {
				f = ac.root[e.b]
			}
			ac.nodes[v].fail = f
			if ac.nodes[f].out >= 0 {
				ac.nodes[v].dict = f
			} else {
				ac.nodes[v].dict = ac.nodes[f].dict
			}
			q = append(q, v)
		}
	}
	return ac
}

func (ac *ahoCorasick) gotoChild(s int32, b byte) int32 {
	for _, e := range ac.nodes[s].edges {
		if e.b == b {
			return e.next
		}
	}
	return 0
}

func (ac *ahoCorasick) findAll(text string, fn func(acMatch)) {
	if ac == nil || len(text) == 0 {
		return
	}
	s := int32(0)
	for i := 0; i < len(text); i++ {
		b := text[i]
		if s == 0 {
			s = ac.root[b]
		} else {
			for s != 0 {
				if ns := ac.gotoChild(s, b); ns != 0 {
					s = ns
					break
				}
				s = ac.nodes[s].fail
			}
			if s == 0 {
				s = ac.root[b]
			}
		}
		if s != 0 {
			if p := ac.nodes[s].out; p >= 0 {
				fn(acMatch{start: i + 1 - ac.patLen[p], end: i + 1, pat: int(p)})
			}
			for d := ac.nodes[s].dict; d >= 0; d = ac.nodes[d].dict {
				p := ac.nodes[d].out
				fn(acMatch{start: i + 1 - ac.patLen[p], end: i + 1, pat: int(p)})
			}
		}
	}
}

// replaceAll заменяет совпавшие паттерны за один проход. При перекрытии
// побеждает паттерн с меньшим индексом в repls (более длинный, затем
// лексикографически меньший), при равном паттерне — более левое совпадение.
func (ac *ahoCorasick) replaceAll(text string, repls []replacement, hit map[string]bool) string {
	if ac == nil || len(text) == 0 {
		return text
	}
	var matches []acMatch
	maxEnd := 0
	hasOverlap := false
	ac.findAll(text, func(m acMatch) {
		if m.start < maxEnd {
			hasOverlap = true
		}
		if m.end > maxEnd {
			maxEnd = m.end
		}
		matches = append(matches, m)
	})
	if len(matches) == 0 {
		return text
	}
	if len(matches) == 1 {
		m := matches[0]
		rp := repls[m.pat]
		for _, ref := range rp.refs {
			hit[ref] = true
		}
		return text[:m.start] + rp.placeholder + text[m.end:]
	}

	chosen := matches
	if hasOverlap {
		sort.Slice(matches, func(i, j int) bool {
			if matches[i].pat != matches[j].pat {
				return matches[i].pat < matches[j].pat
			}
			return matches[i].start < matches[j].start
		})
		chosen = make([]acMatch, 0, len(matches))
		for _, m := range matches {
			overlap := false
			for _, c := range chosen {
				if m.start < c.end && c.start < m.end {
					overlap = true
					break
				}
			}
			if !overlap {
				chosen = append(chosen, m)
			}
		}
		sort.Slice(chosen, func(i, j int) bool {
			return chosen[i].start < chosen[j].start
		})
	}

	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for _, m := range chosen {
		b.WriteString(text[pos:m.start])
		rp := repls[m.pat]
		b.WriteString(rp.placeholder)
		for _, ref := range rp.refs {
			hit[ref] = true
		}
		pos = m.end
	}
	b.WriteString(text[pos:])
	return b.String()
}
