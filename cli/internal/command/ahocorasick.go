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

var asciiLowerTable = func() [256]byte {
	var t [256]byte
	for i := 0; i < 256; i++ {
		b := byte(i)
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		t[i] = b
	}
	return t
}()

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

// containsFoldASCII возвращает true при первом совпадении любого lowercase-паттерна
// без учёта ASCII-регистра, без аллокаций.
func (ac *ahoCorasick) containsFoldASCII(text string) bool {
	if ac == nil || len(text) == 0 {
		return false
	}
	s := int32(0)
	for i := 0; i < len(text); i++ {
		b := asciiLowerTable[text[i]]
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
		if s != 0 && (ac.nodes[s].out >= 0 || ac.nodes[s].dict >= 0) {
			return true
		}
	}
	return false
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

func (ac *ahoCorasick) findAllBytes(data []byte, fn func(acMatch)) {
	if ac == nil || len(data) == 0 {
		return
	}
	s := int32(0)
	for i := 0; i < len(data); i++ {
		b := data[i]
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

// intervalTreap хранит непересекающиеся полуинтервалы [start, end) с проверкой
// пересечения и вставкой за O(log K), чтобы replaceAll на длинных минифицированных
// строках не деградировал до O(M²).
type intervalNode struct {
	start, end  int
	prio        uint64
	left, right *intervalNode
}

type intervalSet struct {
	root *intervalNode
	rng  uint64
}

func (s *intervalSet) nextPrio() uint64 {
	x := s.rng
	if x == 0 {
		x = 0x9e3779b97f4a7c15
	}
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	s.rng = x
	return x * 0x2545f4914f6cdd1d
}

func (s *intervalSet) overlaps(start, end int) bool {
	var pred, succ *intervalNode
	cur := s.root
	for cur != nil {
		if cur.start <= start {
			pred = cur
			cur = cur.right
		} else {
			succ = cur
			cur = cur.left
		}
	}
	if pred != nil && pred.end > start {
		return true
	}
	if succ != nil && succ.start < end {
		return true
	}
	return false
}

func (s *intervalSet) insert(start, end int) {
	node := &intervalNode{start: start, end: end, prio: s.nextPrio()}
	s.root = treapInsert(s.root, node)
}

func treapInsert(root, node *intervalNode) *intervalNode {
	if root == nil {
		return node
	}
	if node.start < root.start {
		root.left = treapInsert(root.left, node)
		if root.left.prio > root.prio {
			l := root.left
			root.left = l.right
			l.right = root
			return l
		}
	} else {
		root.right = treapInsert(root.right, node)
		if root.right.prio > root.prio {
			r := root.right
			root.right = r.left
			r.left = root
			return r
		}
	}
	return root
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
		// Разбиваем совпадения на непересекающиеся кластеры по start:
		// одиночные кластеры берутся сразу, конфликты решаются только внутри кластера.
		sort.Slice(matches, func(i, j int) bool {
			if matches[i].start != matches[j].start {
				return matches[i].start < matches[j].start
			}
			return matches[i].end > matches[j].end
		})
		chosen = make([]acMatch, 0, len(matches))
		for i := 0; i < len(matches); {
			clusterEnd := matches[i].end
			j := i + 1
			for j < len(matches) && matches[j].start < clusterEnd {
				if matches[j].end > clusterEnd {
					clusterEnd = matches[j].end
				}
				j++
			}
			if j == i+1 {
				chosen = append(chosen, matches[i])
			} else {
				cluster := matches[i:j]
				sort.Slice(cluster, func(a, b int) bool {
					if cluster[a].pat != cluster[b].pat {
						return cluster[a].pat < cluster[b].pat
					}
					return cluster[a].start < cluster[b].start
				})
				var picked intervalSet
				startIdx := len(chosen)
				for _, m := range cluster {
					if !picked.overlaps(m.start, m.end) {
						picked.insert(m.start, m.end)
						chosen = append(chosen, m)
					}
				}
				sub := chosen[startIdx:]
				if len(sub) > 1 {
					sort.Slice(sub, func(a, b int) bool {
						return sub[a].start < sub[b].start
					})
				}
			}
			i = j
		}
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
