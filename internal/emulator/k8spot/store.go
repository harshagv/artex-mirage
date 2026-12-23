package k8spot

import (
	"container/list"
	"sync"
	"time"
)

// The store's limits. What an attacker "creates" is remembered so that it is
// there when they look again; these bound what that can cost.
const (
	maxPerSource = 32
	maxStored    = 1024
	maxBytes     = 8 << 20
	storedFor    = 24 * time.Hour
)

type key struct{ source, resource, ns, name string }

// entry is an object a source created or changed. A nil object is one it
// deleted.
type entry struct {
	key  key
	obj  *object
	at   time.Time
	size int64
}

// store keeps, for each source address, what it changed. No source sees
// another's changes: one attacker's pod is not another's evidence.
type store struct {
	mu    sync.Mutex
	order *list.List // oldest first
	byKey map[key]*list.Element
	per   map[string]int
	bytes int64
}

func newStore() *store {
	return &store{order: list.New(), byKey: map[key]*list.Element{}, per: map[string]int{}}
}

func (s *store) remove(e *list.Element) {
	x := e.Value.(*entry)
	s.order.Remove(e)
	delete(s.byKey, x.key)
	s.bytes -= x.size
	if s.per[x.key.source]--; s.per[x.key.source] <= 0 {
		delete(s.per, x.key.source)
	}
}

// put remembers an object, or with a nil one that it was deleted. Over a
// limit the oldest go first: the source's own, then anyone's.
func (s *store) put(k key, o *object, size int64, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.byKey[k]; ok {
		s.remove(e)
	}
	for e := s.order.Front(); e != nil && now.Sub(e.Value.(*entry).at) > storedFor; e = s.order.Front() {
		s.remove(e)
	}
	if s.per[k.source] >= maxPerSource {
		for e := s.order.Front(); e != nil; e = e.Next() {
			if e.Value.(*entry).key.source == k.source {
				s.remove(e)
				break
			}
		}
	}
	for s.order.Len() >= maxStored || (s.bytes+size > maxBytes && s.order.Len() > 0) {
		s.remove(s.order.Front())
	}
	s.byKey[k] = s.order.PushBack(&entry{k, o, now, size})
	s.per[k.source]++
	s.bytes += size
}

// of returns what a source changed in one resource, oldest first.
func (s *store) of(source, resource string, now time.Time) []entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.per[source] == 0 {
		return nil
	}
	var out []entry
	for e := s.order.Front(); e != nil; e = e.Next() {
		x := e.Value.(*entry)
		if x.key.source == source && x.key.resource == resource && now.Sub(x.at) <= storedFor {
			out = append(out, *x)
		}
	}
	return out
}
