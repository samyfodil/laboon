package overlayfs

import (
	"slices"
	"strings"
)

// heldTree indexes held nodes by the path they are at now, one level per
// component, so a rename visits only the held nodes at or below the names it
// moves. Each entry sits at its node's path, under the overlay's heldMu.
type heldTree struct {
	kids map[string]*heldTree
	hs   []*heldNode
}

func pathParts(p string) []string {
	if c := clean(p); c != "" {
		return strings.Split(c, "/")
	}
	return nil
}

func (t *heldTree) add(p string, h *heldNode) {
	for _, s := range pathParts(p) {
		k := t.kids[s]
		if k == nil {
			if t.kids == nil {
				t.kids = map[string]*heldTree{}
			}
			k = &heldTree{}
			t.kids[s] = k
		}
		t = k
	}
	t.hs = append(t.hs, h)
}

func (t *heldTree) del(p string, h *heldNode) {
	t.delIn(pathParts(p), h)
}

// delIn removes h from the entry at ps below t, dropping the levels it
// leaves empty, and reports whether t is left empty.
func (t *heldTree) delIn(ps []string, h *heldNode) bool {
	if len(ps) == 0 {
		t.hs = slices.DeleteFunc(t.hs, func(x *heldNode) bool { return x == h })
	} else if k := t.kids[ps[0]]; k != nil && k.delIn(ps[1:], h) {
		delete(t.kids, ps[0])
	}
	return len(t.hs) == 0 && len(t.kids) == 0
}

// under appends the held nodes at or below p to hs.
func (t *heldTree) under(p string, hs []*heldNode) []*heldNode {
	for _, s := range pathParts(p) {
		if t = t.kids[s]; t == nil {
			return hs
		}
	}
	return t.all(hs)
}

func (t *heldTree) all(hs []*heldNode) []*heldNode {
	hs = append(hs, t.hs...)
	for _, k := range t.kids {
		hs = k.all(hs)
	}
	return hs
}
