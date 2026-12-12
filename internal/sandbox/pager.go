package sandbox

import (
	"bytes"
	"errors"
	"io"
	"os"
)

// A lazy shared backing (sb.lazy) starts empty: its object is as long as the
// file, and each page is read from the core.File the first time something
// needs it — a guest fault on a mapping, a supervisor copy, a read or write
// through the backing. Pages the guest never touches are never read. Each page
// is missing or ready, and a ready page is dirty once a store may have made it
// differ from the file; only dirty pages are written back. wopen counts the
// mappings that hold a page writable: their stores reach the page without a
// fault, so a page some mapping holds writable stays dirty across a write-back.
// All of it is under sb.mu, which also serializes fills against truncate: a
// fill never lands past the end a truncate set.

const (
	pgReady uint8 = 1 << iota
	pgDirty
	pgRef   // opened or filled since reclaim last passed it
	pgEvict // chosen by reclaim: dropped unless something opens it first
)

// faultAround is how many pages a fault fills at once, aligned, as Linux's
// fault-around maps a small window of a file around the faulting page.
const faultAround = 16

// errPastEOF reports a page wholly past the end of the file: an access to it
// faults SIGBUS, as Linux's does.
var errPastEOF = errors.New("page past end of file")

// bpage is the page size in file offsets.
var bpage = int64(os.Getpagesize())

func pagesOf(n int64) int64 { return (n + bpage - 1) / bpage }

// growPagesLocked keeps a state for every page up to n bytes. A new page is
// not ready: one in the file is read on its first touch, and one past the
// file's end holds nothing a mapping may reach, so it counts against no
// budget, until a write or a grow makes it part of the file. sb.mu held.
func (sb *shBacking) growPagesLocked(n int64) {
	for p := int64(len(sb.pg)); p < pagesOf(n); p++ {
		var st uint8
		if sb.wopen[p] > 0 {
			st = pgDirty
		}
		sb.pg = append(sb.pg, st)
	}
}

// fillLocked reads every missing page of [lo, hi) within the file from the
// core.File into the object. It stops at the first page it cannot read and
// reports it. sb.mu held.
func (sb *shBacking) fillLocked(lo, hi int64) error {
	if !sb.lazy {
		return nil
	}
	sb.growPagesLocked(sb.size)
	last := min(pagesOf(hi), pagesOf(sb.eof), int64(len(sb.pg)))
	for p := lo / bpage; p < last; {
		if sb.pg[p]&pgReady != 0 {
			p++
			continue
		}
		q := p + 1
		for q < last && sb.pg[q]&pgReady == 0 {
			q++
		}
		if err := sb.readPagesLocked(p, q); err != nil {
			return err
		}
		p = q
	}
	return nil
}

// readPagesLocked fills pages [p, q) from the file, all of them or none.
func (sb *shBacking) readPagesLocked(p, q int64) error {
	if err := sb.readInLocked(p*bpage, min(q*bpage, sb.eof)); err != nil {
		return err
	}
	for ; p < q; p++ {
		if sb.pg[p]&pgReady == 0 {
			sb.readyLocked(1)
		}
		sb.pg[p] |= pgReady | pgRef
	}
	return nil
}

// copyInLocked reads [off, end) of the file into the object through a
// buffer of at most copyChunk bytes, zero past what the file holds. sb.mu
// held.
func (sb *shBacking) copyInLocked(off, end int64) error {
	buf := make([]byte, min(end-off, copyChunk))
	for off < end {
		b := buf[:min(end-off, int64(len(buf)))]
		n, err := sb.vf.ReadAt(b, off)
		if err != nil && err != io.EOF {
			return err
		}
		clear(b[n:])
		if _, err := sb.f.WriteAt(b, off); err != nil {
			return err
		}
		off += int64(len(b))
	}
	return nil
}

const copyChunk = 1 << 20

// faultLocked makes page p ready for a guest fault: its aligned fault-around
// window if that reads, else the page alone, so a failed speculative read of
// a neighbour never fails the page the guest wants. sb.mu held.
func (sb *shBacking) faultLocked(p int64) error {
	if sb.gone {
		return errEvicted
	}
	if p >= pagesOf(sb.eof) {
		return errPastEOF
	}
	lo := p &^ (faultAround - 1)
	hi := min(lo+faultAround, pagesOf(sb.eof))
	if sb.fillLocked(lo*bpage, hi*bpage) == nil {
		return nil
	}
	return sb.fillLocked(p*bpage, (p+1)*bpage)
}

// markDirtyLocked records that [lo, hi) of the object may differ from the
// file. sb.mu held.
func (sb *shBacking) markDirtyLocked(lo, hi int64) {
	if !sb.lazy {
		sb.dirty.Store(true)
		return
	}
	sb.growPagesLocked(sb.size)
	for p := lo / bpage; p < pagesOf(hi) && p < int64(len(sb.pg)); p++ {
		if sb.pg[p]&pgReady == 0 {
			sb.readyLocked(1)
		}
		sb.pg[p] |= pgDirty | pgReady
	}
	if lo < hi {
		sb.dirty.Store(true)
	}
}

// openWritable records that a mapping now holds page p writable (d 1) or no
// longer does (d -1); the first marks the page dirty.
func (sb *shBacking) openWritable(p int64, d int32) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.openWritableLocked(p, d)
}

func (sb *shBacking) openWritableLocked(p int64, d int32) {
	if sb.wopen == nil {
		sb.wopen = map[int64]int32{}
	}
	if sb.wopen[p] += d; sb.wopen[p] <= 0 {
		delete(sb.wopen, p)
	}
	if d > 0 {
		sb.markDirtyLocked(p*bpage, (p+1)*bpage)
	}
}

// truncPagesLocked sets the pages for a truncate to size, before the end
// moves there: the pages past it are forgotten, their content gone with the
// object's tail, and the pages a grow adds past the old end are ready, zero in
// the object and the file alike (a mapping may already hold one open and
// store to it). sb.mu held.
func (sb *shBacking) truncPagesLocked(size int64) {
	if !sb.lazy {
		return
	}
	sb.growPagesLocked(sb.size)
	if n := pagesOf(size); int64(len(sb.pg)) > n {
		for _, st := range sb.pg[n:] {
			if st&pgReady != 0 {
				sb.readyLocked(-1)
			}
		}
		sb.pg = sb.pg[:n]
	}
	for p := pagesOf(sb.eof); p < pagesOf(size); p++ {
		for int64(len(sb.pg)) <= p {
			sb.pg = append(sb.pg, 0)
		}
		if sb.pg[p]&pgReady == 0 {
			sb.readyLocked(1)
		}
		sb.pg[p] |= pgReady
		if sb.wopen[p] > 0 {
			sb.pg[p] |= pgDirty
		}
	}
}

// holdBlind counts the pages of [lo, hi) a mapping holds writable whole, its
// stores unseen, up (d 1) or down (d -1).
func (sb *shBacking) holdBlind(lo, hi int64, d int32) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.blind == nil {
		sb.blind = map[int64]int32{}
	}
	for p := lo / bpage; p < pagesOf(hi); p++ {
		if d < 0 && sb.blind[p] <= 0 {
			continue
		}
		if sb.blind[p] += d; sb.blind[p] <= 0 {
			delete(sb.blind, p)
		}
	}
}

// writeBackPagesLocked writes the dirty pages of [lo, hi), clipped to the end
// of the file, back to it. A page stays dirty while a mapping holds it
// writable; one held whole (blind), whose stores are unseen, is written only
// where it differs from the file. sb.mu held.
func (sb *shBacking) writeBackPagesLocked(lo, hi int64) error {
	hi = min(hi, sb.eof)
	buf := make([]byte, 0, 1<<20)
	var cur []byte
	for p := max(lo, 0) / bpage; p*bpage < hi && p < int64(len(sb.pg)); {
		if sb.pg[p]&pgDirty == 0 {
			p++
			continue
		}
		q := p + 1
		for q*bpage < hi && q < int64(len(sb.pg)) && sb.pg[q]&pgDirty != 0 && q-p < int64(cap(buf))/bpage {
			q++
		}
		off, end := p*bpage, min(q*bpage, hi)
		b := buf[:end-off]
		if _, err := sb.f.ReadAt(b, off); err != nil && err != io.EOF {
			return err
		}
		if err := sb.writeChangedLocked(b, off, &cur); err != nil {
			return err
		}
		for ; p < q; p++ {
			if sb.wopen[p] == 0 {
				sb.pg[p] &^= pgDirty
			}
		}
	}
	any := false
	for _, st := range sb.pg {
		if st&pgDirty != 0 {
			any = true
			break
		}
	}
	sb.dirty.Store(any)
	return nil
}

// writeChangedLocked writes b, the object's bytes at off, to the file, but
// for its blind pages that equal the file's bytes. cur is a buffer to reuse.
// sb.mu held.
func (sb *shBacking) writeChangedLocked(b []byte, off int64, cur *[]byte) error {
	p0 := off / bpage
	blind := false
	for p := p0; p < pagesOf(off+int64(len(b))); p++ {
		if sb.blind[p] > 0 {
			blind = true
			break
		}
	}
	if !blind {
		_, err := sb.vf.WriteAt(b, off)
		return err
	}
	if cap(*cur) < len(b) {
		*cur = make([]byte, len(b))
	}
	c := (*cur)[:len(b)]
	n, err := sb.vf.ReadAt(c, off)
	if err != nil && err != io.EOF {
		return err
	}
	clear(c[n:])
	for i := 0; i < len(b); {
		j := i
		for j < len(b) {
			e := min(j+int(bpage), len(b))
			if sb.blind[p0+int64(j)/bpage] > 0 && bytes.Equal(b[j:e], c[j:e]) {
				break
			}
			j = e
		}
		if j > i {
			if _, err := sb.vf.WriteAt(b[i:j], off+int64(i)); err != nil {
				return err
			}
		}
		i = min(j+int(bpage), len(b))
	}
	return nil
}
