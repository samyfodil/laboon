package sandbox

import (
	"strings"
	"testing"
)

// patternFS is a wbFS whose file holds pages of 'A'+k%26 (testdata/mmaplazy.c).
func patternFS(pages int) *wbFS {
	c := newWBFS(pages * 4096)
	for i := range c.file.data {
		c.file.data[i] = byte('A' + i/4096%26)
	}
	return c
}

// A shared mapping of a large non-host file reads only the pages the guest
// touches (each in one bounded fault-around window), and msync writes back
// only the page it stored to, once.
func TestMmapLazySparse(t *testing.T) {
	c := patternFS(10000)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", "sparse")
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	if string(c.file.data[3000*4096:3000*4096+6]) != "STORED" {
		t.Fatalf("store not written back")
	}
	var read int64
	for _, r := range c.file.reads {
		read += r[1]
	}
	if read > 5*faultAround*bpage {
		t.Fatalf("read %d bytes in %d reads for 5 touched pages, want at most %d", read, len(c.file.reads), 5*faultAround*bpage)
	}
	if len(c.file.wrote) != 1 || c.file.wrote[0] != [2]int64{3000 * 4096 &^ (bpage - 1), bpage} {
		t.Fatalf("write-backs %v, want the one stored page", c.file.wrote)
	}
}

// A private mapping sees the file's writes until its page is copied, and its
// stores never reach the file.
func TestMmapLazyPrivate(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(4), "LAZY-OK", "private")
}

// An access to a page wholly past the end of a non-host file faults SIGBUS,
// through shared and private mappings, also after a truncate shrinks it; the
// last page's tail reads zero and is never written back.
func TestMmapLazySigbus(t *testing.T) {
	c := patternFS(16)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", "sigbus")
	if n := wbSize(c); n != 100 {
		t.Fatalf("size %d, want 100", n)
	}
}

// The supervisor's copies from and into guest memory (write() from a mapped
// page not touched yet, read() into one) see the file's bytes.
func TestMmapLazyCopy(t *testing.T) {
	c := patternFS(64)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, strings.Repeat(string(rune('A'+40%26)), 8), "copy")
	if got := wbData(c, 50*4096, 8); got != "PIPEDATA" {
		t.Fatalf("file = %q, want PIPEDATA written back", got)
	}
}

func wbSize(c *wbFS) int {
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	return len(c.file.data)
}

// Threads touching the same untouched pages at once all read the file: a
// fault on a page another thread opened meanwhile is retried, not a SIGSEGV.
func TestMmapLazyThreads(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(512), "LAZY-OK", "threads")
}

// A truncate that shrinks the file and grows it again leaves zero pages that
// the guest's later stores land in and keep: a read through the file sees them.
func TestMmapLazyRegrow(t *testing.T) {
	c := patternFS(4)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", "regrow")
	if got := wbData(c, 3*4096, 1); got != "y" {
		t.Fatalf("file page 3 = %q, want the store after the regrow", got)
	}
}

// A fork child shares the parent's shared mapping of a non-host file (its
// stores reach the parent and the file) and copies its private one.
func TestMmapLazyFork(t *testing.T) {
	c := patternFS(4)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", "fork")
	if got := wbData(c, 2*4096, 5); got != "CHILD" {
		t.Fatalf("file page 2 = %q, want the child's store", got)
	}
}

// Code written to a non-host file runs from a mapping of it made executable
// (private and shared), its syscall rewritten before any of it can run.
func TestMmapLazyExec(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(4), "LAZY-OK", "exec")
}
