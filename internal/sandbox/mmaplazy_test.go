package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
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

// A file mapped again after its last mapping went is not read again: its
// pages stay cached, as Linux's page cache keeps them, and a write made
// while nothing maps it reaches the file at once.
func TestMmapLazyReuse(t *testing.T) {
	c := patternFS(64)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", "reuse")
	checkReuse(t, c)
}

func checkReuse(t *testing.T, c *wbFS) {
	t.Helper()
	if got := wbData(c, 3*4096, 1) + wbData(c, 5*4096, 1); got != "WX" {
		t.Fatalf("stores %q, want WX", got)
	}
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	var read int64
	for _, r := range c.file.reads {
		read += r[1]
	}
	if size := int64(len(c.file.data)); read != size {
		t.Fatalf("read %d bytes of a %d-byte file mapped three times", read, size)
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

// A page past the end of a non-host file opens once a write grows the file
// over it, showing what the write put there, through shared and private
// mappings; mprotect leaves one past the end faulting SIGBUS.
func TestMmapLazyGrowHole(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(4), "LAZY-OK", "growhole")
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

// A file larger than the page cache, read twice through a shared and a
// private mapping of it and by a fork child, reads right, stores through
// either kept, while the pages the supervisor holds stay within the budget:
// clean pages are dropped and read from the file again.
func TestMmapLazyBudget(t *testing.T) {
	const budget = 4 * minPageCache
	c := patternFS(int(32 * budget * bpage / 4096))
	var peak atomic.Int64
	runMmapGuestWith(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", func(cfg *Config) {
		cfg.PageCache = budget * bpage
		cfg.pagePeak = &peak
	}, "budget")
	if p := peak.Load(); p > budget+2*faultAround {
		t.Fatalf("held %d pages, budget %d", p, budget)
	}
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	var read int64
	for _, r := range c.file.reads {
		read += r[1]
	}
	if size := int64(len(c.file.data)); read < 2*size {
		t.Fatalf("read %d bytes of a %d-byte file read twice: nothing dropped", read, size)
	}
}

// A page a fork child stores to through a shared mapping is written back by
// the parent's msync once: the write-back makes the child's writable page
// read-only too, so a second msync finds nothing dirty.
func TestMmapLazyMsyncFork(t *testing.T) {
	c := patternFS(4)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", "msyncfork")
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	if len(c.file.wrote) != 1 || c.file.wrote[0] != [2]int64{4096 &^ (bpage - 1), bpage} {
		t.Fatalf("write-backs %v, want the one stored page once", c.file.wrote)
	}
	if string(c.file.data[4096:4096+5]) != "CHILD" {
		t.Fatalf("child's store not written back")
	}
}

// A fork child's store through a shared mapping works while another process
// msyncs the file: a write-back between the child's copy of the page states
// and the host fork leaves the page writable in both.
func TestMmapLazyForkSync(t *testing.T) {
	n := "200"
	if runtime.GOOS == "linux" {
		n = "4000"
	}
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(4), "LAZY-OK", "forksync", n)
}

// Code written to a non-host file runs from a mapping of it made executable
// (private and shared), its syscall rewritten before any of it can run.
func TestMmapLazyExec(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(4), "LAZY-OK", "exec")
}

// A shared executable mapping of a non-host file runs the file's code and
// what is written to the file after, through a writable mapping, write(2) or
// a fork child, as Linux's, and the file keeps its bytes.
func TestMmapLazySharedExec(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(4), "LAZY-OK", "sharedexec")
}

// A call whose memory argument lies in a page of a lazy mapping not touched
// yet (futex, clock_gettime, sigaltstack, rt_sigprocmask, which a stub may
// serve itself) acts on the file's page as on Linux.
func TestMmapLazyStubMem(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(16), "LAZY-OK", "stubmem")
}

// A page past the end after another process's truncate faults SIGBUS in a
// mapping that had it open, shared or private, as Linux unmaps the pages a
// truncate cuts from every mapping.
func TestMmapLazyTruncCross(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(16), "LAZY-OK", "trunccross")
}

// Mappings placed over parts of a shared mapping of a non-host file
// (MAP_FIXED: anonymous, private and shared ones of the file) take their
// pages, while the file and the pages beside them keep theirs.
func TestMmapLazyFixed(t *testing.T) {
	c := patternFS(16)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", "fixed")
	if got := wbData(c, 2*4096, 1) + wbData(c, 12*4096+1, 1); got != "SG" {
		t.Fatalf("stores %q, want SG", got)
	}
}

// checkWrittenOnce fails when a page of c's file was written back twice.
func checkWrittenOnce(t *testing.T, c *wbFS) {
	t.Helper()
	checkNoRewrite(t, c)
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	if string(c.file.data[0:1]) != "h" || string(c.file.data[8192:8193]) != "i" {
		t.Fatalf("stores not written back")
	}
}

// checkNoRewrite fails when a page of c was written back twice.
func checkNoRewrite(t *testing.T, c *wbFS) {
	t.Helper()
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	n := map[int64]int{}
	for _, w := range c.file.wrote {
		for o := w[0] &^ 4095; o < w[0]+w[1]; o += 4096 {
			if n[o]++; n[o] > 1 {
				t.Fatalf("page at %d written back twice: %v", o, c.file.wrote)
			}
		}
	}
}

// TestMmapLazyStopSync msyncs a file while a fork child that stores through
// a shared mapping of it is stopped: the msync does not wait for the child,
// and the store the child makes once continued is written back.
// A truncate of a file a stopped process maps cuts its pages before it runs
// again: continued, it faults SIGBUS past the new end.
func TestMmapLazyStopTrunc(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(16), "LAZY-OK", "stoptrunc")
}

func TestMmapLazyStopSync(t *testing.T) {
	c := patternFS(8)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", "stopsync")
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	if c.file.data[0] != 't' {
		t.Fatalf("store not written back: %q", c.file.data[0])
	}
}

// BenchmarkMmapLazyFault reports the mean time of a touch that opens a page
// of a non-host file's mapping (testdata/mmaplazy.c faultcost): cold (the
// file read first) and warm (its pages cached), one per fault-around window,
// and of a store every 16 KiB through a shared mapping and a private one.
func BenchmarkMmapLazyFault(b *testing.B) { benchLazyFault(b, "mmaplazy") }

func benchLazyFault(b *testing.B, name string) {
	root, prog := guestRoot(b, name)
	ns := map[string]float64{}
	for range b.N {
		var out bytes.Buffer
		cfg := Config{
			Args:   []string{prog, "faultcost"},
			RootFS: HostRoot(root),
			Mounts: []Mount{{Guest: "/data", FS: patternFS(16384)}},
			Stdout: &out,
			Stderr: &out,
		}
		code, err := Run(context.Background(), prog, cfg)
		if err != nil || code != 0 || !strings.Contains(out.String(), "LAZY-OK") {
			b.Fatalf("code=%d err=%v out=%q", code, err, out.String())
		}
		for _, l := range strings.Split(out.String(), "\n") {
			var kind string
			var t float64
			if n, _ := fmt.Sscanf(l, "FAULT %s %g ns", &kind, &t); n == 2 {
				ns[kind] += t
			}
		}
	}
	for kind, t := range ns {
		b.ReportMetric(t/float64(b.N), kind+"-ns/fault")
	}
}

// A first touch of a page of a non-host file's mapping, a load or a store,
// shared or private, leaves what the guest keeps below its stack pointer as
// it was (testdata/redzone.c): on Windows the host's exception frame would
// overwrite the x86-64 red zone, so no touch there may fault. The file covers
// the guest's 16 pages at any page size, since a touch past its end is SIGBUS.
func TestMmapLazyRedZone(t *testing.T) {
	runMmapGuest(t, guestPath(t, "redzone"), patternFS(16*65536/4096), "REDZONE-OK")
}
