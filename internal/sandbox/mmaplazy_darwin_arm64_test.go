package sandbox

import "testing"

// BenchmarkMmapLazyFaultHvf is BenchmarkMmapLazyFault under HVF, whose
// stage-2 faults open the pages.
func BenchmarkMmapLazyFaultHvf(b *testing.B) {
	if !hvfAvailable() {
		b.Skip(errNoHvf)
	}
	benchLazyFault(b, "mmaplazy4k")
}

// TestMmapLazyHvf runs mmaplazy linked for 4 KiB pages, which the HVF stub
// runs: its mappings of a non-host file map the one backing, filled on
// demand page by page, and see the file, each other and the supervisor's
// copies as on Linux. A guest page past the file's end faults SIGBUS though
// the 16 KiB host page holding it holds the end.
func TestMmapLazyHvf(t *testing.T) {
	needHvf(t)
	testMmapLazy4k(t, func(*Config) {})
}

// TestMmapLazyRosetta runs the same in the Rosetta host, whose pages are 4
// KiB while the supervisor's backing pages are 16 KiB: a touch of a guest
// page past the file's end inside the backing's last page faults SIGBUS, and
// the pages a touch opens are those the supervisor filled.
func TestMmapLazyRosetta(t *testing.T) {
	testMmapLazy4k(t, func(c *Config) { c.RosettaHost = true })
}

func testMmapLazy4k(t *testing.T, set func(*Config)) {
	exe := guestPath(t, "mmaplazy4k")
	for _, m := range []struct {
		mode  string
		pages int
		want  string
	}{
		{"sparse", 10000, "LAZY-OK"},
		{"private", 4, "LAZY-OK"},
		{"copy", 64, "OOOOOOOO"},
		{"threads", 512, "LAZY-OK"},
		{"regrow", 4, "LAZY-OK"},
		{"exec", 4, "LAZY-OK"},
		{"budget", 4096, "LAZY-OK"},
		{"fixed", 16, "LAZY-OK"},
		{"fixedfill", 64, "LAZY-OK"},
		{"remap", 64, "LAZY-OK"},
		{"execheld", 8, "LAZY-OK"},
		{"fork", 4, "LAZY-OK"},
		{"msyncfork", 4, "LAZY-OK"},
		{"stubmem", 16, "LAZY-OK"},
		{"reuse", 64, "LAZY-OK"},
		{"stoptrunc", 16, "LAZY-OK"},
		{"sigbus", 16, "LAZY-OK"},
		{"trunccross", 16, "LAZY-OK"},
		{"growhole", 4, "LAZY-OK"},
		{"busheld", 4, "LAZY-OK"},
		{"bighole", 4, "LAZY-OK"},
	} {
		t.Run(m.mode, func(t *testing.T) {
			c := patternFS(m.pages)
			runMmapGuestWith(t, exe, c, m.want, set, m.mode)
			switch m.mode {
			case "reuse":
				checkReuse(t, c)
			case "busheld":
				checkNoRewrite(t, c)
				if wbSize(c) != 100 || wbData(c, 0, 1) != "h" {
					t.Fatalf("file %d bytes, %q, want 100 and the store", wbSize(c), wbData(c, 0, 1))
				}
			case "sigbus":
				if n := wbSize(c); n != 100 {
					t.Fatalf("size %d, want 100", n)
				}
			case "sparse":
				if got := wbData(c, 3000*4096, 6); got != "STORED" {
					t.Fatalf("store not written back: %q", got)
				}
				var read int64
				c.file.mu.Lock()
				for _, r := range c.file.reads {
					read += r[1]
				}
				wrote := c.file.wrote
				c.file.mu.Unlock()
				if read > 5*faultAround*bpage {
					t.Fatalf("read %d bytes for 5 touched pages, want at most %d", read, 5*faultAround*bpage)
				}
				if len(wrote) != 1 || wrote[0] != [2]int64{3000 * 4096 &^ (bpage - 1), bpage} {
					t.Fatalf("write-backs %v, want the one stored page", wrote)
				}
			case "copy":
				if got := wbData(c, 50*4096, 8); got != "PIPEDATA" {
					t.Fatalf("file = %q, want PIPEDATA written back", got)
				}
			case "execheld":
				checkWrittenOnce(t, c)
			case "regrow":
				if got := wbData(c, 3*4096, 1); got != "y" {
					t.Fatalf("file page 3 = %q, want the store after the regrow", got)
				}
			}
		})
	}
}
