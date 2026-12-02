package sandbox

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// codeRemap matches btimain's traced MAP_PRIVATE|MAP_FIXED file mapping with
// prot PROT_READ|PROT_EXEC, and PROT_BTI when the host has BTI.
var codeRemap = regexp.MustCompile(`\] mmap\(0x[0-9a-f]+, (0x[0-9a-f]+|\d+), 0x(5|15), 0x12, `)

// glibc maps each BTI library's code a second time with PROT_BTI added, on a
// host that has BTI; btimain remap does the same on any host. The code is
// already rewritten and unchanged, so it must not be rewritten again (each
// rewrite also takes a new trampoline chunk).
func TestBTIRemapKeepsRewrittenCode(t *testing.T) {
	rewrites := map[bool]int{}
	for _, bti := range []bool{false, true} {
		var flags []string
		if bti {
			flags = []string{"-mbranch-protection=standard", "-Wl,-z,force-bti"}
		}
		root := t.TempDir()
		lib, exe := filepath.Join(root, "lib", "libbti.so"), filepath.Join(root, "btimain")
		if err := os.Mkdir(filepath.Dir(lib), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, c := range [][]string{
			append([]string{"-O2", "-fPIC", "-shared", "-o", lib, "../../testdata/btilib.c"}, flags...),
			append([]string{"-O2", "-o", exe, "../../testdata/btimain.c", "-L" + filepath.Dir(lib), "-lbti", "-Wl,-rpath,/lib"}, flags...),
		} {
			if b, err := exec.Command("gcc", c...).CombinedOutput(); err != nil {
				t.Fatalf("gcc: %v\n%s", err, b)
			}
		}
		withLibs(t, root, exe)
		args := []string{"btimain"}
		if bti {
			args = append(args, "remap")
		}
		var o, trace bytes.Buffer
		code, err := Run(context.Background(), "/btimain", Config{Args: args, Stdout: &o, Stderr: &o, Trace: &trace, RootFS: HostRoot(root)})
		if err != nil || code != 0 || o.String() != "bti_add=5\n" {
			t.Fatalf("bti=%v: code=%d err=%v out=%q", bti, code, err, o.String())
		}
		if bti && !codeRemap.MatchString(trace.String()) {
			t.Fatalf("no code remap in the trace")
		}
		rewrites[bti] = strings.Count(trace.String(), "rewriting code at")
	}
	if rewrites[true] != rewrites[false] {
		t.Fatalf("code rewrites: %d with BTI, %d without", rewrites[true], rewrites[false])
	}
}
