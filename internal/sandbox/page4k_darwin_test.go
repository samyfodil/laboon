package sandbox

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samyfodil/laboon/oci"
)

// TestPage4K runs a guest linked for 4 KiB pages (testdata/page4k.c). Its
// segments are not congruent modulo the arm64 host's 16 KiB page, so there it
// runs in the VM, whose pages are Linux's 4 KiB; an x86-64 host process has
// 4 KiB pages of its own. Either way the guest sees 4 KiB pages and their
// protection.
func TestPage4K(t *testing.T) {
	needLowGuest(t)
	root, exe := guestRoot(t, "page4k+musl")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "pagesize=4096\n") || !strings.Contains(out.String(), "page4k fails=0") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

// TestShmForkHvf runs shmfork (testdata/shmfork.c), linked for 4 KiB pages
// (shmfork4k), in the VM: a SysV attachment maps the segment's file shared, a
// fork child keeps it shared both ways and counts in shm_nattch, and its
// unmap, exit or exec detaches it.
func TestShmForkHvf(t *testing.T) {
	needHvf(t)
	root, exe := guestRoot(t, "shmfork4k")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "pagesize=4096\n") || !strings.Contains(out.String(), "ALL OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

// TestShmVmasHvf runs shmvma (testdata/shmvma.c), linked for 4 KiB pages
// (shmvma4k), in the VM: shm_nattch counts each mapping of an attachment as
// Linux counts its VMAs.
func TestShmVmasHvf(t *testing.T) {
	needHvf(t)
	root, exe := guestRoot(t, "shmvma4k")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "ALL OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

// TestVmaSplitHvf runs vmasplit (testdata/vmasplit.c), linked for 4 KiB
// pages (vmasplit4k), in the VM: mlock and the advice that set a mapping's
// flags split and merge its maps entries as Linux's VMAs.
func TestVmaSplitHvf(t *testing.T) {
	needHvf(t)
	root, exe := guestRoot(t, "vmasplit4k")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "ALL OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

// TestAuxIDsHvf runs auxids (testdata/auxids.c), linked for 4 KiB pages, in
// the VM: the auxv carries the ids and AT_SECURE the supervisor computed for
// each exec, a set-id one too.
func TestAuxIDsHvf(t *testing.T) {
	needHvf(t)
	root, exe := guestRoot(t, "auxids+musl")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "ALL OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

// TestExecFnHvf runs execfn (testdata/execfn.c), linked for 4 KiB pages, in
// the VM: AT_EXECFN names the filename each exec was given.
func TestExecFnHvf(t *testing.T) {
	needHvf(t)
	runExecFn(t, "execfn4k+musl")
}

// TestPage4KDynamic runs page4k as a dynamic PIE in Alpine, linked for 4 KiB
// pages with a library linked so too: ld-musl maps both at 4 KiB. A shell execs
// into it, and it execs back out into the shell's busybox, linked for the
// host's pages.
func TestPage4KDynamic(t *testing.T) {
	needLowGuest(t)
	root := alpineRoot(t)
	copyGuest(t, filepath.Join(root, "usr/lib/libm5k.so"), "libm5k.so")
	copyGuest(t, filepath.Join(root, "bin/page4kdyn"), "page4kdyn")
	code, out, errs := runIn(t, root, "/bin/sh", "sh", "-c", "/bin/page4kdyn /bin/echo back out; echo status $?")
	if code != 0 || !strings.Contains(out, "pagesize=4096\n") || !strings.Contains(out, "page4k fails=0\nback out\nstatus 0\n") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// TestPage4KDynamicLazy is TestPage4KDynamic with its library a non-host
// file: ld-musl maps the library's 4 KiB segments, out of step with the arm64
// host's 16 KiB pages, and they are filled on demand, its code too.
func TestPage4KDynamicLazy(t *testing.T) {
	needLowGuest(t)
	root := alpineRoot(t)
	copyGuest(t, filepath.Join(root, "bin/page4kdyn"), "page4kdyn")
	lib, err := os.ReadFile(guestPath(t, "libm5k.so"))
	if err != nil {
		t.Fatal(err)
	}
	c := newWBFS(len(lib))
	copy(c.file.data, lib)
	dir := filepath.Join(root, "lazylib")
	os.RemoveAll(dir)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/data/f", filepath.Join(dir, "libm5k.so")); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCfg(t, root, func(cfg *Config) {
		cfg.Mounts = []Mount{{Guest: "/data", FS: c}}
		cfg.Env = append(cfg.Env, "LD_LIBRARY_PATH=/lazylib")
	}, "/bin/page4kdyn", "page4kdyn")
	if code != 0 || !strings.Contains(out, "pagesize=4096\n") || !strings.Contains(out, "page4k fails=0\n") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// TestX64Dynamic runs Alpine's dynamically linked x86-64 busybox and apk,
// whichever the host's architecture: an x86-64 guest sees 4 KiB pages, and
// ld-musl maps its libraries at 4 KiB.
func TestX64Dynamic(t *testing.T) {
	f, err := os.Open(fetchPinned(t, alpinePins["amd64"][0]))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	root := t.TempDir()
	if err := oci.Unpack(gunzip(t, f), root, 1<<30); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runIn(t, root, "/bin/busybox", "sh", "-c", "getconf PAGESIZE; apk --version")
	if code != 0 || !strings.HasPrefix(out, "4096\napk-tools 2.14") || !strings.Contains(out, "x86_64") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// TestImageRWX runs a program whose PT_LOAD segments are all
// read+write+execute, which Linux maps as asked: its code stores into its
// data, from threads and a fork child too. With RejectRWX it does not load.
func TestImageRWX(t *testing.T) {
	for _, name := range []string{"signals", "signals+musl"} {
		root, prog := guestRoot(t, name)
		rwxImage(t, filepath.Join(root, prog))
		for _, reject := range []bool{false, true} {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			var o bytes.Buffer
			code, err := Run(ctx, prog, Config{Args: []string{"signals"}, RootFS: HostRoot(root), Stdout: &o, Stderr: &o, RejectRWX: reject})
			cancel()
			ran := err == nil && code == 0 && !strings.Contains(o.String(), "FAIL") && strings.Contains(o.String(), "done fails=0")
			if ran == reject {
				t.Errorf("%s reject=%v: code=%d err=%v\n%s", name, reject, code, err, o.String())
			}
		}
	}
}

// rwxImage makes every PT_LOAD of the ELF at path read+write+execute.
func rwxImage(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	phoff := binary.LittleEndian.Uint64(b[0x20:])
	phentsize := uint64(binary.LittleEndian.Uint16(b[0x36:]))
	for i, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			binary.LittleEndian.PutUint32(b[phoff+uint64(i)*phentsize+4:], uint32(elf.PF_R|elf.PF_W|elf.PF_X))
		}
	}
	if err := os.WriteFile(path, b, 0o755); err != nil {
		t.Fatal(err)
	}
}
