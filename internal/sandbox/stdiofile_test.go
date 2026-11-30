package sandbox

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// A caller's stdio redirected to a regular file is the guest's open file, as a
// child's is on Linux: fstat, lseek, ftruncate, pread/pwrite and O_APPEND act
// on it, and its offset is the caller's open file description's, shared by
// 2>&1, by fork and dup, and not by two opens of one file. /dev/stdout opens a
// new description of it.
func TestStdioRegularFile(t *testing.T) {
	exe := guestPath(t, "stdiofile")
	dir := t.TempDir()
	n := 0
	open := func(t *testing.T, flag int, content string) (*os.File, string) {
		t.Helper()
		n++
		name := filepath.Join(dir, string(rune('a'+n)))
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(name, flag, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f, name
	}
	run := func(t *testing.T, mode string, cfg Config) {
		t.Helper()
		cfg.Args = []string{"stdiofile", mode}
		code, err := Run(context.Background(), exe, cfg)
		if err != nil || code != 0 {
			t.Fatalf("%s: code %d err %v", mode, code, err)
		}
	}
	expect := func(t *testing.T, f *os.File, name, content string, off int64) {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil || string(b) != content {
			t.Fatalf("content %q, want %q (%v)", b, content, err)
		}
		if o, err := f.Seek(0, io.SeekCurrent); err != nil || o != off {
			t.Fatalf("caller's offset %d, want %d (%v)", o, off, err)
		}
	}

	t.Run("out", func(t *testing.T) {
		f, name := open(t, os.O_WRONLY, "")
		if _, err := f.WriteString("pre\n"); err != nil {
			t.Fatal(err)
		}
		run(t, "out", Config{Stdout: f})
		expect(t, f, name, "Zre\nabcd\x00\x00!", 11)
		if _, err := f.WriteString("post"); err != nil {
			t.Fatal(err)
		}
		expect(t, f, name, "Zre\nabcd\x00\x00!post", 15)
	})
	t.Run("append", func(t *testing.T) {
		f, name := open(t, os.O_WRONLY|os.O_APPEND, "pre\n")
		run(t, "append", Config{Stdout: f})
		expect(t, f, name, "pre\nx", 5)
	})
	t.Run("shared", func(t *testing.T) {
		f, name := open(t, os.O_WRONLY, "")
		run(t, "shared", Config{Stdout: f, Stderr: f})
		expect(t, f, name, "abcde", 5)
	})
	t.Run("shareddup", func(t *testing.T) {
		f, name := open(t, os.O_WRONLY, "")
		f2, e := dupFd(hostFd(f), name)
		if e != 0 {
			t.Fatal(e)
		}
		defer f2.Close()
		run(t, "shared", Config{Stdout: f, Stderr: f2})
		expect(t, f, name, "abcde", 5)
	})
	t.Run("apart", func(t *testing.T) {
		f, name := open(t, os.O_WRONLY, "")
		f2, err := os.OpenFile(name, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f2.Close()
		run(t, "apart", Config{Stdout: f, Stderr: f2})
		expect(t, f, name, "baaa", 4)
		expect(t, f2, name, "baaa", 1)
	})
	t.Run("in", func(t *testing.T) {
		f, name := open(t, os.O_RDONLY, "0123456789")
		if _, err := f.Seek(2, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		run(t, "in", Config{Stdin: f})
		expect(t, f, name, "0123456789", 8)
	})
	t.Run("reopen", func(t *testing.T) {
		f, name := open(t, os.O_WRONLY, "hello world\n")
		if _, err := f.Seek(3, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		run(t, "reopen", Config{Stdout: f})
		expect(t, f, name, "XY", 3)
	})
}
