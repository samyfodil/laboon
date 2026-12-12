package readonly

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// hits counts the calls that reach a fake.
type hits map[string]int

// fakeNode is a node with the capabilities every node answers, counting the
// calls that reach it; the parts below add the ones a node has or has not.
type fakeNode struct {
	Node
	h *hits
}

func (n fakeNode) Hold() func()    { (*n.h)["Hold"]++; return func() {} }
func (n fakeNode) Follow() func()  { (*n.h)["Follow"]++; return func() {} }
func (n fakeNode) PathBound() bool { return true }
func (n fakeNode) InPlace() bool   { return false }

type fakeCloner struct{ h *hits }

func (c fakeCloner) CloneNode() Node { (*c.h)["CloneNode"]++; return fakeNode{h: c.h} }

type fakeMagic struct{ h *hits }

func (m fakeMagic) MagicLink() (string, bool) { (*m.h)["MagicLink"]++; return "net:[1]", false }

type fakeXattrs struct{ h *hits }

func (x fakeXattrs) Getxattr(string) ([]byte, error)    { (*x.h)["Getxattr"]++; return []byte("v"), nil }
func (x fakeXattrs) Listxattr() ([]byte, error)         { (*x.h)["Listxattr"]++; return []byte("v\x00"), nil }
func (x fakeXattrs) Setxattr(string, []byte, int) error { (*x.h)["Setxattr"]++; return nil }
func (x fakeXattrs) Removexattr(string) error           { (*x.h)["Removexattr"]++; return nil }

// fakeNodes makes a node of each set of the optional node capabilities.
func fakeNodes(n Node, h *hits) []Node {
	b, c, m, x := fakeNode{n, h}, fakeCloner{h}, fakeMagic{h}, fakeXattrs{h}
	return []Node{
		b,
		struct {
			fakeNode
			fakeCloner
		}{b, c},
		struct {
			fakeNode
			fakeMagic
		}{b, m},
		struct {
			fakeNode
			fakeXattrs
		}{b, x},
		struct {
			fakeNode
			fakeCloner
			fakeMagic
		}{b, c, m},
		struct {
			fakeNode
			fakeCloner
			fakeXattrs
		}{b, c, x},
		struct {
			fakeNode
			fakeMagic
			fakeXattrs
		}{b, m, x},
		struct {
			fakeNode
			fakeCloner
			fakeMagic
			fakeXattrs
		}{b, c, m, x},
	}
}

func has[I any](v any) bool { _, ok := v.(I); return ok }

// A read-only node is a Cloner, MagicLinker, ObjectLinker and XattrNode
// exactly when the node it wraps is (an ObjectLinker with a MagicLinker),
// passes on their reads and refuses their changes; it holds, follows and
// answers PathBound and InPlace as the wrapped node does.
func TestNodePassesOn(t *testing.T) {
	m := memfs.NewMemFS()
	for i := range fakeNodes(nil, nil) {
		h := hits{}
		in := fakeNodes(m.Root(), &h)[i]
		t.Run(fmt.Sprintf("%T", in), func(t *testing.T) {
			n := wrap(in)
			if unwrap(n) != in {
				t.Errorf("unwrap is not the wrapped node")
			}
			for _, c := range []struct {
				name     string
				got, has bool
			}{
				{"Cloner", has[Cloner](n), has[Cloner](in)},
				{"MagicLinker", has[MagicLinker](n), has[MagicLinker](in)},
				{"ObjectLinker", has[ObjectLinker](n), has[MagicLinker](in)},
				{"XattrNode", has[XattrNode](n), has[XattrNode](in)},
			} {
				if c.got != c.has {
					t.Errorf("%s: %v, want %v", c.name, c.got, c.has)
				}
			}
			if c, ok := n.(Cloner); ok {
				if cl := c.CloneNode(); h["CloneNode"] != 1 || !has[ro](cl) {
					t.Errorf("CloneNode: asked %d, %T not read-only", h["CloneNode"], cl)
				}
			}
			if ml, ok := n.(MagicLinker); ok {
				if tgt, isPath := ml.MagicLink(); tgt != "net:[1]" || isPath || h["MagicLink"] != 1 {
					t.Errorf("MagicLink: %q %v, asked %d", tgt, isPath, h["MagicLink"])
				}
				if o := n.(ObjectLinker).LinkedObject(); unwrap(o) != in || !has[ro](o) {
					t.Errorf("LinkedObject of a link to no object: %T", o)
				}
			}
			if x, ok := n.(XattrNode); ok {
				if v, err := x.Getxattr("user.a"); err != nil || string(v) != "v" || h["Getxattr"] != 1 {
					t.Errorf("Getxattr: %q %v", v, err)
				}
				if v, err := x.Listxattr(); err != nil || len(v) != 2 || h["Listxattr"] != 1 {
					t.Errorf("Listxattr: %q %v", v, err)
				}
				if err := x.Setxattr("user.a", nil, 0); !errors.Is(err, syscall.EROFS) || h["Setxattr"] != 0 {
					t.Errorf("Setxattr: %v, asked %d", err, h["Setxattr"])
				}
				if err := x.Removexattr("user.a"); !errors.Is(err, syscall.EROFS) || h["Removexattr"] != 0 {
					t.Errorf("Removexattr: %v, asked %d", err, h["Removexattr"])
				}
			}
			Hold(n)()
			Follow(n)()
			if h["Hold"] != 1 || h["Follow"] != 1 || !IsPathBound(n) || WritableInPlace(n) {
				t.Errorf("Hold %d Follow %d PathBound %v InPlace %v", h["Hold"], h["Follow"], IsPathBound(n), WritableInPlace(n))
			}
			if err := n.SetAttr(AttrUpdate{}); !errors.Is(err, syscall.EROFS) {
				t.Errorf("SetAttr: %v", err)
			}
		})
	}
}

// fakeFile is an open file with the capabilities every file answers and the
// ones a read-only file never passes on, counting the calls that reach it;
// the parts below add the ones a file has or has not.
type fakeFile struct {
	File
	h *hits
}

func (f fakeFile) Stream() (*os.File, error)         { (*f.h)["Stream"]++; return nil, nil }
func (f fakeFile) StatFS() (StatFS, error)           { (*f.h)["StatFS"]++; return StatFS{Type: 1}, nil }
func (f fakeFile) Sync() error                       { (*f.h)["Sync"]++; return nil }
func (f fakeFile) DataSync() error                   { (*f.h)["DataSync"]++; return nil }
func (f fakeFile) SeekData(int64) (int64, error)     { (*f.h)["SeekData"]++; return 3, nil }
func (f fakeFile) SeekHole(int64) (int64, error)     { (*f.h)["SeekHole"]++; return 5, nil }
func (f fakeFile) PinNode() func()                   { (*f.h)["PinNode"]++; return func() {} }
func (f fakeFile) Allocate(int64, int64, bool) error { return nil }
func (f fakeFile) PunchHole(int64, int64) error      { return nil }
func (f fakeFile) Append([]byte) (int, int64, error) { return 0, 0, nil }
func (f fakeFile) SetAppend(bool) error              { return nil }

type fakeMapper struct{ h *hits }

func (m fakeMapper) WithMapping(write bool, fn func(MapObject) error) error {
	(*m.h)[fmt.Sprint("WithMapping ", write)]++
	return fn(0)
}

type fakeFxattrs struct{ fakeXattrs }

type fakeDuper struct{ h *hits }

func (d fakeDuper) Dup() (File, error) { (*d.h)["Dup"]++; return fakeFile{h: d.h}, nil }

func fakeFiles(f File, h *hits) []File {
	b, m, x, d := fakeFile{f, h}, fakeMapper{h}, fakeFxattrs{fakeXattrs{h}}, fakeDuper{h}
	return []File{
		b,
		struct {
			fakeFile
			fakeMapper
		}{b, m},
		struct {
			fakeFile
			fakeFxattrs
		}{b, x},
		struct {
			fakeFile
			fakeDuper
		}{b, d},
		struct {
			fakeFile
			fakeMapper
			fakeFxattrs
		}{b, m, x},
		struct {
			fakeFile
			fakeMapper
			fakeDuper
		}{b, m, d},
		struct {
			fakeFile
			fakeFxattrs
			fakeDuper
		}{b, x, d},
		struct {
			fakeFile
			fakeMapper
			fakeFxattrs
			fakeDuper
		}{b, m, x, d},
	}
}

// A file opened read-only is a Mapper, XattrFile and Dup exactly when the
// file it wraps is, lending a read mapping only and refusing xattr changes;
// it passes on the stream, statfs, syncs, holes and node pin, and never the
// capabilities that write (Allocator, Appender, AppendSetter).
func TestFilePassesOn(t *testing.T) {
	for i := range fakeFiles(nil, nil) {
		h := hits{}
		in := fakeFiles(nil, &h)[i]
		t.Run(fmt.Sprintf("%T", in), func(t *testing.T) {
			f := wrapFile(in)
			for _, c := range []struct {
				name     string
				got, has bool
			}{
				{"Mapper", has[Mapper](f), has[Mapper](in)},
				{"XattrFile", has[XattrFile](f), has[XattrFile](in)},
				{"Dup", has[dupFile](f), has[dupFile](in)},
				{"Allocator", has[Allocator](f), false},
				{"Appender", has[Appender](f), false},
				{"AppendSetter", has[AppendSetter](f), false},
			} {
				if c.got != c.has {
					t.Errorf("%s: %v, want %v", c.name, c.got, c.has)
				}
			}
			if m, ok := f.(Mapper); ok {
				if err := m.WithMapping(true, func(MapObject) error { return nil }); !errors.Is(err, syscall.EACCES) || h["WithMapping true"] != 0 {
					t.Errorf("a writable mapping: %v", err)
				}
				if err := m.WithMapping(false, func(MapObject) error { return nil }); err != nil || h["WithMapping false"] != 1 {
					t.Errorf("a read mapping: %v", err)
				}
			}
			if x, ok := f.(XattrFile); ok {
				if v, err := x.Getxattr("user.a"); err != nil || string(v) != "v" || h["Getxattr"] != 1 {
					t.Errorf("Getxattr: %q %v", v, err)
				}
				if err := x.Setxattr("user.a", nil, 0); !errors.Is(err, syscall.EROFS) || h["Setxattr"] != 0 {
					t.Errorf("Setxattr: %v", err)
				}
				if err := x.Removexattr("user.a"); !errors.Is(err, syscall.EROFS) || h["Removexattr"] != 0 {
					t.Errorf("Removexattr: %v", err)
				}
			}
			if d, ok := f.(dupFile); ok {
				nf, err := d.Dup()
				if err != nil || h["Dup"] != 1 {
					t.Fatalf("Dup: %v, asked %d", err, h["Dup"])
				}
				if _, err := nf.WriteAt([]byte("x"), 0); !errors.Is(err, syscall.EROFS) {
					t.Errorf("WriteAt to a Dup: %v", err)
				}
			}
			f.(FifoStreamer).Stream()
			f.(FileStatFSer).StatFS()
			f.(Syncer).Sync()
			f.(Syncer).DataSync()
			f.(HoleSeeker).SeekData(0)
			f.(HoleSeeker).SeekHole(0)
			PinNode(f)()
			for _, name := range []string{"Stream", "StatFS", "Sync", "DataSync", "SeekData", "SeekHole", "PinNode"} {
				if h[name] != 1 {
					t.Errorf("%s reached the file %d times", name, h[name])
				}
			}
			if _, err := f.WriteAt([]byte("x"), 0); !errors.Is(err, syscall.EROFS) {
				t.Errorf("WriteAt: %v", err)
			}
			if err := f.Truncate(0); !errors.Is(err, syscall.EROFS) {
				t.Errorf("Truncate: %v", err)
			}
		})
	}
}
