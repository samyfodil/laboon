package pass_test

import (
	"errors"
	"fmt"
	"syscall"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/bind"
	"github.com/samyfodil/laboon/filesystems/harden"
	"github.com/samyfodil/laboon/filesystems/memfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
)

var errInner = errors.New("the wrapped filesystem answered")

// bare is a filesystem with no optional capability.
type bare struct{ core.FileSystem }

// full is a filesystem with every optional capability, each counting the
// calls that reach it and answering in its own way.
type full struct {
	core.FileSystem
	layer core.FileSystem
	hits  map[string]int
}

func (f *full) hit(name string) { f.hits[name]++ }

func (f *full) RenameExchange(core.Node, string, core.Node, string) error {
	f.hit("RenameExchange")
	return errInner
}
func (f *full) Confined() bool   { f.hit("Confined"); return true }
func (f *full) LooseNames() bool { f.hit("LooseNames"); return true }
func (f *full) LookupPath(core.Node, string) (core.Node, error) {
	f.hit("LookupPath")
	return f.Root(), nil
}
func (f *full) Layer(n core.Node) (core.FileSystem, core.Node) {
	f.hit("Layer")
	return f.layer, f.layer.Root()
}
func (f *full) Persist() error { f.hit("Persist"); return errInner }
func (f *full) Tmpfile(core.Node, core.CreateSpec) (core.Node, core.File, error) {
	f.hit("Tmpfile")
	return nil, nil, errInner
}
func (f *full) BindSocket(core.Node, string, func(string) error) (core.Node, error) {
	f.hit("BindSocket")
	return nil, errInner
}
func (f *full) ReachSocket(core.Node, func(string) error) error {
	f.hit("ReachSocket")
	return errInner
}
func (f *full) StatFS(core.Node) (core.StatFS, error) {
	f.hit("StatFS")
	return core.StatFS{Type: 0x5ca1ab1e}, nil
}
func (f *full) Parent(core.Node) (core.Node, bool) { f.hit("Parent"); return f.Root(), true }
func (f *full) Locate(core.Node) (string, bool)    { f.hit("Locate"); return "", true }
func (f *full) Same(core.Node, core.Node) bool     { f.hit("Same"); return true }
func (f *full) WriteFile(core.Node, string, core.CreateSpec, []byte) (core.Node, error) {
	f.hit("WriteFile")
	return nil, errInner
}
func (f *full) CloneFile(core.Node, string, core.CreateSpec, core.Node) (core.Node, error) {
	f.hit("CloneFile")
	return nil, errInner
}

func answer(err error) string {
	for _, e := range []struct {
		err  error
		name string
	}{
		{errInner, "inner"}, {syscall.EROFS, "EROFS"}, {syscall.EPERM, "EPERM"}, {syscall.EINVAL, "EINVAL"},
		{core.ErrStepwise, "stepwise"}, {core.ErrSocketUnsupported, "nosocket"}, {errors.ErrUnsupported, "unsupported"},
	} {
		if errors.Is(err, e.err) {
			return e.name
		}
	}
	if err != nil {
		return err.Error()
	}
	return "nil"
}

func some[T comparable](v T) string {
	var zero T
	if v == zero {
		return "none"
	}
	return "some"
}

// A capability is one optional capability, called through a wrapper on a
// node of it.
type capability struct {
	name string
	call func(w core.FileSystem, n core.Node) (string, bool)
	// full and bare are what the wrapper answers over a full and a bare
	// filesystem: the wrapped one's answer, and an absent capability's.
	full, bare string
	write      bool // makes or changes something, which a read-only wrapper refuses
}

func as[I any](w core.FileSystem, f func(I) string) (string, bool) {
	i, ok := w.(I)
	if !ok {
		return "", false
	}
	return f(i), true
}

var capabilities = []capability{
	{"RenameExchange", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(x core.ExchangeRenamer) string { return answer(x.RenameExchange(n, "a", n, "b")) })
	}, "inner", "EINVAL", true},
	{"Confined", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(c core.Confined) string { return fmt.Sprint(c.Confined()) })
	}, "true", "false", false},
	{"LooseNames", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(l core.LooseNames) string { return fmt.Sprint(l.LooseNames()) })
	}, "true", "false", false},
	{"LookupPath", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(l core.PathLooker) string { r, err := l.LookupPath(n, "a/b"); return some(r) + " " + answer(err) })
	}, "some nil", "none stepwise", false},
	{"Layer", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(l core.Layered) string { lf, ln := l.Layer(n); return some(lf) + " " + some(ln) })
	}, "some some", "none none", false},
	{"Persist", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(p core.Persister) string { return answer(p.Persist()) })
	}, "inner", "nil", false},
	{"Tmpfile", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(t core.Tmpfiler) string {
			_, _, err := t.Tmpfile(n, core.CreateSpec{Kind: core.Reg})
			return answer(err)
		})
	}, "inner", "unsupported", true},
	{"BindSocket", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(s core.SocketFS) string {
			_, err := s.BindSocket(n, "s", func(string) error { return nil })
			return answer(err)
		})
	}, "inner", "nosocket", true},
	{"ReachSocket", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(s core.SocketFS) string { return answer(s.ReachSocket(n, func(string) error { return nil })) })
	}, "inner", "nosocket", false},
	{"StatFS", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(s core.StatFSer) string {
			st, err := s.StatFS(n)
			return fmt.Sprintf("%x %s", st.Type, answer(err))
		})
	}, "5ca1ab1e nil", "0 unsupported", false},
	{"Parent", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(p core.Parenter) string { pn, ok := p.Parent(n); return some(pn) + fmt.Sprint(" ", ok) })
	}, "some true", "none false", false},
	{"Locate", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(l core.Locator) string { p, ok := l.Locate(n); return fmt.Sprintf("%q %v", p, ok) })
	}, `"" true`, `"" false`, false},
	{"Same", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(s core.Samer) string { return fmt.Sprint(s.Same(n, n)) })
	}, "true", "false", false},
	{"WriteFile", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(f core.WriteFileSystem) string {
			_, err := f.WriteFile(n, "w", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, []byte("x"))
			return answer(err)
		})
	}, "inner", "nil", true},
	{"CloneFile", func(w core.FileSystem, n core.Node) (string, bool) {
		return as(w, func(c core.FileCloner) string {
			_, err := c.CloneFile(n, "c", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, n)
			return answer(err)
		})
	}, "inner", "unsupported", true},
}

type wrapper struct {
	name string
	wrap func(core.FileSystem) core.FileSystem
	ro   bool // makes what it wraps read-only
	dirs bool // keeps the directory versions of what it wraps
}

var wrappers = []wrapper{
	{"harden", func(f core.FileSystem) core.FileSystem { return harden.HardenFS(f) }, false, true},
	{"bind", func(f core.FileSystem) core.FileSystem { return bind.Bind(f, f.Root()) }, false, false},
	{"readonly", readonly.ReadOnly, true, true},
}

// sub is the directory "sub" of inner, as w shows it.
func sub(t *testing.T, inner, w core.FileSystem) core.Node {
	t.Helper()
	if _, err := inner.Create(inner.Root(), "sub", core.CreateSpec{Kind: core.Dir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	n, err := w.Lookup(w.Root(), "sub")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Each wrapper passes every optional capability on: what the wrapped
// filesystem answers, what an absent capability answers where it has none,
// and, for a read-only wrapper, EROFS for a change without asking it.
func TestPassesOn(t *testing.T) {
	for _, wr := range wrappers {
		for _, c := range capabilities {
			t.Run(wr.name+"/"+c.name, func(t *testing.T) {
				f := &full{FileSystem: memfs.NewMemFS(), layer: memfs.NewMemFS(), hits: map[string]int{}}
				w := wr.wrap(f)
				got, ok := c.call(w, sub(t, f, w))
				want, reach := c.full, true
				if wr.ro && c.write {
					want, reach = "EROFS", false
				}
				if !ok || got != want {
					t.Errorf("over a full filesystem: %v %q, want %q", ok, got, want)
				}
				if hit := f.hits[c.name] > 0; hit != reach {
					t.Errorf("the wrapped filesystem was asked: %v, want %v", hit, reach)
				}
				b := bare{memfs.NewMemFS()}
				w = wr.wrap(b)
				got, ok = c.call(w, sub(t, b, w))
				if want = c.bare; wr.ro && c.write {
					want = "EROFS"
				}
				if !ok || got != want {
					t.Errorf("over a bare filesystem: %v %q, want %q", ok, got, want)
				}
			})
		}
	}
}

type gen struct {
	bare
	n *uint64
}

func (g gen) Gen() uint64 { return *g.n }
func (g gen) Touch()      { *g.n++ }

type dirGen struct{ gen }

func (d dirGen) Epoch() uint64        { return 1000 + *d.n }
func (d dirGen) DirGen(string) uint64 { return 2000 + *d.n }

type ownedGen struct{ gen }

func (ownedGen) OwnsNames() {}

type ownedDirGen struct{ dirGen }

func (ownedDirGen) OwnsNames() {}

type roBare struct{ bare }

func (roBare) ReadOnlyMount() {}

type roOwnedDirGen struct{ ownedDirGen }

func (roOwnedDirGen) ReadOnlyMount() {}

// A wrapper is generational, owns its names and is read-only exactly when
// what it wraps is (read-only always, for the read-only wrapper), and its
// generations are the wrapped filesystem's.
func TestPassesMarksOn(t *testing.T) {
	for _, wr := range wrappers {
		for _, mk := range []func(*uint64) core.FileSystem{
			func(*uint64) core.FileSystem { return bare{memfs.NewMemFS()} },
			func(n *uint64) core.FileSystem { return gen{bare{memfs.NewMemFS()}, n} },
			func(n *uint64) core.FileSystem { return dirGen{gen{bare{memfs.NewMemFS()}, n}} },
			func(n *uint64) core.FileSystem { return ownedGen{gen{bare{memfs.NewMemFS()}, n}} },
			func(n *uint64) core.FileSystem { return ownedDirGen{dirGen{gen{bare{memfs.NewMemFS()}, n}}} },
			func(*uint64) core.FileSystem { return roBare{bare{memfs.NewMemFS()}} },
			func(n *uint64) core.FileSystem {
				return roOwnedDirGen{ownedDirGen{dirGen{gen{bare{memfs.NewMemFS()}, n}}}}
			},
		} {
			n := uint64(7)
			inner := mk(&n)
			t.Run(fmt.Sprintf("%s/%T", wr.name, inner), func(t *testing.T) {
				w := wr.wrap(inner)
				ig, isGen := inner.(core.Generational)
				_, isOwned := inner.(core.OwnedNames)
				id, isDir := inner.(core.DirGenerational)
				if _, ok := w.(core.Generational); ok != isGen {
					t.Errorf("Generational: %v, want %v", ok, isGen)
				}
				if _, ok := w.(core.OwnedNames); ok != isOwned {
					t.Errorf("OwnedNames: %v, want %v", ok, isOwned)
				}
				if got, want := core.IsReadOnly(w), core.IsReadOnly(inner) || wr.ro; got != want {
					t.Errorf("read-only: %v, want %v", got, want)
				}
				if wr.ro && readonly.UnwrapFS(w) != inner {
					t.Errorf("UnwrapFS is not the wrapped filesystem")
				}
				d, ok := w.(core.DirGenerational)
				if ok != isGen {
					t.Fatalf("DirGenerational: %v, want %v", ok, isGen)
				}
				if !isGen {
					return
				}
				d.Touch()
				if n != 8 || d.Gen() != ig.Gen() {
					t.Errorf("Touch and Gen: inner at %d, Gen %d", n, d.Gen())
				}
				wantEpoch, wantDir := ig.Gen(), ig.Gen()
				if isDir && wr.dirs {
					wantEpoch, wantDir = id.Epoch(), id.DirGen("x")
				}
				if d.Epoch() != wantEpoch || d.DirGen("x") != wantDir {
					t.Errorf("Epoch %d DirGen %d, want %d %d", d.Epoch(), d.DirGen("x"), wantEpoch, wantDir)
				}
			})
		}
	}
}

// What a wrapper passes on keeps its guarantee: a hardened filesystem denies
// a socket, a device written in bulk and a device in a union's layer, and the
// layer of a read-only one is read-only.
func TestPassesOnGuarded(t *testing.T) {
	f := &full{FileSystem: memfs.NewMemFS(), layer: memfs.NewMemFS(), hits: map[string]int{}}
	h := harden.HardenFS(f, harden.WithNoSocket(), harden.WithNoDevice())
	if _, err := h.(core.SocketFS).BindSocket(h.Root(), "s", func(string) error { return nil }); !errors.Is(err, syscall.EPERM) || f.hits["BindSocket"] > 0 {
		t.Errorf("hardened BindSocket: %v, asked %d", err, f.hits["BindSocket"])
	}
	if _, err := h.(core.WriteFileSystem).WriteFile(h.Root(), "c", core.CreateSpec{Kind: core.Chardev}, nil); !errors.Is(err, syscall.EPERM) || f.hits["WriteFile"] > 0 {
		t.Errorf("hardened WriteFile of a device: %v, asked %d", err, f.hits["WriteFile"])
	}
	lf, ln := h.(core.Layered).Layer(h.Root())
	if _, err := lf.Create(ln, "c", core.CreateSpec{Kind: core.Chardev}); !errors.Is(err, syscall.EPERM) {
		t.Errorf("a device in a hardened layer: %v", err)
	}
	if _, err := lf.Create(ln, "r", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
		t.Errorf("a file in a hardened layer: %v", err)
	}
	r := readonly.ReadOnly(f)
	lf, ln = r.(core.Layered).Layer(r.Root())
	if !core.IsReadOnly(lf) {
		t.Errorf("the layer of a read-only filesystem is not read-only")
	}
	if _, err := lf.Create(ln, "r", core.CreateSpec{Kind: core.Reg}); !errors.Is(err, syscall.EROFS) {
		t.Errorf("a file in a read-only layer: %v", err)
	}
	if c := harden.HardenFS(bare{memfs.NewMemFS()}, harden.WithConfinedLinks()).(core.Confined); !c.Confined() {
		t.Errorf("WithConfinedLinks over a filesystem that is not confined")
	}
}
