//go:build windows

package sandbox

import (
	"debug/elf"
	"encoding/binary"
	"io"
	"os"
	"slices"
	"unsafe"

	"github.com/samyfodil/laboon/stub/vdso"
	"golang.org/x/sys/windows"
)

// vdsoImage is the vDSO (stub/vdso) of the guest's architecture.
func vdsoImage() []byte {
	if elfMachine == elf.EM_AARCH64 {
		return vdso.ARM64
	}
	return vdso.AMD64
}

// The stub owns guest memory (stub/windows/mem.zig) and asks the supervisor
// only for file contents: lcMapFill fills private anonymous memory from a
// file, lcMapSection makes a section for a shared mapping and duplicates it
// into the stub. An executable private mapping is filled with its code
// rewritten: lcCodeSize sizes the trampolines, which the stub then places in
// branch range, and lcMapCode writes both.
const (
	lcMapFill     = 0x4c430020 // (fd, off, len, addr) -> 0
	lcMapSection  = 0x4c430021 // (fd or -1, off, len, prot) -> section handle in the stub (0 when no byte of the file is past off), key in args[0], section size in args[1], a handle of a host file in the stub in args[2] (else 0)
	lcSyncBacking = 0x4c430036 // (key): msync of a non-host file's MAP_SHARED mapping; write its backing back to the file
	lcDropBacking = 0x4c430037 // (key): a MAP_SHARED mapping of a non-host file is unmapped; release its backing
	lcDropName    = 0x4c43003a // (name): the stub's last mapping of the file it names is unmapped
	lcCodeSize    = 0x4c430023 // (fd, off, len, addr) -> trampoline bytes
	lcMapCode     = 0x4c430024 // (fd, off, len, addr, n) -> 0, the n trampoline areas (base, size) in the slot scratch
	lcIdregs      = 0x4c430035 // () -> the guest's ID_AA64ISAR0/1/2 in args[0..2] (arm64)
	// vdsoFD is the file a code mapping of the guest's vDSO names: the stub
	// maps it at start (stub/windows/mem.zig mapVdso), and a guest fd, an
	// int, never is.
	vdsoFD = 1 << 32

	brkMax = 1 << 30 // the brk reservation after the image
	// brkGap is left free between the image and its brk area: the arm64 stub
	// puts a resume page there, in branch range of the image's code.
	brkGap = allocGran
)

// mapFile returns the open file a file mapping of guest fd reads.
func (g *wguest) mapFile(dg *dguest, fd uint64) (*dfile, lxErrno) {
	d, ok := dg.ft.get(int(fd))
	if !ok || d.fx.opath {
		return nil, lxEBADF
	}
	if d.fx.hasFlags && d.fx.oflags&lxOAccmod == lxOWronly {
		return nil, lxEACCES
	}
	if d.mq != nil {
		return nil, lxENODEV
	}
	if d.nonHost() { // a non-host regular file (in-memory, user-defined, network)
		return d, 0
	}
	if _, ok := d.ops.(devOps); ok {
		if d.isZeroDev() {
			return d, 0 // anonymous memory
		}
		return nil, lxENODEV
	}
	if !d.held() {
		return nil, lxEBADF
	}
	if d.vf == nil {
		return nil, lxENODEV
	}
	return d, 0
}

// mapName puts in the reply's args[5] the id /proc/<pid>/maps lists the
// mapping of guest fd just made (r, its result) by: the file's, or 0 for
// memory no file names (anonymous, /dev/zero, the vDSO), with nameNoExec for
// a file on a noexec mount. A host-backed file
// is held under that id, shared or private, as a Linux VMA holds its file,
// until the stub's last mapping of it goes (lcDropName).
func (g *wguest) mapName(dg *dguest, fd uint64, r int64) int64 {
	dg.ch.page.args[5] = 0
	if r < 0 || fd > 1<<31 {
		return r
	}
	if d, ok := dg.ft.get(int(fd)); ok && !d.isZeroDev() {
		dg.mp.mu.Lock()
		id := dg.fileNameID(d)
		dg.ch.page.args[5] = id
		if !d.nonHost() {
			dg.mp.holdFileLocked(id, d)
		}
		dg.mp.mu.Unlock()
		if dg.noexecDesc(d) {
			dg.ch.page.args[5] |= nameNoExec
		}
	}
	return r
}

// nameNoExec marks the name of a mapping of a file on a noexec mount, which
// mprotect may not make executable (stub/windows/mem.zig takeNoexec).
const nameNoExec = 1 << 62

// dropName lets go of the file the stub's mappings named id held, once the
// last of them is gone.
func (dg *dguest) dropName(id uint64) int64 {
	dg.mp.mu.Lock()
	h := dg.mp.unholdFileLocked(id)
	dg.mp.mu.Unlock()
	dropHolds(h)
	return 0
}

// mapFill fills private anonymous memory at addr from [off, off+n) of guest
// fd's file. With lazy set, a non-host file is not copied: the reply is the
// section of a copy-on-write mapping of its backing instead (backingSection),
// which the stub maps in the memory's place.
func (g *wguest) mapFill(dg *dguest, fd, off, n, addr, lazy uint64) int64 {
	dg.ch.page.args[4] = 0
	if lazy == 0 && dg.noexecFd(fd) {
		return sErr(lxEPERM) // an executable mapping of a file on a noexec mount
	}
	d, e := g.mapFile(dg, fd)
	if e != 0 {
		return sErr(e)
	}
	if d.isZeroDev() {
		return 0 // the stub's fresh memory is already zero
	}
	if lazy != 0 && d.nonHost() {
		dg.ch.page.args[2], dg.ch.page.args[3] = 0, 0
		return g.backingSection(dg, d, off, n, true)
	}
	buf := make([]byte, min(n, 1<<20))
	for done := uint64(0); done < n; {
		k, err := dg.kread(d, buf[:min(uint64(len(buf)), n-done)], int64(off+done), false)
		if k > 0 {
			if g.sp.writeMem(addr+done, buf[:k]) != nil {
				return sErr(lxEFAULT)
			}
			done += uint64(k)
		}
		if err == io.EOF || k == 0 {
			break // the rest stays zero, as past EOF on Linux
		}
		if err != nil {
			return sErr(osErrno(err))
		}
	}
	return 0
}

// mapSection makes the section of a shared mapping: of guest fd's file, or
// (fd = -1) of n bytes of anonymous memory. The reply's args[0] is the key
// shared futexes on it are matched by, args[1] the section's size: a file
// mapping may run past the end of the file, and the stub reserves the part
// the section does not hold. With nothing of the file past off there is no
// section, and the reply is 0. args[3] is 1 when the guest may make the
// mapping writable: the memory is anonymous or the descriptor writable, as
// Linux allows mprotect(PROT_WRITE) of a shared mapping.
func (g *wguest) mapSection(dg *dguest, fd, off, n, prot uint64) int64 {
	var sec windows.Handle
	var key, size uint64
	var err error
	dg.ch.page.args[2], dg.ch.page.args[3], dg.ch.page.args[4] = 0, 0, 0
	if prot&lxProtExec != 0 && fd != ^uint64(0) && dg.noexecFd(fd) {
		return sErr(lxEPERM)
	}
	if fd != ^uint64(0) {
		if d, e := g.mapFile(dg, fd); e != 0 {
			return sErr(e)
		} else if d.isZeroDev() {
			fd = ^uint64(0) // a shared mapping of /dev/zero is shared anonymous memory
		}
	}
	if fd == ^uint64(0) {
		sec, err = windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, uint32(n>>32), uint32(n), nil)
		key, size = sectionKeys.Add(1), n
		dg.ch.page.args[3] = 1
	} else {
		d, e := g.mapFile(dg, fd)
		if e != 0 {
			return sErr(e)
		}
		if prot&lxProtWrite != 0 && !d.writable() {
			return sErr(lxEACCES)
		}
		page := uint32(windows.PAGE_READONLY)
		if d.writable() {
			page = windows.PAGE_READWRITE
			dg.ch.page.args[3] = 1
		}
		if d.nonHost() {
			// One mapped executable is filled whole by the stub and runs as
			// its shadows of the backing (stub/windows/mem.zig), which the
			// supervisor's writes to the file cool (modified).
			return g.backingSection(dg, d, off, n, false)
		} else {
			// The section reaches only as far into the file as the view does:
			// one spanning the whole of a large sparse file is beyond the kernel
			// (.NET maps slices of a 2 TiB memfd), and one longer than the file
			// would grow it.
			var r int64
			ok, merr := d.withMapObject(d.writable(), func(fd int) error {
				r = g.mapHostSection(dg, windows.Handle(fd), off, n, prot, page)
				return nil
			})
			switch {
			case !ok:
				return sErr(lxENODEV)
			case merr != nil:
				return sErr(osErrno(merr))
			}
			return r
		}
	}
	if err != nil {
		return sErr(osErrno(err))
	}
	return g.sectionToStub(dg, sec, key, size)
}

// backingSection makes the section of a mapping of [off, off+n) of d, a
// non-host file (in-memory, user-defined, network), whose bytes the guest
// never touches in the real file. Every mapping of the vnode, shared or
// private, maps the one per-vnode backing (sharedback.go), filled on demand
// (pager.go): a shared one so every mapping and fork child is coherent and its
// stores are written back to the file, a private one copy-on-write, so it sees
// the file's changes until it stores to a page, as Linux's does. Its pages
// start closed in the stub, which asks lcPager to fill and open them. A
// reader's or a private mapping's section and file are read-only.
//
// The backing file is as long as the file, and the mapping is made as a host
// file's is: the section reaches only as far as the file, and the stub holds
// the backing file for the part past its end, which raises SIGBUS until the
// file grows to reach it (eofGrow). args[4] is 1: the mapping is lazy.
func (g *wguest) backingSection(dg *dguest, d *dfile, off, n uint64, private bool) int64 {
	sb, e := dg.sharedBackingWindows(d)
	if e != 0 {
		return sErr(e)
	}
	write := d.writable() && !private
	page := uint32(windows.PAGE_READONLY)
	if write {
		page = windows.PAGE_READWRITE
		dg.ch.page.args[3] = 1
	}
	h := windows.Handle(sb.f.Fd())
	if e := g.fileToStub(dg, h, write); e != 0 {
		dg.dfs.release(sb, 1) // the mapping did not take: undo the reservation
		return sErr(e)
	}
	dg.mp.recordBacking(sb) // so the stub's msync/munmap and faults reach it
	dg.mp.hadLazy.Store(true)
	dg.ch.page.args[4] = 1
	fend := min(off+n, uint64(sb.size0()))
	if fend <= off {
		dg.ch.page.args[0], dg.ch.page.args[1] = sb.key, fend
		return 0
	}
	sec, err := windows.CreateFileMapping(h, nil, page, uint32(fend>>32), uint32(fend), nil)
	if err != nil {
		dg.mp.unrecordBacking(sb) // the mapping did not take: undo the reservation
		dg.dfs.release(sb, 1)
		return sErr(osErrno(err))
	}
	return g.sectionToStub(dg, sec, sb.key, fend)
}

// mapHostSection makes the section for a mapping of [off, off+n) of host file
// h, which the file lends for this call alone, and hands it to the stub.
func (g *wguest) mapHostSection(dg *dguest, h windows.Handle, off, n, prot uint64, page uint32) int64 {
	var sec windows.Handle
	var key, size uint64
	var err error
	var fi windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &fi); err != nil {
		return sErr(osErrno(err))
	}
	end := min(off+n, uint64(fi.FileSizeHigh)<<32|uint64(fi.FileSizeLow))
	// The stub holds the file too: the part of the mapping past the
	// file's end maps once the file reaches it, and the views go
	// for a truncate (detachFile).
	if e := g.fileToStub(dg, h, true); e != 0 {
		return sErr(e)
	}
	sec, err = windows.CreateFileMapping(h, nil, page, uint32(end>>32), uint32(end), nil)
	if err == windows.ERROR_FILE_INVALID { // an empty file
		dg.ch.page.args[0], dg.ch.page.args[1] = futexFileKey(h), 0
		return 0
	}
	if err == nil {
		if size, err = sectionSize(sec); err == nil && size <= off {
			windows.CloseHandle(sec)
			dg.ch.page.args[0], dg.ch.page.args[1] = futexFileKey(h), size
			return 0
		}
		if err != nil {
			windows.CloseHandle(sec)
		}
	}
	key = futexFileKey(h)
	if prot&lxProtExec != 0 {
		dg.codeKey(key) // its writes reach the stubs' shadows of its pages
	}
	if err != nil {
		return sErr(osErrno(err))
	}
	return g.sectionToStub(dg, sec, key, size)
}

// sectionToStub hands section sec, of key and size, to g's stub.
func (g *wguest) sectionToStub(dg *dguest, sec windows.Handle, key, size uint64) int64 {
	dg.ch.page.args[0], dg.ch.page.args[1] = key, size
	var h windows.Handle
	var err error
	// Inheritable, so a fork child can map what survives a partial munmap.
	err = windows.DuplicateHandle(windows.CurrentProcess(), sec, g.sp.proc, &h, 0, true,
		windows.DUPLICATE_SAME_ACCESS|windows.DUPLICATE_CLOSE_SOURCE)
	if err != nil {
		windows.CloseHandle(sec)
		return sErr(osErrno(err))
	}
	return int64(h)
}

// sharedBackingWindows returns the one host object every mapping of d's vnode
// maps: a sparse temp file as long as the content, filled on demand
// (pager.go). A file-backed section over it is coherent across opens and fork
// children, and sharedback.go writes its stores back to the file. Windows
// cannot unlink an open file, so the path is kept and removed on release. Every
// mapping of the vnode uses the same shared-futex key.
func (dg *dguest) sharedBackingWindows(d *dfile) (*shBacking, lxErrno) {
	fs := dg.dfs
	id := d.vn.ID()
	fs.shMu.Lock()
	defer fs.shMu.Unlock()
	if sb := fs.mapBackingLocked(d.vn); sb != nil {
		if err := sb.mapFor(d); err != nil {
			return nil, osErrno(err)
		}
		sb.reserve(1) // the mapping about to be made keeps it live (held under shMu, race-free vs evict)
		return sb, 0
	}
	a, err := d.vn.Stat()
	if err != nil {
		return nil, osErrno(err)
	}
	tf, err := os.CreateTemp("", "lc-shmem")
	if err != nil {
		return nil, osErrno(err)
	}
	fail := func(err error) (*shBacking, lxErrno) {
		tf.Close()
		os.Remove(tf.Name())
		return nil, osErrno(err)
	}
	var got uint32
	if err := windows.DeviceIoControl(windows.Handle(tf.Fd()), windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &got, nil); err != nil {
		return fail(err)
	}
	if err := tf.Truncate(a.Size); err != nil {
		return fail(err)
	}
	sb, err := newShBacking(d, tf, a.Size, a.Size)
	if err != nil {
		return fail(err)
	}
	sb.lazy = true
	sb.path, sb.key = tf.Name(), futexFileKey(windows.Handle(tf.Fd()))
	sb.closePast = func(off int64) {
		fs.pc.noForks(func() { sb.askStubs(sb.stubUsers(nil), off, 1<<62, lazyCut) })
	}
	sb.reserve(1) // as above
	fs.putBacking(id, sb)
	return sb, 0
}

// resizeLocked makes the backing object hold size bytes. A view of it keeps
// Windows from cutting it, so a shrink zeroes the object past the end and
// keeps its length (the pages there deallocated: it is sparse); the pager
// faults SIGBUS past the end, and the caller has every mapping close its open
// pages there (closePast). sb.mu held.
func (sb *shBacking) resizeLocked(size int64) (bool, error) {
	if size >= sb.size || !sb.lazy {
		if err := sb.f.Truncate(size); err != nil {
			return false, err
		}
		sb.size = size
		return false, nil
	}
	z := struct{ off, end int64 }{size, sb.size}
	var got uint32
	if err := windows.DeviceIoControl(windows.Handle(sb.f.Fd()), windows.FSCTL_SET_ZERO_DATA, (*byte)(unsafe.Pointer(&z)), uint32(unsafe.Sizeof(z)), nil, 0, &got, nil); err != nil {
		return false, err
	}
	return true, nil
}

// backingRef is one address space's hold on a shared backing: the backing and
// how many of its mappings this address space made (one per mapping of the
// file). The backing is reserved by that many and released (and evicted once
// nothing maps it) as each mapping is unmapped or the address space is torn down.
type backingRef struct {
	sb   *shBacking
	refs int
}

// recordBacking notes that this address space maps sb (already reserved by one
// more in sharedBackingWindows), keyed by its shared-futex key, so the stub's
// msync and munmap of the mapping reach it.
func (m *memProc) recordBacking(sb *shBacking) {
	m.mu.Lock()
	if r := m.backing[sb.key]; r != nil {
		r.refs++
	} else {
		m.backing[sb.key] = &backingRef{sb: sb, refs: 1}
	}
	m.mu.Unlock()
}

// unrecordBacking takes back a recordBacking whose mapping did not take.
func (m *memProc) unrecordBacking(sb *shBacking) {
	m.mu.Lock()
	if r := m.backing[sb.key]; r != nil {
		if r.refs--; r.refs == 0 {
			delete(m.backing, sb.key)
		}
	}
	m.mu.Unlock()
}

// syncBacking writes the backing of a msynced mapping back to its file now, not
// only at teardown; a key that is not a backing (a host-file mapping) is ignored.
func (dg *dguest) syncBacking(key, lo, hi uint64) int64 {
	m := dg.mp
	m.mu.Lock()
	r := m.backing[key]
	m.mu.Unlock()
	if r == nil {
		return 0
	}
	r.sb.rearmAcross(m, int64(lo), int64(hi))
	if r.sb.syncRange(int64(lo), int64(hi)) != nil {
		return sErr(lxEIO)
	}
	return 0
}

// dropBacking releases this address space's mappings of a backing once the
// stub's last view or past-the-end region of it is unmapped, writing it back and
// evicting it once nothing maps it.
func (dg *dguest) dropBacking(key uint64) int64 {
	m := dg.mp
	m.mu.Lock()
	r := m.backing[key]
	delete(m.backing, key)
	if r != nil {
		m.letGoLocked(key, r.sb)
	}
	m.mu.Unlock()
	if r != nil {
		dg.dfs.release(r.sb, int64(r.refs))
	}
	return 0
}

// forkBacking gives a fork child this address space's backings and reserves them
// again, so one the parent unmaps is not freed while the child still maps it.
func (m *memProc) forkBacking(parent *memProc) {
	parent.mu.Lock()
	defer parent.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, r := range parent.backing {
		m.backing[key] = &backingRef{sb: r.sb, refs: r.refs}
		r.sb.reserve(int64(r.refs))
	}
	parent.forkFilesLocked(m)
	parent.adoptHeld(m)
	m.hadLazy.Store(parent.hadLazy.Load())
}

// dropBackings releases every backing and file this address space held, at
// teardown.
func (m *memProc) dropBackings(fs *dfs) {
	m.mu.Lock()
	refs := m.backing
	for key, r := range refs {
		m.letGoLocked(key, r.sb)
	}
	m.backing = map[uint64]*backingRef{}
	files := m.takeFilesLocked()
	m.mu.Unlock()
	dropHolds(files...)
	for _, r := range refs {
		fs.release(r.sb, int64(r.refs))
	}
}

var procNtQuerySection = modNtdll.NewProc("NtQuerySection")

// sectionSize returns the size of section sec.
func sectionSize(sec windows.Handle) (uint64, error) {
	var info struct { // SECTION_BASIC_INFORMATION
		base  uintptr
		attrs uint32
		size  int64
	}
	if st, _, _ := procNtQuerySection.Call(uintptr(sec), 0, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 0); st != 0 {
		return 0, ntErr("query section", st)
	}
	return uint64(info.size), nil
}

// codeImage is the ELF behind d for rewriting: the host file, or a non-host
// file (in-memory, user-defined, network) read whole through its ReaderAt. A
// host file keeps its identity so the plan cache finds it again; a non-host
// file has none and is analyzed by its content instead.
func (g *wguest) codeImage(d *dfile) (imageSrc, error) {
	if !d.nonHost() {
		info, err := d.vf.Stat()
		if err != nil {
			return imageSrc{}, err
		}
		id, ok := infoIdentity(info)
		return imageSrc{r: d.vf, id: id, hasID: ok}, nil
	}
	b, err := io.ReadAll(io.NewSectionReader(d.vf, 0, 1<<62))
	if err != nil {
		return imageSrc{}, err
	}
	return imageSrc{data: b}, nil
}

// codeFill reads the part of [off, off+n) of guest fd's file the file holds
// and rewrites the parts its executable segments cover, as mapped at addr
// with its trampolines in areas. It returns the bytes, each area's contents
// and where traps were left, and a release for the bytes; with no area, every
// site traps. The rest of the mapping is the stub's fresh zeros. The bytes
// flow through the supervisor (d.readAt), so a non-host file's code is
// rewritten and mapped like a host file's without the stub ever touching the
// backing.
func (g *wguest) codeFill(dg *dguest, fd, off, n, addr uint64, areas []trampArea) (buf []byte, tr [][]byte, traps []uint64, release func(), e lxErrno) {
	release = func() {}
	defer func() {
		if e != 0 {
			release()
		}
	}()
	var d *dfile
	var img []byte
	if fd == vdsoFD {
		img = vdsoImage()
		if off != 0 || uint64(len(img)) > n {
			return nil, nil, nil, release, lxEINVAL
		}
		buf = slices.Clone(img)
	} else {
		if d, e = g.mapFile(dg, fd); e != 0 {
			return nil, nil, nil, release, e
		}
		size, err := d.size0()
		if err != nil {
			return nil, nil, nil, release, osErrno(err)
		}
		if buf, release, err = codeView(d, off, uint64(codeSpan(size, int64(off), n))); err != nil {
			return nil, nil, nil, func() {}, osErrno(err)
		}
	}
	if g.cfg.NoRewrite && !rewritesRawSyscalls {
		return buf, nil, nil, release, 0
	}
	src := imageSrc{data: img}
	if d != nil {
		var serr error
		if src, serr = g.codeImage(d); serr != nil {
			return nil, nil, nil, release, osErrno(serr)
		}
	}
	f, err := elf.NewFile(src.reader())
	if err != nil || f.Machine != elfMachine {
		return nil, nil, nil, release, lxENOEXEC // not an image of ours: the stub maps it as data
	}
	rw, err := g.newRewriter(src)
	if err != nil {
		return nil, nil, nil, release, lxEACCES
	}
	if areas == nil {
		areas = rw.sizingAreas(addr, n)
	}
	rw.place(areas)
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		lo, hi := max(p.Off, off), min(p.Off+p.Filesz, off+uint64(len(buf)))
		if lo >= hi {
			continue
		}
		rw.segment(buf[lo-off:hi-off], addr+lo-off, p.Vaddr+lo-p.Off)
	}
	tr, err = rw.finish(addr, addr+n)
	if err != nil {
		g.tracef("[lc] code at %#x: %v\n", addr, err)
		return nil, nil, nil, release, lxEACCES
	}
	return buf, tr, rw.traps(), release, 0
}

// codeView copies n bytes of d at off into a fresh pagefile-backed section
// and maps it writable: the code to rewrite, outside the Go heap however
// large.
func codeView(d *dfile, off, n uint64) ([]byte, func(), error) {
	if n == 0 {
		return nil, func() {}, nil
	}
	sec, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, uint32(n>>32), uint32(n), nil)
	if err != nil {
		return nil, nil, err
	}
	base, err := windows.MapViewOfFile(sec, windows.FILE_MAP_WRITE, 0, 0, uintptr(n))
	windows.CloseHandle(sec) // the view holds the section
	if err != nil {
		return nil, nil, err
	}
	release := func() { windows.UnmapViewOfFile(base) }
	view := unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&base))), n)
	for done := uint64(0); done < n; {
		k, err := d.kio().kread(nil, d, view[done:], int64(off+done), false) // a regular file's, which needs no guest
		done += uint64(k)
		if err == io.EOF || k == 0 {
			break
		}
		if err != nil {
			release()
			return nil, nil, err
		}
	}
	return view, release, nil
}

// codeSize is the room the trampolines of a code mapping need: in each of
// its areas, of which there may be one on either side of it.
func (g *wguest) codeSize(dg *dguest, fd, off, n, addr uint64) int64 {
	if dg.noexecFd(fd) {
		return sErr(lxEPERM)
	}
	_, tr, _, release, e := g.codeFill(dg, fd, off, n, addr, nil)
	if e != 0 {
		return sErr(e)
	}
	release()
	var need int
	for _, t := range tr {
		need += len(t)
	}
	return int64(need)
}

func (g *wguest) mapCode(dg *dguest, fd, off, n, addr, count uint64) int64 {
	sc := dg.scratch()
	if count > uint64(len(sc)/16) {
		return sErr(lxEINVAL)
	}
	areas := make([]trampArea, count)
	for i := range areas {
		areas[i] = trampArea{binary.LittleEndian.Uint64(sc[16*i:]), binary.LittleEndian.Uint64(sc[16*i+8:])}
	}
	buf, tr, traps, release, e := g.codeFill(dg, fd, off, n, addr, areas)
	if e != 0 {
		return sErr(e)
	}
	defer release()
	for i, a := range areas {
		if uint64(len(tr[i])) > a.size {
			return sErr(lxENOMEM)
		}
	}
	ranges := [][2]uint64{{addr, addr + n}}
	for _, a := range areas {
		ranges = append(ranges, [2]uint64{a.base, a.base + a.size})
	}
	g.traps.set(ranges, traps)
	if g.sp.writeMem(addr, buf) != nil {
		return sErr(lxEFAULT)
	}
	for i, a := range areas {
		if g.sp.writeMem(a.base, tr[i]) != nil {
			return sErr(lxEFAULT)
		}
	}
	g.sp.flushCode(addr, n)
	g.st.addCode(addr, addr+n)
	for _, a := range areas {
		g.sp.flushCode(a.base, a.size)
		g.st.addCode(a.base, a.base+a.size)
	}
	return 0
}

// fileToStub duplicates host file h into g's stub as args[2] of the reply,
// inheritable so a fork child keeps it, and marks the file as one the stub
// maps shared. The guest can use whatever the stub holds, so the handle is
// read-only unless write is set.
func (g *wguest) fileToStub(dg *dguest, h windows.Handle, write bool) lxErrno {
	sh, err := dupStubFile(g.sp.proc, h, write)
	if err != nil {
		return osErrno(err)
	}
	dg.ch.page.args[2] = uint64(sh)
	if w := dg.mp.w; w != nil && dg.ps.ospid > 0 {
		w.run.code.mark(dg.ps.ospid, [2]uint64{futexFileKey(h), mappedShared})
	}
	return 0
}

// dupStubFile duplicates file h into process proc, inheritable, with h's own
// access when write is set and read access only otherwise.
func dupStubFile(proc, h windows.Handle, write bool) (windows.Handle, error) {
	var sh windows.Handle
	access, opts := uint32(windows.FILE_GENERIC_READ), uint32(0)
	if write {
		access, opts = 0, windows.DUPLICATE_SAME_ACCESS
	}
	err := windows.DuplicateHandle(windows.CurrentProcess(), h, proc, &sh, access, true, opts)
	return sh, err
}
