//go:build windows

package hostfs

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/samyfodil/laboon/core"
)

// The Windows HostFS. NTFS has no POSIX modes, owners, FIFOs or usable
// symlinks, so a side table keyed by (volume serial, file id) holds each
// object's Linux mode, type bits included. A Linux symlink is a regular file
// whose content is the target, typed S_IFLNK in the table; the overlay
// resolves it, never NTFS. The table follows renames and hard links, as the
// file id does. The lower layer's entries come from <root>.lcmeta, written
// when the rootfs is built; an entry-less lower file is 0755, an upper one
// gets its mode when the guest creates it.
//
// Guest names NTFS cannot hold are escaped (winfs.go) and unescaped on
// readdir.
//
// Directories we create are case-sensitive (FILE_CASE_SENSITIVE_INFORMATION,
// inherited by subdirectories). On a layer without the flag each lookup checks
// the exact on-disk name of its last component; the overlay resolves a path
// one component at a time, so every component gets checked.

type fileKey struct {
	vol uint32
	id  uint64
}

// winMeta is the side table, shared by every Run in the process: file ids are
// unique per volume and NTFS bumps an id's sequence number on reuse.
var winMeta struct {
	mu    sync.Mutex
	m     map[fileKey]uint32
	roots map[string]*lowerRoot // lower roots whose .lcmeta is in m, or going in
	times map[fileKey]setTime   // the exact times a guest last set
}

// lowerRoot is a lower root's .lcmeta, loaded once.
type lowerRoot struct {
	once sync.Once
	own  map[fileKey][2]uint32 // its files' owners, when not root
}

// setTime is the atime and mtime a guest set on a file, to the nanosecond, and
// the FILETIMEs, in 100ns ticks, that the host keeps of them: stat reports the
// exact times while the host's still match.
type setTime struct {
	ts [2]syscall.Timespec
	ft [2]windows.Filetime
}

func metaGet(k fileKey) (uint32, bool) {
	winMeta.mu.Lock()
	defer winMeta.mu.Unlock()
	m, ok := winMeta.m[k]
	return m, ok
}

func metaSet(k fileKey, mode uint32) {
	winMeta.mu.Lock()
	defer winMeta.mu.Unlock()
	if winMeta.m == nil {
		winMeta.m = map[fileKey]uint32{}
	}
	winMeta.m[k] = mode
}

func metaDel(k fileKey) {
	winMeta.mu.Lock()
	defer winMeta.mu.Unlock()
	delete(winMeta.m, k)
	delete(winMeta.times, k)
}

func timesSet(k fileKey, t setTime) {
	winMeta.mu.Lock()
	defer winMeta.mu.Unlock()
	if winMeta.times == nil {
		winMeta.times = map[fileKey]setTime{}
	}
	winMeta.times[k] = t
}

func timesGet(k fileKey) (setTime, bool) {
	winMeta.mu.Lock()
	defer winMeta.mu.Unlock()
	t, ok := winMeta.times[k]
	return t, ok
}

type WinFS struct {
	rootAbs, upperAbs, workAbs string
	lowerExact, upperExact     bool // the layer is case-insensitive: check exact names
	anchors                    []*winAnchor
}

// walkMu is held shared by every walk and alone by an exchange, whose
// renames no walk may come between (see hRename): one for every WinFS, as
// two may reach the same host directory and Linux's exchange is atomic to
// all.
var walkMu sync.RWMutex

// HostONonblock is the host open flag for a non-blocking open; Windows files
// have none.
const HostONonblock = 0

func NewHostFS(rootAbs, upperAbs, workAbs string) HostFS {
	fs := &WinFS{rootAbs: rootAbs, upperAbs: upperAbs, workAbs: workAbs}
	for _, d := range []string{upperAbs, workAbs} {
		if d != "" && !SetCaseSensitive(d) {
			fs.upperExact = true
		}
	}
	if rootAbs != "" {
		fs.lowerExact = !CaseSensitive(rootAbs)
	}
	fs.addAnchor(rootAbs, fs.lowerExact)
	fs.addAnchor(upperAbs, fs.upperExact)
	fs.addAnchor(workAbs, fs.upperExact)
	if rootAbs != "" {
		fs.loadLowerMeta()
	}
	return fs
}

// NewRawHostFS is an uncached host backend confined to root (see the linux note).
func NewRawHostFS(root string) HostFS {
	fs := &WinFS{rootAbs: root}
	fs.addAnchor(root, false)
	return fs
}

const fileFlagsReparseBackup = windows.FILE_FLAG_BACKUP_SEMANTICS | windows.FILE_FLAG_OPEN_REPARSE_POINT

var extPath = ExtPath

// loadLowerMeta reads <root>.lcmeta (winfs.go) once: each entry's mode into
// the side table, and its owner, when it is not root's, into the root's own.
func (fs *WinFS) loadLowerMeta() *lowerRoot {
	root := fs.rootAbs
	winMeta.mu.Lock()
	r := winMeta.roots[root]
	if r == nil {
		if winMeta.roots == nil {
			winMeta.roots = map[string]*lowerRoot{}
		}
		r = &lowerRoot{}
		winMeta.roots[root] = r
	}
	winMeta.mu.Unlock()
	r.once.Do(func() { r.own = fs.readLowerMeta() })
	return r
}

func (fs *WinFS) readLowerMeta() map[fileKey][2]uint32 {
	root := fs.rootAbs
	f, err := os.Open(root + MetaSuffix)
	if err != nil {
		return nil
	}
	defer f.Close()
	var rk fileKey
	if fs.openObj(root, 0, shareAll, windows.FILE_DIRECTORY_FILE, func(_ windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		rk = handleKey(fi)
		return nil
	}) != nil {
		return nil
	}
	cache := lowerMetaCache(root, f, rk)
	ents, ok := readMetaCache(cache)
	if !ok {
		ents = fs.scanLowerMeta(f)
		writeMetaCache(cache, ents)
	}
	var own map[fileKey][2]uint32
	for _, e := range ents {
		k := fileKey{rk.vol, e.id}
		metaSet(k, e.mode)
		if e.uid != 0 || e.gid != 0 {
			if own == nil {
				own = map[fileKey][2]uint32{}
			}
			own[k] = [2]uint32{e.uid, e.gid}
		}
	}
	return own
}

// hRootMeta loads the .lcmeta of root, when root is fs's lower root, as
// NewHostFS does, and hands own each non-root owner it holds.
func (fs *WinFS) hRootMeta(root string, own func(id core.NodeID, uid, gid uint32)) {
	if root == "" || root != fs.rootAbs {
		return
	}
	for k, o := range fs.loadLowerMeta().own {
		own(core.NodeID{Dev: uint64(k.vol), Ino: k.id}, o[0], o[1])
	}
}

// metaEnt is one lower file's stored metadata, by its file id.
type metaEnt struct {
	id             uint64
	mode, uid, gid uint32
}

// scanLowerMeta resolves the .lcmeta entries to file ids. One directory
// listing per directory gives every entry's file id, far cheaper than
// opening each file.
func (fs *WinFS) scanLowerMeta(f *os.File) []metaEnt {
	var out []metaEnt
	dirs := map[string]map[string]dirEnt{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		e, ok := ParseEntry(sc.Text())
		if !ok {
			continue
		}
		dir, name := path.Split("/" + e.Path)
		ents, ok := dirs[dir]
		if !ok {
			ents = fs.dirList(HostPath(fs.rootAbs, dir))
			dirs[dir] = ents
		}
		if de, ok := ents[EscapeName(name)]; ok {
			out = append(out, metaEnt{de.id, e.Mode, e.Uid, e.Gid})
		}
	}
	return out
}

// lowerMetaCache names the file that keeps a lower layer's resolved
// metadata between runs, in the user cache directory: keyed by the root's
// volume and file id and the .lcmeta file's size and time, so an extracted
// image is resolved once. "" when there is no cache directory.
func lowerMetaCache(root string, f *os.File, rk fileKey) string {
	d, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	h := sha256.Sum256(fmt.Appendf(nil, "lcmeta-1 %s %d %d %d %d", root, rk.vol, rk.id, fi.Size(), fi.ModTime().UnixNano()))
	return filepath.Join(d, "laboon", "meta", hex.EncodeToString(h[:16]))
}

func readMetaCache(name string) ([]metaEnt, bool) {
	if name == "" {
		return nil, false
	}
	b, err := os.ReadFile(name)
	if err != nil || len(b)%20 != 0 {
		return nil, false
	}
	out := make([]metaEnt, 0, len(b)/20)
	for ; len(b) > 0; b = b[20:] {
		out = append(out, metaEnt{binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:]), binary.LittleEndian.Uint32(b[16:])})
	}
	return out, true
}

// writeMetaCache stores ents; a failure only costs a scan next time.
func writeMetaCache(name string, ents []metaEnt) {
	if name == "" || os.MkdirAll(filepath.Dir(name), 0o700) != nil {
		return
	}
	b := make([]byte, 0, 20*len(ents))
	for _, e := range ents {
		b = binary.LittleEndian.AppendUint64(b, e.id)
		b = binary.LittleEndian.AppendUint32(b, e.mode)
		b = binary.LittleEndian.AppendUint32(b, e.uid)
		b = binary.LittleEndian.AppendUint32(b, e.gid)
	}
	f, err := os.CreateTemp(filepath.Dir(name), ".meta-*")
	if err != nil {
		return
	}
	_, werr := f.Write(b)
	if f.Close() != nil || werr != nil || os.Rename(f.Name(), name) != nil {
		os.Remove(f.Name())
	}
}

// dirEnt is a name in a host directory listing: its file id and attributes.
type dirEnt struct {
	id    uint64
	attrs uint32
}

// dirList maps the names in host directory dir to their file ids and
// attributes; an unreadable directory lists nothing.
func (fs *WinFS) dirList(dir string) map[string]dirEnt {
	ents := map[string]dirEnt{}
	fs.openObj(dir, windows.FILE_LIST_DIRECTORY, shareAll, windows.FILE_DIRECTORY_FILE, func(h windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return lxELOOP
		}
		var err error
		ents, err = listHandle(h)
		return err
	})
	return ents
}

// listHandle maps the names in the directory h is open on to their file ids
// and attributes.
func listHandle(h windows.Handle) (map[string]dirEnt, error) {
	return listDir(func(class uint32, buf []byte) error {
		return windows.GetFileInformationByHandleEx(h, class, &buf[0], uint32(len(buf)))
	})
}

// listDir runs a directory listing through query. A directory with no
// entries at all, not even . and .., answers the first query with
// ERROR_FILE_NOT_FOUND: that is an empty listing, as is the end of one.
func listDir(query func(class uint32, buf []byte) error) (map[string]dirEnt, error) {
	ents := map[string]dirEnt{}
	// The entries are 8-byte aligned records, and a misaligned buffer fails
	// the call (STATUS_DATATYPE_MISALIGNMENT): a []byte the compiler keeps on
	// the stack has no alignment, so the buffer is words.
	words := make([]uint64, 8<<10)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), 8*len(words))
	class := uint32(windows.FileIdBothDirectoryRestartInfo)
	for {
		if err := query(class, buf); err != nil {
			if err == windows.ERROR_NO_MORE_FILES || err == windows.ERROR_FILE_NOT_FOUND {
				return ents, nil
			}
			return ents, err
		}
		class = windows.FileIdBothDirectoryInfo
		// FILE_ID_BOTH_DIR_INFO: NextEntryOffset at 0, FileAttributes at 56,
		// FileNameLength at 60, FileId at 96, FileName at 104.
		for off := 0; off+104 <= len(buf); {
			e := buf[off:]
			n := int(binary.LittleEndian.Uint32(e[60:]))
			if 104+n > len(e) {
				break
			}
			name := make([]uint16, n/2)
			for i := range name {
				name[i] = binary.LittleEndian.Uint16(e[104+2*i:])
			}
			ents[windows.UTF16ToString(name)] = dirEnt{binary.LittleEndian.Uint64(e[96:]), binary.LittleEndian.Uint32(e[56:])}
			next := int(binary.LittleEndian.Uint32(e))
			if next == 0 {
				break
			}
			off += next
		}
	}
}

func handleKey(fi *windows.ByHandleFileInformation) fileKey {
	return fileKey{fi.VolumeSerialNumber, uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow)}
}

func filetimeTs(t windows.Filetime) syscall.Timespec {
	return syscall.NsecToTimespec(t.Nanoseconds())
}

// byHandleStat is a host file's HostStat from its handle information and the
// side table.
func byHandleStat(fi *windows.ByHandleFileInformation) HostStat {
	k := handleKey(fi)
	st := HostStat{
		dev: uint64(k.vol), ino: k.id,
		nlink: fi.NumberOfLinks, size: int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow),
		blksize: 4096,
		atime:   filetimeTs(fi.LastAccessTime), mtime: filetimeTs(fi.LastWriteTime),
		ctime: filetimeTs(fi.LastWriteTime), btime: filetimeTs(fi.CreationTime),
	}
	st.blocks = (st.size + 511) / 512
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		st.mode = lxSIFDIR | 0o755
	} else {
		st.mode = lxSIFREG | 0o755
	}
	if m, ok := metaGet(k); ok {
		st.mode = m
	}
	if t, ok := timesGet(k); ok {
		if fi.LastAccessTime == t.ft[0] {
			st.atime = t.ts[0]
		}
		if fi.LastWriteTime == t.ft[1] {
			st.mtime, st.ctime = t.ts[1], t.ts[1]
		}
	}
	return st
}

// winInfo is the os.FileInfo of an hLstat; Sys is its *HostStat.
type winInfo struct {
	name string
	st   HostStat
}

func (w *winInfo) Name() string       { return w.name }
func (w *winInfo) Size() int64        { return w.st.size }
func (w *winInfo) ModTime() time.Time { return time.Unix(w.st.mtime.Sec, w.st.mtime.Nsec) }
func (w *winInfo) IsDir() bool        { return w.st.mode&lxSIFMT == lxSIFDIR }
func (w *winInfo) Sys() any           { return &w.st }

func (w *winInfo) Mode() os.FileMode {
	m := os.FileMode(w.st.mode & 0o777)
	switch w.st.mode & lxSIFMT {
	case lxSIFDIR:
		m |= os.ModeDir
	case lxSIFLNK:
		m |= os.ModeSymlink
	case lxSIFIFO:
		m |= os.ModeNamedPipe
	case lxSIFSCK:
		m |= os.ModeSocket
	case lxSIFCHR:
		m |= os.ModeDevice | os.ModeCharDevice
	case lxSIFBLK:
		m |= os.ModeDevice
	}
	if w.st.mode&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if w.st.mode&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if w.st.mode&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m
}

// StatOf is fi's HostStat when fi describes a host file.
func StatOf(fi os.FileInfo) (HostStat, bool) {
	if st, ok := fi.Sys().(*HostStat); ok {
		return *st, true
	}
	return HostStat{}, false
}

// fdOf is f's handle.
func fdOf(f *os.File) uintptr { return f.Fd() }

// writeAtFd writes p at off on f's handle.
func writeAtFd(f *os.File, p []byte, off int64) (int, error) { return f.WriteAt(p, off) }

// reopenOf is a second handle on f's file for another description of it.
func reopenOf(f *os.File) (*os.File, error) { return dupOf(f) }

// dupOf is an owned duplicate of f's handle.
func dupOf(f *os.File) (*os.File, error) {
	p := windows.CurrentProcess()
	var h windows.Handle
	if err := windows.DuplicateHandle(p, windows.Handle(f.Fd()), p, &h, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), f.Name()), nil
}

// FileStat is the os.FileInfo of the open file f.
func FileStat(f *os.File) (os.FileInfo, error) {
	h := windows.Handle(f.Fd())
	name := UnescapeName(filepath.Base(f.Name()))
	switch t, _ := windows.GetFileType(h); t {
	case windows.FILE_TYPE_PIPE:
		return &winInfo{name: name, st: HostStat{mode: lxSIFIFO | 0o600, nlink: 1, blksize: 4096, ino: uint64(h)}}, nil
	case windows.FILE_TYPE_CHAR:
		return &winInfo{name: name, st: HostStat{mode: lxSIFCHR | 0o620, nlink: 1, blksize: 4096, ino: uint64(h)}}, nil
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, &os.PathError{Op: "fstat", Path: f.Name(), Err: err}
	}
	return &winInfo{name: name, st: byHandleStat(&fi)}, nil
}

func FstatOf(f *os.File) (HostStat, error) {
	fi, err := FileStat(f)
	if err != nil {
		return HostStat{}, err
	}
	return *fi.Sys().(*HostStat), nil
}

// ---- names -------------------------------------------------------------------

// HostPath is the host path of resolved guest path gp under root.
func HostPath(root, gp string) string {
	var b strings.Builder
	b.WriteString(root)
	sep := !strings.HasSuffix(root, `\`)
	for _, c := range strings.Split(gp, "/") {
		if c == "" {
			continue
		}
		if sep {
			b.WriteByte('\\')
		}
		sep = true
		b.WriteString(EscapeName(c))
	}
	return b.String()
}

func notExist(op, p string) error {
	return &os.PathError{Op: op, Path: p, Err: windows.ERROR_FILE_NOT_FOUND}
}

// ---- HostFS ----------------------------------------------------------------------

func (fs *WinFS) hOpen(p string, flag int, perm os.FileMode) (*os.File, error) {
	var access uint32
	switch flag & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR) {
	case os.O_WRONLY:
		access = windows.GENERIC_WRITE
	case os.O_RDWR:
		access = windows.GENERIC_READ | windows.GENERIC_WRITE
	default:
		access = windows.GENERIC_READ
	}
	if flag&os.O_APPEND != 0 && access&windows.GENERIC_WRITE != 0 {
		// Append-only access: every write lands at the end, as with O_APPEND.
		access &^= windows.GENERIC_WRITE
		access |= windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.READ_CONTROL | windows.SYNCHRONIZE
	}
	access |= windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES
	var disp uint32
	switch {
	case flag&(os.O_CREATE|os.O_EXCL) == os.O_CREATE|os.O_EXCL:
		disp = windows.FILE_CREATE
	case flag&os.O_CREATE != 0:
		disp = windows.FILE_OPEN_IF
	default:
		disp = windows.FILE_OPEN
	}
	var f *os.File
	err := fs.at(p, false, func(pl winPlace) error {
		h, _, err := ntCreate(pl.dir, pl.base, access, shareAll, windows.FILE_ATTRIBUTE_NORMAL, disp, 0)
		if err == windows.ERROR_ACCESS_DENIED {
			h, _, err = ntCreate(pl.dir, pl.base, access&^windows.FILE_WRITE_ATTRIBUTES, shareAll, windows.FILE_ATTRIBUTE_NORMAL, disp, 0)
		}
		if err != nil {
			return err
		}
		var fi windows.ByHandleFileInformation
		err = windows.GetFileInformationByHandle(h, &fi)
		if err == nil && pl.exact && disp != windows.FILE_CREATE && !exactName(pl, handleKey(&fi).id) {
			err = windows.ERROR_FILE_NOT_FOUND
		}
		if err == nil && fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			err = lxELOOP
			if isSockHandle(h) {
				err = lxENXIO
			}
		}
		// The file is opened first and emptied once known to be the one
		// named, and an append-only handle cannot truncate: a write handle of
		// its own does.
		if err == nil && flag&os.O_TRUNC != 0 {
			if access&windows.GENERIC_WRITE != 0 {
				err = windows.Ftruncate(h, 0)
			} else {
				err = truncateSame(pl, &fi)
			}
		}
		if err != nil {
			windows.CloseHandle(h)
			return err
		}
		if disp == windows.FILE_CREATE {
			metaSet(handleKey(&fi), lxSIFREG|uint32(perm.Perm()))
		}
		f = os.NewFile(uintptr(h), p)
		return nil
	})
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return f, nil
}

// truncateSame empties the file at pl, which must still be the object fi
// describes (an open handle's), through a write handle of its own.
func truncateSame(pl winPlace, fi *windows.ByHandleFileInformation) error {
	h, _, err := ntCreate(pl.dir, pl.base, windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES, shareAll, 0, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var hi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &hi); err != nil {
		return err
	}
	if handleKey(&hi) != handleKey(fi) {
		return windows.ERROR_FILE_NOT_FOUND // the name was swapped under the open
	}
	return windows.Ftruncate(h, 0)
}

func (fs *WinFS) hLstat(p string) (os.FileInfo, error) {
	var st HostStat
	err := fs.openObj(p, 0, shareAll, 0, func(h windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		st = byHandleStat(fi)
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return reparseStat(h, &st)
		}
		return nil
	})
	if err != nil {
		return nil, &os.PathError{Op: "lstat", Path: p, Err: err}
	}
	return &winInfo{name: UnescapeName(filepath.Base(p)), st: st}, nil
}

// reparseStat types st, the stat of the reparse point h is open on: a host
// AF_UNIX socket's name, or a symlink or junction the host made, which the
// guest reads as a symlink. Any other reparse point is refused.
func reparseStat(h windows.Handle, st *HostStat) error {
	if isSockHandle(h) {
		st.mode = lxSIFSCK | st.mode&0o7777
		return nil
	}
	t, _, ok := reparseLink(h)
	if !ok {
		return lxELOOP
	}
	st.mode, st.size, st.blocks = lxSIFLNK|0o777, int64(len(t)), 0
	return nil
}

// ioReparseTagAFUnix marks the reparse point a Winsock AF_UNIX bind leaves as
// the socket's name.
const ioReparseTagAFUnix = 0x80000023

// isSockHandle reports whether h is a host AF_UNIX socket's name.
func isSockHandle(h windows.Handle) bool {
	attrs, tag, err := attrTag(h)
	return err == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && tag == ioReparseTagAFUnix
}

// sunPathMax is the room Winsock's sockaddr_un has for a path and its NUL.
const sunPathMax = 108

// hReachSock hands op the host path of the AF_UNIX socket at p. Winsock
// connects only by path, so op names the socket by p once the walk has found
// a socket there (exception D in core/socket.go): the walk refuses a reparse
// point on the way, and only a swap in the moment between it and the connect
// could redirect it, to another socket the host user owns.
func (fs *WinFS) hReachSock(p string, op func(addr string) error) error {
	byID := strings.Contains(p, `\`+idMark)
	err := fs.openObj(p, 0, shareAll, 0, func(h windows.Handle, _ *windows.ByHandleFileInformation, _ winPlace) error {
		if !isSockHandle(h) {
			return lxECONNREFUSED
		}
		if byID {
			// Winsock takes a path: the socket's own, as the host names it now.
			at, ok := dosPath(h)
			if !ok {
				return lxECONNREFUSED
			}
			p = at
		}
		return nil
	})
	if err == lxECONNREFUSED {
		return err
	}
	if err != nil {
		return &os.PathError{Op: "connect", Path: p, Err: err}
	}
	if len(p) >= sunPathMax {
		return lxENAMETOOLONG
	}
	return op(p)
}

// hBindSock binds the AF_UNIX socket in a directory of its own that only the
// supervisor knows, then renames it into place by handle, relative to p's
// directory reached by the walk, refusing an existing name. Winsock binds
// only by path, and a path through the guest's tree could be redirected by a
// junction swapped in after a walk checked it; the private directory's path
// has no component the guest can change.
func (fs *WinFS) hBindSock(p string, bind func(addr string) error) error {
	var berr error
	err := fs.at(p, true, func(pl winPlace) error {
		if pl.base == "" {
			return windows.ERROR_ALREADY_EXISTS
		}
		priv, err := fs.sockDir(p)
		if err != nil {
			return err
		}
		defer os.Remove(priv)
		tmp := filepath.Join(priv, "s")
		if len(tmp) >= sunPathMax {
			return lxENAMETOOLONG
		}
		if berr = bind(tmp); berr != nil {
			return berr
		}
		h, err := windows.CreateFile(extPath(tmp), windows.DELETE|windows.FILE_READ_ATTRIBUTES, shareAll, nil, windows.OPEN_EXISTING, fileFlagsReparseBackup, 0)
		if err != nil {
			os.Remove(tmp)
			return err
		}
		defer windows.CloseHandle(h)
		if err := renameAt(h, pl, false); err != nil {
			deleteHandle(h)
			if err == windows.ERROR_ALREADY_EXISTS || err == windows.ERROR_FILE_EXISTS {
				return lxEADDRINUSE
			}
			return err
		}
		return nil
	})
	if err != nil && err != berr && err != lxEADDRINUSE && err != lxENAMETOOLONG {
		return &os.PathError{Op: "bind", Path: p, Err: err}
	}
	return err
}

// sockDir makes a directory of the supervisor's own on p's volume, for a
// socket to be bound in and renamed out of: in the temp directory, the work
// directory, or beside the layer directory p lies in, whichever is first on
// that volume, since a rename cannot cross volumes.
func (fs *WinFS) sockDir(p string) (string, error) {
	bases := []string{os.TempDir(), fs.workAbs}
	for _, a := range fs.anchors {
		if strings.HasPrefix(p, a.path+`\`) {
			bases = append(bases, filepath.Dir(a.path))
			break
		}
	}
	vol := filepath.VolumeName(p)
	for _, b := range bases {
		if b != "" && strings.EqualFold(filepath.VolumeName(b), vol) {
			return os.MkdirTemp(b, "lcs")
		}
	}
	return "", windows.ERROR_NOT_SAME_DEVICE
}

func (fs *WinFS) hReadlink(p string) (string, error) {
	var s string
	err := fs.openObj(p, windows.GENERIC_READ, shareAll, 0, func(h windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			if isSockHandle(h) {
				return lxEINVAL
			}
			t, _, ok := reparseLink(h)
			if !ok {
				return lxELOOP
			}
			s = t
			return nil
		}
		if byHandleStat(fi).mode&lxSIFMT != lxSIFLNK {
			return lxEINVAL
		}
		b, err := io.ReadAll(handleReader(h))
		s = string(b)
		return err
	})
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: p, Err: err}
	}
	return s, nil
}

// handleReader reads from h, which stays the caller's to close.
type handleReader windows.Handle

func (h handleReader) Read(b []byte) (int, error) {
	var n uint32
	if err := windows.ReadFile(windows.Handle(h), b, &n, nil); err != nil {
		return int(n), err
	}
	if n == 0 && len(b) > 0 {
		return 0, io.EOF
	}
	return int(n), nil
}

func (fs *WinFS) hMkdir(p string, perm uint32) error {
	err := fs.at(p, false, func(pl winPlace) error {
		if pl.base == "" {
			return windows.ERROR_ALREADY_EXISTS
		}
		h, _, err := ntCreate(pl.dir, pl.base, windows.FILE_READ_ATTRIBUTES, shareAll, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h)
		var fi windows.ByHandleFileInformation
		if windows.GetFileInformationByHandle(h, &fi) == nil {
			metaSet(handleKey(&fi), lxSIFDIR|perm&0o7777)
		}
		return nil
	})
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: p, Err: err}
	}
	return nil
}

// mkTyped creates p as a regular file holding data, typed mode in the table.
func (fs *WinFS) mkTyped(p string, mode uint32, data []byte) error {
	f, err := fs.hOpen(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	fi, serr := FileStat(f)
	f.Close()
	if werr == nil {
		werr = serr
	}
	if werr != nil {
		fs.hUnlink(p, false)
		return werr
	}
	st := fi.Sys().(*HostStat)
	metaSet(fileKey{uint32(st.dev), st.ino}, mode)
	return nil
}

// hTypeSymlink types the existing file id, which holds a symlink's target, as
// that symlink.
func (fs *WinFS) hTypeSymlink(id core.NodeID) {
	metaSet(fileKey{uint32(id.Dev), id.Ino}, lxSIFLNK|0o777)
}

// hIDs answers a name's identity from its directory's listing, read once per
// directory. A reparse point is left to a lookup, which tells a socket from a
// link it refuses.
func (fs *WinFS) hIDs() func(hp string) (core.NodeID, bool) {
	type listing struct {
		vol  uint32
		ents map[string]dirEnt
	}
	dirs := map[string]listing{}
	return func(hp string) (core.NodeID, bool) {
		dir := filepath.Dir(hp)
		l, ok := dirs[dir]
		if !ok {
			fs.openObj(dir, windows.FILE_LIST_DIRECTORY, shareAll, windows.FILE_DIRECTORY_FILE, func(h windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
				l.vol = fi.VolumeSerialNumber
				l.ents, _ = listHandle(h)
				return nil
			})
			dirs[dir] = l
		}
		e, ok := l.ents[filepath.Base(hp)]
		if !ok || e.attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return core.NodeID{}, false
		}
		return core.NodeID{Dev: uint64(l.vol), Ino: e.id}, true
	}
}

func (fs *WinFS) hSymlink(target, p string) error {
	return fs.mkTyped(p, lxSIFLNK|0o777, []byte(target))
}

func (fs *WinFS) hMkfifo(p string, perm uint32) error {
	return fs.mkTyped(p, lxSIFIFO|perm&0o7777, nil)
}

func (fs *WinFS) hMksock(p string, perm uint32) error {
	return fs.mkTyped(p, lxSIFSCK|perm&0o7777, nil)
}

type fileRenameInfoEx struct {
	flags      uint32
	root       windows.Handle
	nameLength uint32
	name       [1]uint16
}

const (
	renameReplaceIfExists  = 0x1
	renamePosixSemantics   = 0x2
	renameIgnoreReadonly   = 0x40
	dispositionDelete      = 0x1
	dispositionPosix       = 0x2
	dispositionIgnoreRdonl = 0x10
)

// renameAt renames the open file h to pl, replacing what is there when
// replace is set, with POSIX semantics where the volume has them: open handles
// to the replaced file stay valid.
func renameAt(h windows.Handle, pl winPlace, replace bool) error {
	var flags, legacy uint32
	if replace {
		flags, legacy = renameReplaceIfExists, 1 // ReplaceIfExists
	}
	buf, err := nameInfo(flags|renamePosixSemantics|renameIgnoreReadonly, pl.dir, pl.base)
	if err != nil {
		return err
	}
	err = setInfo(h, fileRenameInformationEx, buf)
	if err == windows.ERROR_INVALID_PARAMETER || err == windows.ERROR_NOT_SUPPORTED || err == windows.ERROR_INVALID_FUNCTION {
		(*fileRenameInfoEx)(unsafe.Pointer(&buf[0])).flags = legacy
		err = setInfo(h, windows.FileRenameInformation, buf)
	}
	return err
}

// removeDirAt removes the directory at pl, reporting false when pl is not one.
func removeDirAt(pl winPlace) (bool, error) {
	h, _, err := ntCreate(pl.dir, pl.base, windows.DELETE|windows.FILE_READ_ATTRIBUTES, shareAll, 0, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	if attrs, _, err := attrTag(h); err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, err
	}
	return true, deleteHandle(h)
}

// hRename has no atomic exchange to call: it parks from under a temporary
// name, in the work directory or, on a raw bind without one, beside from,
// then renames to into from's place and the parked object into to's. It holds
// walkMu alone, so no walk sees the names between those renames or opens a
// handle below a parked directory, which would stop NTFS moving it again.
func (fs *WinFS) hRename(from, to string, exchange bool) error {
	if !exchange {
		return fs.rename(from, to, true)
	}
	walkMu.Lock()
	defer walkMu.Unlock()
	tmp, err := fs.park(from)
	if err != nil {
		return err
	}
	if err := fs.renameWalk(to, from, false); err != nil {
		fs.renameWalk(tmp, from, false)
		return err
	}
	if err := fs.renameWalk(tmp, to, false); err != nil {
		fs.renameWalk(from, to, false)
		fs.renameWalk(tmp, from, false)
		return err
	}
	return nil
}

// park renames from to a temporary name of its own and returns it. A new
// name is tried only while the one refused is taken.
func (fs *WinFS) park(from string) (string, error) {
	dir := fs.workAbs
	if dir == "" {
		dir = filepath.Dir(from)
	}
	for {
		tmp := filepath.Join(dir, ".xchg-"+strconv.FormatUint(hostSeq.Add(1), 10))
		err := fs.renameWalk(from, tmp, false)
		if err == nil || !errors.Is(err, windows.ERROR_ALREADY_EXISTS) || !fs.existsWalk(tmp) {
			return tmp, err
		}
	}
}

// existsWalk reports whether p names an object, for a caller that holds
// walkMu.
func (fs *WinFS) existsWalk(p string) bool {
	return fs.openWalk(p, 0, shareAll, 0, func(windows.Handle, *windows.ByHandleFileInformation, winPlace) error { return nil }) == nil
}

func (fs *WinFS) rename(from, to string, replace bool) error {
	walkMu.RLock()
	defer walkMu.RUnlock()
	return fs.renameWalk(from, to, replace)
}

// renameWalk is rename for a caller that holds walkMu.
func (fs *WinFS) renameWalk(from, to string, replace bool) error {
	err := fs.openWalk(from, windows.DELETE, shareAll, 0, func(h windows.Handle, _ *windows.ByHandleFileInformation, pl winPlace) error {
		if pl.base == "" {
			return lxEBUSY
		}
		return fs.walk(to, true, func(tl winPlace) error {
			if tl.base == "" {
				return lxEBUSY
			}
			err := renameAt(h, tl, replace)
			if err == windows.ERROR_ACCESS_DENIED && replace {
				// A directory cannot replace one; Linux allows it over an empty one.
				if isDir, derr := removeDirAt(tl); isDir {
					if err = derr; err == nil {
						err = renameAt(h, tl, true)
					}
				}
			}
			return err
		})
	})
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}

func (fs *WinFS) hUnlink(p string, dir bool) error {
	op := "unlink"
	if dir {
		op = "rmdir"
	}
	err := fs.at(p, false, func(pl winPlace) error {
		if pl.base == "" {
			return lxEBUSY
		}
		// An exclusive open tells whether another handle still holds the
		// file.
		held := false
		h, _, err := ntCreate(pl.dir, pl.base, windows.DELETE|windows.FILE_READ_ATTRIBUTES, 0, 0, windows.FILE_OPEN, 0)
		if err == windows.ERROR_SHARING_VIOLATION {
			held = true
			h, _, err = ntCreate(pl.dir, pl.base, windows.DELETE|windows.FILE_READ_ATTRIBUTES, shareAll, 0, windows.FILE_OPEN, 0)
		}
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h)
		var fi windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
			return err
		}
		if pl.exact && !exactName(pl, handleKey(&fi).id) {
			return windows.ERROR_FILE_NOT_FOUND
		}
		isDir := fi.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) == windows.FILE_ATTRIBUTE_DIRECTORY
		if dir != isDir {
			if dir {
				return lxENOTDIR
			}
			return lxEISDIR
		}
		if err := deleteHandle(h); err != nil {
			return err
		}
		// A file still open keeps its mode and times past its last name, as an
		// unlinked Linux inode does, for the handles that fstat it.
		if fi.NumberOfLinks <= 1 && !held {
			metaDel(handleKey(&fi))
		}
		return nil
	})
	if err != nil {
		return &os.PathError{Op: op, Path: p, Err: err}
	}
	return nil
}

func (fs *WinFS) hChmod(p string, mode uint32) error {
	err := fs.openObj(p, 0, shareAll, 0, func(_ windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		metaSet(handleKey(fi), byHandleStat(fi).mode&lxSIFMT|mode&0o7777)
		return nil
	})
	if err != nil {
		return &os.PathError{Op: "chmod", Path: p, Err: err}
	}
	return nil
}

func setTimes(h windows.Handle, atime, mtime syscall.Timespec) error {
	a := windows.NsecToFiletime(syscall.TimespecToNsec(atime))
	m := windows.NsecToFiletime(syscall.TimespecToNsec(mtime))
	if err := windows.SetFileTime(h, nil, &a, &m); err != nil {
		return err
	}
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) == nil {
		timesSet(handleKey(&fi), setTime{ts: [2]syscall.Timespec{atime, mtime}, ft: [2]windows.Filetime{a, m}})
	}
	return nil
}

func (fs *WinFS) hUtimes(p string, atime, mtime syscall.Timespec) error {
	err := fs.openObj(p, windows.FILE_WRITE_ATTRIBUTES, shareAll, 0, func(h windows.Handle, _ *windows.ByHandleFileInformation, _ winPlace) error {
		return setTimes(h, atime, mtime)
	})
	if err != nil {
		return &os.PathError{Op: "utimes", Path: p, Err: err}
	}
	return nil
}

// FutimesOf sets the open file f's times, through a reopen of its handle when
// the handle lacks FILE_WRITE_ATTRIBUTES.
func FutimesOf(f *os.File, atime, mtime syscall.Timespec) error {
	h := windows.Handle(f.Fd())
	if setTimes(h, atime, mtime) == nil {
		return nil
	}
	r, _, err := ntCreate(h, "", windows.FILE_WRITE_ATTRIBUTES, shareAll, 0, windows.FILE_OPEN, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(r)
	return setTimes(r, atime, mtime)
}

func (fs *WinFS) hLink(from, to string) error {
	err := fs.openObj(from, windows.FILE_WRITE_ATTRIBUTES, shareAll, 0, func(h windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			return lxEPERM
		}
		return fs.walk(to, true, func(tl winPlace) error {
			if tl.base == "" {
				return windows.ERROR_ALREADY_EXISTS
			}
			buf, err := nameInfo(0, tl.dir, tl.base)
			if err != nil {
				return err
			}
			return setInfo(h, fileLinkInformation, buf)
		})
	})
	if err != nil {
		return &os.LinkError{Op: "link", Old: from, New: to, Err: err}
	}
	return nil
}

// hClone shares from's clusters with to where their volume can (ReFS block
// cloning); NTFS cannot.
func (fs *WinFS) hClone(from, to string, perm uint32) error {
	in, err := fs.hOpen(from, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	src, err := blockSourceOf(in)
	if err != nil {
		return err
	}
	out, err := fs.hOpen(to, os.O_RDWR|os.O_CREATE|os.O_EXCL, os.FileMode(perm&0o777))
	if err != nil {
		return err
	}
	if err := src.cloneTo(out); err != nil {
		out.Close()
		fs.hUnlink(to, false)
		return err
	}
	return out.Close()
}

func (fs *WinFS) hTruncate(p string, n int64) error {
	f, err := fs.hOpen(p, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Truncate(n)
}

func (fs *WinFS) hStatfs(dir string) (core.StatFS, error) {
	var s core.StatFS
	err := fs.openObj(dir, 0, shareAll, 0, func(h windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		var err error
		s, err = statfsHandle(h, fi)
		return err
	})
	if err != nil {
		return core.StatFS{}, &os.PathError{Op: "statfs", Path: dir, Err: err}
	}
	return s, nil
}

const volumeNameGUID = 0x1

// FstatfsOf is the statfs of the filesystem holding the open file f, found
// from its handle: the name f was opened by need not resolve any more.
func FstatfsOf(f *os.File) (core.StatFS, error) {
	h := windows.Handle(f.Fd())
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return core.StatFS{}, &os.PathError{Op: "fstatfs", Path: f.Name(), Err: err}
	}
	s, err := statfsHandle(h, &fi)
	if err != nil {
		return core.StatFS{}, &os.PathError{Op: "fstatfs", Path: f.Name(), Err: err}
	}
	return s, nil
}

// statfsHandle is the statfs of the volume holding h, which fi describes.
func statfsHandle(h windows.Handle, fi *windows.ByHandleFileInformation) (core.StatFS, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameGUID)
	if err != nil {
		return core.StatFS{}, err
	}
	p := windows.UTF16ToString(buf[:n])
	// \\?\Volume{guid}\rest: the volume root ends at the fourth separator.
	if i := strings.IndexByte(p[len(`\\?\`):], '\\'); i >= 0 {
		p = p[:len(`\\?\`)+i+1]
	}
	root, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return core.StatFS{}, err
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(root, &avail, &total, &free); err != nil {
		return core.StatFS{}, err
	}
	return core.StatFS{
		Bsize: 4096, Blocks: total / 4096, Bfree: free / 4096, Bavail: avail / 4096,
		Files: 1 << 32, Ffree: 1 << 31, Fsid: [2]uint32{fi.VolumeSerialNumber, 0},
	}, nil
}

// hReadDir lists the directory at p from one handle on it: each entry is
// opened relative to that handle, never by path.
func (fs *WinFS) hReadDir(p string) ([]os.FileInfo, error) {
	var out []os.FileInfo
	err := fs.openObj(p, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE, shareAll, windows.FILE_DIRECTORY_FILE, func(h windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return lxELOOP
		}
		ents, err := listHandle(h)
		if err != nil {
			return err
		}
		out = make([]os.FileInfo, 0, len(ents))
		for name := range ents {
			if name == "." || name == ".." {
				continue
			}
			c, _, err := ntCreate(h, name, windows.FILE_READ_ATTRIBUTES, shareAll, 0, windows.FILE_OPEN, 0)
			if err != nil {
				continue
			}
			var fi windows.ByHandleFileInformation
			ok := windows.GetFileInformationByHandle(c, &fi) == nil
			st := byHandleStat(&fi)
			if ok && fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				ok = reparseStat(c, &st) == nil
			}
			windows.CloseHandle(c)
			if ok {
				out = append(out, &winInfo{name: UnescapeName(name), st: st})
			}
		}
		return nil
	})
	if err != nil {
		return nil, &os.PathError{Op: "readdir", Path: p, Err: err}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

// FchmodOf sets the open file f's permission bits in the side table.
func FchmodOf(f *os.File, mode uint32) error {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &fi); err != nil {
		return err
	}
	st := byHandleStat(&fi)
	metaSet(handleKey(&fi), st.mode&lxSIFMT|mode&0o7777)
	return nil
}

// AnonFile makes an unnamed host file in dir (named with prefix only while it
// is being made).
func AnonFile(dir, prefix string) (*os.File, error) {
	d, err := windows.CreateFile(extPath(dir), dirAccess, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer windows.CloseHandle(d)
	name := prefix + strconv.FormatUint(hostSeq.Add(1), 10)
	p := filepath.Join(dir, name)
	h, _, err := ntCreate(d, name, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES,
		shareAll, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	var fi windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &fi); err == nil {
		metaSet(handleKey(&fi), lxSIFREG|0o600)
		err = deleteHandle(h)
	}
	if err != nil {
		windows.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return os.NewFile(uintptr(h), p), nil
}
