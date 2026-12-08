//go:build windows

package hostfs

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/windows"
)

// A WinFS call never hands Windows a whole path. It opens the path relative
// to the held handle of the layer directory it lies in (the root, the upper or
// the work directory; any other path starts from its volume's root) with
// NtCreateFile and OBJ_DONT_REPARSE, so the kernel refuses a reparse point
// anywhere on the way, and FILE_OPEN_REPARSE_POINT, so the last component is
// opened as itself and checked here: a junction or NTFS symlink swapped into a
// directory stops the call instead of leading out of the layer. The guest's
// own symlinks are regular files the Namespace resolves, and an AF_UNIX
// socket's name is a reparse point only as a last component. An operation
// that names a new entry (rename, link, bind) opens the parent that way and
// acts relative to its handle; the rest act on the handle of the object.
//
// On a case-insensitive layer the last component, once opened, is checked
// against its parent's listing, which must hold the exact name for the file
// id the open reached. The Namespace looks a path up one component at a
// time, so every component gets checked at its own lookup.

const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

// walkOpts are the create options of every open: synchronous, any type with
// backup intent, and a reparse point opened as itself.
const walkOpts = windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_FOR_BACKUP_INTENT | windows.FILE_OPEN_REPARSE_POINT

// dirAccess is what a walk holds a directory with: enough to open below it and
// to list it for the exact-name check.
const dirAccess = windows.FILE_TRAVERSE | windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE

const (
	fileIDBothDirectoryInformation = 37
	fileLinkInformation            = 11
	fileRenameInformationEx        = 65
	fileDispositionInformation     = 13
	fileDispositionInformationEx   = 64
)

// winAnchor is a layer directory the walks start from, with its handle,
// opened on first use and held for the WinFS's life.
type winAnchor struct {
	path  string
	exact bool
	mu    sync.Mutex
	f     atomic.Pointer[os.File]
}

func (a *winAnchor) handle() (*os.File, error) {
	if f := a.f.Load(); f != nil {
		return f, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if f := a.f.Load(); f != nil {
		return f, nil
	}
	p := a.path
	if strings.HasSuffix(p, ":") {
		p += `\`
	}
	h, err := windows.CreateFile(extPath(p), dirAccess, shareAll, nil, windows.OPEN_EXISTING, fileFlagsReparseBackup, 0)
	if err != nil {
		return nil, err
	}
	if attrs, _, err := attrTag(h); err != nil || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		if err == nil {
			err = windows.ERROR_DIRECTORY
		}
		return nil, err
	}
	f := os.NewFile(uintptr(h), a.path)
	a.f.Store(f)
	return f, nil
}

// rootHeld reports whether the root is reached through its anchor's held
// handle, so it is one object for the WinFS's life.
func (fs *WinFS) rootHeld() bool {
	if fs.rootAbs == "" {
		return false
	}
	for _, a := range fs.anchors {
		if a.path == strings.TrimSuffix(fs.rootAbs, `\`) {
			_, err := a.handle()
			return err == nil
		}
	}
	return false
}

// closeAnchors closes the anchors' held handles.
func (fs *WinFS) closeAnchors() {
	for _, a := range fs.anchors {
		a.mu.Lock()
		if f := a.f.Swap(nil); f != nil {
			f.Close()
		}
		a.mu.Unlock()
	}
}

func (fs *WinFS) closeRoot() { fs.closeAnchors() }

// addAnchor adds the layer directory dir to fs's walk starts, keeping the
// longest first so a path is walked from the innermost one it lies in.
func (fs *WinFS) addAnchor(dir string, exact bool) {
	if dir == "" {
		return
	}
	fs.anchors = append(fs.anchors, &winAnchor{path: strings.TrimSuffix(dir, `\`), exact: exact})
	sort.SliceStable(fs.anchors, func(i, j int) bool { return len(fs.anchors[i].path) > len(fs.anchors[j].path) })
}

// ntErr is the Win32 error of NTSTATUS err; a reparse point the kernel
// refused to cross is ELOOP.
func ntErr(err error) error {
	s, ok := err.(windows.NTStatus)
	if !ok {
		return err
	}
	if s == windows.STATUS_REPARSE_POINT_ENCOUNTERED {
		return lxELOOP
	}
	return s.Errno()
}

// ntCreate is NtCreateFile of name relative to the directory handle dir; an
// empty name reopens dir itself. A reparse point anywhere in name is refused,
// and its last component is opened as itself.
func ntCreate(dir windows.Handle, name string, access, share, attrs, disp, opts uint32) (windows.Handle, uintptr, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return windows.InvalidHandle, 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: us, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, attrs, share, disp, opts|walkOpts, 0, 0); err != nil {
		return windows.InvalidHandle, 0, ntErr(err)
	}
	return h, iosb.Information, nil
}

func attrTag(h windows.Handle) (attrs, tag uint32, err error) {
	var ti struct{ attrs, tag uint32 }
	err = windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&ti)), uint32(unsafe.Sizeof(ti)))
	return ti.attrs, ti.tag, err
}

var procNtQueryDirectoryFile = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryDirectoryFile")

// exactName reports whether directory dir lists name, in exactly that case,
// for file id. A directory handle keeps the pattern of its first query, so
// one that may have been queried, or is shared, is queried through a reopen.
func exactName(pl winPlace, id uint64) bool {
	h := pl.dir
	if !pl.owned {
		var err error
		if h, _, err = ntCreate(pl.dir, "", windows.FILE_LIST_DIRECTORY, shareAll, 0, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE); err != nil {
			return false
		}
		defer windows.CloseHandle(h)
	}
	us, err := windows.NewNTUnicodeString(pl.base)
	if err != nil {
		return false
	}
	// FILE_ID_BOTH_DIR_INFORMATION records are 8-byte aligned (see dirList).
	var words [96]uint64
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), 8*len(words))
	var iosb windows.IO_STATUS_BLOCK
	r, _, _ := procNtQueryDirectoryFile.Call(uintptr(h), 0, 0, 0, uintptr(unsafe.Pointer(&iosb)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), fileIDBothDirectoryInformation, 1, uintptr(unsafe.Pointer(us)), 1)
	runtime.KeepAlive(us)
	if r != 0 {
		return false
	}
	n := int(binary.LittleEndian.Uint32(buf[60:]))
	if 104+n > len(buf) || binary.LittleEndian.Uint64(buf[96:]) != id {
		return false
	}
	got := make([]uint16, n/2)
	for i := range got {
		got[i] = binary.LittleEndian.Uint16(buf[104+2*i:])
	}
	return windows.UTF16ToString(got) == pl.base
}

// winPlace is where a walk put an object: a directory handle and the name
// below it, one component when the walk opened the parent, the whole
// relative path when it did not need to, "" for the directory itself.
type winPlace struct {
	dir   windows.Handle
	base  string
	exact bool // base must be checked for its exact case once opened
	owned bool // dir is this walk's own handle on base's parent
}

// at reaches p from its layer directory and runs op there. With parent, or
// when the last name's case must be checked against its directory, the walk
// opens p's parent and op gets the last component; otherwise op gets p's path
// below the layer directory, which ntCreate opens in one call. Either way the
// kernel refuses a reparse point on the way (OBJ_DONT_REPARSE). The handles
// the walk opens are closed when op returns.
func (fs *WinFS) at(p string, parent bool, op func(pl winPlace) error) error {
	fs.walkMu.RLock()
	defer fs.walkMu.RUnlock()
	return fs.walk(p, parent, op)
}

// walk is at for a caller that holds walkMu.
func (fs *WinFS) walk(p string, parent bool, op func(pl winPlace) error) error {
	if i := strings.Index(p, `\`+idMark); i >= 0 {
		return fs.atID(p[:i], p[i+2:], parent, op)
	}
	var start windows.Handle
	var rel string
	var exact bool
	for _, a := range fs.anchors {
		if p != a.path && !strings.HasPrefix(p, a.path+`\`) {
			continue
		}
		f, err := a.handle()
		if err != nil {
			break
		}
		defer runtime.KeepAlive(f)
		if p == a.path {
			return op(winPlace{dir: windows.Handle(f.Fd())})
		}
		start, rel, exact = windows.Handle(f.Fd()), p[len(a.path)+1:], a.exact
		break
	}
	if rel == "" {
		vol := filepath.VolumeName(p)
		if vol == "" || len(p) <= len(vol)+1 || p[len(vol)] != '\\' {
			return windows.ERROR_PATH_NOT_FOUND
		}
		h, err := windows.CreateFile(extPath(vol+`\`), dirAccess, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h)
		return below(h, p[len(vol)+1:], fs.upperExact, parent, op)
	}
	return inLayer(start, rel, exact, parent, op)
}

// inLayer is below for rel within a layer directory. A name there shaped
// like an 8.3 short name may be another name's alias, so it is checked as a
// case-insensitive layer's names are, on every layer: each object in a
// layer is then reached by its one name.
func inLayer(start windows.Handle, rel string, exact, parent bool, op func(pl winPlace) error) error {
	if strings.HasSuffix(rel, `\`) || strings.Contains(rel, `\\`) {
		return windows.ERROR_INVALID_NAME
	}
	for {
		j := shortDir(rel)
		if j < 0 {
			break
		}
		var d windows.Handle
		err := below(start, rel[:j], true, false, func(pl winPlace) error {
			h, err := openExactDir(pl)
			d = h
			return err
		})
		if err != nil {
			return err
		}
		defer windows.CloseHandle(d)
		start, rel = d, rel[j+1:]
	}
	if shortLike(rel[strings.LastIndexByte(rel, '\\')+1:]) {
		exact = true
	}
	return below(start, rel, exact, parent, op)
}

// below runs op at rel below the directory start, as at does.
func below(start windows.Handle, rel string, exact, parent bool, op func(pl winPlace) error) error {
	if strings.HasSuffix(rel, `\`) || strings.Contains(rel, `\\`) {
		return windows.ERROR_INVALID_NAME
	}
	if !parent && !exact {
		return op(winPlace{dir: start, base: rel})
	}
	i := strings.LastIndexByte(rel, '\\')
	if i < 0 {
		return op(winPlace{dir: start, base: rel, exact: exact})
	}
	dir, _, err := ntCreate(start, rel[:i], dirAccess, shareAll, 0, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(dir)
	if attrs, _, err := attrTag(dir); err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		if err == nil {
			err = lxELOOP
		}
		return err
	}
	return op(winPlace{dir: dir, base: rel[i+1:], exact: exact, owned: true})
}

// shortLike reports whether name could be a generated 8.3 short name: at
// most 12 characters with a "~" and a digit after it.
func shortLike(name string) bool {
	i := strings.IndexByte(name, '~')
	return len(name) <= 12 && i >= 0 && i+1 < len(name) && name[i+1] >= '0' && name[i+1] <= '9'
}

// shortDir is the end of the first name of rel shaped like a short name
// that has names after it, or -1.
func shortDir(rel string) int {
	for i := 0; ; {
		j := strings.IndexByte(rel[i:], '\\')
		if j < 0 {
			return -1
		}
		if shortLike(rel[i : i+j]) {
			return i + j
		}
		i += j + 1
	}
}

// openExactDir opens the directory at pl, refusing a reparse point and,
// where pl.exact, a name the directory does not list for it.
func openExactDir(pl winPlace) (windows.Handle, error) {
	h, _, err := ntCreate(pl.dir, pl.base, dirAccess, shareAll, 0, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return windows.InvalidHandle, err
	}
	var fi windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &fi); err == nil {
		switch {
		case fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
			err = lxELOOP
		case pl.exact && !exactName(pl, handleKey(&fi).id):
			err = windows.ERROR_PATH_NOT_FOUND
		}
	}
	if err != nil {
		windows.CloseHandle(h)
		return windows.InvalidHandle, err
	}
	return h, nil
}

// idMark begins the component of an idPath that names a directory by its
// file id: a character no host name holds (guest names escape it).
const idMark = "|"

// idPath is rel below the directory id of the layer rooted at root, as a path
// at takes: root, then idMark and the id, then rel's escaped names.
func (fs *WinFS) idPath(root string, id core.NodeID, rel string) string {
	return HostPath(strings.TrimSuffix(root, `\`)+`\`+idMark+strconv.FormatUint(id.Ino, 16), rel)
}

// atID runs op at rest below the directory an idPath names: tok is its id,
// then rest's names, and base the layer root it was made with, whose volume
// the id is looked up on. A directory laboon removed is reached no more.
func (fs *WinFS) atID(base, tok string, parent bool, op func(pl winPlace) error) error {
	hex, rest, _ := strings.Cut(tok, `\`)
	id, err := strconv.ParseUint(hex, 16, 64)
	if err != nil {
		return windows.ERROR_INVALID_NAME
	}
	exact := fs.upperExact
	var vol windows.Handle
	for _, a := range fs.anchors {
		if base != a.path && !strings.HasPrefix(base, a.path+`\`) {
			continue
		}
		f, err := a.handle()
		if err != nil {
			return err
		}
		defer runtime.KeepAlive(f)
		vol, exact = windows.Handle(f.Fd()), a.exact
		break
	}
	if vol == 0 {
		v := filepath.VolumeName(base)
		if v == "" {
			return windows.ERROR_PATH_NOT_FOUND
		}
		h, err := windows.CreateFile(extPath(v+`\`), windows.FILE_READ_ATTRIBUTES, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h)
		vol = h
	}
	d, err := openByID(vol, id, dirAccess)
	if err == windows.ERROR_INVALID_PARAMETER {
		return windows.ERROR_FILE_NOT_FOUND // no object has the id any more
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(d)
	if attrs, _, err := attrTag(d); err != nil || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		if err == nil {
			err = windows.ERROR_DIRECTORY
		}
		return err
	}
	if deletePending(d) {
		return windows.ERROR_FILE_NOT_FOUND
	}
	if rest == "" {
		return op(winPlace{dir: d})
	}
	return inLayer(d, rest, exact, parent, op)
}

// openObj opens the object at p with access and create options opts, checks
// its exact name, and returns it with its handle information. A reparse point
// is opened as itself; the caller decides what it means.
func (fs *WinFS) openObj(p string, access, share, opts uint32, use func(h windows.Handle, fi *windows.ByHandleFileInformation, pl winPlace) error) error {
	fs.walkMu.RLock()
	defer fs.walkMu.RUnlock()
	return fs.openWalk(p, access, share, opts, use)
}

// openWalk is openObj for a caller that holds walkMu.
func (fs *WinFS) openWalk(p string, access, share, opts uint32, use func(h windows.Handle, fi *windows.ByHandleFileInformation, pl winPlace) error) error {
	return fs.walk(p, false, func(pl winPlace) error {
		h, _, err := ntCreate(pl.dir, pl.base, access|windows.FILE_READ_ATTRIBUTES, share, 0, windows.FILE_OPEN, opts)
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
		return use(h, &fi, pl)
	})
}

// setInfo is NtSetInformationFile of the record at buf.
func setInfo(h windows.Handle, class uint32, buf []byte) error {
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtSetInformationFile(h, &iosb, &buf[0], uint32(len(buf)), class); err != nil {
		return ntErr(err)
	}
	return nil
}

// nameInfo is a FILE_RENAME_INFORMATION or FILE_LINK_INFORMATION record:
// flags, the directory handle name is relative to, and name.
func nameInfo(flags uint32, dir windows.Handle, name string) ([]byte, error) {
	n, err := windows.UTF16FromString(name)
	if err != nil {
		return nil, err
	}
	n = n[:len(n)-1]
	buf := make([]byte, int(unsafe.Offsetof(fileRenameInfoEx{}.name))+2*len(n)+2)
	ri := (*fileRenameInfoEx)(unsafe.Pointer(&buf[0]))
	ri.flags = flags
	ri.root = dir
	ri.nameLength = uint32(2 * len(n))
	copy(unsafe.Slice(&ri.name[0], len(n)), n)
	return buf, nil
}

// deleteHandle unlinks the object h is open on, with POSIX semantics where
// the volume has them: the name goes at once even while the file is open.
func deleteHandle(h windows.Handle) error {
	flags := uint32(dispositionDelete | dispositionPosix | dispositionIgnoreRdonl)
	err := setInfo(h, fileDispositionInformationEx, unsafe.Slice((*byte)(unsafe.Pointer(&flags)), 4))
	if err == windows.ERROR_INVALID_PARAMETER || err == windows.ERROR_NOT_SUPPORTED || err == windows.ERROR_INVALID_FUNCTION {
		del := uint32(1)
		err = setInfo(h, fileDispositionInformation, unsafe.Slice((*byte)(unsafe.Pointer(&del)), 4))
	}
	return err
}
