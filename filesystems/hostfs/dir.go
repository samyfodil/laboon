package hostfs

import (
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/samyfodil/laboon/core"
)

// LayerFromDir opens an existing self-describing OCI layer directory as a
// dir-backed Layer. Its files back the layer in place and its whiteout markers
// are read where they lie; guest owner and mode come from its sidecar, or from
// a <dir>.lcmeta for a root unpacked for NTFS, and default to the host's. It
// is how a build captures a run's kept upper layer.
func LayerFromDir(dir string) (*Layer, error) {
	l, err := NewLayer(dir)
	if err != nil {
		return nil, err
	}
	l.loadMeta()
	l.addOverrides(rootOverrides(dir))
	// Index any on-disk whiteout markers so Stat/IsWhiteout see them.
	filepath.WalkDir(dir, func(hp string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		base := filepath.Base(hp)
		if !strings.HasPrefix(base, core.WhiteoutPrefix) || base == core.OpaqueMarker {
			return nil
		}
		rel, _ := filepath.Rel(dir, filepath.Dir(hp))
		l.wh[clean(filepath.ToSlash(filepath.Join(rel, base[len(core.WhiteoutPrefix):])))] = true
		return nil
	})
	return l, nil
}

// ApplyTo materializes the layer onto the host directory root: it writes the
// layer's files, directories and symlinks and removes the paths its whiteouts
// delete, so root accumulates the layers applied to it across build steps.
// Every change goes through an os.Root of root, and a directory of the layer
// replaces whatever else root holds at its name, as a layer applied by an OCI
// runtime does, so no symlink in root is followed.
func (l *Layer) ApplyTo(root string) error {
	// root carries a sidecar of its own for the guest owners and modes the host
	// files cannot hold (an unprivileged supervisor cannot chown; NTFS has no
	// modes): a later build step reads it back and a non-OCI run hydrates it.
	dst, err := NewLayer(root)
	if err != nil {
		return err
	}
	dst.loadMeta()
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	links := map[uint64]string{} // layer inode -> first target materialized, to relink
	ids := newLayerIdents(l.dir)
	defer ids.close()
	err = filepath.WalkDir(l.dir, func(hp string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(l.dir, hp)
		if err != nil || rel == "." {
			return err
		}
		name := filepath.ToSlash(rel)
		base := path.Base(name)
		parent := path.Dir(name)
		switch {
		case base == core.MetaFileName:
			return nil // internal sidecar
		case name == core.SnapshotDir:
			return filepath.SkipDir
		case base == core.OpaqueMarker:
			r.RemoveAll(filepath.FromSlash(parent))
			dst.removeOverride(parent)
			return nil
		case strings.HasPrefix(base, core.WhiteoutPrefix):
			gone := path.Join(parent, base[len(core.WhiteoutPrefix):])
			r.RemoveAll(filepath.FromSlash(gone))
			dst.removeOverride(gone)
			return nil
		}
		target := filepath.FromSlash(name)
		fi, err := d.Info()
		if err != nil {
			return err
		}
		// An opaque marker may have removed the parent after it was made.
		if err := r.MkdirAll(filepath.FromSlash(parent), 0o755); err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if st, err := r.Lstat(target); err == nil && !st.IsDir() {
				r.RemoveAll(target)
			}
			if err := r.MkdirAll(target, fi.Mode().Perm()|0o700); err != nil {
				return err
			}
			if err := l.applyOverrideMode(r, target, name, true); err != nil {
				return err
			}
		case fi.Mode()&os.ModeSymlink != 0:
			// Made in root's own form (a placeholder where the host keeps no Linux
			// symlinks), so the next step's run reads it back as the same link.
			tgt, err := os.Readlink(hp)
			if err != nil {
				return err
			}
			l.carryMeta(dst, name)
			return dst.Symlink(name, guestLink(tgt), 0o777)
		default:
			// Names that shared an inode in the layer stay hardlinks in root, so a
			// later build step sees the same link group, not independent copies.
			linked := false
			if id, nlink, ok := ids.fileIdent(hp, fi); ok && nlink > 1 {
				if first, seen := links[id]; seen {
					r.Remove(target)
					if r.Link(first, target) == nil {
						linked = true // mode follows the shared inode
					}
				} else {
					links[id] = target
				}
			}
			if !fi.Mode().IsRegular() {
				// A real special node the layer holds (a run's fifo): copying it would
				// open it, so it lands as a placeholder, as Special makes, whose kind
				// the metadata carries.
				if !linked {
					r.Remove(target)
					if err := r.WriteFile(target, nil, 0o600); err != nil {
						return err
					}
				}
				l.carrySpecial(dst, name, fi)
				return nil
			} else if !linked {
				if err := copyFileTo(r, hp, target, fi.Mode().Perm()|0o600); err != nil {
					return err
				}
				if err := l.applyOverrideMode(r, target, name, false); err != nil {
					return err
				}
			}
		}
		l.carryMeta(dst, name)
		return nil
	})
	if err != nil {
		return err
	}
	return dst.SaveMeta()
}

// carryMeta copies what l records for name into dst's metadata, so it survives
// materialization where the host file cannot hold it: an owner other than the
// supervisor's, a mode below the owner floor or on a host with no POSIX modes,
// and a special node's or placeholder symlink's kind.
func (l *Layer) carryMeta(dst *Layer, name string) {
	cp := clean(name)
	l.mu.Lock()
	var o core.Override
	if p := l.over[cp]; p != nil {
		o = *p
	}
	l.mu.Unlock()
	dst.mu.Lock()
	*dst.ov(cp) = o
	dst.gc(cp)
	dst.mu.Unlock()
}

// carrySpecial carries what l records for name, a real special node in l, onto
// its placeholder in dst, taking the kind, number and mode from the node itself
// when l records no special there.
func (l *Layer) carrySpecial(dst *Layer, name string, fi os.FileInfo) {
	l.carryMeta(dst, name)
	dst.mu.Lock()
	defer dst.mu.Unlock()
	o := dst.ov(name)
	if o.Special {
		return
	}
	o.Special, o.Kind = true, HostKind(fi)
	if st, ok := StatOf(fi); ok {
		o.Rdev = st.Rdev()
	}
	if !o.HasMode {
		o.Mode, o.HasMode = uint32(fi.Mode().Perm()), true
	}
}

// applyOverrideMode restores a guest mode the host file could not carry (one
// below the owner-rw floor, such as 0400) onto a materialized path, keeping the
// owner bits the supervisor needs to read and traverse the result.
func (l *Layer) applyOverrideMode(r *os.Root, target, name string, dir bool) error {
	l.mu.Lock()
	o := l.over[clean(name)]
	l.mu.Unlock()
	if o == nil || !o.HasMode {
		return nil
	}
	perm := os.FileMode(o.Mode & 0o777)
	if dir {
		perm |= 0o700
	} else {
		perm |= 0o400
	}
	return r.Chmod(target, perm)
}

// copyFileTo copies the host file src to dst within r.
func copyFileTo(r *os.Root, src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return copyInto(r, dst, in, mode)
}

// copyInto writes the bytes of in to a new file dst within r, replacing what
// dst held.
func copyInto(r *os.Root, dst string, in io.Reader, mode os.FileMode) error {
	r.Remove(dst)
	out, err := r.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// modeBits are the permission and special bits a materialized file keeps: the
// 0777 permissions plus setuid, setgid and the sticky bit, so a directory like
// /tmp stays 1777 and a setuid binary keeps its bit — tools that run as a
// non-root user during a RUN (apt's _apt, say) need the real permissions.
const modeBits = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky

// CopyTree copies the root directory src to dst (files, directories and
// symlinks), creating dst, with the metadata its host files cannot hold: the
// sidecar inside src is copied with the files, and a <src>.lcmeta (an image
// unpacked for NTFS) is carried into dst's sidecar, so its placeholder
// symlinks stay symlinks there. Modes are set with Chmod, not through the
// create mode, so they survive the umask and keep the special bits. Special
// files are skipped, as the image unpacker skips them.
func CopyTree(src, dst string) error {
	if err := copyTree(src, dst); err != nil {
		return err
	}
	over := rootOverrides(src)
	if len(over) == 0 {
		return nil
	}
	l, err := NewLayer(dst)
	if err != nil {
		return err
	}
	l.loadMeta()
	l.addOverrides(over)
	return l.SaveMeta()
}

// addOverrides records over for the paths l records nothing for.
func (l *Layer) addOverrides(over map[string]*core.Override) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for p, o := range over {
		if l.over[p] == nil {
			l.over[p] = o
		}
	}
}

func copyTree(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	r, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer r.Close()
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if err := r.MkdirAll(target, 0o700); err != nil {
				return err
			}
			return r.Chmod(target, fi.Mode()&modeBits)
		case fi.Mode()&os.ModeSymlink != 0:
			tgt, err := os.Readlink(p)
			if err != nil {
				return err
			}
			r.Remove(target)
			return r.Symlink(tgt, target)
		case fi.Mode().IsRegular():
			if err := copyFileTo(r, p, target, fi.Mode().Perm()|0o600); err != nil {
				return err
			}
			return r.Chmod(target, fi.Mode()&modeBits)
		default:
			return nil // sockets, devices, fifos: skipped
		}
	})
}
