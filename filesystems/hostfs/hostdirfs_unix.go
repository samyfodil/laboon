//go:build linux || darwin

package hostfs

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/samyfodil/laboon/core"
)

func (c *CachedFS) hBindSock(p string, bind func(addr string) error) error {
	s, ok := c.HostFS.(sockHost)
	if !ok {
		return core.ErrSocketUnsupported
	}
	defer c.made(p)
	return s.hBindSock(p, bind)
}

func (c *CachedFS) hReachSock(p string, op func(addr string) error) error {
	s, ok := c.HostFS.(sockHost)
	if !ok {
		return core.ErrSocketUnsupported
	}
	return s.hReachSock(p, op)
}

// joinClean is filepath.Join(root, gp), without cleaning the whole of a long
// root again when both are clean already, as a node's path and its
// filesystem's root are.
func joinClean(root, gp string) string {
	switch {
	case root == "" || root[0] != '/' || !cleanRel(gp):
	case root == "/":
		return "/" + gp
	case cleanRel(root[1:]):
		if gp == "" {
			return root
		}
		return root + "/" + gp
	}
	return filepath.Join(root, gp)
}

// cleanRel reports whether p is "" or a relative path path.Clean leaves as it is.
func cleanRel(p string) bool {
	if p == "" {
		return true
	}
	if p[0] == '/' || p[len(p)-1] == '/' {
		return false
	}
	for len(p) > 0 {
		seg := p
		if i := strings.IndexByte(p, '/'); i >= 0 {
			seg, p = p[:i], p[i+1:]
		} else {
			p = ""
		}
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// rootDir is the root opened for lookups below it. The file owns the descriptor and closes it
// once the backend is gone, so a call that uses fd keeps the backend alive.
type rootDir struct {
	f  *os.File
	fd int
}

// relUnder is p's path below root, when p is root or a clean path in it.
func relUnder(root, p string) (string, bool) {
	var rel string
	switch {
	case root == "" || len(p) < len(root) || p[:len(root)] != root:
		return "", false
	case root == "/":
		rel = p[1:]
	case len(p) == len(root):
		return "", true
	case p[len(root)] != '/':
		return "", false
	default:
		rel = p[len(root)+1:]
	}
	return rel, cleanRel(rel)
}

// resolvedRoot is root with the symlinks of its own path followed, as mount(2)
// follows a bind's source: the host's path to the directory, resolved once,
// when the backend is made and before a guest runs. The root's descriptor is
// opened at that path refusing any symlink, so one a guest swaps in later is
// still refused, and nothing below the root is followed. A root that does not
// resolve yet is kept as given.
func resolvedRoot(root string) string {
	if root == "" {
		return root
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		return r
	}
	return root
}
