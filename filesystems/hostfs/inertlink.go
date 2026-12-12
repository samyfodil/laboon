//go:build darwin || linux

package hostfs

import (
	"strings"

	"golang.org/x/sys/unix"
)

// A symlink the guest makes in a host directory it shares with the host (Dir)
// stays laboon's. On the host it is a symlink whose target is the guest's
// folded into a single name behind linkPrefix, its slashes escaped, so host
// code that follows it reaches at most a sibling of that name in the link's
// own directory, never where the guest pointed it. laboon reads the guest's
// target back from it, wherever the host directory is mounted.

const linkPrefix = "lc-link:"

// hostTarget is the host target that keeps the guest target t.
func hostTarget(t string) (string, error) {
	var b strings.Builder
	b.WriteString(linkPrefix)
	for i := 0; i < len(t); i++ {
		switch c := t[i]; c {
		case '/':
			b.WriteString("%2F")
		case '%':
			b.WriteString("%25")
		default:
			b.WriteByte(c)
		}
	}
	if b.Len() >= unix.PathMax {
		return "", unix.ENAMETOOLONG
	}
	return b.String(), nil
}

// guestTarget is the guest target a host symlink holding h keeps: h itself
// for a symlink laboon did not fold.
func guestTarget(h string) string {
	s, ok := strings.CutPrefix(h, linkPrefix)
	if !ok || strings.IndexByte(s, '/') >= 0 {
		return h
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		switch {
		case strings.HasPrefix(s[i:], "%2F"):
			b.WriteByte('/')
		case strings.HasPrefix(s[i:], "%25"):
			b.WriteByte('%')
		default:
			return h
		}
		i += 2
	}
	return b.String()
}

// symlinkTarget is what a symlink to t made here holds on the host.
func symlinkTarget(inert bool, t string) (string, error) {
	if !inert {
		return t, nil
	}
	return hostTarget(t)
}

// live is whether a host symlink holding h is one host code follows by a
// relative target: not folded, not absolute.
func live(h string) bool {
	return guestTarget(h) == h && !strings.HasPrefix(h, "/")
}
