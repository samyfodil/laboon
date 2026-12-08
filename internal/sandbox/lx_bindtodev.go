//go:build darwin || linux || windows

package sandbox

const (
	lxSoBindtodevice  = 25
	lxSoBindtoifindex = 62
)

// ifIndex is the index of the interface called name in network namespace
// netns, 0 if it has none: the model's, then the host's in the host
// namespace, as nlModeled answers a link lookup.
func (g *dguest) ifIndex(netns int32, name string) int32 {
	n := g.netState()
	n.mu.Lock()
	l := n.linkModel(netns).byName(name)
	n.mu.Unlock()
	if l != nil {
		return l.index
	}
	if netns == 0 {
		for _, ifc := range g.guestIfaces() {
			if ifc.Name == name {
				return int32(ifc.Index)
			}
		}
	}
	return 0
}

// ifName is the name of interface idx of network namespace netns.
func (g *dguest) ifName(netns, idx int32) (string, bool) {
	n := g.netState()
	n.mu.Lock()
	l := n.linkModel(netns).byIndex(idx)
	n.mu.Unlock()
	if l != nil {
		return l.name, true
	}
	if netns == 0 {
		for _, ifc := range g.guestIfaces() {
			if int32(ifc.Index) == idx {
				return ifc.Name, true
			}
		}
	}
	return "", false
}

// bindDevIndex is the interface index SO_BINDTODEVICE (a name, "" for none)
// or SO_BINDTOIFINDEX (an int) sets on a socket of network namespace netns, as
// sock_setbindtodevice: a name the namespace has no interface of is ENODEV,
// a negative index EINVAL.
func (g *dguest) bindDevIndex(netns int32, name int, b []byte) (int32, lxErrno) {
	if name == lxSoBindtoifindex {
		if len(b) < 4 {
			return 0, lxEINVAL
		}
		return int32(le32(b)), 0
	}
	dev := cstr(b[:min(len(b), ifNameMax)])
	if dev == "" {
		return 0, 0
	}
	if idx := g.ifIndex(netns, dev); idx != 0 {
		return idx, 0
	}
	return 0, lxENODEV
}

// rebindDev is whether a socket bound to interface cur may be bound to idx,
// rawCap whether the caller holds CAP_NET_RAW over its network namespace:
// only a socket bound to none may be bound without it (EPERM), and a negative
// index is EINVAL, as sock_bindtoindex_locked.
func rebindDev(cur, idx int32, rawCap bool) lxErrno {
	if cur != 0 && !rawCap {
		return lxEPERM
	}
	if idx < 0 {
		return lxEINVAL
	}
	return 0
}

// bindDevName is what getsockopt SO_BINDTODEVICE reads of a socket of
// network namespace netns bound to interface idx into room bytes, as
// sock_getbindtodevice: nothing for none, EINVAL for less room than IFNAMSIZ,
// ENODEV for an interface gone, else its name and NUL.
func (g *dguest) bindDevName(netns, idx, room int32) ([]byte, lxErrno) {
	if idx == 0 {
		return nil, 0
	}
	if room < ifNameMax+1 {
		return nil, lxEINVAL
	}
	s, ok := g.ifName(netns, idx)
	if !ok {
		return nil, lxENODEV
	}
	return append([]byte(s), 0), 0
}
