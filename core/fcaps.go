package core

import "encoding/binary"

// Fcaps is a file's capabilities: Linux's security.capability attribute
// (struct vfs_ns_cap_data), held parsed. Magic 0 is none.
type Fcaps struct {
	Magic                  uint32 // magic_etc: the revision and the effective flag
	Permitted, Inheritable uint64
	RootID                 uint32 // revision 3: the uid the capabilities are root's for, in the filesystem's user namespace
}

// PaxFcaps is the PAX record a layer tar carries a file's capabilities in.
const PaxFcaps = "SCHILY.xattr.security.capability"

const (
	FcapsRevisionMask = 0xff000000
	FcapsRevision1    = 0x01000000
	FcapsRevision2    = 0x02000000
	FcapsRevision3    = 0x03000000
	FcapsEffective    = 0x000001
)

// FcapsSize is the size of an attribute value of the given revision, 0 for
// an unknown one.
func FcapsSize(magic uint32) int {
	switch magic & FcapsRevisionMask {
	case FcapsRevision1:
		return 12
	case FcapsRevision2:
		return 20
	case FcapsRevision3:
		return 24
	}
	return 0
}

// ParseFcaps reads a security.capability value as Linux's
// get_vfs_caps_from_disk does: its size must be its revision's.
func ParseFcaps(b []byte) (Fcaps, bool) {
	if len(b) < 4 {
		return Fcaps{}, false
	}
	c := Fcaps{Magic: binary.LittleEndian.Uint32(b)}
	n := FcapsSize(c.Magic)
	if n == 0 || len(b) != n {
		return Fcaps{}, false
	}
	c.Permitted = uint64(binary.LittleEndian.Uint32(b[4:]))
	c.Inheritable = uint64(binary.LittleEndian.Uint32(b[8:]))
	if n >= 20 {
		c.Permitted |= uint64(binary.LittleEndian.Uint32(b[12:])) << 32
		c.Inheritable |= uint64(binary.LittleEndian.Uint32(b[16:])) << 32
	}
	if n == 24 {
		c.RootID = binary.LittleEndian.Uint32(b[20:])
	}
	return c, true
}

// Bytes is c as its attribute value.
func (c Fcaps) Bytes() []byte {
	n := FcapsSize(c.Magic)
	if n == 0 {
		return nil
	}
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b, c.Magic)
	binary.LittleEndian.PutUint32(b[4:], uint32(c.Permitted))
	binary.LittleEndian.PutUint32(b[8:], uint32(c.Inheritable))
	binary.LittleEndian.PutUint32(b[12:], uint32(c.Permitted>>32))
	binary.LittleEndian.PutUint32(b[16:], uint32(c.Inheritable>>32))
	binary.LittleEndian.PutUint32(b[20:], c.RootID)
	return b[:n]
}
