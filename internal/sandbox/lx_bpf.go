//go:build darwin || linux || windows

package sandbox

import (
	"encoding/binary"
)

const (
	lxBpf = 280 // generic/arm64 bpf() number

	bpfProgLoad   = 5
	bpfProgAttach = 8
	bpfProgDetach = 9
	bpfProgQuery  = 16

	bpfProgTypeCgroupSkb    = 8  // BPF_PROG_TYPE_CGROUP_SKB
	bpfProgTypeCgroupDevice = 15 // BPF_PROG_TYPE_CGROUP_DEVICE: prog_type is attr[0]
	bpfCgroupDevice         = 6  // BPF_CGROUP_DEVICE, the device controller's attach type
)

func init() {
	syscalls[lxBpf] = func(g *dguest, a [6]uint64) int64 { return g.bpf(a[0], a[1], a[2]) }
}

// bpf models the one eBPF use laboon can honor: the cgroup v2 device controller.
// A container runtime (crun, runc) loads a BPF_PROG_TYPE_CGROUP_DEVICE program
// and attaches it to the container's cgroup to allow/deny device access; laboon
// does not run eBPF but already mediates device access through the synthetic
// /dev set, so for that one program type the filter is a no-op (PROG_LOAD hands
// back a usable descriptor so attach and the later close succeed, attach/detach
// report success, a query reports nothing attached). A CGROUP_SKB program
// loads, as cilium/ebpf's probe for BPF_PROG_ATTACH (runc's) loads one, but
// does not attach. Any OTHER program type is NOT modeled, so PROG_LOAD rejects
// it with EINVAL rather than hand back a filter that silently does nothing -- a
// guest that loads a socket filter, LSM or XDP program, or attaches a packet
// filter, must see it fail, not believe it is enforcing.
//
// Loading a program needs CAP_BPF or CAP_SYS_ADMIN in the initial user
// namespace, as Linux's bpf_prog_load with unprivileged_bpf_disabled set (its
// default), a CGROUP_SKB one CAP_NET_ADMIN or CAP_SYS_ADMIN there too, and a
// query CAP_NET_ADMIN or CAP_SYS_ADMIN there (bpf_prog_query).
func (g *dguest) bpf(cmd, attrAddr, size uint64) int64 {
	switch cmd {
	case bpfProgLoad:
		// prog_type is the first u32 of the BPF_PROG_LOAD attr.
		pt, err := g.readMem(attrAddr, 4)
		if err != nil {
			return sErr(lxEFAULT)
		}
		typ := le32(pt)
		if !g.initCapable(capBpf, capSysAdmin) || typ == bpfProgTypeCgroupSkb && !g.initCapable(capNetAdmin, capSysAdmin) {
			return sErr(lxEPERM)
		}
		if typ != bpfProgTypeCgroupDevice && typ != bpfProgTypeCgroupSkb {
			return sErr(lxEINVAL)
		}
		d := &dfile{gp: "anon_inode:bpf-prog", stub: -1, ops: bpfOps{typ: typ}}
		fd := g.ft.add(d, 0)
		g.ft.setCloexec(fd, true) // the kernel creates bpf fds close-on-exec
		return int64(fd)
	case bpfProgAttach:
		// target_fd, attach_bpf_fd and attach_type lead the attr.
		a, err := g.readMem(attrAddr, 12)
		if err != nil {
			return sErr(lxEFAULT)
		}
		if _, ok := g.ft.get(int(int32(le32(a[0:])))); !ok {
			return sErr(lxEBADF)
		}
		p, ok := g.ft.get(int(int32(le32(a[4:]))))
		if !ok {
			return sErr(lxEBADF)
		}
		if o, ok := p.ops.(bpfOps); !ok || o.typ != bpfProgTypeCgroupDevice || le32(a[8:]) != bpfCgroupDevice {
			return sErr(lxEINVAL)
		}
		return 0
	case bpfProgDetach:
		return 0
	case bpfProgQuery:
		if !g.initCapable(capNetAdmin, capSysAdmin) {
			return sErr(lxEPERM)
		}
		// Report zero attached programs. prog_cnt is a u32 at offset 24 of the
		// query attr (after target_fd, attach_type, query_flags, attach_flags
		// and the prog_ids pointer); the caller reads it to size its results.
		if size >= 28 {
			var z [4]byte
			binary.LittleEndian.PutUint32(z[:], 0)
			if err := g.writeMem(attrAddr+24, z[:]); err != nil {
				return sErr(lxEFAULT)
			}
		}
		return 0
	}
	return sErr(lxENOSYS)
}

// bpfOps is a loaded program's file, anon_inode:bpf-prog: no I/O, no poll of
// its own.
type bpfOps struct {
	anonOps
	typ uint32 // the program's type
}

func (bpfOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind) { return pollDefaultMask, pollFixed }
