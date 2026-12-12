// Package sandbox runs a Linux program in a stub process whose syscalls are
// rewritten to trap into this supervisor. The public surface (Config, Run,
// ErrKilled) is cross-platform; the backend is per-OS (Linux today, macOS in
// progress — see AGENTS.md), selected by build tag.
package sandbox

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/rewrite"
)

// ErrKilled reports that the kernel killed the stub because the backstop
// denied a guest syscall. On Linux the seccomp backstop traps an unrewritten
// syscall and the supervisor services it, so this fires only for one it
// genuinely rejects (a wrong-architecture call, or the stub's own
// out-of-policy call); on macOS the Seatbelt allowlist denies.
var ErrKilled = errors.New("guest killed by the syscall backstop: rejected syscall")

var defaultCache = sync.OnceValue(func() *rewrite.Cache { return rewrite.NewCache("") })

// discarded reports whether w is a standard output stream that goes to the
// null device.
func discarded(w io.Writer) bool {
	return w == nil || w == io.Discard
}

// sameWriter reports whether a and b are one writer; a writer of a type
// that cannot be compared is never the same as another.
func sameWriter(a, b io.Writer) (same bool) {
	defer func() {
		if recover() != nil {
			same = false
		}
	}()
	return a == b
}

// Config describes one run.
type Config struct {
	Args []string // argv; Args[0] is the program name seen by the guest
	Env  []string
	// The guest's standard streams. An *os.File that is a regular file is
	// the guest's open file, its offset shared with the caller's; one that
	// is a host terminal is laboon's own terminal; any other reader or
	// writer is joined to the guest through a pipe that the supervisor
	// copies. A nil Stdin, and a nil or io.Discard Stdout or Stderr, is the
	// null device, which the stub serves itself.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Terminal, if set, runs the program on a pseudo-terminal bridged to it
	// (see WithTerminal); it overrides Stdin, Stdout and Stderr.
	Terminal Terminal
	// HostTerminal lets the run take over a host terminal among its stdio
	// files (see WithHostTerminal): while laboon is the terminal's
	// foreground it is put in raw mode, its keystrokes and window size
	// relayed to the guest, and its settings restored when the run ends.
	// Without it the caller's terminal is never changed or read.
	HostTerminal bool
	// Trace, if set, receives one line per guest syscall.
	Trace io.Writer
	// RootFS is the guest's root filesystem ("/"), any core.FileSystem: a host
	// directory (HostRoot, or a public hostfs.Dir mounted at "/"), an in-memory tree (NewMemFS), a
	// union, a read-only or hardened wrapper, a network-backed or custom backend.
	// Without it the program path is a host path and the guest's / is an empty,
	// run-private writable tree holding only that program, read-only at its path.
	// The root is always a FileSystem, so the sandbox takes no host path for it;
	// the parts that still need a real host directory (a host image's writable
	// upper, the darwin exec resolver) recover it from a HostRoot with HostRootPath.
	RootFS core.FileSystem
	// Dir is the guest's initial working directory ("/" if empty).
	Dir string
	// Upper, if set with a host-directory RootFS, is a writable overlay layer kept after the run
	// instead of an ephemeral one: every change the guest makes to the
	// read-only Root lands here (new and modified files, and whiteouts for
	// deletions), so it is the filesystem diff of the run. An image builder
	// captures each build step's layer this way.
	Upper string
	// User, if set, is the credentials the first process runs as (an image's
	// USER). Nil runs as root with full capabilities.
	User *UserID
	// Mounts bind host paths into the guest. A mount whose Host is a directory
	// is a read-write bind of that directory at Guest, confined to the subtree
	// (as docker's -v does). A guest AF_UNIX connect under Guest also reaches
	// the host socket at the matching Host path, so a program reaches a host
	// service (an X server, a message bus) whether or not the bind exposes the
	// socket as a file.
	Mounts []Mount
	// Devices attach character devices to the guest, backed by the host, for a
	// direct host-guest channel with no network. Each appears under /dev.
	Devices []*Device
	// Cache memoizes rewriting by code content. Nil uses an in-memory
	// cache shared by all runs in this process.
	Cache *rewrite.Cache
	// NoRewrite skips syscall rewriting, so every guest syscall is a raw one
	// that reaches the host's backstop: on Linux it is served through the
	// seccomp trap, as a rewritten site is; on macOS it reaches Darwin, whose
	// Seatbelt profile kills the guest (ErrKilled), and on Windows the
	// instrumentation-callback backstop kills it (ErrKilled).
	NoRewrite bool
	// StrictRewrite refuses a program, or code it maps, whose rewrite leaves
	// stray syscall encodings: a syscall instruction's bytes inside another
	// instruction or data in its text, which only a jump into the middle of
	// an instruction runs. Without it they stay, and one that runs meets the
	// backstop. Only Windows looks for them: Linux and macOS serve such a
	// syscall through the trap, as a rewritten site.
	StrictRewrite bool
	// RejectRWX refuses writable+executable guest memory: a mapping or
	// protection change asking for both fails with EACCES (W^X). Without it
	// JIT engines like V8 can map RWX code; the syscall backstop holds
	// either way.
	RejectRWX bool
	// RosettaHost (darwin/arm64, experimental) runs an arm64 guest that the
	// native stub cannot map -- a non-PIE program linked below 4 GiB, or one
	// linked for 4 KiB pages -- in an x86-64 process under Rosetta, where its
	// code runs natively at 4 KiB pages, instead of in a Hypervisor.framework
	// VM. Elsewhere it does nothing.
	RosettaHost bool
	// Net enables networking: guest sockets are proxied to host sockets.
	// Without it the guest has loopback only, as Linux has with no network:
	// sockets on 127.0.0.1 and ::1 reach each other inside the run, and
	// nothing reaches the host or resolves through it. With it, what the guest
	// binds or listens on stays in the run all the same, as behind a NAT: the
	// network reaches it only through Publish.
	Net bool
	// NoNet takes loopback away too: without Net, no INET socket can be made.
	NoNet bool
	// Publish relays each connection a host listener accepts to a guest TCP
	// port, as docker run -p does. The run serves them from its start and
	// closes them as it ends. It gives the guest no egress.
	Publish []Publish
	// AllowDomains, if non-empty, restricts egress: the supervisor answers
	// the guest's DNS itself and resolves only these domains (and their
	// subdomains), refusing all others, and lets the guest connect only to
	// addresses it resolved through us. Empty means the supervisor still
	// answers DNS but permits every domain and every public address.
	//
	// Internal addresses -- private (RFC1918, IPv6 ULA), shared (CGNAT
	// 100.64.0.0/10), link-local (including the metadata address
	// 169.254.169.254), multicast, broadcast and the host's own interface
	// addresses -- are refused, whether named literally or resolved, with or
	// without an allowlist, unless AllowCIDRs covers them. A v4-mapped IPv6
	// address counts as its IPv4 address. A refused connect or send fails with
	// EPERM, as a host firewall's does, not ECONNREFUSED. The loopback is never
	// the host's: the guest's is its own, as a network namespace's lo is.
	AllowDomains []string
	// AllowCIDRs, if non-empty, additionally lets the guest connect to any
	// address in these networks (CIDR notation), even one it did not resolve
	// through us, internal addresses included. It widens the IP allowlist
	// alongside AllowDomains; it is the only way to reach the host's LAN, its
	// own non-loopback addresses or a metadata service.
	AllowCIDRs []string
	// AllowPorts, if non-empty, restricts outbound connections to these
	// destination ports; any other port is refused. It applies on its own or
	// together with the domain/CIDR rules.
	AllowPorts []int
	// MaxBytes caps the guest's memory (0 = unlimited): its processes'
	// mapped address space together on Linux and macOS, its stubs' committed
	// memory on Windows (the job's limit).
	MaxBytes uint64
	// MaxDisk caps the run's writable root layer in bytes (0 = unlimited),
	// as a container runtime's --storage-opt size does: the upper layer over a
	// host-directory root, or the private root of a run with none. A file takes
	// its size, sparse or not, and every object a 4 KiB block; a write past
	// it fails with ENOSPC (one that partly fits is short), and statfs of the
	// root reports it. The run's tmpfs mounts (host disk here), /dev/shm and
	// its unnamed files draw on the same cap, each tmpfs within its own size=.
	MaxDisk uint64
	// MaxTasks sets pids.max of the run's root cgroup (0 = unlimited): its
	// threads and its processes not yet reaped, together, as a pids cgroup
	// counts them. A fork or clone past it fails with EAGAIN.
	MaxTasks int
	// PageCache bounds the memory that mappings of files not on the host
	// (an in-memory or overlay file system's) hold in the supervisor: past
	// it, pages no mapping has changed are dropped and read from the file
	// again on their next touch, as Linux reclaims its page cache. 0 uses
	// DefaultPageCache.
	PageCache int64
	// Idle starts no program: pid 1 is an init that idles until the run is
	// killed, reaping the orphans given to it, and Control.Exec runs programs
	// in the run. The program a Run names still makes the root of a run with
	// no RootFS; Args and User do not apply.
	Idle bool
	// Control, if set, receives a handle to the running guest: its host leader
	// pid and a way to signal its init process (Control.Pid / Control.Signal),
	// valid while the run is live.
	Control *Control

	pagePeak *atomic.Int64 // records the most PageCache ever held, in pages (tests)
	pub      *publisher    // serves Publish for Run
}

// DefaultPageCache is Config.PageCache's default.
const DefaultPageCache = 512 << 20

// Hostname is the node name a run has until the guest sets its own.
const Hostname = "laboon"

// UserID is the credentials the first process runs as: uid, primary gid and
// supplementary groups, as an image's USER resolves to.
type UserID struct {
	Uid, Gid uint32
	Groups   []uint32
}

// Publish is a host listener whose connections a run relays to Port, a TCP
// port the guest listens on in its first network namespace: on 127.0.0.1,
// else on ::1, which a wildcard listener of either family covers, as Linux
// delivers a connection to its loopback. The guest sees it come from an
// ephemeral port of that loopback address.
type Publish struct {
	Listener *net.TCPListener
	Port     uint16
}

// Mount places a FileSystem into the guest's namespace at Guest. FS is any
// core.FileSystem the caller composed: hostfs.Dir for a confined host-directory
// bind (read-write, with AF_UNIX socket forwarding to the host), an in-memory
// store, a union, a hardened or read-only wrapper, or a custom backend. The
// public WithMount builds it.
type Mount struct {
	Guest string
	FS    core.FileSystem
}
