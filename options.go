package laboon

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"

	"github.com/samyfodil/laboon/internal/rewrite"
	"github.com/samyfodil/laboon/internal/sandbox"
	"github.com/samyfodil/laboon/oci"
)

// An Option configures a run.
type Option func(*options)

type options struct {
	cfg      sandbox.Config
	args     []string
	argsSet  bool
	entry    []string // replaces the image's ENTRYPOINT when entrySet
	entrySet bool
	env      []string // replaces the default or image environment when envSet
	envSet   bool
	envVars  []string // KEY=VALUE set on top of the environment
	user     string   // overrides the image's USER when userSet
	userSet  bool
	pull     oci.Options
	platform string
	pubs     []publish
}

// publish is a WithPublish: a host address and the guest port published there.
type publish struct {
	host string
	port int
}

func newOptions(opts []Option) *options {
	o := &options{}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

// WithArgs sets the arguments after the program, as on the command line. In
// Run the guest's argv is the program followed by args. In RunImage they
// replace the image's CMD and the ENTRYPOINT stays, as with docker run.
func WithArgs(args ...string) Option {
	return func(o *options) { o.args, o.argsSet = args, true }
}

// WithEntrypoint replaces an image's ENTRYPOINT, as docker run --entrypoint
// does: the image's CMD is dropped, so the guest runs entrypoint followed by
// WithArgs. With no arguments it clears the ENTRYPOINT. It applies to
// RunImage and StartImage only.
func WithEntrypoint(entrypoint ...string) Option {
	return func(o *options) { o.entry, o.entrySet = entrypoint, true }
}

// WithEnv replaces the guest's base environment: by default
// PATH=/usr/local/bin:/usr/bin:/bin and HOME=/, or for an image its own
// environment plus HOME=/.
func WithEnv(env ...string) Option {
	return func(o *options) { o.env, o.envSet = env, true }
}

// WithEnvVar sets one variable on top of the base environment, replacing any
// earlier value of key.
func WithEnvVar(key, value string) Option {
	return func(o *options) { o.envVars = append(o.envVars, key+"="+value) }
}

// WithStdin sets the guest's standard input. Nil, the default, is empty, as
// with WithDiscardStdin.
func WithStdin(r io.Reader) Option {
	return func(o *options) { o.cfg.Stdin = r }
}

// WithStdout sets the guest's standard output. Nil, the default, discards it,
// as with WithDiscardStdout.
func WithStdout(w io.Writer) Option {
	return func(o *options) { o.cfg.Stdout = w }
}

// WithStderr sets the guest's standard error. Nil, the default, discards it,
// as with WithDiscardStderr.
func WithStderr(w io.Writer) Option {
	return func(o *options) { o.cfg.Stderr = w }
}

// WithStdio sets all three standard streams. A stream that is a terminal (an
// *os.File open on one) is bridged to a terminal laboon owns: the program's
// termios, window size and job control act on that one, never on the
// caller's, which laboon keeps in raw mode for the run while it is in the
// terminal's foreground and gives back its settings when the run ends.
func WithStdio(in io.Reader, out, err io.Writer) Option {
	return func(o *options) { o.cfg.Stdin, o.cfg.Stdout, o.cfg.Stderr = in, out, err }
}

// WithDiscardStdin gives the guest a standard input that is the null device:
// every read is at end of file. The stub answers it without the supervisor.
func WithDiscardStdin() Option {
	return func(o *options) { o.cfg.Stdin = nil }
}

// WithDiscardStdout makes the guest's standard output the null device: a
// write of n bytes returns n from the stub, without the supervisor.
// io.Discard as the writer does the same.
func WithDiscardStdout() Option {
	return func(o *options) { o.cfg.Stdout = io.Discard }
}

// WithDiscardStderr is WithDiscardStdout for standard error.
func WithDiscardStderr() Option {
	return func(o *options) { o.cfg.Stderr = io.Discard }
}

// WithDiscardStdio discards all three standard streams. A later option for
// one stream overrides it for that stream.
func WithDiscardStdio() Option {
	return func(o *options) { o.cfg.Stdin, o.cfg.Stdout, o.cfg.Stderr = nil, io.Discard, io.Discard }
}

// WithDir sets the guest's initial working directory ("/" by default, or the
// image's WorkingDir).
func WithDir(dir string) Option {
	return func(o *options) { o.cfg.Dir = dir }
}

// WithIdle starts a run that runs no program of its own, for Process.Exec
// to run programs in: its pid 1 is an init that idles until the run is closed,
// reaping the orphans given to it. Start's program still makes the root of a
// run with none; StartImage runs neither the image's ENTRYPOINT nor its CMD.
// It applies to Start and StartImage.
func WithIdle() Option {
	return func(o *options) { o.cfg.Idle = true }
}

// WithTrace logs one line per guest syscall to w.
func WithTrace(w io.Writer) Option {
	return func(o *options) { o.cfg.Trace = w }
}

// WithRejectRWX refuses writable+executable guest memory with EACCES (W^X).
// By default it is allowed, as JIT engines like V8 need.
func WithRejectRWX() Option {
	return func(o *options) { o.cfg.RejectRWX = true }
}

// WithMaxMemory caps the guest's memory in bytes (0, the default, is
// unlimited): the memory its processes can write, counted as Linux's commit
// accounting counts it, from when a mapping becomes writable until it is
// unmapped, so address space reserved without access (as V8 reserves it)
// counts for nothing. On Linux the supervisor counts it, on macOS each stub
// for its process against the run's total, and on Windows the job object
// holds the memory the run's stub processes commit to it.
func WithMaxMemory(bytes uint64) Option {
	return func(o *options) { o.cfg.MaxBytes = bytes }
}

// WithPageCache bounds the memory, in bytes, that the guest's mappings of
// files not on the host hold in the supervisor (default 512 MiB): past it,
// pages no mapping has changed are dropped and read from the file again
// on their next touch, as Linux reclaims its page cache.
func WithPageCache(bytes int64) Option {
	return func(o *options) { o.cfg.PageCache = bytes }
}

// WithMaxDisk caps the run's writable root layer in bytes (0, the default, is
// unlimited), as docker run --storage-opt size does: what the guest writes over
// its image, or to its private root when it has none. A file takes its size,
// sparse or not, plus a 4 KiB block, and any other object a block; a write
// past the cap fails with ENOSPC, one that partly fits is short, and statfs of
// / reports the cap. The run's tmpfs mounts (laboon keeps them on host disk),
// /dev/shm among them, and its unnamed files (memfd, O_TMPFILE) draw on the
// same cap, beside a tmpfs's own size=, so the cap bounds all the host disk
// the run writes.
func WithMaxDisk(bytes uint64) Option {
	return func(o *options) { o.cfg.MaxDisk = bytes }
}

// WithMaxTasks sets pids.max of the run's root cgroup, /sys/fs/cgroup as the
// guest sees it (0, the default, is unlimited), as docker run --pids-limit
// does: the guest's threads and its processes not yet reaped count together,
// and a fork or thread creation past it fails with EAGAIN. The guest cannot
// raise it; a cgroup it creates below takes limits of its own.
func WithMaxTasks(n int) Option {
	return func(o *options) { o.cfg.MaxTasks = n }
}

// WithNet enables networking: guest sockets are proxied to host sockets.
// Without it the guest has loopback only, as Linux has with no network. The
// guest reaches public addresses only: private, CGNAT, link-local (cloud
// metadata), multicast and the host's own addresses are refused with EPERM
// unless WithAllowCIDRs covers them. It is egress alone: what the guest binds
// or listens on stays in the run, as behind a NAT, and the network reaches it
// only through WithPublish.
func WithNet() Option {
	return func(o *options) { o.cfg.Net = true }
}

// WithPublish publishes the guest's TCP port guestPort on the host address
// hostAddr, an IP and a port ("127.0.0.1:8080", "[::1]:8080"), as docker run
// -p 127.0.0.1:8080:80 does. laboon listens on hostAddr for as long as the run
// runs, and relays each connection to the socket the guest listens on at
// guestPort, in its first network namespace, on 127.0.0.1, else ::1: a
// listener on either, or on a wildcard of either family, takes it. The guest
// sees the connection come from its own loopback, 127.0.0.1 or ::1, at an
// ephemeral port. A connection that finds no listener in the guest is reset,
// as Docker's proxy ends one it has nowhere to forward. A host port of 0
// picks a free one, which Process.Published reports.
//
// Publishing is inbound only: it needs no WithNet and gives the guest no
// egress. Any host address can be published on: loopback keeps the guest's
// server to this host, while a wildcard such as 0.0.0.0, or another
// interface's address, opens it to the network. TCP only: UDP is not
// published. Run, RunImage, Start and StartImage fail if hostAddr cannot be
// listened on.
func WithPublish(hostAddr string, guestPort int) Option {
	return func(o *options) { o.pubs = append(o.pubs, publish{hostAddr, guestPort}) }
}

// WithNoNet takes loopback away too: without WithNet, the guest can make no
// INET socket at all.
func WithNoNet() Option {
	return func(o *options) { o.cfg.NoNet = true }
}

// WithMount mounts fs, a FileSystem, into the guest at the path guest. Mounting
// at the guest root ("/") sets the rootfs. fs is any backend: hostfs.Dir for a
// confined host-directory bind (reads, writes and AF_UNIX socket forwarding to
// the host, e.g. an X server), NewMemFS for in-memory storage, Overlay for a
// union, any of them wrapped with ReadOnly or HardenFS, or a FileSystem you
// implement. A host bind, a read-only mount and a custom store are all one
// composition the caller builds — WithMount("/data", hostfs.Dir(dir)) binds a
// host directory, WithMount("/ro", ReadOnly(hostfs.Dir(dir))) binds it read-only.
// Mounting over an existing path shadows it.
func WithMount(guest string, fs FileSystem) Option {
	return func(o *options) {
		if strings.TrimRight(guest, "/") == "" {
			o.cfg.RootFS = fs // the guest root is this filesystem
			return
		}
		o.cfg.Mounts = append(o.cfg.Mounts, sandbox.Mount{Guest: guest, FS: fs})
	}
}

// Terminal and WinSize are re-exported so a caller using WithTerminal can name
// them; the sandbox package is internal.
type (
	Terminal = sandbox.Terminal
	WinSize  = sandbox.WinSize
)

// WithTerminal runs the program on a pseudo-terminal and bridges it to t: laboon
// reads t for the program's input and writes the program's output to t, so a
// confined interactive shell (or any program) is driven through t — a net.Conn,
// a websocket adapter, a pair of pipes. It overrides WithStdio. A t that also
// implements the Resizer interface is told the window size. Passed to
// Process.Exec, it gives that exec a terminal of its own.
func WithTerminal(t sandbox.Terminal) Option {
	return func(o *options) { o.cfg.Terminal = t }
}

// WithHostTerminal lets the run take over the caller's terminal when its stdio
// (WithStdio) is one: while laboon is the terminal's foreground process group
// it puts the terminal in raw mode, relays its keystrokes and window size to the
// program, and restores the terminal's settings when the run ends, however it
// ends. Without it the program still runs on laboon's own terminal, writing to
// the caller's, but the caller's terminal is never put in raw mode nor read:
// typeahead and ^C stay the caller's. On Windows a console is served the same
// way with or without it.
func WithHostTerminal() Option {
	return func(o *options) { o.cfg.HostTerminal = true }
}

// Device and DeviceKind are re-exported from the internal sandbox package so a
// caller using WithDevice can name them.
type (
	Device     = sandbox.Device
	DeviceKind = sandbox.DeviceKind
)

// DeviceSerial is a byte-stream device backed by a host socketpair.
const DeviceSerial = sandbox.DeviceSerial

// WithDevice attaches a character device to the guest at d.Path (under /dev),
// backed by the host for a direct channel with no network. After the run
// starts, d.Host() is the supervisor's end. A *Device serves one run.
func WithDevice(d *sandbox.Device) Option {
	return func(o *options) { o.cfg.Devices = append(o.cfg.Devices, d) }
}

// WithUser runs the first process as this user, overriding the image's USER,
// as docker's --user does. The spec is a name, uid, uid:gid or name:group,
// resolved against the rootfs's /etc/passwd and /etc/group.
func WithUser(spec string) Option {
	return func(o *options) { o.user, o.userSet = spec, true }
}

// WithAllowDomains restricts egress (with WithNet) to these domains and their
// subdomains: the sandbox answers the guest's DNS and lets it connect only to
// addresses it resolved.
func WithAllowDomains(domains ...string) Option {
	return func(o *options) { o.cfg.AllowDomains = append(o.cfg.AllowDomains, domains...) }
}

// WithAllowCIDRs lets the guest (with WithNet) also connect directly to
// addresses in these networks, including internal ones WithNet otherwise
// refuses, such as 10.0.0.0/8 or the host's own address.
func WithAllowCIDRs(cidrs ...string) Option {
	return func(o *options) { o.cfg.AllowCIDRs = append(o.cfg.AllowCIDRs, cidrs...) }
}

// WithAllowPorts restricts outbound connections (with WithNet) to these
// destination ports. It does not open an internal address.
func WithAllowPorts(ports ...int) Option {
	return func(o *options) { o.cfg.AllowPorts = append(o.cfg.AllowPorts, ports...) }
}

// WithPull has RunImage check the registry for a newer image; otherwise an
// image pulled before is used offline, as docker run does.
func WithPull() Option {
	return func(o *options) { o.pull.Refresh = true }
}

// WithPlatform picks the image's platform, "linux/amd64" or "linux/arm64";
// the default is the host's architecture.
func WithPlatform(platform string) Option {
	return func(o *options) { o.platform = platform }
}

// WithImageSources sets where an official Docker Hub image named without a
// registry, such as "alpine:3.20", is pulled from, tried in order until one
// serves it. Each source is a registry and path prefix standing for
// docker.io/library: "docker.io/library", "public.ecr.aws/docker/library",
// "mirror.gcr.io/library" or a registry of one's own. Whichever serves it, the
// image is cached under the name asked for. An image pinned by digest is taken
// only with that digest; for a tag, the order is the order of trust. Without
// it, such images come from Docker Hub alone, and an image that names its
// registry is always pulled from that registry.
func WithImageSources(sources ...string) Option {
	return func(o *options) { o.pull.Sources = append([]string(nil), sources...) }
}

// WithImageCacheDir sets where images are unpacked (the user cache directory
// by default).
func WithImageCacheDir(dir string) Option {
	return func(o *options) { o.pull.CacheDir = dir }
}

// WithMaxImageSize caps an image's unpacked size in bytes (0 is 16 GiB).
func WithMaxImageSize(bytes uint64) Option {
	return func(o *options) { o.pull.MaxSize = int64(bytes) }
}

// WithCache memoizes syscall rewriting in c instead of the process-wide
// default, which keeps plans in memory only. Make c with NewCache, once, and
// share it across runs; to keep plans across processes too, give NewCache a
// directory. On Windows the directory also keeps prepared images (NewCache):
// without one, the default included, every run rewrites and copies its
// programs again.
func WithCache(c *Cache) Option {
	return func(o *options) { o.cfg.Cache = c }
}

// Cache memoizes syscall rewriting across runs; re-exported so a caller using
// WithCache need not import an internal package.
type Cache = rewrite.Cache

// NewCache returns a rewrite cache for WithCache. With a directory dir it
// also keeps plans there, so a later process starts without re-analyzing
// the same binaries; cmd/laboon uses the user cache directory's
// laboon/plans. Plans for code made at run time with no file behind it (a
// JIT's) stay in memory only. The directory is held to a bounded number of
// files and bytes, least recently used out first. dir must be one the cache
// owns: files directly in it named by 64 lowercase hex digits or starting
// with ".plan-", and such files in its v<digits> subdirectories that have
// gone unused for a week, are taken for plans of an older format and deleted.
// Writes happen in the background: call the cache's Sync before the process
// exits so they are not lost. An empty dir keeps plans in memory only.
//
// On Windows the cache also keeps prepared images, programs already
// rewritten that a later run maps instead of rewriting, in dir/img: only
// those of files no guest writes (an image's lower layers, read-only
// mounts), held to 256 entries and 1 GiB, least recently used out first.
// Without a directory each run prepares its programs again.
func NewCache(dir string) *Cache { return rewrite.NewCache(dir) }

// WithNoRewrite skips syscall rewriting, so the guest's syscalls reach the
// backstop, which kills it (ErrKilled). It exists to demonstrate the backstop.
func WithNoRewrite() Option {
	return func(o *options) { o.cfg.NoRewrite = true }
}

// WithStrictRewrite refuses a program whose syscall rewrite cannot be proved
// complete: one with syscall instruction bytes left inside other
// instructions or data in its text (Windows; elsewhere such a syscall is
// served through the trap).
func WithStrictRewrite() Option {
	return func(o *options) { o.cfg.StrictRewrite = true }
}

// listen opens the host listeners of o's WithPublish options into cfg.
func (o *options) listen(cfg *sandbox.Config) error {
	for _, p := range o.pubs {
		pp, err := listenPublish(p.host, p.port)
		if err != nil {
			for _, q := range cfg.Publish {
				q.Listener.Close()
			}
			cfg.Publish = nil
			return err
		}
		cfg.Publish = append(cfg.Publish, pp)
	}
	return nil
}

// listenPublish listens on host to publish the guest's TCP port port.
func listenPublish(host string, port int) (sandbox.Publish, error) {
	ap, err := netip.ParseAddrPort(host)
	if err == nil && (port < 1 || port > 65535) {
		err = fmt.Errorf("guest port %d out of range", port)
	}
	var l *net.TCPListener
	if err == nil {
		l, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(ap))
	}
	if err != nil {
		return sandbox.Publish{}, fmt.Errorf("publish %s: %w", host, err)
	}
	return sandbox.Publish{Listener: l, Port: uint16(port)}, nil
}

// environ is base with o's environment options applied.
func (o *options) environ(base []string) []string {
	env := base
	if o.envSet {
		env = o.env
	}
	env = append([]string(nil), env...)
	for _, kv := range o.envVars {
		env = setEnv(env, kv)
	}
	return env
}

// setEnv sets kv ("KEY=VALUE") in env, replacing the first entry for KEY.
func setEnv(env []string, kv string) []string {
	key, _, _ := strings.Cut(kv, "=")
	for i, e := range env {
		if k, _, _ := strings.Cut(e, "="); k == key {
			env[i] = kv
			return env
		}
	}
	return append(env, kv)
}
