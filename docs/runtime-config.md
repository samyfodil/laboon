# Reconfiguring a running sandbox

A run's mounts, published ports and egress policy are set by options when it
starts (`WithMount`, `WithPublish`, `WithNet` with `WithAllowDomains`,
`WithAllowCIDRs`, `WithAllowPorts`). The methods below change them while the
run runs. Each is the operation the start-time option or the guest itself
performs, done from outside the run: there is no second path.

## API

```go
func (p *Process) Mount(guest string, fs FileSystem) error
func (p *Process) Unmount(guest string, flags UnmountFlags) error // UnmountDetach
func (p *Process) Publish(hostAddr string, guestPort int) (netip.AddrPort, error)
func (p *Process) Unpublish(at netip.AddrPort) error
func (p *Process) SetEgress(opts ...Option) error // WithAllowDomains, WithAllowCIDRs, WithAllowPorts
```

Each waits for the run to start (`Started`) and returns `ESRCH` once it has
ended. On an `Exec`'s Process it changes the exec's run. Underneath they are
methods of `sandbox.Control`, the handle that already carries `Signal` and
`Exec`.

## Mounts

`Mount` is `mount(2)` made in the run's first mount namespace by a root
process whose root and working directory are that namespace's root, as one
`nsenter -m` puts there:

- `guest` is absolute and must exist (`ENOENT`); a directory takes only a
  directory and a file only a file (`ENOTDIR`). Mounting over a path stacks on
  what is there, as `WithMount` shadows it.
- It is the same Namespace operation a guest `mount(2)` performs (`mountOn`):
  a `dynMount` record in the root namespace, and every view rebuilds from the
  record table on its next lookup. Records and guest mount syscalls are
  serialized by the same locks, so a runtime mount is ordered against the
  guest's own as two `mount(2)` calls are.
- Propagation follows Linux. The new mount lands on a mount of the first
  namespace; if that mount is shared, the mount propagates to its peers and
  slaves, for example a container's namespace that crun made `rslave`. A
  namespace made later copies it. A private parent (laboon's default, as a
  container's `/` is) keeps it in the first namespace.
- The mount shows in `/proc/self/mountinfo` with the filesystem's type, source
  `none`, and `ro` when the filesystem is read-only (`ReadOnly`).
- What a process already holds open below the mount point stays as it was.

`Unmount` is `umount2(2)` from the same place: the topmost mount at `guest`,
whether `Mount`, `WithMount` or the guest made it. A path that is no mount
point is `EINVAL`, as is the root and a pseudo filesystem each view makes
(`/proc`, `/sys`, `/dev`).

- Busy is Linux's `propagate_mount_busy`: a mount with mounts on it, or that a
  task uses (an open file, a working directory or a root in it), is `EBUSY`.
  This now holds for the guest's own `umount2(2)` too, which before returned
  success for a mount with files open in it.
- `UnmountDetach` is `MNT_DETACH`: the mount and those on it go at once, and
  what was open in it stays usable until closed. New lookups no longer see it.
- A `Mount` filesystem is persisted (`core.Persist`) as each of its mounts
  goes; every caller filesystem is persisted at the end of the run as before.
- A `WithMount` mount can now be unmounted, by the guest too. Before, it was a
  per-view mount that refused `umount2` with `EINVAL`.

## Published ports

`Publish` listens on `hostAddr` and serves it exactly as a `WithPublish`
listener: connections relay to the guest's listener at `guestPort` in its
first network namespace. `Published` lists start-time and runtime ports
alike, in the order published.

`Unpublish` closes the listener: new connections are refused. Connections
already relayed go on until an end closes them, as connections forwarded by
a removed DNAT rule do under conntrack.

## Egress

`SetEgress` replaces the whole allowlist, as a firewall rule change does:
every `connect`, `sendto` and DNS lookup from then on is decided by the new
policy, and connections already made stay. An address that a lookup pinned
stays reachable only while its name is still allowed: pins now remember the
name they were resolved for. A CIDR that does not parse, or a port out of
range, fails the call and changes nothing (at start such an entry admits
nothing instead). A run without `WithNet` returns `ErrNoNet`.

## Not built: proposals

- Network connect and disconnect (`docker network connect`): turn `WithNet`
  on or off live. Off would refuse new host sockets and could reset the open
  ones; on is `SetEgress` plus enabling the host-socket path.
- Live resource limits (`docker update`): memory, pids and CPU through the
  cgroup store the guest already sees.
- Remount (`mount -o remount,ro`): flip a runtime mount read-only, which the
  guest's `MS_REMOUNT` already does.
- Device hot-plug (`docker run --device` live): `WithDevice` after start.
- UDP publishing, start-time and live.
- Daemon surface: laboond speaks the Docker API, which has none of these
  besides `network connect` and `update`. A ConnectRPC daemon would expose them
  as RPCs in `.proto` files.

## Open questions

- Should `Mount` create a missing mount point, as `docker run -v` does, rather
  than fail with `ENOENT` as `mount(2)` does?
- Should a busy check also count memory mappings of files in the mount and a
  running executable from it, as Linux does? Today those leave the mount
  unmountable without `EBUSY`, with lazy-unmount semantics for them.
- Should runtime ops reach a mount namespace other than the first, such as a
  container's (`nsenter -t PID -m`)?
- `Unpublish` keeps established connections. Should it offer to reset them,
  as stopping docker-proxy does?
