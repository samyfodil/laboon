# Permissions and limits

laboon is confined by default; every capability below is an explicit opt-in.

## Networking

Networking is off by default: the guest has loopback only, like
`docker --network none`. `WithNet()` enables egress through supervisor-proxied
host sockets. Add `WithAllowDomains`, `WithAllowCIDRs`, and `WithAllowPorts` to
bound access; enabling networking alone does not create a restrictive allowlist.
Domain rules include subdomains, CIDRs add directly reachable addresses, and
port rules restrict destination ports.

With or without an allowlist, the guest reaches only public addresses. Private
(RFC1918, IPv6 ULA), shared (CGNAT `100.64.0.0/10`), link-local (including the
cloud metadata address `169.254.169.254`), multicast and broadcast addresses,
and the host's own interface addresses, are refused whether the guest names
them literally or resolves them, over TCP or UDP, IPv4 or IPv6 (a v4-mapped
address counts as its IPv4 address). Only `WithAllowCIDRs` (`-allow-cidrs`)
opens them, for example `-allow-cidrs 10.0.0.0/8` for a LAN service. A port
allowlist does not. The host's loopback is never reachable. A denied connect or
send fails with `EPERM`, as a host firewall's does, so it is not mistaken for a
closed port.

`WithPublish(hostAddr, guestPort)` publishes a guest TCP port on a host
address, as `docker run -p 127.0.0.1:8080:80` does, with or without
`WithNet`: laboon listens on `hostAddr` for the length of the run and relays
each connection to whatever the guest listens on at `guestPort` in its first
network namespace, on `127.0.0.1`, else `::1` (a wildcard listener of either
family takes it). The guest accepts the connection as one from its own
loopback, at an ephemeral port, on a socket of its loopback, never a host
socket; the supervisor relays it. Port 0 picks a
free host port, which `Process.Published` reports once `Start` returns. A
connection that finds no listener in the guest is reset, as Docker's proxy
ends one it has nowhere to forward. Publishing is inbound only and gives the
guest no egress. Any host address can be published on: loopback keeps the
server to the host, a wildcard such as `0.0.0.0` opens it to the network.
UDP is not published.

`WithNoNet()` removes loopback too when `WithNet` is absent.

## Filesystem

Without a root (`WithRoot`, or `WithMount` at `/`), the guest's `/` is an empty,
run-private writable tree holding only the program, read-only at its host path;
nothing else of the host is visible. A `tmpfs` the guest mounts is a fresh
private tree wherever it is mounted.

`WithMount(host, guest)` exposes a host directory read-write, confined to that
subtree; `WithMountReadOnly(host, guest)` exposes it read-only (create, modify,
delete and rename all fail with `EROFS`). A mount can also expose host Unix
sockets beneath it, so a mount is an explicit grant of access.

## Memory

Writable-plus-executable guest memory is allowed by default for JITs such as V8;
`WithRejectRWX()` refuses it. There is no default memory cap. `WithMaxMemory`
(`laboon -mem`) limits the memory the guest can write, as Linux's commit
accounting counts it: a mapping counts from when it becomes writable until it is
unmapped, so address space reserved without access, as V8 reserves it around
each WebAssembly memory, counts for nothing. Past the cap, `mmap`, `mprotect`,
`mremap` and `brk` fail with `ENOMEM`. On Windows the job object limits the
memory the run's stub processes commit, which a reservation does not. The cap
covers all of the run's processes together.

## Disk

There is no default cap on what the guest writes. `WithMaxDisk` (`laboon
-disk`) caps the run's writable root layer, as `docker run --storage-opt size`
does: a file takes its size, sparse or not, and every object a 4 KiB block; a
write past the cap fails with `ENOSPC`, one that partly fits is short, and
`statfs` of `/` reports the cap. A `tmpfs` the guest mounts, and `/dev/shm`,
is bounded by its own `size=` and `nr_inodes=` (by default half of RAM, as
Linux's), which a remount can change. laboon keeps a tmpfs, and unnamed files
(`memfd`, `O_TMPFILE`), on host disk, so they draw on the `WithMaxDisk` cap
too: with it set, the run's host disk use is bounded as a whole. As on Linux,
a file unlinked and closed while a process still maps it shared keeps its
blocks, and its charge, until the last such mapping goes.

## Processes

`/sys/fs/cgroup` is a cgroup v2 hierarchy whose pids controller is enforced:
`pids.max` bounds a cgroup's threads and unreaped processes together, and a
fork or clone past it fails with `EAGAIN`. There is no default cap;
`WithMaxTasks` (`laboon -pids`) sets the root cgroup's `pids.max`, as `docker
run --pids-limit` does, and the guest cannot raise it. A runtime inside the
guest (crun under podman) creates cgroups below it with limits of their own.

Cgroup directories and files have owners, so a subtree can be delegated as
Linux's cgroup v2 delegation does: chown of a cgroup's directory and its
`cgroup.procs` lets that user create cgroups below it, which it owns, and move
processes between them, as far as it can write the `cgroup.procs` of their
common ancestor. The delegated cgroup's resource files (`pids.max`, ...) stay
with whoever owns them, and a cgroup namespace's root keeps them from the
processes inside it, as the `nsdelegate` mount option does. chown of any file
takes `CAP_CHOWN`, or ownership for a no-op owner and a group the caller is in.

These controls and their semantics are documented in
[../options.go](../options.go) and
[../internal/sandbox/config.go](../internal/sandbox/config.go).
