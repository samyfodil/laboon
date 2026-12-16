# Threat model

laboon runs an unmodified Linux program — a static or dynamic ELF, or a whole
OCI container — inside a host process on Linux, macOS, or Windows. The guest's
own machine code runs natively on the host CPU; only its `syscall`/`svc`
instructions are redirected into a Go supervisor that emulates the Linux ABI.
This document states what laboon defends against, what it protects, and what is
out of scope. [docs/isolation.md](isolation.md) records the evidence aimed at
each boundary.

Isolation can never be proven absolute. The claim here is narrower: a hostile
guest cannot reach a host resource outside the policy its caller configured,
cannot corrupt the supervisor, and cannot reach another run except through
sharing the caller granted. Every such boundary has tests and fuzzers aimed at
it; those are evidence that the boundary holds against the attempts tried, not a
proof that it is unbreakable.

## The attacker

The guest is fully hostile and arbitrary:

- It runs native code of its own choosing and may execute **JIT-compiled and
  self-modifying code** — laboon maps guest RWX memory by default. It is not
  disassembled, instrumented, or interpreted; only its syscall instructions are
  redirected.
- It may attempt **any Linux syscall**, with any arguments, including ones the
  rewriter did not convert, raw syscall instructions, and syscalls emitted at
  runtime into freshly mapped pages. It may try to defeat the rewriter (data in
  the text stream, jump tables) or to branch into the stub's own syscall
  instructions.
- It may **fork threads and processes**, map and unmap memory, and, on Linux and
  Windows, **write most of its own address space, which it shares with the
  in-guest stub**. The hop thread's request buffer is mapped read-only to the
  guest and the hop loop keeps its state in registers; only the reply area is
  guest-writable.
- It may craft hostile inputs to everything the supervisor decodes on its
  behalf: paths, seccomp BPF programs, netlink/nftables messages, socket control
  messages, OCI layer tarballs, and ELF images.

The attacker does **not** control the host outside the process, the supervisor's
code, or the policy the caller set through the `With…` options — and the caller
is trusted: anything the caller grants (a mounted host directory, a published
port, a mounted host socket) is authority the guest legitimately has.

## Assets

laboon protects, against that attacker:

1. **Host files outside the configured grants.** Every guest path resolves
   through a single confined `vfs` Namespace. A backend is confined to its
   subtree; there is no second way to name a host file. Host files are reachable
   only through roots and mounts the caller configured, and device nodes only
   from a fixed allowlist. (A caller-supplied backend carries whatever authority
   the caller gave it; laboon confines access *to the subtree*, not the
   subtree's own contents.)
2. **The host network outside the egress policy.** With no `WithNet` the guest
   has loopback only. `WithNet` reaches public addresses; the host's own
   addresses, link-local/cloud-metadata and the private ranges are refused
   unless an explicit `WithAllowCIDRs` opts them back in. A resolved name cannot
   smuggle an internal address past the filter (DNS rebinding), nor can an IP
   literal across IPv4/IPv6/embedded forms. See the caveats below for what the
   allowlist is and is not.
3. **Other runs and the host process.** Each run's private trees (its upper
   layer, `/dev`, `/dev/shm`) are its own, and a run releases the host
   descriptors it opened as it ends. Two runs reach each other only through
   something the caller shared between them (a shared backend, a published
   port).
4. **Supervisor integrity.** The supervisor's memory, the shared-memory channel
   protocol, and — on Linux — the host-op ("hop") thread that performs the
   privileged operations (mapping memory, holding descriptors, forking) stay
   correct against hostile guest memory and hostile channel traffic. The hop
   thread never runs guest code and never reads guest-writable memory for its
   control flow.
5. **Host resources.** Guest memory, task (process/thread) count, and disk are
   bounded by caps the caller sets; see the resource caveats below for exactly
   what each cap counts.

## The two layers

laboon combines two boundaries. They are **complementary**, not each a complete
sandbox on its own: mediation decides *what a syscall may touch*, the backstop
ensures *a syscall cannot run raw against the host*.

**Supervisor mediation.** File and network I/O is performed by the Go
supervisor, not the guest. Paths resolve through the one `vfs` Namespace
chokepoint; `mount`, `bind`, `pivot_root`, and the overlay union are Namespace
operations, not a host-path dance. The stub forwards; it does not become an I/O
engine. The one deliberate exception is the stdio fast path: the stub may write
fds 0–2 directly into a supervisor-owned bridge (a pipe, or the null device),
never the caller's descriptor. So a syscall that reaches a handler touches only
objects inside the run's policy.

**Host-OS backstop.** A syscall the rewriter did not convert cannot be executed
raw against the host. What the backstop does with it differs by platform:

- **Linux** — a seccomp filter tags syscalls by whether their instruction lies
  in the stub's own text. A syscall from guest code (a missed site, benign or
  malicious) **traps** (`SIGSYS`) and is serviced through the supervisor, so it
  is mediated by policy — an out-of-policy attempt is *denied there*, not
  executed. Killing a mere miss would force the rewriter to be provably
  complete, which the design avoids; the trap is the correctness backstop and
  rewriting is an optimization. A syscall from *inside* the stub's text that is
  not in the running thread's small allowlist — the guest branching into the
  stub's syscall sites to escape the trap — is **killed** (`ErrKilled`), as is a
  wrong architecture or the stub's own out-of-policy call. The guest shares the
  stub's address space, so the real boundary for a guest-running thread is its
  own seccomp filter (`arch.guest`): it admits only the channel, futexes,
  signals, clocks, thread creation, exit, and the stdio fast path. Mapping
  memory, holding descriptors, and forking happen only on the hop thread.
- **macOS** — a missed `svc` reaches Darwin bounded by a Seatbelt profile. The
  boundary is the fixed **capability set** that profile permits, not universal
  termination: a call outside the set dies, while a call the profile allows —
  including a missed `svc` whose `x16` names a permitted call, the indirect
  call, or the platform call — runs within that capability set. laboon sets
  `x16` at guest entry to a denied number so a missed `svc` at the program's
  first instruction dies rather than naming an allowed call.
- **Windows** — an instrumentation callback inspects every return to user mode;
  a syscall that returns outside `ntdll` (a guest stray) **kills** the guest
  (`ErrKilled`). This mechanism is *revocable* and sits over the LPAC
  AppContainer rather than being a sole boundary; the optional WHP (hypervisor)
  backend is the airtight form.

A guest therefore cannot run a syscall around the rewriter and reach the host
outside policy: on Linux it is mediated (and a bypass attempt killed), on macOS
it is bounded to the Seatbelt capability set, on Windows a stray is killed above
the AppContainer.

## Caveats

These are not out-of-scope items; they are the precise shape of the guarantees
above, which a reader must not over-read.

- **Egress is not a set of intersecting allowlists.** An `WithAllowCIDRs` range
  is permitted on its own; `WithAllowDomains` does not narrow a CIDR, and a
  covering CIDR reaches an address regardless of the domain list.
  `WithAllowPorts` does narrow (it is checked first). Domain authorization pins
  the resolved destination IPs; it is not HTTP `Host`/TLS-SNI identity, so it
  does not distinguish virtual hosts behind one address. The host's own
  interface addresses are classified as internal once, at start; an address the
  host gains later is not reclassified.
- **Mounted host sockets are authority independent of egress.** A
  `WithMount` of a host AF_UNIX socket is host IPC the guest may use whatever
  the network policy is; a mounted proxy or service can convey further reach.
- **Resource caps count specific things, and default to unlimited.**
  `WithMaxMemory`, `WithMaxDisk`, and `WithMaxTasks` are off unless set. Memory
  counts the guest's writable/committed mappings, not total supervisor RSS, and
  file-backed page cache has its own budget (`WithPageCache`). `WithMaxDisk`
  bounds the run's writable root layer; a caller-supplied mount is not
  automatically inside that quota. The guest's open-descriptor limit is derived
  from the host (a fraction of the supervisor's `RLIMIT_NOFILE`), not a
  caller-set aggregate budget.

## Out of scope

- **CPU micro-architectural side channels** (Spectre/Meltdown-class, cache and
  timing channels). The guest runs native code on the host CPU and shares its
  micro-architecture; laboon does not defend against leakage through it.
- **CPU-time denial of service.** A guest can spin; CPU/cpuset limits are
  best-effort where the host offers them and absent otherwise. (Memory, task,
  and disk caps are enforced within the limits above.)
- **Host kernel and hypervisor vulnerabilities** reached through a syscall the
  supervisor legitimately makes on the guest's behalf, or below the host
  backstop. laboon reduces but cannot eliminate host-kernel attack surface.
- **Covert channels** between cooperating runs that share only coarse host state
  (load, timing).

## Reporting

Suspected isolation bugs go through GitHub's private **"Report a vulnerability"**
button — see [SECURITY.md](../SECURITY.md). A guest reaching host memory, files,
or the network outside its configured policy, or corrupting the supervisor, is a
security issue — a failure of the mediation or hop boundary promised above is a
bug, not a caveat.
