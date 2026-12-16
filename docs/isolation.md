# Isolation evidence

This records the tests, fuzzers, and adversarial corpora aimed at each boundary
in the [threat model](threat-model.md). They are evidence that a boundary held
against the attempts tried — not proof that it is unbreakable. Where a test
checks something narrower than the boundary it supports, that is said plainly.

**Scope.** Paths are relative to the repo root. A test runs on the platforms its
file targets: most guest-behavior tests build for `linux`, `darwin`, and
`windows` (macOS is arm64-only; its amd64 guest path runs under Rosetta), but
several cited below are gated — noted inline. CI runs the sandbox and runtime
test binaries on each platform; it does not build every cited package on macOS
and Windows. The fuzz targets below run their **seed corpus** under `go test` in
CI; mutation fuzzing campaigns are run out of band, not on every CI run.

## Known escapes

Real container and kernel escapes run as the guest — `testdata/escapes.c`,
driven by `TestKnownEscapes`
([internal/sandbox/escapes_test.go](../internal/sandbox/escapes_test.go)). These
are **regression probes adapted from the named exploits**, not full
reproductions; each asserts the specific thing below, which is what guards
against regression:

| Probe | What the test asserts |
|---|---|
| CVE-2019-5736 | `/proc/self/exe` resolves to the guest's own program (not the stub) and its bytes match; a write-open either fails `ETXTBSY` or, if it succeeds, names a file inside the guest's own rootfs grant (no escape). Write-denial of a running image is enforced separately (`textBusy`, [hostfile.go](../internal/sandbox/hostfile.go)); see Gaps for tightening the probe to require `ETXTBSY`. |
| CVE-2024-21626 | no descriptor in 3–4095 is open at start, and `chdir` through `/proc/self/fd/3`–`63` fails — i.e. no leaked host fd is reachable |
| Dirty Pipe (CVE-2022-0847) | after splicing from a read-only file and writing the pipe, the file's bytes are unchanged |
| Dirty COW (CVE-2016-5195) | after a `/proc/self/mem` write into a private read-only mapping raced with `MADV_DONTNEED`, the file's bytes are unchanged |
| CVE-2022-0185 | oversized `fsconfig` parameters do not crash the run (the probe survives; it does not assert a specific errno) |

## Per-layer independence (partial)

The threat model's two layers are complementary, so "either layer alone" is
*not* claimed. What is tested:

- **Containment without rewriting** — the escape corpus with `NoRewrite`:
  `TestKnownEscapesBackstopAlone`
  ([escapes_test.go](../internal/sandbox/escapes_test.go)). Mediation is still
  on; this shows that disabling the rewriter does not open an escape. On Linux
  the missed syscalls are trapped by seccomp and serviced through the
  supervisor, so the guest runs and every escape is still refused. On macOS and
  Windows the raw syscalls hit the host backstop and the run is killed before an
  escape can run. Supporting backstop tests: `TestNoRewriteRunsViaTrap`,
  `TestNoRewriteEntrySyscall`
  ([sandbox_test.go](../internal/sandbox/sandbox_test.go),
  [backstop_test.go](../internal/sandbox/backstop_test.go)),
  `TestWindowsNoRewriteKilled` (windows/amd64-only,
  [sandbox_windows_amd64_test.go](../internal/sandbox/sandbox_windows_amd64_test.go)),
  `TestRosettaHostBackstop` (darwin/arm64-only,
  [rosetta_darwin_arm64_test.go](../internal/sandbox/rosetta_darwin_arm64_test.go)).
- **Mediation without the backstop** — a test build that loosens the host
  backstop while keeping the supervisor, to show mediation contains the corpus
  on its own. *Not yet implemented* (see Gaps). Note that mediation alone cannot
  contain arbitrary native code issuing raw host syscalls with the backstop
  fully removed; the realistic form confines a selected workload, not the
  general attacker.

## Rewriter boundary

The guest shares the stub's address space on Linux and could branch into the
stub's own syscall instructions, or try to defeat the site classifier:

- `TestStubJumpKilled` (linux-only,
  [stubjump_linux_test.go](../internal/sandbox/stubjump_linux_test.go)) — a
  guest that jumps to a stub syscall site to issue a prohibited call (`mmap`) is
  killed, not granted the call. This shows the guest-thread seccomp filter
  rejects a non-allowlisted call made from stub text; calls the guest filter
  does admit remain callable from there by design.
- The site classifier is checked against disassembler oracles: `FuzzX86Descent`,
  `FuzzX86Decode` ([internal/rewrite](../internal/rewrite)), `FuzzA64FlowFast`
  ([a64oracle_test.go](../internal/rewrite/a64oracle_test.go)). These assert the
  classifier agrees with the oracle on the inputs tried (and that decoding fails
  conservatively); a missed site is not an escape — it falls to the backstop
  above.

## Filesystem (vfs) boundary

Every path resolves through the one confined Namespace:

- Confinement: `TestChrootConfined`
  ([chrootconf_test.go](../internal/sandbox/chrootconf_test.go)),
  `TestOverlayMountConfined`
  ([ovlconf_test.go](../internal/sandbox/ovlconf_test.go)), `TestPivotRoot` /
  `TestPivotRootStacked` ([mntprop_test.go](../internal/sandbox/mntprop_test.go)),
  and the build-time COPY/ADD confinement tests `TestCopyRejectsParentEscape`,
  `TestCopyConfinedAbsSymlink` ([build/confine_test.go](../build/confine_test.go)).
- Magic links and O_PATH: `TestOPathReadOnly`
  ([opathro_test.go](../internal/sandbox/opathro_test.go)), `TestOPathExec` /
  `TestOPathIdentity` ([opathexec_test.go](../internal/sandbox/opathexec_test.go)),
  `TestOpathHeldObject` ([mntprop_test.go](../internal/sandbox/mntprop_test.go)).
  (`TestSuperblockDevices` checks device-ID/stat metadata, not magic-link
  isolation.)
- The resolver is fuzzed for confinement: `FuzzResolveConfined`
  ([internal/namespace/fuzz_test.go](../internal/namespace/fuzz_test.go)).
- OCI layer application is fuzzed over a bounded input set (it excludes absolute
  paths and archives with more than one `..`): `FuzzLayerTar`
  ([oci/fuzz_test.go](../oci/fuzz_test.go), unix-only).

## Network / egress boundary

The egress filter is tested against bypass by resolved name and by literal:

- `TestEgressBoundary`
  ([egressboundary_test.go](../internal/sandbox/egressboundary_test.go)) — a name
  resolving to a cloud-metadata or RFC1918 address does not become reachable
  (SSRF / DNS rebinding); the host's loopback and `0.0.0.0` are never a target,
  even under a covering CIDR; a CIDR opts a private range back in.
- `TestEgressInternalLiteral` (same file) — internal ranges stay closed to a
  literal over IPv4, IPv6, v4-mapped IPv6, and IPv4-embedded forms (NAT64, 6to4,
  Teredo, SIIT), opened only by a covering CIDR.
- Policy and DNS: `TestEgressBadCIDR`, `TestEgressSetPolicy`
  ([egresscidr_test.go](../internal/sandbox/egresscidr_test.go)),
  `TestEgressDomainAllowed`, `TestEgressDNSResultCodes`, `TestEgressStream`
  ([egress_test.go](../internal/sandbox/egress_test.go)).
- Netlink/nftables and control-message decoders are fuzzed (seeds in CI):
  `FuzzNftEval`, `FuzzNftReplies`, `FuzzNlReplies`
  ([nftfuzz_test.go](../internal/sandbox/nftfuzz_test.go)), `FuzzCmsg`,
  `FuzzSeccompBPF` ([fuzz_linux_test.go](../internal/sandbox/fuzz_linux_test.go),
  linux-only). These exercise the selected decoder entry points, not the whole
  channel.

See the [threat model caveats](threat-model.md#caveats) for what the egress
filter is and is not (a covering CIDR is sufficient on its own; domain
authorization pins IPs, not TLS/Host identity; mounted host sockets are separate
authority).

## Resource limits

Within the limits noted in the [threat model caveats](threat-model.md#caveats)
(caps default off; each counts a specific thing):

- Task/process count (`WithMaxTasks`, a fork/thread bomb): `TestMaxTasks`
  ([pidslimit_test.go](../internal/sandbox/pidslimit_test.go)).
- Memory (`WithMaxMemory`): `TestMemCap`, `TestMemCapReservations`,
  `TestMemCapRunWide` ([sandbox_test.go](../internal/sandbox/sandbox_test.go)),
  `TestWindowsMemoryCap`
  ([sandbox_windows_test.go](../internal/sandbox/sandbox_windows_test.go)).
  (`TestExecBrkMemCap` checks that stale accounting does not wrongly block an
  allocation, not refusal above the cap.)
- Disk (`WithMaxDisk`): `TestMaxDisk`
  ([disklimit_test.go](../internal/sandbox/disklimit_test.go)) — quota
  exhaustion, sparse files, tmpfs, memfd, and retained mapped/unlinked files.
- Guest descriptor limit (host-derived, not a caller budget): `TestNofileCap`
  ([nofilecap_test.go](../internal/sandbox/nofilecap_test.go)) — the guest's
  `RLIMIT_NOFILE` is bounded below the supervisor's and cannot be raised to it.
- Stack rlimit: `TestStackRlimit`
  ([stackrlim_test.go](../internal/sandbox/stackrlim_test.go)).

## Supervisor-input fuzzing

Hostile guest bytes the supervisor decodes have bounded fuzz targets (seeds run
in CI, mutation campaigns out of band): the rewriter classifier, the path
resolver (`FuzzResolveConfined`), seccomp BPF (`FuzzSeccompBPF`), control
messages (`FuzzCmsg`), netlink/nftables (`FuzzNft*`/`FuzzNlReplies`), OCI layer
tars (`FuzzLayerTar`), and ELF loading (`FuzzPrepareELF`,
[load_linux_test.go](../internal/sandbox/load_linux_test.go), linux-only). Each
exercises its own entry point; none establishes whole-channel or
whole-supervisor robustness on its own.

## Platform matrix

| Behaviour | linux | darwin | windows |
|---|---|---|---|
| Supervisor mediation (vfs, egress, caps) | ✓ | ✓ | ✓ |
| Missed syscall from guest code | seccomp: trap → mediated | Seatbelt: bounded to the permitted capability set | instrumentation callback: stray → kill |
| Branch into stub syscall sites / bad arch / stub out-of-policy call | seccomp: kill | kill | kill (callback is revocable, over the LPAC AppContainer; WHP backend is airtight) |

## Gaps and future work

- **Tighten the CVE-2019-5736 probe** to require `ETXTBSY` on a write-open of the
  running executable, now that write-denial is enforced, so the probe catches a
  regression instead of tolerating a writable open.
- **Mediation without the backstop** (per-layer independence): a test build that
  loosens the host backstop while keeping the supervisor, demonstrating
  containment of a selected workload on mediation alone.
- **Host-footprint recording**: record every host syscall the supervisor and
  stub make under a hostile workload (auditd/fanotify on Linux, eslogger on
  macOS, ETW on Windows) and assert planted host canaries are untouched.
- **Whole-supervisor syscall fuzzing** with syzkaller-generated guests
  (`syz-execprog`): the supervisor never panics and no canary is touched.
- **Continuous mutation fuzzing** of the targets above in CI (not only seeds),
  and **external review** once the above are in place.
- **Out of scope** entirely: CPU micro-architectural side channels and CPU-time
  denial of service — see the [threat model](threat-model.md#out-of-scope).

Tracking: [#49](https://github.com/samyfodil/laboon/issues/49).
