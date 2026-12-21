# Compatibility matrix

What laboon runs, on which host. laboon runs an unmodified Linux guest — a
static or dynamic ELF, or a whole OCI container — natively in a host process on
Linux, macOS, or Windows, on amd64 or arm64.

- **✓** — runs; verified.
- **—** — not exercised on that platform yet (no claim either way).

A gap or partial result is stated inline. Paths are relative to the repo root.

## Host platforms

A guest is a `linux/amd64` or `linux/arm64` program. The host runs guests of its
own CPU architecture; an arm64 macOS host additionally runs amd64 guests under
Rosetta.

| Host OS | amd64 | arm64 |
| --- | --- | --- |
| Linux | ✓ | ✓ |
| macOS | ✓ (Rosetta, on the arm64 host) | ✓ |
| Windows | ✓ | ✓ |

The guest suite runs on `linux/amd64`, `linux/arm64`, `darwin/arm64`,
`windows/amd64`, and `windows/arm64`.

laboon runs the guest's own machine code on the host CPU, so an x86-64 Linux
guest needs an x86-64 CPU under it. An Apple Silicon Mac has none, so laboon
runs x86-64 guests through macOS's Rosetta while the supervisor stays native
arm64 — that is how an arm64 Mac runs x86-64 Linux workloads. Apple no longer
ships x86-64 Macs, so there is no Intel-Mac runner; the `darwin/amd64` binary
is still cross-built each commit.

## Program formats

| Format | linux/amd64 | linux/arm64 | darwin/arm64 | windows/amd64 | windows/arm64 |
| --- | --- | --- | --- | --- | --- |
| Static ELF, glibc (static-PIE) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Static ELF, musl | ✓ | ✓ | ✓ | ✓ | ✓ |
| Dynamic ELF, glibc (`ld.so`) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Dynamic ELF, musl (`ld-musl`, `dlopen`) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Static Go (`buildmode=exe` and `=pie`) | ✓ | ✓ | ✓ | ✓ | ✓ |
| 4 KiB-page-linked guests (HVF/Rosetta paths) | ✓ | ✓ | ✓ | ✓ | ✓ |

## Runtimes and languages

| Runtime | linux/amd64 | linux/arm64 | darwin/arm64 | windows/amd64 | windows/arm64 |
| --- | --- | --- | --- | --- | --- |
| busybox / Alpine userland (`sh`, `wget`, `httpd`, `vi`, `less`, ptys, termios) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Node.js 22 (V8 JIT, readline, pty) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Go | ✓ | ✓ | ✓ | ✓ | ✓ |
| C / C++ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Java (OpenJDK) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Rust | ✓ | ✓ | ✓ | ✓ | ✓ |
| Python | ✓ | ✓ | ✓ | ✓ | ✓ |
| PHP 8.3 | ✓ | ✓ | ✓ | ✓ | ✓ |
| Ruby | ✓ | ✓ | ✓ | ✓ | ✓ |
| Perl | ✓ | ✓ | ✓ | ✓ | ✓ |
| .NET | ✓ | ✓ | ✓ | ✓ | ✓ |

Alpine is a pinned minirootfs plus busybox
([`internal/sandbox/alpine_test.go`](../internal/sandbox/alpine_test.go)); Node
is a pinned `node:22-alpine`
([`internal/sandbox/node_test.go`](../internal/sandbox/node_test.go)). The
language runtimes each run in their stock OCI image on every host
([`internal/sandbox/lang_test.go`](../internal/sandbox/lang_test.go)): Python,
PHP, Ruby, and Perl execute a one-liner; Java and Rust compile a source file and
run the result; .NET runs a prebuilt managed assembly on the CLR.

## Services

| Service | linux/amd64 | linux/arm64 | darwin/arm64 | windows/amd64 | windows/arm64 |
| --- | --- | --- | --- | --- | --- |
| PostgreSQL | ✓ | ✓ | — | — | — |
| MariaDB | ✓ | ✓ | — | — | — |
| Redis | ✓ | ✓ | — | — | — |

## Container ecosystem

| Capability | linux/amd64 | linux/arm64 | darwin/arm64 | windows/amd64 | windows/arm64 |
| --- | --- | --- | --- | --- | --- |
| OCI container bring-up (crun: mount/umount, cgroup device bpf, bind-exec) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Egress allowlist (allowed host resolves and connects; others refused) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Full stock OCI images | ✓ | ✓ | — | — | — |
| podman (nested) | ✓ | ✓ | — | — | — |
| docker (nested) | ✓ | ✓ | — | — | — |
| Headless Chromium | ✓ | ✓ | — | — | — |
| laboon-in-laboon (nested) | ✓ | ✓ | — | — | — |

Container bring-up is
[`internal/sandbox/container_bringup_test.go`](../internal/sandbox/container_bringup_test.go)
and [`contain_test.go`](../internal/sandbox/contain_test.go); the egress
allowlist is exercised through the Alpine networking tests.
