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
`windows/amd64`, and `windows/arm64`. `darwin/amd64` has no host of its own:
it is cross-built, and its guests run under Rosetta beside the arm64 Mac's.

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
| Java (OpenJDK) | ✓ | ✓ | — | — | — |
| Rust | ✓ | ✓ | — | — | — |
| Python | ✓ | ✓ | — | — | — |
| PHP 8.3 | ✓ | ✓ | — | — | — |
| Ruby | ✓ | ✓ | — | — | — |
| Perl | ✓ | ✓ | — | — | — |
| .NET | ✓ | ✓ | — | — | — |

Alpine is a pinned minirootfs plus busybox
([`internal/sandbox/alpine_test.go`](../internal/sandbox/alpine_test.go)); Node
is a pinned `node:22-alpine`
([`internal/sandbox/node_test.go`](../internal/sandbox/node_test.go)). The
language rows were exercised with their stock OCI images.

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
| `podman run` nested (default bridge, container-to-container, TCP egress + DNS, inbound `-p` TCP) | ✓ | ✓ | — | — | — |
| `docker run --rm` nested | ✓ | ✓ | — | — | — |
| Headless Chromium (DOM + screenshot) | ✓ | ✓ | — | — | — |
| laboon-in-laboon (nested) | ✓ | ✓ | — | — | — |

Container bring-up is
[`internal/sandbox/container_bringup_test.go`](../internal/sandbox/container_bringup_test.go)
and [`contain_test.go`](../internal/sandbox/contain_test.go); the egress
allowlist is exercised through the Alpine networking tests.

## Known gaps and partial results

- **macOS amd64 host:** no host of its own. amd64 guests run under Rosetta on
  the arm64 Mac; a native amd64 macOS host is not a target.
- **podman:** inbound UDP publishing, unconnected/intra-vnet UDP, IPv6, and
  `-p` auto-configuration are not yet covered.
- **laboon-in-laboon:** a program runs inside a nested laboon; a nested
  **shell** doing fork+exec within crashes, and depth > 2 needs a PIE stub.
