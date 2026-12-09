#!/bin/sh
# Builds the macOS stub (per guest architecture), embedded by the sandbox darwin
# backend. Cross-compiles from Linux with the pinned Zig toolchain; the result is
# ad-hoc codesigned at runtime by the supervisor before exec (macOS refuses an
# unsigned freshly written binary). The stub's architecture matches the guest's:
# an arm64 guest runs in the arm64 stub, an x86-64 guest in the x86-64 stub (on
# Apple Silicon the latter runs under Rosetta).
set -e
cd "$(dirname "$0")"
ZIG=${ZIG:-/tmp/zig-linux-x86_64-0.13.0/zig}
"$ZIG" build-exe -target aarch64-macos -lc -O ReleaseSmall \
	-femit-bin=stub-arm64.bin --dep argtab --dep shmvma --dep vmflags -Mroot=stub.zig -Margtab=../zig/argtab.zig -Mshmvma=../zig/shmvma.zig -Mvmflags=../zig/vmflags.zig
"$ZIG" build-exe -target x86_64-macos -lc -O ReleaseSmall -headerpad 0x200 \
	-femit-bin=stub-amd64.bin --dep argtab --dep shmvma --dep vmflags -Mroot=stub.zig -Margtab=../zig/argtab.zig -Mshmvma=../zig/shmvma.zig -Mvmflags=../zig/vmflags.zig
# The Rosetta host (rlaunch.zig): the arm64 stub on rt.zig's libSystem,
# relocated into a flat image (reloc.zig) that the x86-64 launcher embeds.
"$ZIG" build-exe -target aarch64-macos -lc -O ReleaseSmall -fentry=_rt_entry \
	-femit-bin=rt-arm64.macho --dep argtab --dep shmvma --dep vmflags -Mroot=rosetta_root.zig -Margtab=../zig/argtab.zig -Mshmvma=../zig/shmvma.zig -Mvmflags=../zig/vmflags.zig
"$ZIG" run reloc.zig -- rt-arm64.macho rt-arm64.img
"$ZIG" build-exe -target x86_64-macos -lc -O ReleaseSmall -headerpad 0x200 \
	-femit-bin=stub-rosetta.bin -Mroot=rlaunch.zig
rm -f stub-arm64.bin.o stub-amd64.bin.o rt-arm64.macho rt-arm64.macho.o rt-arm64.img stub-rosetta.bin.o
