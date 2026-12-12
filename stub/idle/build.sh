#!/bin/sh
# Builds the init of an idle run (idle.zig) for each guest architecture: a
# static PIE with no relocations to apply, its segments aligned for 64 KiB
# pages so every host maps it as it is.
set -e
cd "$(dirname "$0")"
ZIG=${ZIG:-/tmp/zig-linux-x86_64-0.13.0/zig}

build() { # arch mcpu out
	"$ZIG" build-exe -target "$1"-linux-none -mcpu "$2" -O ReleaseSmall -fPIE -fno-unwind-tables \
		-fno-stack-protector -z max-page-size=65536 -femit-bin="$3" idle.zig
	"$ZIG" objcopy --strip-all "$3" "$3".tmp && mv "$3".tmp "$3"
	rm -f "$3".o
}

build x86_64 x86_64-sse-sse2-mmx-x87-avx-avx2+soft_float idle-amd64.bin
build aarch64 generic-fp_armv8-neon idle-arm64.bin
