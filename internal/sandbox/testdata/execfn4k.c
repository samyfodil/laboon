// execfn4k.c -- execfn.c linked for 4 KiB pages, which an arm64 macOS host
// runs in the VM.
// build: -static-pie -Wl,-z,max-page-size=4096
// libc: musl
#include "execfn.c"
