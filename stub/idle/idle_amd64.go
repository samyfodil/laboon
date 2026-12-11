package idle

import _ "embed"

// Binary is the init for an x86-64 guest.
//
//go:embed idle-amd64.bin
var Binary []byte
