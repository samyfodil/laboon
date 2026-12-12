package idle

import _ "embed"

// Binary is the init for an arm64 guest.
//
//go:embed idle-arm64.bin
var Binary []byte
