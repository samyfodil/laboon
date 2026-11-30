//go:build darwin || windows

package hostfs

// DataSync flushes h's data and metadata alike: the host has no data-only
// flush.
func (h hostFile) DataSync() error { return h.File.Sync() }
