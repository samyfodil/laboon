package hostfs

// unlinkedDir leaves st alone: Linux counts a removed directory's links as 0.
func unlinkedDir(uintptr, *HostStat) {}
