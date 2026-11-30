package readonly

// HostFd passes the Linux O_PATH pin's descriptor through, until an O_PATH
// description holds its node.
func (f roStreamFile) HostFd() uintptr    { return hostFd(f.File) }
func (f roMapStreamFile) HostFd() uintptr { return hostFd(f.File) }

func hostFd(f any) uintptr {
	if h, ok := f.(interface{ HostFd() uintptr }); ok {
		return h.HostFd()
	}
	return ^uintptr(0)
}
