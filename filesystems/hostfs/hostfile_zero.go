package hostfs

// zeroFill overwrites [off, end) of h with zeros.
func zeroFill(h hostFile, off, end int64) error {
	z := make([]byte, min(end-off, 1<<20))
	for off < end {
		n, err := writeAtFd(h.File, z[:min(int64(len(z)), end-off)], off)
		if err != nil {
			return err
		}
		off += int64(n)
	}
	return nil
}
