//go:build !windows

package sandbox

// resizeLocked makes the backing object size bytes long: its pages past the
// end go, so the mappings fault there, and a grown end reads zeros. sb.mu
// held.
func (sb *shBacking) resizeLocked(size int64) (bool, error) {
	if err := sb.f.Truncate(size); err != nil {
		return false, err
	}
	sb.size = size
	return false, nil
}
