//go:build !windows

package sandbox

// resizeLocked makes the backing object size bytes long: its pages past the
// end go, and a grown end reads zeros. A shrink reports true: a host page
// can hold the new end and guest pages past it, which the mappings close
// (closePast). sb.mu held.
func (sb *shBacking) resizeLocked(size int64) (bool, error) {
	cut := size < sb.size
	if err := sb.f.Truncate(size); err != nil {
		return false, err
	}
	sb.size = size
	return cut, nil
}
