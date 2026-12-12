package hostfs

import "os"

// cloneIn makes name in r share from's clusters, with mode perm, where their
// volume can (ReFS block cloning).
func cloneIn(r *os.Root, from, name string, perm os.FileMode) error {
	in, err := r.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	src, err := blockSourceOf(in)
	if err != nil {
		return err
	}
	out, err := r.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if err := src.cloneTo(out); err != nil {
		out.Close()
		r.Remove(name)
		return err
	}
	return out.Close()
}
