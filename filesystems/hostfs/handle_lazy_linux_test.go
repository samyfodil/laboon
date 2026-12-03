package hostfs

import "testing"

// TestOwnedDirUnpinnedStaysNamed checks a handle a walk leaves unpinned stays
// in the tree until its node names it, though the collector prunes the
// name's other nodes in between, so it follows laboon's rename of the name.
func TestOwnedDirUnpinnedStaysNamed(t *testing.T) {
	o, d, _ := ownedFiles(t, 1)
	dh, err := d.(*HostNode).handle()
	if err != nil {
		t.Fatal(err)
	}
	k, refd, err := dh.leaf(o.hh.(namedStater), "f0", o.trusted())
	dh.unref()
	if err != nil || refd {
		t.Fatalf("leaf: referenced %v, %v", refd, err)
	}
	prune(k)
	n := o.handleNode("d/f0", k)
	walkDone(k, refd)
	if err := o.Rename(d, "f0", d, "f1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Stat(); err != nil {
		t.Fatalf("the node of a renamed name: %v", err)
	}
}
