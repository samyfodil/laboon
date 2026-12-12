package laboon

import (
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"

	"github.com/samyfodil/laboon/internal/sandbox"
)

// ErrNoNet reports an egress change in a run that WithNet did not start.
var ErrNoNet = sandbox.ErrNoNet

var errNotEgress = errors.New("laboon: SetEgress takes only WithAllowDomains, WithAllowCIDRs and WithAllowPorts")

// UnmountFlags change what Unmount does, as umount2(2)'s flags.
type UnmountFlags int

// UnmountDetach detaches the mount even while it is busy, as MNT_DETACH: it
// goes at once, with the mounts on it, and what is open in it stays usable
// until closed.
const UnmountDetach UnmountFlags = 1

// runOf is the run p is or runs in.
func (p *Process) runOf() *Process {
	if p.run != nil {
		return p.run
	}
	return p
}

// up waits until the run is running, or has ended without getting there.
func (p *Process) up() *Process {
	r := p.runOf()
	<-r.started
	return r
}

// Mount mounts fs at the guest path guest while the run runs, as WithMount
// does at its start, and returns once every process in the run's first mount
// namespace sees it on its next path lookup: as a mount(2) made there from
// outside (nsenter -m), it propagates to the mount namespaces that receive
// from the mount it lands on, as Linux's propagation has it, and namespaces
// made after it copy it. Mounting over a path shadows what is there, and what
// a process already has open below it stays as it was.
//
// guest is an absolute path that must exist: a directory, or a file for a
// filesystem whose root is a file. The error is an *fs.PathError carrying
// the errno mount(2) would return: ENOENT for a missing path, ENOTDIR for a
// directory on a file or the reverse, ESRCH once the run has ended. Mount
// waits for the run to start. For an exec it mounts in its run.
func (p *Process) Mount(guest string, fs FileSystem) error {
	return p.up().control.Mount(guest, fs)
}

// Unmount unmounts the mount at the guest path guest while the run runs, as
// umount2(2) does from the run's first mount namespace: the mount stacked
// last there, one WithMount or Mount made or one the guest made itself. A
// mount a process still uses, with a file open in it or its working directory
// or root there, or one with mounts on it, is busy: EBUSY, unless flags has
// UnmountDetach. A path that is no mount point is EINVAL. The unmount
// propagates as a mount does, and the filesystem is persisted as at the end
// of a run. The error is an *fs.PathError. For an exec it unmounts in its run.
func (p *Process) Unmount(guest string, flags UnmountFlags) error {
	return p.up().control.Unmount(guest, flags&UnmountDetach != 0)
}

// Publish publishes the guest's TCP port guestPort on the host address
// hostAddr while the run runs, as WithPublish does from its start, and
// returns the address listened on, with the port the host chose for a port
// of 0. It fails as WithPublish does for an address that cannot be listened
// on, and with ESRCH once the run has ended. For an exec it publishes for its
// run.
func (p *Process) Publish(hostAddr string, guestPort int) (netip.AddrPort, error) {
	r := p.up()
	pp, err := listenPublish(hostAddr, guestPort)
	if err != nil {
		return netip.AddrPort{}, err
	}
	r.pubMu.Lock()
	defer r.pubMu.Unlock()
	if err := r.control.Publish(pp); err != nil {
		pp.Listener.Close()
		return netip.AddrPort{}, err
	}
	r.pubs = append(r.pubs, pp)
	return pp.Listener.Addr().(*net.TCPAddr).AddrPort(), nil
}

// Unpublish stops publishing on the host address at, as Published or Publish
// reported it, and closes its listener: new connections there are refused,
// while those already made go on until either end closes them, as with a
// removed port-forwarding rule. It reports ENOENT for an address not
// published, and ESRCH once the run has ended. For an exec it unpublishes for
// its run.
func (p *Process) Unpublish(at netip.AddrPort) error {
	r := p.up()
	r.pubMu.Lock()
	defer r.pubMu.Unlock()
	if err := r.control.Unpublish(at); err != nil {
		return err
	}
	r.pubs = slices.DeleteFunc(r.pubs, func(q sandbox.Publish) bool { return q.Listener.Addr().(*net.TCPAddr).AddrPort() == at })
	return nil
}

// SetEgress replaces the run's egress allowlist with the one opts give, as
// WithAllowDomains, WithAllowCIDRs and WithAllowPorts give it at the start:
// no option leaves what WithNet allows alone. As a firewall rule change, it
// decides each connection and DNS lookup the guest makes from then on, and
// connections already made stay. An address a lookup resolved before stays
// reachable only while its name is still allowed. It returns ErrNoNet for a
// run without WithNet, and an error, changing nothing, for an option that is
// not one of those three, a CIDR that does not parse or a port out of range;
// ESRCH once the run has ended. For an exec it changes its run's.
func (p *Process) SetEgress(opts ...Option) error {
	var e options
	for _, opt := range opts {
		var one options
		opt(&one)
		one.cfg.AllowDomains, one.cfg.AllowCIDRs, one.cfg.AllowPorts = nil, nil, nil
		if !reflect.DeepEqual(one, options{}) {
			return errNotEgress
		}
		opt(&e)
	}
	return p.up().control.SetEgress(e.cfg.AllowDomains, e.cfg.AllowCIDRs, e.cfg.AllowPorts)
}
