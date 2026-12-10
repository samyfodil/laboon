package sandbox

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samyfodil/laboon/internal/namespace"
)

// Mount propagation as Linux has it: shared peers (bind mounts and a new
// mount namespace's copies) send and receive mounts and umounts, a slave only
// receives, a private mount isolates, an unbindable one refuses a bind, and
// mountinfo shows shared:, master:, propagate_from: and unbindable.
func TestMountPropagation(t *testing.T) { runC(t, "mntprop.c", "ALL OK") }

// setns through a descriptor that is not a namespace file, or a namespace
// file of another kind than nstype, is EINVAL and moves the caller nowhere.
func TestSetnsNotNamespace(t *testing.T) { runC(t, "setnsbad.c", "SETNSBAD-OK") }

// System V IPC limits are each IPC namespace's own: a new one starts from
// the defaults, /proc/sys/kernel reads and sets the namespace the file was
// looked up in, only the owning user namespace's root may set them, and
// shm_rmid_forced destroys what is attached nowhere.
func TestIPCSysctls(t *testing.T) { runC(t, "ipcsysctl.c", "ALL OK") }

// What System V IPC shows of its users is Linux's: an object's pids in the
// reader's pid namespace, kept after the task is gone; /proc/sysvipc in the
// kernel's columns, bound to its opener's namespaces; and SHM_LOCK charged
// against RLIMIT_MEMLOCK up the user namespaces.
func TestSysvIPCUsers(t *testing.T) { runC(t, "sysvproc.c", "ALL OK") }

// A SysV attachment is shared with a fork child, both ways, and counted in
// shm_nattch until the child detaches it, unmaps it, exits or execs.
func TestShmFork(t *testing.T) { runC(t, "shmfork.c", "ALL OK") }

// A SysV attachment lasts while any part of it is mapped: unmapping all its
// parts or mapping over all of it detaches it, and shmdt unmaps only what is
// left of it.
func TestShmUnmap(t *testing.T) { runC(t, "shmunmap.c", "ALL OK") }

// shm_nattch counts each mapping of an attachment, as Linux counts its VMAs:
// a partial munmap or mprotect splits one, mremap moves or copies one, a fork
// child has its parent's, and shmdt takes only those of the attachment that
// lie where the segment mapped from its address would.
func TestShmVmas(t *testing.T) { runC(t, "shmvma.c", "ALL OK") }

// A fork carries a large process whole, fork after fork: thousands of
// mappings, SysV attachments and aliases mremap made of shared memory, which
// the child reads and writes through as its parent does.
func TestForkBig(t *testing.T) { runC(t, "forkbig.c", "ALL OK") }

// pivot_root moves the old root's mount to put_old, where a propagation
// change, a detaching umount and rmdir act on it, and makes the new root's
// mount the root; its EINVAL, EBUSY and ENOTDIR cases are Linux's.
func TestPivotRoot(t *testing.T) { runC(t, "pivotroot.c", "ALL OK") }

// runc's pivot_root(".", ".") stacks the old root on the new one and detaches
// it, leaving the new root the namespace's root mount: its own mounts stay
// reachable though its mount point (in a bind the old root took with it) is
// gone, as docker's daemon root bound on itself makes it.
func TestPivotRootStacked(t *testing.T) { runC(t, "pivotstack.c", "ALL OK") }

// Namespaces are a task's: one thread's unshare of a mount (with dockerd's
// rslave, bind, pivot_root and detach), network or UTS namespace moves only
// that thread, and a thread made afterwards shares its creator's.
func TestTaskNamespaces(t *testing.T) { runC(t, "taskns.c", "ALL OK") }

// setns joins each namespace kind a namespace file or pidfd names: mount
// (held by an open file, the root and working directory moved to its root,
// refused to a task sharing them), UTS, cgroup, pid_for_children, a pidfd's
// kinds all or none, and never the caller's own user namespace.
func TestSetnsAll(t *testing.T) { runC(t, "setnsall.c", "ALL OK") }

// pid_for_children names a namespace unshare made only once it has had an
// init.
func TestPidForChildren(t *testing.T) { runC(t, "pidchild.c", "ALL OK") }

// A thread cloned with CLONE_NEW* flags is in new namespaces of its own, one
// cloned without CLONE_FS has its own working directory, and clone refuses
// the flag combinations and the unprivileged caller Linux refuses.
func TestCloneNamespaces(t *testing.T) { runC(t, "clonens.c", "ALL OK") }

// A recursive bind takes the mounts below its source along but an unbindable
// one, propagates whole to its destination's peers, and a detaching umount of
// it takes the copies too.
func TestRecursiveBind(t *testing.T) { runC(t, "rbind.c", "ALL OK") }

// MS_MOVE moves a mount with the mounts below it and the working directories
// in it, refuses what Linux's do_move_mount refuses, and propagates into a
// shared destination.
func TestMsMove(t *testing.T) { runC(t, "mntmove.c", "ALL OK") }

// A noexec mount, or a bind of one, refuses execve, a nodev mount refuses a
// device open, and a remount sets the per-mount flags it names.
func TestMountFlags(t *testing.T) { runC(t, "mntflags.c", "nodev checked\nALL OK") }

// A new mount made with MS_RDONLY is read-only (EROFS, ST_RDONLY, "ro" in
// mountinfo); a bind ignores the flag until a remount sets it.
func TestMountReadOnly(t *testing.T) { runC(t, "mntro.c", "ALL OK") }

// A remount without MS_BIND makes the superblock read-only or writable: every
// mount of the filesystem, in every namespace, the root and proc among them,
// refuses writes while it is read-only, and a mount's own flag stays its own.
func TestSuperblockReadOnly(t *testing.T) { runC(t, "mntsb.c", "ALL OK") }

// A remount read-only fails EBUSY while a file is open for writing through
// the mount (MS_BIND), or through any mount of the superblock or unlinked
// from it while open (without): a dup, a fork child's copy, a description
// in flight over SCM_RIGHTS, a mapping and an O_TMPFILE hold it, a read-only
// or O_PATH description does not.
func TestRemountReadOnlyBusy(t *testing.T) { runC(t, "remountro.c", "ALL OK") }

// A remount read-only refuses changes through descriptors opened before it:
// relative to a held directory, of a held file or O_PATH descriptor, in a
// copy of the namespace too, until a remount makes it writable again.
func TestSuperblockReadOnlyHeld(t *testing.T) { runC(t, "mntsbheld.c", "ALL OK") }

// noexec refuses execveat of a descriptor, execve of its /proc/self/fd link
// and an executable mapping of a file on the mount.
func TestNoexecDescriptor(t *testing.T) { runC(t, "noexecfd.c", "ALL OK") }

// A mapping of a file on a noexec mount refuses mprotect adding PROT_EXEC
// (EACCES) for as long as it lives, wherever it moves; one made once the
// mount is no longer noexec does not.
func TestNoexecMprotect(t *testing.T) { runC(t, "noexecprot.c", "ALL OK") }

// setns into the time namespace is EUSERS while the process has more than one
// thread.
func TestSetnsTimeThreads(t *testing.T) { runC(t, "timens.c", "ALL OK") }

// A user namespace is an object: a fork stays in it, setns refuses the
// caller's own and an ancestor, and its uid and gid maps are written once
// and apply to every process in it.
func TestUserNamespace(t *testing.T) { runC(t, "userns.c", "ALL OK") }

// An exec'd program's AT_UID, AT_EUID, AT_GID and AT_EGID, and a System V IPC
// object's owner and creator, show as the caller's user namespace has them
// (65534 for an id it does not map); IPC_SET takes ids in it, and access
// and ownership are checked on the kernel ids. Root runs it, and a non-root
// first process as an image's USER does.
func TestUserNamespaceIDs(t *testing.T) {
	for _, u := range []*UserID{nil, {Uid: 1000, Gid: 1000}} {
		root, exe := guestRoot(t, "usernsids")
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		var out bytes.Buffer
		code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), User: u, Stdout: &out, Stderr: &out})
		cancel()
		if err != nil || code != 0 || !strings.Contains(out.String(), "ALL OK") {
			t.Errorf("user %v: code=%d err=%v out=%q", u, code, err, out.String())
		}
	}
}

// IPC namespaces: keys, ids and the namespace file are a namespace's own,
// across unshare, clone and setns; a namespace lives while a task, an open or
// bound namespace file or an attached segment holds it, and is freed with
// its objects when the last goes; its capability checks are against the user
// namespace it was made in.
func TestIPCNamespaces(t *testing.T) {
	var mu sync.Mutex
	var bound, att *ipcNS
	var bad []string
	seen := 0
	child := func(fs *dfs, shm, sem, msg int) *ipcNS {
		fs.ipcMu.Lock()
		defer fs.ipcMu.Unlock()
		for ns := range fs.ipcAll {
			ns.mu.Lock()
			ok := ns.id != 0 && len(ns.shm) == shm && len(ns.sem) == sem && len(ns.msg) == msg
			ns.mu.Unlock()
			if ok {
				return ns
			}
		}
		return nil
	}
	live := func(ns *ipcNS) bool {
		if ns == nil {
			return false
		}
		ns.mu.Lock()
		defer ns.mu.Unlock()
		return !ns.dead
	}
	walkedHook = func(g *dguest, op string, loc namespace.Loc) {
		_, probe, ok := strings.Cut(loc.Path, "/tmp/probe.")
		if op != "open" || !ok {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		seen++
		fail := func(why string) { bad = append(bad, probe+": "+why) }
		switch probe {
		case "held":
			if bound = child(g.dfs, 1, 1, 1); bound == nil {
				fail("the bound namespace is gone")
			}
		case "fd":
			if !live(bound) {
				fail("an open namespace file does not hold it")
			}
		case "gone":
			if bound == nil || live(bound) {
				fail("not freed with its last holder")
			}
		case "attached":
			if att = child(g.dfs, 1, 0, 0); att == nil {
				fail("an attachment does not hold its namespace")
			}
		case "detached":
			if att == nil || live(att) {
				fail("not freed with its last attachment")
			}
		}
	}
	t.Cleanup(func() { walkedHook = nil })
	runC(t, "ipcns.c", "ALL OK")
	if len(bad) != 0 || seen != 5 {
		t.Fatal(seen, bad)
	}
}

// setns into a mount namespace needs CAP_SYS_ADMIN over the user namespace
// it was made in: every capability in another user namespace is not enough.
func TestSetnsMountOwner(t *testing.T) { runC(t, "mntowner.c", "ALL OK") }

// A user namespace shows an id it does not map as the overflow id and
// refuses one a process names there, and its maps are written as Linux's
// map_write allows: the owner's own id alone, else with CAP_SETUID or
// CAP_SETGID over the parent, a gid map unprivileged only after setgroups
// "deny".
func TestUserNamespaceMaps(t *testing.T) { runC(t, "usermap.c", "ALL OK") }

// A uid_map or gid_map write is checked against the credentials the file was
// opened with, a map of the parent's root needs CAP_SETFCAP, and a write
// open of setgroups needs CAP_SYS_ADMIN over the namespace.
func TestUserNamespaceMapOpener(t *testing.T) { runC(t, "idmapopen.c", "ALL OK") }

// Capabilities are checked in the user namespace Linux checks them in: the
// one owning the mount or UTS namespace changed, the target process's, the
// initial one for device nodes and priorities, and only over files whose
// owner the caller's namespace maps.
func TestUserNamespaceCapabilities(t *testing.T) { runC(t, "nscaps.c", "ALL OK") }

// setns into a cgroup namespace needs CAP_SYS_ADMIN over the user namespace
// that made it as well as in the caller's own.
func TestCgroupNamespaceOwner(t *testing.T) { runC(t, "cgnsowner.c", "ALL OK") }

// /proc/sys/kernel/hostname and domainname are the global root's to write,
// by its euid alone, as sysctls of the initial namespace's table.
func TestUTSSysctls(t *testing.T) { runC(t, "utssysctl.c", "ALL OK") }

// The network capabilities are checked over the user namespace owning the
// socket's network namespace: binding a port below its
// ip_unprivileged_port_start, raw and packet sockets, rtnetlink changes,
// nfnetlink, SIOCSIFFLAGS and the privileged socket options; BPF loads and
// the forced buffer sizes need the initial namespace's.
func TestNetCapabilities(t *testing.T) { runC(t, "netcaps.c", "ALL OK") }

// An IPv4 bind checks the address before the privileged port, IPv6 the port
// first; SO_BINDTODEVICE names an interface of the socket's network namespace
// and needs CAP_NET_RAW over it to rebind; an empty rtnetlink message is done
// before the CAP_NET_ADMIN check; /proc/sys/net's directories are owned by
// root of the network namespace's owner.
func TestNetDevice(t *testing.T) { runC(t, "netdev.c", "ALL OK") }

// The interface ioctls answer from the socket's network namespace, and what
// their setters change is what routing netlink reports.
func TestIfIoctl(t *testing.T) { runC(t, "ifioctl.c", "ALL OK") }

// Routing netlink adds and deletes addresses with Linux's duplicate and
// matching rules per family, a link up with carrier gains its IPv6
// link-local address as addrconf gives it, and an IPv4 bind takes what the
// namespace's local table holds.
func TestNetAddr(t *testing.T) { runC(t, "netaddr.c", "ALL OK") }

// IPv6 addresses go through duplicate address detection, IFA_F_NOPREFIXROUTE
// leaves out the prefix route, and a route through a link without carrier is
// RTNH_F_LINKDOWN.
func TestNetDad(t *testing.T) { runC(t, "netdad.c", "ALL OK") }

// A new network namespace's lo is down and address-less and it has no IPv4
// local table: any IPv4 address binds, but 127/8 is unreachable and ::1 no
// address until lo comes up; SIOCSIFADDR takes an IPv6 address another link
// holds, and the address dumps list IPv4's then IPv6's in the kernel's order;
// a nonblocking connect over lo is in progress until poll reports it; the
// route dump has the kernel's routes of the addresses; /proc/<pid>/net is
// that task's namespace.
func TestLoDown(t *testing.T) { runC(t, "lodown.c", "ALL OK") }

// Closing a descriptor of a file in any way (close, dup2 and dup3 over it,
// close_range, exec's close-on-exec) drops the process's POSIX locks on it.
func TestCloseLocks(t *testing.T) { runC(t, "closelocks.c", "ALL OK") }

// A file's mode and explicit times are its owner's or CAP_FOWNER's to change,
// a touch also anyone's who may write it; chmod and chown drop set-group-ID
// for a caller outside the group without CAP_FSETID.
func TestOwnerAttrs(t *testing.T) { runC(t, "ownerattr.c", "ALL OK") }

// execve of a set-user-ID or set-group-ID file, or one with file
// capabilities, computes the new credentials as Linux does, with the
// privileged exec's AT_SECURE, dumpable, personality, parent-death signal and
// stack limit; nosuid, no_new_privs, an unprivileged tracer or a shared fs
// struct withhold the privilege. security.capability round-trips, namespaced
// by its root id, and a write, truncate or chown drops it.
func TestSetidExec(t *testing.T) { runC(t, "suidexec.c", "ALL OK") }

// A superblock belongs to the user namespace it was made for, and a less
// privileged mount namespace gets its mounts locked.
func TestSuperblockUserns(t *testing.T) { runC(t, "suserns.c", "ALL OK") }

// A new user namespace mounts proc or sysfs only where one already shows the
// whole filesystem.
func TestMountTooRevealing(t *testing.T) { runC(t, "revealing.c", "ALL OK") }

// The auxv's AT_UID, AT_EUID, AT_GID and AT_EGID are the new image's ids and
// AT_SECURE is set by a set-id exec, as root and as another user.
func TestAuxIDs(t *testing.T) { runC(t, "auxids.c", "ALL OK") }

// TestExecFn: AT_EXECFN names the filename each exec was given, not argv[0]:
// the run's program path, a path as passed, an execveat's /dev/fd name, a #!
// script's path (testdata/execfn.c).
func TestExecFn(t *testing.T) { runExecFn(t, "execfn") }

func runExecFn(t *testing.T, guest string) {
	root, exe := guestRoot(t, guest)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{"argv-zero"}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "initial execfn="+exe+"\n") || !strings.Contains(out.String(), "ALL OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

// A mount covers the mounts below its mount point until it goes, and a root
// moved onto / hides the old root's mounts from a chroot into it, its
// mountinfo and a setns into its namespace.
func TestOverMount(t *testing.T) { runC(t, "overmount.c", "ALL OK") }

// A root moved onto / is a mount stacked on the old root: a task that has not
// chrooted, the mover and a task forked before included, keeps the old root
// at /, though ".." there enters the moved root, a relative walk from the
// moved root stays in it and crosses its mounts, and chroot(".") there
// enters it, with its own / and .., /proc/self/root and mountinfo.
func TestMoveOntoRoot(t *testing.T) { runC(t, "moveroot.c", "ALL OK") }

// A directory held in a covered mount walks in that mount and its own mounts,
// ".." from its root climbs above the mount point, where the covering mount
// is entered, and ".." up to the covered root enters the mount stacked there.
func TestCoveredMountWalk(t *testing.T) { runC(t, "mntcover.c", "ALL OK") }

// A proc mount shows the pid namespace it was mounted in, whoever reads it:
// its pids, its self and thread-self (nothing for a reader outside it), and
// the ids in its status files.
func TestProcMountPidNamespace(t *testing.T) { runC(t, "procpidns.c", "ALL OK") }

// A pidfd's fdinfo names its process in the pid namespace of the proc mount
// read: 0 where it is not there, -1 once reaped, NSpid down to its own.
func TestPidfdInfoNamespace(t *testing.T) { runC(t, "pidfdinfo.c", "ALL OK") }

// /proc/self/exe, and the maps of the program's code, read as Linux's d_path
// of the exec'd file once its mount has moved or gone: within a mount
// umount2(MNT_DETACH) detached (its own or a parent's), at a moved mount's new
// place, marked deleted once unlinked; following the link opens the file.
func TestExeLinkDetached(t *testing.T) { runC(t, "exelink.c", "ALL OK") }

// /proc/self/fd/<n> of a file, a directory and an O_PATH descriptor reads as
// Linux's d_path of the open object once its mount has moved or gone: within
// a mount umount2(MNT_DETACH) detached (its own or a parent's), at a moved
// mount's new place, marked deleted once removed; following the link reaches
// the object.
func TestFdLinkDetached(t *testing.T) { runC(t, "fdlink.c", "ALL OK") }

// /proc/self/fd/<n> of a FIFO, a device and an O_PATH socket reads as Linux's
// d_path of the open object too: within a mount detached by umount2 or by the
// end of its mount namespace, at its path in a namespace the task left, below
// the reader's chroot; following the link reaches the object.
func TestFdLinkSpecial(t *testing.T) { runC(t, "fdspecial.c", "ALL OK") }

// /proc/self/fdinfo/<n> mnt_id is the id mountinfo shows for the mount the
// open file is on, a detached or left mount keeping its own; pipes, sockets,
// anon inodes and namespace files are on internal mounts mountinfo omits.
func TestFdinfoMount(t *testing.T) { runC(t, "fdmntid.c", "ALL OK") }

// A walk through /proc/self/fd/<n> lands on the open object where no name
// reaches it (a pipe, a socket, a memfd, an unlinked FIFO or file, a detached
// mount's file): an O_PATH open is a descriptor of it, and an open reopens it.
func TestFdLinkHeldObject(t *testing.T) { runC(t, "fdreopen.c", "ALL OK") }

// /proc/self/fd/<n> of a terminal reads as the path it was opened at: a bind
// of a pty slave, a mknod'd /dev/tty.
func TestFdLinkTerminal(t *testing.T) { runC(t, "fdtty.c", "ALL OK") }

// /proc/self/fd/<n> of a /proc file reads as d_path of its open: at its proc
// mount, within it once detached, below the reader's chroot; a namespace
// file's as its nsfs name.
func TestFdLinkProc(t *testing.T) { runC(t, "fdproc.c", "ALL OK") }

// statx's stx_mnt_id is the id mountinfo and fdinfo show for the object's
// mount, and STATX_MNT_ID_UNIQUE that mount's 64-bit unique id.
func TestStatxMount(t *testing.T) { runC(t, "statxmnt.c", "ALL OK") }

// A pty slave opens only on a devpts (EIO elsewhere), and a ptmx off devpts
// through the devpts mounted at "pts" beside it (ENOENT with none, ENODEV
// with another filesystem there), as Linux's drivers find them.
func TestPtmxPath(t *testing.T) { runC(t, "ptmxpath.c", "ALL OK") }

// A write removes a file's set-user-ID bit before its data reaches the file,
// so a write whose buffer faults has removed it too; a write of no bytes
// removes nothing.
func TestKillPrivWrite(t *testing.T) { runC(t, "killprivw.c", "ALL OK") }

// /proc/self/fd/<n> of an O_TMPFILE file reads "#<ino> (deleted)" in its
// directory, as Linux's d_path of it.
func TestTmpfileLink(t *testing.T) { runC(t, "tmpfilelink.c", "ALL OK") }

// linkat of an O_TMPFILE file names its object: the name shares the
// descriptor's inode, data and link count, on the root's upper and on a tmpfs,
// and an O_EXCL one is never named.
func TestTmpfileIno(t *testing.T) { runC(t, "tmpfileino.c", "ALL OK") }

// An O_NOFOLLOW open of /proc/self/fd/<n> fails ELOOP whatever it holds, and
// the link's mode is the descriptor's access.
func TestFdLinkNofollow(t *testing.T) { runC(t, "fdnofollow.c", "ALL OK") }

// An O_PATH descriptor of a held object keeps the object once every other
// descriptor of it is closed, as Linux's keeps the inode: its stat, its
// link, a file's data, but no open end.
func TestOpathHeldObject(t *testing.T) { runC(t, "opathheld.c", "ALL OK") }

// An O_PATH descriptor of a namespace file reopens through its link as the
// nsfs file, by its name or through a bind of it.
func TestNsFileReopen(t *testing.T) { runC(t, "nsreopen.c", "ALL OK") }

// /dev and its submounts are the filesystems Linux mounts there, by statfs,
// st_dev (mountinfo's, each devpts instance its own) and statx's birth time
// (only a filesystem keeping one reports it); a bind of /dev without MS_REC
// leaves /dev/pts's contents behind; every anonymous-inode file is
// anon_inodefs's one inode.
func TestDevFS(t *testing.T) { runC(t, "devfs.c", "ALL OK") }

// Every devpts mount is an instance of its own: its own pty indexes, ptmx and
// device; /dev/ptmx makes its pty on the devpts beside it, and TIOCGPTPEER
// opens the slave on the devpts the master's ptmx finds.
func TestDevptsInstances(t *testing.T) { runC(t, "ptsinst.c", "ALL OK") }

// Every tmpfs and proc mount is a superblock with its own device, nsfs is one,
// and stat, statx, fstat and mountinfo agree on each; proc and devpts have
// 1024-byte blocks; mqueue keeps no birth time.
func TestSuperblockDevices(t *testing.T) { runC(t, "sbdev.c", "ALL OK") }
