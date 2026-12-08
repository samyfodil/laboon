// netdev.c -- socket device and address checks as Linux makes them:
// - an IPv4 bind checks the address before the port: a non-local address is
//   EADDRNOTAVAIL before a privileged port's EACCES, unless IP_FREEBIND or
//   IP_TRANSPARENT; an IPv6 bind checks the port first;
// - SO_BINDTODEVICE names an interface of the socket's network namespace
//   (ENODEV otherwise); a socket bound to one needs CAP_NET_RAW over that
//   namespace to be rebound or unbound; getsockopt reads its name back;
// - an rtnetlink message without even a family is done before any capability
//   check: acked if asked, with no error;
// - /proc/sys/net's directories below it are owned by root of the network
//   namespace's owner, /proc/sys/net itself by the global root.
// Run natively under `unshare --map-auto -r -n`; laboon runs it as the
// global root.
#include "t.h"
#include <arpa/inet.h>
#include <linux/capability.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>

#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT 19
#endif
#ifndef SO_BINDTOIFINDEX
#define SO_BINDTOIFINDEX 62
#endif

static int wrf(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)), e = errno;
    close(fd);
    return r < 0 ? e : 0;
}

// enter makes the caller root of a new user namespace that maps its uid and
// gid alone, as 0.
static int enter(void) {
    char b[64];
    uid_t u = geteuid();
    gid_t g = getegid();
    if (unshare(CLONE_NEWUSER) != 0) return 1;
    snprintf(b, sizeof b, "0 %d 1", u);
    if (wrf("/proc/self/uid_map", b) || wrf("/proc/self/setgroups", "deny")) return 2;
    snprintf(b, sizeof b, "0 %d 1", g);
    return wrf("/proc/self/gid_map", b) ? 3 : 0;
}

static int setcap(int cap, int on) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    if (on)
        d[cap / 32].effective |= 1u << (cap % 32);
    else
        d[cap / 32].effective &= ~(1u << (cap % 32));
    return syscall(SYS_capset, &h, d);
}

static int e(long r) { return r < 0 ? errno : 0; }

static int in(int (*fn)(void)) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) _exit(fn());
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

#define TRY(n, cond) \
    if (!(cond)) return n

static int loUp(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return errno;
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    int ret = e(ioctl(s, SIOCGIFFLAGS, &r));
    if (ret == 0) {
        r.ifr_flags |= IFF_UP;
        ret = e(ioctl(s, SIOCSIFFLAGS, &r));
    }
    close(s);
    return ret;
}

// bind4 binds a new socket of type to addr:port, first setting IPv4 option
// opt (when not 0) on: 0 or the errno.
static int bind4(int type, const char *addr, int port, int opt) {
    int s = socket(AF_INET, type, 0);
    if (s < 0) return 1000 + errno;
    int one = 1;
    if (opt && setsockopt(s, SOL_IP, opt, &one, sizeof one) != 0) {
        close(s);
        return 2000 + errno;
    }
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, addr, &a.sin_addr);
    int r = e(bind(s, (void *)&a, sizeof a));
    close(s);
    return r;
}

static int bind6(const char *addr, int port) {
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s < 0) return 1000 + errno;
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
    inet_pton(AF_INET6, addr, &a.sin6_addr);
    int r = e(bind(s, (void *)&a, sizeof a));
    close(s);
    return r;
}

static int noBindService(void) {
    TRY(10, setcap(CAP_NET_BIND_SERVICE, 0) == 0);
    TRY(11, bind4(SOCK_STREAM, "192.0.2.1", 80, 0) == EADDRNOTAVAIL);
    TRY(12, bind4(SOCK_DGRAM, "192.0.2.1", 81, 0) == EADDRNOTAVAIL);
    TRY(13, bind4(SOCK_STREAM, "192.0.2.1", 80, IP_FREEBIND) == EACCES);
    TRY(14, bind4(SOCK_STREAM, "192.0.2.1", 80, IP_TRANSPARENT) == EACCES);
    TRY(15, bind4(SOCK_STREAM, "127.0.0.1", 80, 0) == EACCES && bind4(SOCK_STREAM, "0.0.0.0", 80, 0) == EACCES);
    TRY(16, bind4(SOCK_DGRAM, "224.0.0.1", 80, 0) == EACCES && bind4(SOCK_DGRAM, "255.255.255.255", 80, 0) == EACCES);
    TRY(17, bind4(SOCK_STREAM, "192.0.2.1", 8080, 0) == EADDRNOTAVAIL);
    TRY(18, bind6("2001:db8::1", 80) == EACCES && bind6("::ffff:192.0.2.1", 80) == EACCES);
    TRY(19, bind6("2001:db8::1", 8080) == EADDRNOTAVAIL);
    return 0;
}

static int setDev(int s, const char *name, int len) { return e(setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, name, len)); }

static int setIdx(int s, int idx) { return e(setsockopt(s, SOL_SOCKET, SO_BINDTOIFINDEX, &idx, sizeof idx)); }

// getDev reads s's SO_BINDTODEVICE into b of room bytes: the length read, or
// minus the errno.
static int getDev(int s, char *b, socklen_t room) {
    memset(b, 'x', room);
    socklen_t l = room;
    return getsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, b, &l) ? -errno : (int)l;
}

static int getIdx(int s) {
    int v = -1;
    socklen_t l = sizeof v;
    return getsockopt(s, SOL_SOCKET, SO_BINDTOIFINDEX, &v, &l) ? -errno : v;
}

// devBinding checks SO_BINDTODEVICE on a socket of family and type, in a
// network namespace whose lo has index lo; rebind is whether the caller may
// change a binding (CAP_NET_RAW over the namespace).
static int devBinding(int family, int type, int lo, int rebind) {
    char b[32];
    int s = socket(family, type, 0);
    TRY(1, s >= 0);
    TRY(2, getDev(s, b, sizeof b) == 0 && getIdx(s) == 0);
    TRY(3, setDev(s, "nope0", 6) == ENODEV);
    TRY(4, setDev(s, "", 1) == 0 && setDev(s, "", 0) == 0);
    TRY(5, setDev(s, "lo", 3) == 0);
    TRY(6, getDev(s, b, sizeof b) == 3 && strcmp(b, "lo") == 0);
    TRY(7, getDev(s, b, IFNAMSIZ - 1) == -EINVAL);
    TRY(8, getIdx(s) == lo);
    TRY(9, setDev(s, "nope0", 6) == ENODEV);
    if (rebind) {
        TRY(10, setDev(s, "lo", 2) == 0 && setDev(s, "", 0) == 0 && getDev(s, b, sizeof b) == 0);
        TRY(11, setIdx(s, lo) == 0 && getDev(s, b, sizeof b) == 3);
    } else {
        TRY(12, setDev(s, "lo", 2) == EPERM && setDev(s, "", 0) == EPERM);
        TRY(13, setIdx(s, 0) == EPERM && setIdx(s, -1) == EPERM && getDev(s, b, sizeof b) == 3);
    }
    close(s);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    TRY(14, setIdx(s, -1) == EINVAL);
    TRY(15, setIdx(s, 9999) == 0 && getIdx(s) == 9999 && getDev(s, b, sizeof b) == -ENODEV);
    close(s);
    return 0;
}

static int devChecks(int lo, int rebind) {
    int r;
    if ((r = devBinding(AF_INET, SOCK_DGRAM, lo, rebind))) return 100 + r;
    if ((r = devBinding(AF_INET6, SOCK_STREAM, lo, rebind))) return 200 + r;
    if ((r = devBinding(AF_UNIX, SOCK_STREAM, lo, rebind))) return 300 + r;
    return 0;
}

static int noNetRaw(void) {
    TRY(20, setcap(CAP_NET_RAW, 0) == 0);
    return devChecks(if_nametoindex("lo"), 0);
}

// nlEmpty sends an rtnetlink message of type and flags with no body: the
// error of the reply (0 or a negative errno), 1 for none.
static int nlEmpty(int s, int type, int flags) {
    struct nlmsghdr h = {.nlmsg_len = sizeof h, .nlmsg_type = type, .nlmsg_flags = NLM_F_REQUEST | flags, .nlmsg_seq = 9};
    if (send(s, &h, sizeof h, 0) != sizeof h) return 1000;
    char buf[4096];
    int n = recv(s, buf, sizeof buf, MSG_DONTWAIT);
    if (n < 0) return errno == EAGAIN ? 1 : 1001;
    struct nlmsghdr *r = (void *)buf;
    if (n < (int)sizeof *r || r->nlmsg_type != NLMSG_ERROR || r->nlmsg_seq != 9) return 1002;
    return ((struct nlmsgerr *)NLMSG_DATA(r))->error;
}

// nlAddr sends RTM_NEWADDR of 10.78.0.1/24 on lo through s, acked: the ack's
// error.
static int nlAddr(int s) {
    struct {
        struct nlmsghdr nh;
        struct ifaddrmsg ifa;
        struct rtattr rta;
        unsigned char addr[4];
    } req;
    memset(&req, 0, sizeof req);
    req.nh.nlmsg_len = sizeof req;
    req.nh.nlmsg_type = RTM_NEWADDR;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    req.nh.nlmsg_seq = 7;
    req.ifa.ifa_family = AF_INET;
    req.ifa.ifa_prefixlen = 24;
    req.ifa.ifa_index = if_nametoindex("lo");
    req.rta.rta_type = IFA_LOCAL;
    req.rta.rta_len = RTA_LENGTH(4);
    memcpy(req.addr, (unsigned char[]){10, 78, 0, 1}, 4);
    if (send(s, &req, sizeof req, 0) < 0) return 1000;
    char buf[4096];
    int n = recv(s, buf, sizeof buf, 0);
    struct nlmsghdr *h = (void *)buf;
    if (n < (int)sizeof *h || h->nlmsg_type != NLMSG_ERROR) return 1001;
    return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
}

static int nlChecks(void) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    TRY(31, s >= 0);
    TRY(32, nlEmpty(s, RTM_NEWLINK, NLM_F_ACK) == 0);
    TRY(33, nlEmpty(s, RTM_NEWLINK, 0) == 1);
    TRY(34, nlEmpty(s, RTM_DELADDR, NLM_F_ACK) == 0 && nlEmpty(s, RTM_NEWROUTE, 0) == 1);
    TRY(35, nlEmpty(s, RTM_GETLINK, NLM_F_DUMP | NLM_F_ACK) == 0);
    TRY(36, nlEmpty(s, RTM_GETADDR, NLM_F_DUMP) == 1);
    close(s);
    return 0;
}

static int noNetAdmin(void) {
    TRY(30, setcap(CAP_NET_ADMIN, 0) == 0);
    int r = nlChecks();
    if (r) return r;
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    TRY(37, s >= 0 && nlAddr(s) == -EPERM);
    close(s);
    return 0;
}

static int root;

static int owner(const char *p, unsigned uid) {
    struct stat st;
    return stat(p, &st) == 0 && st.st_uid == uid && st.st_gid == uid;
}

// netDirs checks /proc/sys/net's owners: net itself the global root's, as
// unmapped shows it when it maps none, the rest netRoot's.
static int netDirs(unsigned global, unsigned netRoot) {
    TRY(1, owner("/proc/sys/net", global));
    TRY(2, owner("/proc/sys/net/core", netRoot) && owner("/proc/sys/net/ipv4", netRoot) && owner("/proc/sys/net/ipv6", netRoot));
    TRY(3, owner("/proc/sys/net/ipv4/conf", netRoot) && owner("/proc/sys/net/ipv4/conf/lo", netRoot) &&
               owner("/proc/sys/net/ipv4/conf/all", netRoot));
    TRY(4, owner("/proc/sys/net/ipv6/conf", netRoot) && owner("/proc/sys/net/ipv6/conf/default", netRoot));
    TRY(5, owner("/proc/sys/net/ipv4/ip_forward", netRoot) && owner("/proc/sys/net/ipv4/conf/lo/forwarding", netRoot));
    return 0;
}

// Root of a new user namespace holds no CAP_NET_RAW over the network
// namespace its parent owns, whose sysctl directories it sees unmapped.
static int childUser(void) {
    TRY(40, enter() == 0);
    int r;
    if ((r = devChecks(if_nametoindex("lo"), 0))) return r;
    if ((r = netDirs(root ? 0 : 65534, 0))) return 50 + r;
    if ((r = nlChecks())) return r;
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    TRY(41, s >= 0 && nlAddr(s) == -EPERM);
    TRY(42, bind4(SOCK_STREAM, "192.0.2.1", 80, 0) == EADDRNOTAVAIL && bind4(SOCK_STREAM, "127.0.0.1", 80, 0) == EACCES);
    return 0;
}

// Root of a new user namespace owns the network namespace it then makes,
// whose lo is index 1.
static int childNet(void) {
    TRY(60, enter() == 0);
    TRY(61, unshare(CLONE_NEWNET) == 0);
    TRY(62, loUp() == 0);
    int r;
    if ((r = devChecks(1, 1))) return r;
    if ((r = netDirs(root ? 0 : 65534, 0))) return 70 + r;
    TRY(63, setcap(CAP_NET_RAW, 0) == 0);
    return devChecks(1, 0);
}



// A network namespace made in a user namespace whose root is uid 1000 here
// shows its sysctl directories owned by 1000 to a process of this one that
// enters it.
static int foreignNet(void) {
    int p[2], q[2];
    TRY(80, pipe(p) == 0 && pipe(q) == 0);
    pid_t c = fork();
    if (c == 0) {
        char x;
        if (unshare(CLONE_NEWUSER) || write(p[1], "u", 1) != 1 || read(q[0], &x, 1) != 1) _exit(1);
        if (unshare(CLONE_NEWNET) || write(p[1], "n", 1) != 1) _exit(2);
        read(q[0], &x, 1);
        _exit(0);
    }
    char x, path[64];
    TRY(81, read(p[0], &x, 1) == 1);
    snprintf(path, sizeof path, "/proc/%d/uid_map", c);
    TRY(82, wrf(path, "0 1000 1") == 0);
    snprintf(path, sizeof path, "/proc/%d/gid_map", c);
    TRY(83, wrf(path, "0 1000 1") == 0);
    TRY(84, write(q[1], "m", 1) == 1 && read(p[0], &x, 1) == 1);
    snprintf(path, sizeof path, "/proc/%d/ns/net", c);
    int fd = open(path, O_RDONLY);
    TRY(85, fd >= 0 && setns(fd, CLONE_NEWNET) == 0);
    int r = netDirs(root ? 0 : 65534, 1000);
    write(q[1], "d", 1);
    int st = 0;
    waitpid(c, &st, 0);
    if (r) return 90 + r;
    TRY(86, WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return 0;
}

static int isGlobalRoot(void) {
    char m[128] = {0};
    int fd = open("/proc/self/uid_map", O_RDONLY);
    if (fd < 0) return 0;
    read(fd, m, sizeof m - 1);
    close(fd);
    unsigned a, b, c;
    return geteuid() == 0 && sscanf(m, "%u %u %u", &a, &b, &c) == 3 && a == 0 && b == 0 && c == 4294967295u;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    root = isGlobalRoot();
    CHECK(loUp() == 0, "bring lo up");
    int st;
    CHECK((st = in(noBindService)) == 0, "without CAP_NET_BIND_SERVICE: step %d", st);
    CHECK((st = devChecks(if_nametoindex("lo"), 1)) == 0, "SO_BINDTODEVICE with CAP_NET_RAW: step %d", st);
    CHECK((st = in(noNetRaw)) == 0, "without CAP_NET_RAW: step %d", st);
    CHECK((st = nlChecks()) == 0, "empty rtnetlink messages: step %d", st);
    CHECK((st = in(noNetAdmin)) == 0, "without CAP_NET_ADMIN: step %d", st);
    CHECK((st = netDirs(root ? 0 : 65534, 0)) == 0, "/proc/sys/net owners: step %d", st);
    CHECK((st = in(childUser)) == 0, "a new user namespace: step %d", st);
    CHECK((st = in(childNet)) == 0, "a new user and network namespace: step %d", st);
    CHECK((st = in(foreignNet)) == 0, "another user namespace's network namespace: step %d", st);
    DONE();
}
