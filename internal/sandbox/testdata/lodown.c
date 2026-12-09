// lodown.c -- a new network namespace's loopback and IPv6 addresses as Linux
// 6.8 keeps them:
// - a new namespace's lo is down and address-less and it has no IPv4 local
//   table (__inet_dev_addr_type takes every address as RTN_BROADCAST, so any
//   IPv4 address binds) and no route: a connect to 127/8 or 0.0.0.0, or a
//   datagram to 127/8, is ENETUNREACH, a datagram to 0.0.0.0 goes out of the
//   down lo and is lost; ::1 is no address (EADDRNOTAVAIL to bind, connect
//   or send to it or ::); the first IPv4 address makes the local table, after
//   which only a local address binds;
// - lo brought up gains 127.0.0.1/8 and ::1 and serves 127/8 and ::1; taken
//   down again it loses ::1, keeps 127/8 bindable, and drops what goes out
//   of it;
// - SIOCSIFADDR of an IPv6 address (inet6_addr_add) refuses ::, a multicast
//   address and ::1 off a loopback (EADDRNOTAVAIL), an address the link holds
//   (EEXIST), a link without IPv6 (EINVAL, SIOCDIFADDR ENXIO) or with
//   disable_ipv6 (EACCES), but takes one another link holds;
// - a TCP connect to 127/8 while lo is down sends its SYN out of the down lo,
//   which drops it: the socket stays in SYN_SENT (EINPROGRESS, then EALREADY;
//   no poll event, no peer, nothing to accept; reads and writes EAGAIN)
//   until a retransmission (1 s after it) finds lo up and connects, or is
//   refused, which closes the socket: its poll has ERR until SO_ERROR takes
//   ECONNREFUSED, a read ends, a write is EPIPE, and a connect ECONNABORTED;
// - /proc/net/if_inet6 lists the namespace's IPv6 addresses (in no promised
//   order), /proc/net/route the main table's IPv4 routes, among them each up
//   link's prefix routes, and /proc/net/dev its links;
// - RTM_GETADDR dumps IPv4's addresses (ifa_list order: primaries by scope,
//   widest last, secondaries after) before IPv6's (each link's addr_list:
//   by source scope, widest first, newest first within one), and a family
//   without addresses of its own dumps both.
// Run natively as a user who may make user namespaces (it makes its own
// network namespaces); laboon runs it as the global root.
#include "t.h"
#include <arpa/inet.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

static int wrf(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)), e = errno;
    close(fd);
    return r < 0 ? e : 0;
}

static int enter(void) {
    char b[64];
    uid_t u = geteuid();
    gid_t g = getegid();
    if (unshare(CLONE_NEWUSER) != 0) return 1;
    snprintf(b, sizeof b, "0 %d 1", u);
    if (wrf("/proc/self/uid_map", b) || wrf("/proc/self/setgroups", "deny")) return 2;
    snprintf(b, sizeof b, "0 %d 1", g);
    if (wrf("/proc/self/gid_map", b)) return 3;
    return unshare(CLONE_NEWNET) ? 4 : 0;
}

// res is 0 for r == 0, else the errno.
static int res(int r) { return r == 0 ? 0 : errno; }

static struct sockaddr_storage sa(const char *a, int port, socklen_t *len) {
    struct sockaddr_storage s = {0};
    if (strchr(a, ':')) {
        struct sockaddr_in6 *s6 = (void *)&s;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        inet_pton(AF_INET6, a, &s6->sin6_addr);
        *len = sizeof *s6;
    } else {
        struct sockaddr_in *s4 = (void *)&s;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        inet_pton(AF_INET, a, &s4->sin_addr);
        *len = sizeof *s4;
    }
    return s;
}

static int sock(const char *a, int type) {
    return socket(strchr(a, ':') ? AF_INET6 : AF_INET, type | SOCK_CLOEXEC, 0);
}

// bindAt binds a type socket to a:port: the errno, 0 on success.
static int bindAt(const char *a, int type, int port) {
    socklen_t l;
    struct sockaddr_storage s = sa(a, port, &l);
    int fd = sock(a, type), e = res(bind(fd, (void *)&s, l));
    close(fd);
    return e;
}

// connectTo connects a nonblocking type socket to a:port.
static int connectTo(const char *a, int type, int port) {
    socklen_t l;
    struct sockaddr_storage s = sa(a, port, &l);
    int fd = sock(a, type | SOCK_NONBLOCK), e = res(connect(fd, (void *)&s, l));
    close(fd);
    return e;
}

// sendTo sends a datagram to a:port from a new socket of family fam.
static int sendTo(int fam, const char *a, int port) {
    socklen_t l;
    struct sockaddr_storage s = sa(a, port, &l);
    int fd = socket(fam, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int e = sendto(fd, "x", 1, 0, (void *)&s, l) == 1 ? 0 : errno;
    close(fd);
    return e;
}

// udpServer is a datagram socket bound to a:port.
static int udpServer(const char *a, int port) {
    socklen_t l;
    struct sockaddr_storage s = sa(a, port, &l);
    int fd = sock(a, SOCK_DGRAM);
    if (bind(fd, (void *)&s, l) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

// got is how many datagrams fd holds now, draining it.
static int got(int fd) {
    char b[8];
    int n = 0;
    while (recv(fd, b, sizeof b, MSG_DONTWAIT) > 0) n++;
    return n;
}

// tcpRound is whether a TCP connection to a:port reaches a listener there.
static int tcpRound(const char *a, int port) {
    socklen_t l;
    struct sockaddr_storage s = sa(a, port, &l);
    int ls = sock(a, SOCK_STREAM), cs = sock(a, SOCK_STREAM), ok = 0;
    if (bind(ls, (void *)&s, l) == 0 && listen(ls, 4) == 0 && connect(cs, (void *)&s, l) == 0) {
        int as = accept(ls, NULL, NULL);
        char b[4] = {0};
        ok = as >= 0 && write(cs, "ping", 4) == 4 && read(as, b, 4) == 4 && !memcmp(b, "ping", 4);
        if (as >= 0) close(as);
    }
    close(ls);
    close(cs);
    return ok;
}

static int setFlags(const char *name, int up) {
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), e = -1;
    if (ioctl(s, SIOCGIFFLAGS, &r) == 0) {
        r.ifr_flags = up ? r.ifr_flags | IFF_UP : r.ifr_flags & ~IFF_UP;
        e = res(ioctl(s, SIOCSIFFLAGS, &r));
    }
    close(s);
    return e;
}

static int setAddr4(const char *name, const char *a) {
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    struct sockaddr_in *s4 = (void *)&r.ifr_addr;
    s4->sin_family = AF_INET;
    inet_pton(AF_INET, a, &s4->sin_addr);
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), e = res(ioctl(s, SIOCSIFADDR, &r));
    close(s);
    return e;
}

static int setMTU(const char *name, int mtu) {
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    r.ifr_mtu = mtu;
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), e = res(ioctl(s, SIOCSIFMTU, &r));
    close(s);
    return e;
}

struct in6ifreq {
    struct in6_addr addr;
    uint32_t prefixlen;
    int ifindex;
};

// addr6 is SIOCSIFADDR (or SIOCDIFADDR) of a/plen on link idx.
static int addr6(unsigned long req, int idx, const char *a, unsigned plen) {
    struct in6ifreq r = {.prefixlen = plen, .ifindex = idx};
    inet_pton(AF_INET6, a, &r.addr);
    int s = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), e = res(ioctl(s, req, &r));
    close(s);
    return e;
}

static int nl;
static unsigned seq;

struct req {
    struct nlmsghdr h;
    char b[1024];
};

static void *tail(struct req *r) { return (char *)r + NLMSG_ALIGN(r->h.nlmsg_len); }

static void put(struct req *r, int type, const void *v, int len) {
    struct rtattr *a = tail(r);
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(a), v, len);
    r->h.nlmsg_len = NLMSG_ALIGN(r->h.nlmsg_len) + RTA_ALIGN(a->rta_len);
}

static void *start(struct req *r, int type, int flags, int len) {
    memset(r, 0, sizeof *r);
    r->h.nlmsg_len = NLMSG_LENGTH(len);
    r->h.nlmsg_type = type;
    r->h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    r->h.nlmsg_seq = ++seq;
    return NLMSG_DATA(&r->h);
}

static int call(struct req *r) {
    if (send(nl, r, r->h.nlmsg_len, 0) < 0) return -1000;
    char buf[8192];
    for (;;) {
        int n = recv(nl, buf, sizeof buf, 0);
        if (n < 0) return -1001;
        for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n))
            if (h->nlmsg_seq == seq && h->nlmsg_type == NLMSG_ERROR) return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
    }
}

static int dummy(const char *name) {
    struct req r;
    start(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    put(&r, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *li = tail(&r);
    put(&r, IFLA_LINKINFO, 0, 0);
    put(&r, IFLA_INFO_KIND, "dummy", 6);
    li->rta_len = (char *)tail(&r) - (char *)li;
    return call(&r);
}

// add4 adds IPv4 a/plen of scope to link idx by RTM_NEWADDR.
static int add4(int idx, const char *a, int plen, int scope) {
    struct req r;
    struct ifaddrmsg *m = start(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof *m);
    m->ifa_family = AF_INET;
    m->ifa_prefixlen = plen;
    m->ifa_scope = scope;
    m->ifa_index = idx;
    struct in_addr ip;
    inet_pton(AF_INET, a, &ip);
    put(&r, IFA_LOCAL, &ip, 4);
    put(&r, IFA_ADDRESS, &ip, 4);
    return call(&r);
}

// dump lists the addresses RTM_GETADDR of family dumps as "index:address "
// in its order, the link-local ones as "index:ll ".
static void dump(int family, char *out, size_t len) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg m;
    } q = {{sizeof q, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, ++seq}, {.ifa_family = family}};
    out[0] = 0;
    if (send(nl, &q, sizeof q, 0) < 0) return;
    char buf[16384];
    for (;;) {
        int n = recv(nl, buf, sizeof buf, 0);
        if (n < 0) return;
        for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type != RTM_NEWADDR) return;
            struct ifaddrmsg *m = NLMSG_DATA(h);
            int al = IFA_PAYLOAD(h);
            for (struct rtattr *a = IFA_RTA(m); RTA_OK(a, al); a = RTA_NEXT(a, al)) {
                if (a->rta_type != (m->ifa_family == AF_INET ? IFA_LOCAL : IFA_ADDRESS)) continue;
                char s[INET6_ADDRSTRLEN];
                inet_ntop(m->ifa_family, RTA_DATA(a), s, sizeof s);
                if (!strncmp(s, "fe80:", 5)) strcpy(s, "ll");
                snprintf(out + strlen(out), len - strlen(out), "%d:%s ", m->ifa_index, s);
            }
        }
    }
}

static void fresh(void) {
    CHECK(bindAt("127.0.0.1", SOCK_STREAM, 0) == 0, "bind 127.0.0.1 without a local table");
    CHECK(bindAt("127.0.0.1", SOCK_DGRAM, 0) == 0, "udp bind 127.0.0.1");
    CHECK(bindAt("10.1.2.3", SOCK_STREAM, 0) == 0, "bind 10.1.2.3 without a local table");
    CHECK(bindAt("10.1.2.3", SOCK_DGRAM, 0) == 0, "udp bind 10.1.2.3");
    CHECK(bindAt("::ffff:127.0.0.1", SOCK_STREAM, 0) == 0, "bind ::ffff:127.0.0.1");
    CHECK(bindAt("::", SOCK_STREAM, 0) == 0, "bind ::");
    CHECK(bindAt("::1", SOCK_STREAM, 0) == EADDRNOTAVAIL, "bind ::1 with lo down");
    CHECK(bindAt("::1", SOCK_DGRAM, 0) == EADDRNOTAVAIL, "udp bind ::1 with lo down");
    CHECK(connectTo("127.0.0.1", SOCK_STREAM, 9) == ENETUNREACH, "connect 127.0.0.1");
    CHECK(connectTo("127.0.0.2", SOCK_STREAM, 9) == ENETUNREACH, "connect 127.0.0.2");
    CHECK(connectTo("0.0.0.0", SOCK_STREAM, 9) == ENETUNREACH, "connect 0.0.0.0");
    CHECK(connectTo("::ffff:127.0.0.1", SOCK_STREAM, 9) == ENETUNREACH, "connect ::ffff:127.0.0.1");
    CHECK(connectTo("127.0.0.1", SOCK_DGRAM, 9) == ENETUNREACH, "udp connect 127.0.0.1");
    CHECK(connectTo("::1", SOCK_STREAM, 9) == EADDRNOTAVAIL, "connect ::1");
    CHECK(connectTo("::", SOCK_STREAM, 9) == EADDRNOTAVAIL, "connect ::");
    CHECK(connectTo("::1", SOCK_DGRAM, 9) == EADDRNOTAVAIL, "udp connect ::1");
    CHECK(sendTo(AF_INET, "127.0.0.1", 9) == ENETUNREACH, "send to 127.0.0.1");
    CHECK(sendTo(AF_INET6, "::1", 9) == EADDRNOTAVAIL, "send to ::1");
    CHECK(sendTo(AF_INET6, "::", 9) == EADDRNOTAVAIL, "send to ::");
    int u = udpServer("0.0.0.0", 7001);
    CHECK(u >= 0, "udp bind 0.0.0.0");
    CHECK(sendTo(AF_INET, "0.0.0.0", 7001) == 0, "send to 0.0.0.0 with lo down");
    CHECK(got(u) == 0, "a datagram out of the down lo arrived");
    close(u);
}

static void upAndDown(void) {
    CHECK(setFlags("lo", 1) == 0, "lo up");
    CHECK(bindAt("10.1.2.3", SOCK_STREAM, 0) == EADDRNOTAVAIL, "bind 10.1.2.3 with a local table");
    CHECK(bindAt("127.0.0.9", SOCK_STREAM, 0) == 0, "bind 127.0.0.9");
    CHECK(bindAt("::1", SOCK_STREAM, 0) == 0, "bind ::1 with lo up");
    CHECK(tcpRound("127.0.0.1", 7002), "tcp over 127.0.0.1");
    CHECK(tcpRound("::1", 7003), "tcp over ::1");
    int u = udpServer("0.0.0.0", 7004);
    CHECK(sendTo(AF_INET, "127.0.0.2", 7004) == 0 && sendTo(AF_INET, "0.0.0.0", 7004) == 0, "send over lo");
    char b[4];
    CHECK(recv(u, b, sizeof b, 0) == 1 && recv(u, b, sizeof b, 0) == 1, "datagrams over lo");
    CHECK(setFlags("lo", 0) == 0, "lo down");
    CHECK(bindAt("127.0.0.1", SOCK_STREAM, 0) == 0, "bind 127.0.0.1 with lo down again");
    CHECK(bindAt("::1", SOCK_STREAM, 0) == EADDRNOTAVAIL, "bind ::1 with lo down again");
    CHECK(connectTo("::1", SOCK_STREAM, 9) == EADDRNOTAVAIL, "connect ::1 with lo down again");
    CHECK(sendTo(AF_INET, "127.0.0.1", 7004) == 0, "send to 127.0.0.1 with lo down again");
    CHECK(got(u) == 0, "a datagram out of the down lo arrived");
    close(u);
    CHECK(setFlags("lo", 1) == 0, "lo up again");
}

static int pollNow(int fd, int events, int ms) {
    struct pollfd p = {fd, events, 0};
    return poll(&p, 1, ms) < 0 ? -1 : p.revents;
}

static int soError(int fd) {
    int e = -1;
    socklen_t l = sizeof e;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l);
    return e;
}

// synSent: lo is up on entry and on return.
static void synSent(void) {
    socklen_t l;
    struct sockaddr_storage s = sa("127.0.0.1", 7011, &l), closed = sa("127.0.0.1", 9, &l);
    int ls = sock("127.0.0.1", SOCK_STREAM | SOCK_NONBLOCK);
    CHECK(bind(ls, (void *)&s, l) == 0 && listen(ls, 4) == 0, "listen");
    CHECK(setFlags("lo", 0) == 0, "lo down");
    int c = sock("127.0.0.1", SOCK_STREAM | SOCK_NONBLOCK), c2 = sock("127.0.0.1", SOCK_STREAM);
    int c3 = sock("127.0.0.1", SOCK_STREAM | SOCK_NONBLOCK);
    CHECK(res(connect(c, (void *)&s, l)) == EINPROGRESS, "connect with lo down");
    CHECK(pollNow(c, POLLIN | POLLOUT | POLLRDHUP, 0) == 0, "SYN_SENT poll %#x", pollNow(c, POLLIN | POLLOUT | POLLRDHUP, 0));
    CHECK(soError(c) == 0, "SYN_SENT SO_ERROR");
    CHECK(res(connect(c, (void *)&s, l)) == EALREADY, "connect again");
    struct sockaddr_in me;
    socklen_t ml = sizeof me;
    CHECK(getpeername(c, (void *)&me, &ml) != 0 && errno == ENOTCONN, "SYN_SENT getpeername");
    ml = sizeof me;
    CHECK(getsockname(c, (void *)&me, &ml) == 0 && me.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && me.sin_port != 0,
          "SYN_SENT getsockname");
    CHECK(accept(ls, 0, 0) < 0 && errno == EAGAIN, "nothing to accept");
    char b[4];
    CHECK(read(c, b, 1) < 0 && errno == EAGAIN, "SYN_SENT read");
    CHECK(send(c, "x", 1, MSG_NOSIGNAL) < 0 && errno == EAGAIN, "SYN_SENT send");
    struct timeval tv = {0, 50000};
    setsockopt(c2, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    CHECK(res(connect(c2, (void *)&s, l)) == EINPROGRESS, "blocking connect times out in progress");
    CHECK(res(connect(c2, (void *)&s, l)) == EALREADY, "blocking connect again");
    CHECK(res(connect(c3, (void *)&closed, l)) == EINPROGRESS, "connect to a closed port with lo down");
    CHECK(setFlags("lo", 1) == 0, "lo up");
    CHECK(pollNow(c, POLLOUT, 5000) == POLLOUT && soError(c) == 0, "a retransmission connects");
    CHECK(pollNow(c2, POLLOUT, 5000) == POLLOUT && soError(c2) == 0, "the timed-out connect connects");
    int a1 = accept(ls, 0, 0), a2 = accept(ls, 0, 0);
    CHECK(a1 >= 0 && a2 >= 0, "accept both");
    struct sockaddr_in p1;
    socklen_t pl = sizeof p1;
    getpeername(a1, (void *)&p1, &pl);
    if (p1.sin_port != me.sin_port) {
        int t = a1;
        a1 = a2, a2 = t;
    }
    CHECK(send(c, "ping", 4, 0) == 4 && read(a1, b, 4) == 4 && !memcmp(b, "ping", 4), "connected");
    int want = POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP;
    CHECK(pollNow(c3, POLLIN | POLLOUT | POLLRDHUP, 5000) == want, "refused poll %#x", pollNow(c3, POLLIN | POLLOUT | POLLRDHUP, 0));
    CHECK(soError(c3) == ECONNREFUSED, "refused SO_ERROR");
    CHECK(pollNow(c3, POLLIN | POLLOUT | POLLRDHUP, 0) == (want & ~POLLERR), "refused poll after SO_ERROR");
    CHECK(read(c3, b, 1) == 0, "refused read");
    CHECK(send(c3, "x", 1, MSG_NOSIGNAL) < 0 && errno == EPIPE, "refused send");
    CHECK(res(connect(c3, (void *)&closed, l)) == ECONNABORTED, "refused connect again");
    close(a1), close(a2), close(c), close(c2), close(c3), close(ls);
}

// localTable: in another new namespace, an IPv4 address on lo, down, makes
// the local table, which holds that address but not 127/8.
static void localTable(void) {
    pid_t p = fork();
    if (p == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(2);
        if (setAddr4("lo", "10.9.9.9") != 0) _exit(3);
        if (bindAt("10.9.9.9", SOCK_STREAM, 0) != 0) _exit(4);
        if (bindAt("127.0.0.1", SOCK_STREAM, 0) != EADDRNOTAVAIL) _exit(5);
        if (bindAt("10.1.2.3", SOCK_DGRAM, 0) != EADDRNOTAVAIL) _exit(6);
        if (connectTo("127.0.0.1", SOCK_STREAM, 9) != ENETUNREACH) _exit(7);
        _exit(0);
    }
    int st = -1;
    waitpid(p, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "local table child: %#x", st);
}

static void ioctl6(int d0) {
    CHECK(addr6(SIOCSIFADDR, 1, "2001:db8::5", 64) == 0, "add 2001:db8::5 to lo");
    CHECK(addr6(SIOCSIFADDR, d0, "2001:db8::5", 64) == 0, "add lo's 2001:db8::5 to d0");
    CHECK(addr6(SIOCSIFADDR, d0, "2001:db8::5", 48) == EEXIST, "add d0's 2001:db8::5 again");
    CHECK(addr6(SIOCSIFADDR, d0, "::", 64) == EADDRNOTAVAIL, "add ::");
    CHECK(addr6(SIOCSIFADDR, d0, "ff02::5", 64) == EADDRNOTAVAIL, "add ff02::5");
    CHECK(addr6(SIOCSIFADDR, d0, "::1", 128) == EADDRNOTAVAIL, "add ::1 to d0");
    CHECK(addr6(SIOCSIFADDR, d0, "::ffff:127.0.0.1", 96) == 0, "add ::ffff:127.0.0.1 to d0");
    CHECK(addr6(SIOCSIFADDR, d0, "2001:db8::6", 129) == EINVAL, "add with prefix 129");
    CHECK(addr6(SIOCSIFADDR, 999, "2001:db8::6", 64) == ENODEV, "add to no link");
    CHECK(addr6(SIOCDIFADDR, d0, "2001:db8::5", 64) == 0, "del d0's 2001:db8::5");
    CHECK(addr6(SIOCDIFADDR, d0, "2001:db8::5", 64) == EADDRNOTAVAIL, "del it again");
    CHECK(wrf("/proc/sys/net/ipv6/conf/d0/disable_ipv6", "1") == 0, "disable_ipv6 on d0");
    CHECK(addr6(SIOCSIFADDR, d0, "2001:db8::7", 64) == EACCES, "add with disable_ipv6");
    CHECK(addr6(SIOCSIFADDR, d0, "::", 64) == EACCES, "add :: with disable_ipv6");
    CHECK(wrf("/proc/sys/net/ipv6/conf/d0/disable_ipv6", "0") == 0, "enable ipv6 on d0");
    CHECK(setMTU("d0", 1000) == 0, "d0 mtu 1000");
    CHECK(addr6(SIOCSIFADDR, d0, "2001:db8::7", 64) == EINVAL, "add below IPv6's MTU");
    CHECK(addr6(SIOCDIFADDR, d0, "2001:db8::7", 64) == ENXIO, "del below IPv6's MTU");
}

static int cmpstr(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void slurp(const char *p, char *b, int cap) {
    int fd = open(p, O_RDONLY);
    b[0] = 0;
    if (fd >= 0) readall(fd, b, cap), close(fd);
}

// procNet checks /proc/net after order: d0 is down without IPv6, d1 up.
static void procNet(int d1) {
    char b[4096], want[2048], *lines[16];
    slurp("/proc/net/if_inet6", b, sizeof b);
    int n = 0;
    for (char *t = strtok(b, "\n"); t && n < 16; t = strtok(NULL, "\n")) {
        if (!strncmp(t, "fe80000000000000", 16) && strlen(t) > 32) memcpy(t, "fe80::ll                        ", 32);
        if (strlen(t) > 44 && !strncmp(t + 42, "c0", 2)) t[42] = '8'; // IFA_F_TENTATIVE: DAD may not be done yet
        lines[n++] = t;
    }
    qsort(lines, n, sizeof *lines, cmpstr);
    char got[2048] = "";
    for (int i = 0; i < n; i++) strcat(got, lines[i]), strcat(got, "\n");
    snprintf(want, sizeof want,
             "00000000000000000000000000000001 01 80 10 80       lo\n"
             "20010db8000000000000000000000001 %02x 40 00 80       d1\n"
             "20010db8000000000000000000000002 %02x 40 00 80       d1\n"
             "20010db8000000000000000000000005 01 40 00 80       lo\n"
             "fd000000000000000000000000000001 %02x 40 00 80       d1\n"
             "fe80::ll                         %02x 40 20 80       d1\n"
             "fec00000000000000000000000000001 %02x 40 40 80       d1\n",
             d1, d1, d1, d1, d1);
    CHECK(!strcmp(got, want), "if_inet6:\n%s want\n%s", got, want);

    slurp("/proc/net/route", b, sizeof b);
    char r[4][160];
    snprintf(r[0], 160, "%-127s\n", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT");
    snprintf(r[1], 160, "%-127s\n", "d1\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0");
    snprintf(r[2], 160, "%-127s\n", "d1\t0000010A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0");
    snprintf(r[3], 160, "%-127s\n", "d1\t0000020A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0");
    snprintf(want, sizeof want, "%s%s%s%s", r[0], r[1], r[2], r[3]);
    CHECK(!strcmp(b, want), "route:\n%s want\n%s", b, want);

    slurp("/proc/net/dev", b, sizeof b);
    got[0] = 0;
    n = 0;
    for (char *t = strtok(b, "\n"); t; t = strtok(NULL, "\n")) {
        char name[32];
        if (n++ >= 2 && sscanf(t, " %31[^:]:", name) == 1) strcat(got, name), strcat(got, " ");
    }
    CHECK(!strcmp(got, "lo d0 d1 "), "dev: %s", got);
}

static void order(int d1) {
    char b[1024], want[512];
    CHECK(add4(d1, "10.0.0.1", 24, RT_SCOPE_UNIVERSE) == 0, "add 10.0.0.1");
    CHECK(add4(d1, "10.0.0.2", 24, RT_SCOPE_UNIVERSE) == 0, "add 10.0.0.2");
    CHECK(add4(d1, "10.1.0.1", 16, RT_SCOPE_UNIVERSE) == 0, "add 10.1.0.1");
    CHECK(add4(d1, "10.2.0.1", 16, RT_SCOPE_LINK) == 0, "add 10.2.0.1");
    CHECK(addr6(SIOCSIFADDR, d1, "2001:db8::1", 64) == 0, "add 2001:db8::1");
    CHECK(addr6(SIOCSIFADDR, d1, "fec0::1", 64) == 0, "add fec0::1");
    CHECK(addr6(SIOCSIFADDR, d1, "2001:db8::2", 64) == 0, "add 2001:db8::2");
    CHECK(setFlags("d1", 1) == 0, "d1 up");
    CHECK(addr6(SIOCSIFADDR, d1, "fd00::1", 64) == 0, "add fd00::1");
    snprintf(want, sizeof want, "1:127.0.0.1 %d:10.2.0.1 %d:10.0.0.1 %d:10.1.0.1 %d:10.0.0.2 ", d1, d1, d1, d1);
    dump(AF_INET, b, sizeof b);
    CHECK(!strcmp(b, want), "IPv4 dump %s, want %s", b, want);
    char want6[512];
    snprintf(want6, sizeof want6, "1:2001:db8::5 1:::1 %d:fd00::1 %d:2001:db8::2 %d:2001:db8::1 %d:fec0::1 %d:ll ", d1, d1, d1, d1, d1);
    dump(AF_INET6, b, sizeof b);
    CHECK(!strcmp(b, want6), "IPv6 dump %s, want %s", b, want6);
    char all[1024];
    snprintf(all, sizeof all, "%s%s", want, want6);
    dump(AF_UNSPEC, b, sizeof b);
    CHECK(!strcmp(b, all), "AF_UNSPEC dump %s, want %s", b, all);
    dump(AF_PACKET, b, sizeof b);
    CHECK(!strcmp(b, all), "AF_PACKET dump %s, want %s", b, all);
    procNet(d1);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int e = enter();
    if (e) {
        printf("FAIL enter %d (errno %d)\n", e, errno);
        return 1;
    }
    fresh();
    localTable();
    upAndDown();
    synSent();
    nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    CHECK(nl >= 0, "netlink socket");
    CHECK(dummy("d0") == 0 && dummy("d1") == 0, "dummies");
    int d0 = if_nametoindex("d0"), d1 = if_nametoindex("d1");
    CHECK(d0 > 0 && d1 > 0, "dummy indices");
    ioctl6(d0);
    order(d1);
    DONE();
}
