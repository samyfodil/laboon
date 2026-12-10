// netdad.c -- addresses and routes as Linux's routing netlink keeps them
// (net/ipv6/addrconf.c, net/ipv4/fib_frontend.c, fib_semantics.c):
// - an IPv6 address on a link with carrier is tentative (IFA_F_TENTATIVE)
//   while duplicate address detection runs, at most two seconds, and gains
//   its local route only after; IFA_F_NODAD, accept_dad 0 on the link (and
//   all), a NOARP link and lo skip it; an address added while its link is
//   down stays tentative until the link is up;
// - IFA_F_NOPREFIXROUTE leaves out the address's prefix route, and a dump
//   reports it in IFA_FLAGS;
// - a route through a link without carrier is RTNH_F_LINKDOWN, but a local
//   one; a route through a link that is down is ENETDOWN, through none
//   ENODEV, and a link going down takes the routes through it.
// Linux applies a carrier change (linkwatch) and starts duplicate address
// detection (addrconf_dad_work) from work queued for later, so the checks of
// what those change wait for it (until); laboon applies them at once.
// Run natively as a user who may make user namespaces (it makes its own
// network namespace); laboon runs it as the global root.
#include "t.h"
#include <arpa/inet.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/socket.h>
#include <time.h>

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

#define TRY(n, cond) \
    if (!(cond)) return n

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
    if (len) memcpy(RTA_DATA(a), v, len);
    r->h.nlmsg_len = NLMSG_ALIGN(r->h.nlmsg_len) + RTA_ALIGN(a->rta_len);
}

static struct rtattr *nest(struct req *r, int type) {
    struct rtattr *a = tail(r);
    put(r, type, 0, 0);
    return a;
}

static void endNest(struct req *r, struct rtattr *a) { a->rta_len = (char *)tail(r) - (char *)a; }

static void *start(struct req *r, int type, int flags, int len) {
    memset(r, 0, sizeof *r);
    r->h.nlmsg_len = NLMSG_LENGTH(len);
    r->h.nlmsg_type = type;
    r->h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    r->h.nlmsg_seq = ++seq;
    return NLMSG_DATA(&r->h);
}

// call sends r: the ack's error (0 or minus the errno).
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

static int ipLen(int family) { return family == AF_INET ? 4 : 16; }

// add sends RTM_NEWADDR of a/plen on link idx with IFA_FLAGS flags.
static int add(int family, int idx, const char *a, int plen, unsigned flags) {
    struct req r;
    struct ifaddrmsg *m = start(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof *m);
    m->ifa_family = family;
    m->ifa_prefixlen = plen;
    m->ifa_index = idx;
    unsigned char ip[16];
    inet_pton(family, a, ip);
    put(&r, IFA_LOCAL, ip, ipLen(family));
    put(&r, IFA_ADDRESS, ip, ipLen(family));
    if (flags) put(&r, IFA_FLAGS, &flags, 4);
    return call(&r);
}

// flagsOf is the IFA_FLAGS a dump reports of address a on link idx, -1 when
// it holds none.
static long flagsOf(int family, int idx, const char *a) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg m;
    } q = {{sizeof q, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, ++seq}, {.ifa_family = family}};
    unsigned char want[16];
    inet_pton(family, a, want);
    if (send(nl, &q, sizeof q, 0) < 0) return -2;
    long f = -1;
    char buf[16384];
    for (;;) {
        int n = recv(nl, buf, sizeof buf, 0);
        if (n < 0) return -3;
        for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE) return f;
            struct ifaddrmsg *m = NLMSG_DATA(h);
            if ((int)m->ifa_index != idx || m->ifa_family != family) continue;
            int l = IFA_PAYLOAD(h), match = 0;
            unsigned fl = m->ifa_flags;
            for (struct rtattr *t = IFA_RTA(m); RTA_OK(t, l); t = RTA_NEXT(t, l)) {
                if (t->rta_type == IFA_ADDRESS && !memcmp(RTA_DATA(t), want, ipLen(family))) match = 1;
                if (t->rta_type == IFA_FLAGS) fl = *(unsigned *)RTA_DATA(t);
            }
            if (match) f = fl;
        }
    }
}

// routeFlags is the rtm_flags of the route to dst/plen in table, -1 when
// there is none.
static long routeFlags(int family, int table, const char *dst, int plen) {
    struct {
        struct nlmsghdr h;
        struct rtmsg m;
    } q = {{sizeof q, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, ++seq}, {.rtm_family = family}};
    unsigned char want[16];
    inet_pton(family, dst, want);
    if (send(nl, &q, sizeof q, 0) < 0) return -2;
    long f = -1;
    char buf[32768];
    for (;;) {
        int n = recv(nl, buf, sizeof buf, 0);
        if (n < 0) return -3;
        for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE) return f;
            struct rtmsg *m = NLMSG_DATA(h);
            int l = RTM_PAYLOAD(h), tab = m->rtm_table, match = 0;
            for (struct rtattr *t = RTM_RTA(m); RTA_OK(t, l); t = RTA_NEXT(t, l)) {
                if (t->rta_type == RTA_DST && !memcmp(RTA_DATA(t), want, ipLen(family))) match = 1;
                if (t->rta_type == RTA_TABLE) tab = *(int *)RTA_DATA(t);
            }
            if (match && tab == table && m->rtm_dst_len == plen) f = m->rtm_flags;
        }
    }
}

static int route(int family, const char *dst, int plen, int oif) {
    struct req r;
    struct rtmsg *m = start(&r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, sizeof *m);
    m->rtm_family = family;
    m->rtm_dst_len = plen;
    m->rtm_table = RT_TABLE_MAIN;
    m->rtm_protocol = RTPROT_BOOT;
    m->rtm_scope = RT_SCOPE_LINK;
    m->rtm_type = RTN_UNICAST;
    unsigned char ip[16];
    inet_pton(family, dst, ip);
    put(&r, RTA_DST, ip, ipLen(family));
    put(&r, RTA_OIF, &oif, 4);
    return call(&r);
}

// veth makes the pair a, b: a's index, or minus the errno.
static int veth(const char *a, const char *b) {
    struct req r;
    start(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    put(&r, IFLA_IFNAME, a, strlen(a) + 1);
    struct rtattr *li = nest(&r, IFLA_LINKINFO);
    put(&r, IFLA_INFO_KIND, "veth", 4);
    struct rtattr *data = nest(&r, IFLA_INFO_DATA);
    struct rtattr *peer = nest(&r, VETH_INFO_PEER);
    struct ifinfomsg pm = {0};
    memcpy(tail(&r), &pm, sizeof pm);
    r.h.nlmsg_len += sizeof pm;
    put(&r, IFLA_IFNAME, b, strlen(b) + 1);
    endNest(&r, peer);
    endNest(&r, data);
    endNest(&r, li);
    int e = call(&r);
    return e ? e : (int)if_nametoindex(a);
}

static int dummy(const char *name) {
    struct req r;
    start(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    put(&r, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *li = nest(&r, IFLA_LINKINFO);
    put(&r, IFLA_INFO_KIND, "dummy", 5);
    endNest(&r, li);
    int e = call(&r);
    return e ? e : (int)if_nametoindex(name);
}

static int setLink(int idx, int up) {
    struct req r;
    struct ifinfomsg *m = start(&r, RTM_NEWLINK, 0, sizeof *m);
    m->ifi_index = idx;
    m->ifi_flags = up ? IFF_UP : 0;
    m->ifi_change = IFF_UP;
    return call(&r);
}

// settles waits out duplicate address detection of a on idx: the seconds it
// took, or -1 when a is still tentative after 3.
static double settles(int idx, const char *a) {
    double t0 = now();
    struct timespec tick = {0, 20 * 1000 * 1000};
    while (flagsOf(AF_INET6, idx, a) & IFA_F_TENTATIVE) {
        if (now() - t0 > 3) return -1;
        nanosleep(&tick, 0);
    }
    return now() - t0;
}

// until is cond, waited for up to two seconds.
#define until(cond)                                                    \
    ({                                                                 \
        double t0_ = now();                                            \
        struct timespec tick_ = {0, 10 * 1000 * 1000};                 \
        int ok_;                                                       \
        while (!(ok_ = (cond)) && now() - t0_ < 2) nanosleep(&tick_, 0); \
        ok_;                                                           \
    })

static char ll0[64];

// linkLocal is link idx's fe80:: address, into ll0.
static int linkLocal(int idx) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg m;
    } q = {{sizeof q, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, ++seq}, {.ifa_family = AF_INET6}};
    if (send(nl, &q, sizeof q, 0) < 0) return -1;
    int found = 0;
    char buf[16384];
    for (;;) {
        int n = recv(nl, buf, sizeof buf, 0);
        if (n < 0) return -2;
        for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE) return found;
            struct ifaddrmsg *m = NLMSG_DATA(h);
            if ((int)m->ifa_index != idx) continue;
            int l = IFA_PAYLOAD(h);
            for (struct rtattr *t = IFA_RTA(m); RTA_OK(t, l); t = RTA_NEXT(t, l)) {
                unsigned char *ip = RTA_DATA(t);
                if (t->rta_type == IFA_ADDRESS && ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) {
                    inet_ntop(AF_INET6, ip, ll0, sizeof ll0);
                    found = 1;
                }
            }
        }
    }
}

static int v0, v1, d0;

static int dad(void) {
    TRY(1, setLink(v1, 1) == 0 && setLink(v0, 1) == 0);
    TRY(2, linkLocal(v0) == 1);
    TRY(3, flagsOf(AF_INET6, v0, ll0) & IFA_F_TENTATIVE);
    TRY(4, add(AF_INET6, v0, "2001:db8:1::1", 64, 0) == 0);
    long f = flagsOf(AF_INET6, v0, "2001:db8:1::1");
    TRY(5, (f & (IFA_F_TENTATIVE | IFA_F_PERMANENT)) == (IFA_F_TENTATIVE | IFA_F_PERMANENT));
    TRY(6, routeFlags(AF_INET6, RT_TABLE_LOCAL, "2001:db8:1::1", 128) == -1);
    TRY(7, routeFlags(AF_INET6, RT_TABLE_MAIN, "2001:db8:1::", 64) >= 0);
    double t = settles(v0, "2001:db8:1::1");
    TRY(8, t >= 0.8); // a solicitation and retrans_time (1s) for its answer
    TRY(9, routeFlags(AF_INET6, RT_TABLE_LOCAL, "2001:db8:1::1", 128) >= 0);
    TRY(10, settles(v0, ll0) >= 0);

    TRY(11, add(AF_INET6, v0, "2001:db8:2::1", 64, IFA_F_NODAD) == 0);
    f = flagsOf(AF_INET6, v0, "2001:db8:2::1");
    TRY(12, f >= 0 && !(f & IFA_F_TENTATIVE) && f & IFA_F_NODAD);
    TRY(13, until(routeFlags(AF_INET6, RT_TABLE_LOCAL, "2001:db8:2::1", 128) >= 0));

    TRY(14, wrf("/proc/sys/net/ipv6/conf/v0/accept_dad", "0") == 0);
    TRY(15, add(AF_INET6, v0, "2001:db8:3::1", 64, 0) == 0);
    t = settles(v0, "2001:db8:3::1");
    TRY(16, t >= 0 && t < 0.5);
    TRY(17, wrf("/proc/sys/net/ipv6/conf/v0/accept_dad", "1") == 0);

    TRY(18, add(AF_INET6, d0, "2001:db8:4::1", 64, 0) == 0);
    t = settles(d0, "2001:db8:4::1");
    TRY(19, t >= 0 && t < 0.5);

    TRY(20, setLink(v1, 0) == 0 && setLink(v0, 0) == 0);
    TRY(21, add(AF_INET6, v0, "2001:db8:5::1", 64, 0) == 0);
    TRY(22, flagsOf(AF_INET6, v0, "2001:db8:5::1") & IFA_F_TENTATIVE);
    TRY(23, setLink(v0, 1) == 0 && setLink(v1, 1) == 0);
    TRY(24, settles(v0, "2001:db8:5::1") >= 0);
    return 0;
}

static int noprefix(void) {
    TRY(1, add(AF_INET, d0, "10.9.0.1", 24, IFA_F_NOPREFIXROUTE) == 0);
    TRY(2, routeFlags(AF_INET, RT_TABLE_MAIN, "10.9.0.0", 24) == -1);
    TRY(3, routeFlags(AF_INET, RT_TABLE_LOCAL, "10.9.0.1", 32) >= 0);
    TRY(4, flagsOf(AF_INET, d0, "10.9.0.1") & IFA_F_NOPREFIXROUTE);
    TRY(5, add(AF_INET, d0, "10.10.0.1", 24, 0) == 0 && routeFlags(AF_INET, RT_TABLE_MAIN, "10.10.0.0", 24) >= 0);
    TRY(6, add(AF_INET6, d0, "2001:db8:9::1", 64, IFA_F_NOPREFIXROUTE) == 0);
    TRY(7, routeFlags(AF_INET6, RT_TABLE_MAIN, "2001:db8:9::", 64) == -1);
    TRY(8, flagsOf(AF_INET6, d0, "2001:db8:9::1") & IFA_F_NOPREFIXROUTE);
    return 0;
}

static int linkdown(void) {
    TRY(1, setLink(v0, 1) == 0 && setLink(v1, 0) == 0);
    TRY(2, add(AF_INET, v0, "10.8.0.1", 24, 0) == 0);
    TRY(3, until(routeFlags(AF_INET, RT_TABLE_MAIN, "10.8.0.0", 24) == RTNH_F_LINKDOWN));
    TRY(4, routeFlags(AF_INET, RT_TABLE_LOCAL, "10.8.0.1", 32) == 0);
    TRY(5, route(AF_INET, "10.7.0.0", 16, v0) == 0);
    TRY(6, until(routeFlags(AF_INET, RT_TABLE_MAIN, "10.7.0.0", 16) == RTNH_F_LINKDOWN));
    TRY(7, setLink(v1, 1) == 0);
    TRY(8, until(routeFlags(AF_INET, RT_TABLE_MAIN, "10.8.0.0", 24) == 0 && routeFlags(AF_INET, RT_TABLE_MAIN, "10.7.0.0", 16) == 0));
    TRY(9, route(AF_INET6, "2001:db8:7::", 48, v0) == 0);
    TRY(10, setLink(v1, 0) == 0);
    TRY(11, until(routeFlags(AF_INET6, RT_TABLE_MAIN, "2001:db8:7::", 48) == RTNH_F_LINKDOWN));
    TRY(12, setLink(v0, 0) == 0);
    TRY(13, routeFlags(AF_INET, RT_TABLE_MAIN, "10.7.0.0", 16) == -1 && routeFlags(AF_INET6, RT_TABLE_MAIN, "2001:db8:7::", 48) == -1);
    TRY(14, route(AF_INET, "10.6.0.0", 16, v0) == -ENETDOWN);
    TRY(15, route(AF_INET6, "2001:db8:6::", 48, v0) == -ENETDOWN);
    TRY(16, route(AF_INET, "10.6.0.0", 16, 999) == -ENODEV);
    return 0;
}

int main(void) {
    if (geteuid() != 0) CHECK(enter() == 0, "own network namespace");
    else CHECK(unshare(CLONE_NEWNET) == 0, "own network namespace");
    nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    CHECK(nl >= 0, "netlink socket");
    v0 = veth("v0", "v1");
    v1 = if_nametoindex("v1");
    d0 = dummy("d0");
    CHECK(v0 > 0 && v1 > 0 && d0 > 0, "links %d %d %d", v0, v1, d0);
    CHECK(setLink(d0, 1) == 0, "d0 up");
    int r;
    CHECK((r = dad()) == 0, "duplicate address detection: step %d", r);
    CHECK((r = noprefix()) == 0, "IFA_F_NOPREFIXROUTE: step %d", r);
    CHECK((r = linkdown()) == 0, "RTNH_F_LINKDOWN: step %d", r);
    DONE();
}
