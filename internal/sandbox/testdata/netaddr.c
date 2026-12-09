// netaddr.c -- routing netlink addresses and IPv4 binds as Linux keeps them
// (net/ipv4/devinet.c, net/ipv6/addrconf.c, inet_bind):
// - RTM_NEWADDR of an address the link holds is EEXIST unless NLM_F_REPLACE
//   without NLM_F_EXCL; an IPv4 address of another prefix length is another
//   entry, an IPv6 one is the same address; RTM_DELADDR matches IPv4's
//   prefix length only with IFA_ADDRESS, IPv6's always, and an address not
//   found is EADDRNOTAVAIL;
// - a link brought up with carrier gains the EUI-64 link-local of its MAC,
//   unless disable_ipv6 or an MTU below 1280; taken down it loses its IPv6
//   addresses; an MTU below 1280 drops them, raised back it regains only the
//   link-local; disable_ipv6 drops them and refuses new ones (EACCES);
// - an IPv4 bind takes an address local by the local table: one a link
//   holds, up or down, one in a prefix of lo's routed while lo was up (its
//   127.0.0.0/8 among them), one in a local route, or an up link's broadcast
//   address; another is EADDRNOTAVAIL.
// Run natively as a user who may make user namespaces (it makes its own
// network namespace); laboon runs it as the global root.
#include "t.h"
#include <arpa/inet.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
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
    memcpy(RTA_DATA(a), v, len);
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

// addr sends RTM_NEWADDR (or RTM_DELADDR) of a/plen on link idx with flags,
// IFA_LOCAL when local and IFA_ADDRESS when address.
static int addr(int type, int flags, int family, int idx, const char *a, int plen, int local, int address) {
    struct req r;
    struct ifaddrmsg *m = start(&r, type, flags, sizeof *m);
    m->ifa_family = family;
    m->ifa_prefixlen = plen;
    m->ifa_index = idx;
    unsigned char ip[16];
    inet_pton(family, a, ip);
    if (local) put(&r, IFA_LOCAL, ip, ipLen(family));
    if (address) put(&r, IFA_ADDRESS, ip, ipLen(family));
    return call(&r);
}

static int add4(int flags, int idx, const char *a, int plen) {
    return addr(RTM_NEWADDR, flags, AF_INET, idx, a, plen, 1, 1);
}

static int add6(int flags, int idx, const char *a, int plen) {
    return addr(RTM_NEWADDR, flags, AF_INET6, idx, a, plen, 0, 1);
}

// count is how many addresses of family link idx holds that are a (any when
// NULL) of prefix length plen (any when negative).
static int count(int family, int idx, const char *a, int plen) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg m;
    } q = {{sizeof q, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, ++seq}, {.ifa_family = family}};
    unsigned char want[16];
    if (a) inet_pton(family, a, want);
    if (send(nl, &q, sizeof q, 0) < 0) return -1;
    int c = 0;
    char buf[16384];
    for (;;) {
        int n = recv(nl, buf, sizeof buf, 0);
        if (n < 0) return -2;
        for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE) return c;
            if (h->nlmsg_type != RTM_NEWADDR) return -3;
            struct ifaddrmsg *m = NLMSG_DATA(h);
            if ((int)m->ifa_index != idx || m->ifa_family != family || plen >= 0 && m->ifa_prefixlen != plen) continue;
            int l = IFA_PAYLOAD(h), match = !a;
            for (struct rtattr *t = IFA_RTA(m); RTA_OK(t, l); t = RTA_NEXT(t, l))
                if (t->rta_type == (family == AF_INET ? IFA_LOCAL : IFA_ADDRESS) && a &&
                    !memcmp(RTA_DATA(t), want, ipLen(family)))
                    match = 1;
            c += match;
        }
    }
}

// dummy makes dummy link name with MAC mac: its index, or minus the errno.
static int dummy(const char *name, const unsigned char *mac) {
    struct req r;
    start(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    put(&r, IFLA_IFNAME, name, strlen(name) + 1);
    put(&r, IFLA_ADDRESS, mac, 6);
    struct rtattr *li = nest(&r, IFLA_LINKINFO);
    put(&r, IFLA_INFO_KIND, "dummy", 5);
    endNest(&r, li);
    int e = call(&r);
    return e ? e : (int)if_nametoindex(name);
}

// link sets link idx up or down and, when mtu, its MTU.
static int setLink(int idx, int up, int mtu) {
    struct req r;
    struct ifinfomsg *m = start(&r, RTM_NEWLINK, 0, sizeof *m);
    m->ifi_index = idx;
    m->ifi_flags = up ? IFF_UP : 0;
    m->ifi_change = IFF_UP;
    if (mtu) put(&r, IFLA_MTU, &mtu, 4);
    return call(&r);
}

static int localRoute(const char *dst, int plen, int oif) {
    struct req r;
    struct rtmsg *m = start(&r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, sizeof *m);
    m->rtm_family = AF_INET;
    m->rtm_dst_len = plen;
    m->rtm_table = RT_TABLE_LOCAL;
    m->rtm_protocol = RTPROT_BOOT;
    m->rtm_scope = RT_SCOPE_HOST;
    m->rtm_type = RTN_LOCAL;
    unsigned char ip[4];
    inet_pton(AF_INET, dst, ip);
    put(&r, RTA_DST, ip, 4);
    put(&r, RTA_OIF, &oif, 4);
    return call(&r);
}

static int bind4(const char *a) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET};
    inet_pton(AF_INET, a, &sa.sin_addr);
    int r = bind(s, (void *)&sa, sizeof sa) ? errno : 0;
    close(s);
    return r;
}

static int sysctl6(const char *dev, const char *v) {
    char p[96];
    snprintf(p, sizeof p, "/proc/sys/net/ipv6/conf/%s/disable_ipv6", dev);
    return wrf(p, v);
}

#define CREATE NLM_F_CREATE
#define EXCL NLM_F_CREATE | NLM_F_EXCL
#define REPLACE NLM_F_CREATE | NLM_F_REPLACE

static int d0, d1;
static const char *ll = "fe80::11:22ff:fe33:4455";

static int dup4(void) {
    TRY(1, add4(EXCL, d0, "10.1.0.1", 24) == 0);
    TRY(2, add4(EXCL, d0, "10.1.0.1", 24) == -EEXIST);
    TRY(3, add4(0, d0, "10.1.0.1", 24) == -EEXIST && add4(CREATE, d0, "10.1.0.1", 24) == -EEXIST);
    TRY(4, add4(NLM_F_REPLACE | NLM_F_EXCL, d0, "10.1.0.1", 24) == -EEXIST);
    TRY(5, add4(REPLACE, d0, "10.1.0.1", 24) == 0 && count(AF_INET, d0, "10.1.0.1", -1) == 1);
    TRY(6, add4(EXCL, d0, "10.1.0.1", 16) == 0);
    TRY(7, count(AF_INET, d0, "10.1.0.1", 24) == 1 && count(AF_INET, d0, "10.1.0.1", 16) == 1);
    TRY(8, add4(EXCL, d0, "10.1.0.1", 16) == -EEXIST);
    TRY(9, addr(RTM_DELADDR, 0, AF_INET, d0, "10.1.0.1", 8, 1, 1) == -EADDRNOTAVAIL);
    TRY(10, addr(RTM_DELADDR, 0, AF_INET, d0, "10.1.0.1", 16, 1, 1) == 0);
    TRY(11, count(AF_INET, d0, "10.1.0.1", 24) == 1 && count(AF_INET, d0, "10.1.0.1", 16) == 0);
    TRY(12, addr(RTM_DELADDR, 0, AF_INET, d0, "10.1.0.1", 16, 1, 1) == -EADDRNOTAVAIL);
    TRY(13, addr(RTM_DELADDR, 0, AF_INET, d0, "10.1.0.9", 0, 1, 0) == -EADDRNOTAVAIL);
    TRY(14, add4(EXCL, d0, "10.1.0.1", 16) == 0);
    // IFA_LOCAL alone deletes the first entry whatever its prefix length.
    TRY(15, addr(RTM_DELADDR, 0, AF_INET, d0, "10.1.0.1", 0, 1, 0) == 0 && count(AF_INET, d0, "10.1.0.1", -1) == 1);
    TRY(16, addr(RTM_DELADDR, 0, AF_INET, d0, "10.1.0.1", 0, 1, 0) == 0 && count(AF_INET, d0, "10.1.0.1", -1) == 0);
    return 0;
}

static int dup6(void) {
    TRY(1, add6(EXCL, d0, "2001:db8::1", 64) == 0);
    TRY(2, add6(EXCL, d0, "2001:db8::1", 64) == -EEXIST && add6(EXCL, d0, "2001:db8::1", 48) == -EEXIST);
    TRY(3, add6(0, d0, "2001:db8::1", 48) == -EEXIST && add6(NLM_F_REPLACE | NLM_F_EXCL, d0, "2001:db8::1", 64) == -EEXIST);
    TRY(4, add6(REPLACE, d0, "2001:db8::1", 48) == 0);
    TRY(5, count(AF_INET6, d0, "2001:db8::1", -1) == 1 && count(AF_INET6, d0, "2001:db8::1", 64) == 1);
    TRY(6, addr(RTM_DELADDR, 0, AF_INET6, d0, "2001:db8::1", 48, 0, 1) == -EADDRNOTAVAIL);
    TRY(7, addr(RTM_DELADDR, 0, AF_INET6, d0, "2001:db8::1", 64, 0, 1) == 0 && count(AF_INET6, d0, 0, -1) == 0);
    TRY(8, addr(RTM_DELADDR, 0, AF_INET6, d0, "2001:db8::1", 64, 0, 1) == -EADDRNOTAVAIL);
    TRY(9, add6(EXCL, d0, "2001:db8::1", 64) == 0 && add6(EXCL, d1, "2001:db8::1", 64) == 0);
    TRY(10, addr(RTM_DELADDR, 0, AF_INET6, d1, "2001:db8::1", 64, 0, 1) == 0 && count(AF_INET6, d0, 0, -1) == 1);
    TRY(11, add6(EXCL, d0, "fe80::1", 64) == 0 && add6(EXCL, d1, "fe80::1", 64) == 0);
    return 0;
}

static int linkLocal(void) {
    TRY(1, add6(EXCL, d1, "fe80::1", 64) == 0 && count(AF_INET6, d1, 0, -1) == 1);
    TRY(2, setLink(d1, 1, 0) == 0);
    TRY(3, count(AF_INET6, d1, ll, 64) == 1 && count(AF_INET6, d1, 0, -1) == 2);
    TRY(4, setLink(d1, 0, 0) == 0 && count(AF_INET6, d1, 0, -1) == 0);
    TRY(5, setLink(d1, 1, 0) == 0 && count(AF_INET6, d1, ll, 64) == 1 && count(AF_INET6, d1, 0, -1) == 1);
    TRY(6, add6(EXCL, d1, "2001:db8::2", 64) == 0);
    TRY(7, setLink(d1, 1, 1279) == 0 && count(AF_INET6, d1, 0, -1) == 0);
    TRY(8, add6(EXCL, d1, "2001:db8::2", 64) == -EINVAL);
    TRY(9, setLink(d1, 1, 1280) == 0 && count(AF_INET6, d1, 0, -1) == 1 && count(AF_INET6, d1, ll, 64) == 1);
    TRY(10, setLink(d1, 0, 1279) == 0 && setLink(d1, 1, 0) == 0 && count(AF_INET6, d1, 0, -1) == 0);
    TRY(11, setLink(d1, 0, 1500) == 0 && count(AF_INET6, d1, 0, -1) == 0);
    TRY(12, add6(EXCL, d1, "2001:db8::2", 64) == 0 && setLink(d1, 1, 0) == 0 && count(AF_INET6, d1, 0, -1) == 2);
    TRY(13, sysctl6("d1", "1") == 0 && count(AF_INET6, d1, 0, -1) == 0);
    TRY(14, add6(EXCL, d1, "2001:db8::2", 64) == -EACCES);
    TRY(15, setLink(d1, 0, 0) == 0 && setLink(d1, 1, 0) == 0 && count(AF_INET6, d1, 0, -1) == 0);
    TRY(16, sysctl6("d1", "0") == 0 && count(AF_INET6, d1, ll, 64) == 1 && count(AF_INET6, d1, 0, -1) == 1);
    TRY(17, sysctl6("default", "1") == 0);
    unsigned char mac[6] = {2, 0x11, 0x22, 0x33, 0x44, 0x66};
    int d2 = dummy("d2", mac);
    TRY(18, d2 > 0 && setLink(d2, 1, 0) == 0 && count(AF_INET6, d2, 0, -1) == 0);
    TRY(19, sysctl6("default", "0") == 0 && sysctl6("d2", "0") == 0 && count(AF_INET6, d2, "fe80::11:22ff:fe33:4466", 64) == 1);
    return 0;
}

static int bind6(const char *a) {
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 sa = {.sin6_family = AF_INET6};
    inet_pton(AF_INET6, a, &sa.sin6_addr);
    int r = bind(s, (void *)&sa, sizeof sa) ? errno : 0;
    close(s);
    return r;
}

static int addBrd(int idx, const char *a, int plen, const char *brd) {
    struct req r;
    struct ifaddrmsg *m = start(&r, RTM_NEWADDR, EXCL, sizeof *m);
    m->ifa_family = AF_INET;
    m->ifa_prefixlen = plen;
    m->ifa_index = idx;
    unsigned char ip[4];
    inet_pton(AF_INET, a, ip);
    put(&r, IFA_LOCAL, ip, 4);
    put(&r, IFA_ADDRESS, ip, 4);
    inet_pton(AF_INET, brd, ip);
    put(&r, IFA_BROADCAST, ip, 4);
    return call(&r);
}

static int binds(void) {
    TRY(1, add4(EXCL, d0, "10.1.0.1", 24) == 0);
    TRY(2, bind4("0.0.0.0") == 0 && bind4("255.255.255.255") == 0 && bind4("224.0.0.1") == 0);
    TRY(3, setLink(1, 1, 0) == 0);
    TRY(4, bind4("127.0.0.1") == 0 && bind4("127.0.0.2") == 0 && bind4("127.255.255.254") == 0);
    TRY(5, bind6("::ffff:127.0.0.3") == 0);
    TRY(6, bind4("10.1.0.1") == 0 && bind4("10.1.0.2") == EADDRNOTAVAIL); // d0 down
    TRY(7, setLink(d0, 1, 0) == 0 && bind4("10.1.0.1") == 0 && bind4("10.1.0.2") == EADDRNOTAVAIL);
    TRY(8, bind6("::ffff:10.1.0.1") == 0 && bind6("::ffff:10.1.0.2") == EADDRNOTAVAIL);
    TRY(9, addBrd(d0, "10.2.0.1", 24, "10.2.0.255") == 0 && bind4("10.2.0.255") == 0 && bind4("10.2.0.254") == EADDRNOTAVAIL);
    TRY(10, setLink(d0, 0, 0) == 0 && bind4("10.2.0.255") == EADDRNOTAVAIL && bind4("10.2.0.1") == 0);
    TRY(11, add4(EXCL, 1, "10.9.0.1", 24) == 0 && bind4("10.9.0.77") == 0 && bind4("10.9.1.1") == EADDRNOTAVAIL);
    TRY(12, bind6("::ffff:10.9.0.78") == 0);
    TRY(13, add4(EXCL, 1, "10.9.0.2", 24) == 0 && addr(RTM_DELADDR, 0, AF_INET, 1, "10.9.0.1", 24, 1, 1) == 0);
    TRY(14, bind4("10.9.0.2") == EADDRNOTAVAIL && bind4("10.9.0.77") == EADDRNOTAVAIL); // the secondary went too
    TRY(15, add4(EXCL, 1, "10.9.0.1", 24) == 0 && add4(EXCL, 1, "10.9.0.2", 24) == 0 && bind4("10.9.0.2") == 0);
    TRY(16, bind4("10.7.3.4") == EADDRNOTAVAIL && localRoute("10.7.0.0", 16, 1) == 0 && bind4("10.7.3.4") == 0);
    TRY(17, setLink(1, 0, 0) == 0);
    TRY(18, bind4("127.0.0.2") == 0 && bind4("10.9.0.77") == 0 && bind4("10.7.3.4") == 0);
    TRY(19, add4(EXCL, 1, "10.8.0.1", 24) == 0 && bind4("10.8.0.1") == 0 && bind4("10.8.0.77") == EADDRNOTAVAIL);
    TRY(20, setLink(1, 1, 0) == 0 && bind4("10.8.0.77") == 0);
    return 0;
}

// in runs fn in a child of its own user and network namespace that holds
// dummy links d0 and d1: its exit status.
static int in(int (*fn)(void)) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        unsigned char mac0[6] = {2, 0x11, 0x22, 0x33, 0x44, 0x54}, mac1[6] = {2, 0x11, 0x22, 0x33, 0x44, 0x55};
        if (enter()) _exit(101);
        nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (nl < 0 || (d0 = dummy("d0", mac0)) <= 0 || (d1 = dummy("d1", mac1)) <= 0) _exit(102);
        _exit(fn());
    }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int st;
    CHECK((st = in(dup4)) == 0, "IPv4 RTM_NEWADDR/RTM_DELADDR: step %d", st);
    CHECK((st = in(dup6)) == 0, "IPv6 RTM_NEWADDR/RTM_DELADDR: step %d", st);
    CHECK((st = in(linkLocal)) == 0, "IPv6 link-local: step %d", st);
    CHECK((st = in(binds)) == 0, "IPv4 bind: step %d", st);
    DONE();
}
