// ifioctl.c -- the interface ioctls answer from the socket's network
// namespace, as Linux's dev_ioctl and devinet_ioctl, and change what
// routing netlink reports:
// - in a new namespace lo is index 1, down, with no address, until a
//   SIOCSIFFLAGS brings it up with 127.0.0.1/8 and ::1;
// - the address requests are an INET socket's (ENOTTY on another), match a
//   label ("lo:1") and, for an AF_INET request, an address; the setters
//   check CAP_NET_ADMIN over the namespace first, then the family, then
//   the device;
// - SIOCGIFCONF lists each IPv4 address's label, a NULL buffer the length;
// - a rename relabels the addresses; a lo taken down loses its IPv6 ones.
// Run natively under `unshare --map-auto -r -n`; laboon runs it as the
// global root.
#include "t.h"
#include <arpa/inet.h>
#include <linux/capability.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#ifndef IFF_LOWER_UP
#define IFF_LOWER_UP 0x10000
#endif

static int wrf(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)), e = errno;
    close(fd);
    return r < 0 ? e : 0;
}

// enter makes the caller root of a new user namespace that maps its uid and
// gid alone, as 0, and then of a new network namespace.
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

static int dropCap(int cap) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    d[cap / 32].effective &= ~(1u << (cap % 32));
    return syscall(SYS_capset, &h, d);
}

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

static int s4, s6, su;

// io makes request req on s for interface name with ifreq r (cleared first
// when name is set): 0 or the errno.
static int io(int s, unsigned long req, const char *name, struct ifreq *r) {
    if (name) {
        memset(r, 0, sizeof *r);
        strncpy(r->ifr_name, name, IFNAMSIZ - 1);
    }
    return ioctl(s, req, r) < 0 ? errno : 0;
}

static struct sockaddr_in *sinp(struct ifreq *r) { return (struct sockaddr_in *)&r->ifr_addr; }

static int flags(const char *name) {
    struct ifreq r;
    return io(s4, SIOCGIFFLAGS, name, &r) ? -1 : (unsigned short)r.ifr_flags;
}

static int setFlags(int s, const char *name, int f) {
    struct ifreq r;
    io(s, 0, name, &r);
    r.ifr_flags = f;
    return io(s, SIOCSIFFLAGS, 0, &r);
}

// addr reads request req (SIOCGIFADDR and the like) of name, matching addr
// when match: the address as a string, or "E<errno>".
static const char *addr(unsigned long req, const char *name, const char *match) {
    static char out[32];
    struct ifreq r;
    io(s4, 0, name, &r);
    if (match) {
        sinp(&r)->sin_family = AF_INET;
        inet_pton(AF_INET, match, &sinp(&r)->sin_addr);
    }
    int e = io(s4, req, 0, &r);
    if (e)
        snprintf(out, sizeof out, "E%d", e);
    else if (sinp(&r)->sin_family != AF_INET)
        snprintf(out, sizeof out, "F%d", sinp(&r)->sin_family);
    else
        inet_ntop(AF_INET, &sinp(&r)->sin_addr, out, sizeof out);
    return out;
}

static int setAddr(int s, unsigned long req, const char *name, int family, const char *a) {
    struct ifreq r;
    io(s, 0, name, &r);
    sinp(&r)->sin_family = family;
    inet_pton(AF_INET, a, &sinp(&r)->sin_addr);
    return io(s, req, 0, &r);
}

static int setInt(unsigned long req, const char *name, int v) {
    struct ifreq r;
    io(s4, 0, name, &r);
    r.ifr_mtu = v;
    return io(s4, req, 0, &r);
}

static int getInt(unsigned long req, const char *name) {
    struct ifreq r;
    int e = io(s4, req, name, &r);
    return e ? -e : r.ifr_mtu;
}

static int rename_(int s, const char *from, const char *to) {
    struct ifreq r;
    io(s, 0, from, &r);
    strncpy(r.ifr_newname, to, IFNAMSIZ - 1);
    return io(s, SIOCSIFNAME, 0, &r);
}

static int setHW(const char *name, int family, const char *mac) {
    struct ifreq r;
    io(s4, 0, name, &r);
    r.ifr_hwaddr.sa_family = family;
    memcpy(r.ifr_hwaddr.sa_data, mac, 6);
    return io(s4, SIOCSIFHWADDR, 0, &r);
}

// conf lists SIOCGIFCONF on s with room bytes as "label=addr ..." into out,
// or passes a NULL buffer when out is. The ifc_len read back, or minus the
// errno.
static int conf(int s, int room, char *out) {
    static char buf[40 * 16];
    struct ifconf c = {.ifc_len = room, .ifc_buf = out ? buf : 0};
    if (ioctl(s, SIOCGIFCONF, &c)) return -errno;
    if (out) {
        out[0] = 0;
        for (int i = 0; i < c.ifc_len / (int)sizeof(struct ifreq); i++) {
            struct ifreq *q = (struct ifreq *)buf + i;
            char a[32];
            inet_ntop(AF_INET, &sinp(q)->sin_addr, a, sizeof a);
            sprintf(out + strlen(out), "%s%s=%s", i ? " " : "", q->ifr_name, a);
        }
    }
    return c.ifc_len;
}

static int in6(unsigned long req, const char *a, unsigned plen, int idx) {
    struct {
        struct in6_addr a;
        unsigned plen;
        int idx;
    } q = {.plen = plen, .idx = idx};
    inet_pton(AF_INET6, a, &q.a);
    return ioctl(s6, req, &q) ? errno : 0;
}

static int nl;

static int nlSend(void *m, int len) { return send(nl, m, len, 0) == len ? 0 : -1; }

// link reads interface idx with RTM_GETLINK: its flags, name, MTU and queue
// length.
static int link_(int idx, unsigned *fl, char *name, unsigned *mtu, unsigned *qlen) {
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } q = {{sizeof q, RTM_GETLINK, NLM_F_REQUEST, 1, 0}, {.ifi_index = idx}};
    if (nlSend(&q, sizeof q)) return 1;
    char buf[8192];
    int n = recv(nl, buf, sizeof buf, 0);
    struct nlmsghdr *h = (void *)buf;
    if (n < (int)sizeof *h || h->nlmsg_type != RTM_NEWLINK) return 2;
    struct ifinfomsg *i = NLMSG_DATA(h);
    *fl = i->ifi_flags;
    int l = IFLA_PAYLOAD(h);
    for (struct rtattr *a = IFLA_RTA(i); RTA_OK(a, l); a = RTA_NEXT(a, l)) {
        if (a->rta_type == IFLA_IFNAME) strcpy(name, RTA_DATA(a));
        if (a->rta_type == IFLA_MTU) *mtu = *(unsigned *)RTA_DATA(a);
        if (a->rta_type == IFLA_TXQLEN) *qlen = *(unsigned *)RTA_DATA(a);
    }
    return 0;
}

// addrs dumps family's addresses with RTM_GETADDR as
// "index:addr/prefix[ label][ brd b][ peer p][ sec]" lines into out.
static int addrs(int family, char *out) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
    } q = {{sizeof q, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 2, 0}, {.ifa_family = family}};
    if (nlSend(&q, sizeof q)) return 1;
    out[0] = 0;
    char buf[16384];
    for (;;) {
        int n = recv(nl, buf, sizeof buf, 0);
        if (n <= 0) return 2;
        for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE) return 0;
            if (h->nlmsg_type != RTM_NEWADDR) return 3;
            struct ifaddrmsg *m = NLMSG_DATA(h);
            char loc[64] = "", adr[64] = "", lab[32] = "", brd[32] = "";
            int l = IFA_PAYLOAD(h);
            for (struct rtattr *a = IFA_RTA(m); RTA_OK(a, l); a = RTA_NEXT(a, l)) {
                if (a->rta_type == IFA_LOCAL) inet_ntop(family, RTA_DATA(a), loc, sizeof loc);
                if (a->rta_type == IFA_ADDRESS) inet_ntop(family, RTA_DATA(a), adr, sizeof adr);
                if (a->rta_type == IFA_BROADCAST) inet_ntop(family, RTA_DATA(a), brd, sizeof brd);
                if (a->rta_type == IFA_LABEL) strcpy(lab, RTA_DATA(a));
            }
            char *p = out + strlen(out);
            p += sprintf(p, "%d:%s/%d", m->ifa_index, *loc ? loc : adr, m->ifa_prefixlen);
            if (*lab) p += sprintf(p, " %s", lab);
            if (*brd) p += sprintf(p, " brd %s", brd);
            if (*loc && strcmp(loc, adr)) p += sprintf(p, " peer %s", adr);
            if (m->ifa_flags & IFA_F_SECONDARY) p += sprintf(p, " sec");
            strcat(p, "\n");
        }
    }
}

// nlAddr4 adds a/prefix on interface idx with RTM_NEWADDR: the ack's error.
static int nlAddr4(int idx, const char *a, int prefix) {
    struct {
        struct nlmsghdr nh;
        struct ifaddrmsg ifa;
        struct rtattr rta;
        struct in_addr addr;
    } q = {{sizeof q, RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, 3, 0},
           {AF_INET, prefix, 0, 0, idx},
           {RTA_LENGTH(4), IFA_LOCAL}};
    inet_pton(AF_INET, a, &q.addr);
    if (nlSend(&q, sizeof q)) return 1000;
    char buf[4096];
    int n = recv(nl, buf, sizeof buf, 0);
    struct nlmsghdr *h = (void *)buf;
    if (n < (int)sizeof *h || h->nlmsg_type != NLMSG_ERROR) return 1001;
    return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
}

static int bindable(const char *a) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET};
    inet_pton(AF_INET, a, &sa.sin_addr);
    int r = bind(s, (void *)&sa, sizeof sa) ? errno : 0;
    close(s);
    return r;
}

static int open_(void) {
    s4 = socket(AF_INET, SOCK_DGRAM, 0);
    s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    su = socket(AF_UNIX, SOCK_DGRAM, 0);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    return s4 < 0 || s6 < 0 || su < 0 || nl < 0;
}

// fresh checks a new namespace's lo before it is brought up.
static int fresh(void) {
    struct ifreq r;
    TRY(1, if_nametoindex("lo") == 1);
    int ss[] = {s4, s6, su, nl};
    for (int i = 0; i < 4; i++) {
        TRY(2, io(ss[i], SIOCGIFINDEX, "lo", &r) == 0 && r.ifr_ifindex == 1);
        TRY(3, io(ss[i], SIOCGIFFLAGS, "lo", &r) == 0 && r.ifr_flags == IFF_LOOPBACK);
        TRY(4, conf(ss[i], -1, 0) == 0);
    }
    TRY(5, !strcmp(addr(SIOCGIFADDR, "lo", 0), "E99") && !strcmp(addr(SIOCGIFNETMASK, "lo", 0), "E99"));
    TRY(6, io(s6, SIOCGIFADDR, "lo", &r) == ENOTTY && io(su, SIOCGIFADDR, "lo", &r) == ENOTTY &&
               io(su, SIOCGIFBRDADDR, "lo", &r) == ENOTTY);
    TRY(7, getInt(SIOCGIFMTU, "lo") == 65536 && getInt(SIOCGIFTXQLEN, "lo") == 1000 && getInt(SIOCGIFMETRIC, "lo") == 0);
    memset(&r, 0x55, sizeof r);
    strcpy(r.ifr_name, "lo");
    TRY(8, io(s4, SIOCGIFHWADDR, 0, &r) == 0 && r.ifr_hwaddr.sa_family == 772 &&
               !memcmp(r.ifr_hwaddr.sa_data, "\0\0\0\0\0\0", 6));
    memset(&r, 0, sizeof r);
    r.ifr_ifindex = 1;
    TRY(9, io(s4, SIOCGIFNAME, 0, &r) == 0 && !strcmp(r.ifr_name, "lo"));
    r.ifr_ifindex = 2;
    TRY(10, io(su, SIOCGIFNAME, 0, &r) == ENODEV);
    TRY(11, io(s4, SIOCGIFINDEX, "eth0", &r) == ENODEV && !strcmp(addr(SIOCGIFADDR, "eth0", 0), "E19"));
    TRY(12, io(s4, SIOCGIFPFLAGS, "lo", &r) == EINVAL && io(su, SIOCGIFPFLAGS, "lo", &r) == ENOTTY);
    TRY(13, io(s4, SIOCSIFLINK, "lo", &r) == ENOTTY && io(s4, SIOCGIFSLAVE, "lo", &r) == EINVAL &&
                io(s4, SIOCGIFSLAVE, "nope", &r) == ENODEV);
    unsigned fl = 0, mtu = 0, ql = 0;
    char name[32] = "";
    TRY(14, link_(1, &fl, name, &mtu, &ql) == 0 && fl == IFF_LOOPBACK && !strcmp(name, "lo"));
    return 0;
}

// up brings lo up with SIOCSIFFLAGS on an AF_UNIX socket, which only its
// own flags resist, and checks its addresses.
static int up(void) {
    char out[1024];
    TRY(20, setFlags(su, "lo", IFF_UP | IFF_PROMISC | IFF_NOARP | IFF_POINTOPOINT) == 0);
    TRY(21, flags("lo") == (IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_NOARP | IFF_PROMISC));
    TRY(22, setFlags(s4, "lo", IFF_UP) == 0 && flags("lo") == (IFF_UP | IFF_LOOPBACK | IFF_RUNNING));
    TRY(23, !strcmp(addr(SIOCGIFADDR, "lo", 0), "127.0.0.1") && !strcmp(addr(SIOCGIFNETMASK, "lo", 0), "255.0.0.0") &&
                !strcmp(addr(SIOCGIFBRDADDR, "lo", 0), "0.0.0.0") && !strcmp(addr(SIOCGIFDSTADDR, "lo", 0), "127.0.0.1"));
    TRY(24, conf(s4, -1, 0) == 40 && conf(su, 39, out) == 0 && conf(s4, -5, out) == 0);
    TRY(25, conf(s6, 400, out) == 40 && !strcmp(out, "lo=127.0.0.1"));
    unsigned fl = 0, mtu = 0, ql = 0;
    char name[32] = "";
    TRY(26, link_(1, &fl, name, &mtu, &ql) == 0 && fl == (IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP) &&
                mtu == 65536 && ql == 1000);
    TRY(27, addrs(AF_INET6, out) == 0 && !strcmp(out, "1:::1/128\n"));
    return 0;
}

// set checks the setters and that routing netlink sees what they set.
static int set(void) {
    char out[1024];
    unsigned fl = 0, mtu = 0, ql = 0;
    char name[32] = "";
    TRY(30, setInt(SIOCSIFMTU, "lo", 1500) == 0 && getInt(SIOCGIFMTU, "lo") == 1500);
    TRY(31, link_(1, &fl, name, &mtu, &ql) == 0 && mtu == 1500);
    TRY(32, setInt(SIOCSIFMTU, "lo", -1) == EINVAL && setInt(SIOCSIFMTU, "lo", 65536) == 0);
    TRY(33, setInt(SIOCSIFMTU, "nope", 1500) == ENODEV);

    TRY(34, setAddr(s4, SIOCSIFADDR, "lo:1", AF_INET, "10.1.2.3") == 0);
    TRY(35, !strcmp(addr(SIOCGIFADDR, "lo:1", 0), "10.1.2.3") && !strcmp(addr(SIOCGIFNETMASK, "lo:1", 0), "255.0.0.0") &&
                !strcmp(addr(SIOCGIFBRDADDR, "lo:1", 0), "0.0.0.0"));
    TRY(36, !strcmp(addr(SIOCGIFADDR, "lo:2", 0), "E99") && flags("lo:2") == (IFF_UP | IFF_LOOPBACK | IFF_RUNNING));
    TRY(37, conf(s4, 400, out) == 80 && !strcmp(out, "lo=127.0.0.1 lo:1=10.1.2.3"));
    TRY(38, addrs(AF_INET, out) == 0 && !strcmp(out, "1:127.0.0.1/8 lo\n1:10.1.2.3/8 lo:1\n"));
    TRY(39, bindable("10.1.2.3") == 0);

    // An AF_INET request matches the address too; another family the label.
    TRY(40, nlAddr4(1, "10.9.0.1", 24) == 0);
    TRY(41, !strcmp(addr(SIOCGIFADDR, "lo", "10.9.0.1"), "10.9.0.1") && !strcmp(addr(SIOCGIFNETMASK, "lo", "10.9.0.1"), "255.255.255.0") &&
                !strcmp(addr(SIOCGIFADDR, "lo", "10.9.0.2"), "127.0.0.1") && !strcmp(addr(SIOCGIFADDR, "lo", 0), "127.0.0.1"));

    TRY(42, setAddr(s4, SIOCSIFNETMASK, "lo:1", AF_INET, "255.0.255.0") == EINVAL);
    TRY(43, setAddr(s4, SIOCSIFNETMASK, "lo:1", AF_INET, "255.255.0.0") == 0 && !strcmp(addr(SIOCGIFNETMASK, "lo:1", 0), "255.255.0.0"));
    TRY(44, setAddr(s4, SIOCSIFBRDADDR, "lo:1", AF_INET, "10.1.255.255") == 0 && !strcmp(addr(SIOCGIFBRDADDR, "lo:1", 0), "10.1.255.255"));
    TRY(45, setAddr(s4, SIOCSIFDSTADDR, "lo:1", AF_INET, "10.1.9.9") == 0 && !strcmp(addr(SIOCGIFDSTADDR, "lo:1", 0), "10.1.9.9") &&
                !strcmp(addr(SIOCGIFADDR, "lo:1", 0), "10.1.2.3"));
    TRY(46, addrs(AF_INET, out) == 0 &&
                !strcmp(out, "1:127.0.0.1/8 lo\n1:10.9.0.1/24 lo\n1:10.1.2.3/16 lo:1 brd 10.1.255.255 peer 10.1.9.9\n"));
    TRY(47, setAddr(s4, SIOCSIFNETMASK, "lo:5", AF_INET, "255.0.0.0") == EADDRNOTAVAIL);

    // An address in a primary's subnet is secondary, last, and goes with
    // the primary.
    TRY(48, nlAddr4(1, "10.9.0.2", 24) == 0 && nlAddr4(1, "10.1.7.7", 16) == 0);
    TRY(49, conf(s4, 400, out) == 200 && !strcmp(out, "lo=127.0.0.1 lo=10.9.0.1 lo:1=10.1.2.3 lo=10.9.0.2 lo=10.1.7.7"));
    TRY(50, addrs(AF_INET, out) == 0 && strstr(out, "1:10.9.0.2/24 lo sec\n1:10.1.7.7/16 lo sec\n"));
    TRY(51, setAddr(s4, SIOCSIFADDR, "lo:3", AF_INET, "127.0.0.1") == EEXIST && setAddr(s4, SIOCSIFADDR, "lo", AF_INET, "127.0.0.1") == 0);

    TRY(53, setAddr(s4, SIOCSIFADDR, "lo", AF_INET6, "10.1.2.5") == EINVAL &&
                setAddr(s4, SIOCSIFADDR, "nope", AF_INET6, "10.1.2.5") == EINVAL);
    TRY(54, setAddr(s4, SIOCSIFADDR, "nope", AF_INET, "10.1.2.5") == ENODEV &&
                setAddr(s4, SIOCSIFADDR, "lo:4", AF_INET, "224.0.0.1") == EINVAL);
    TRY(55, setAddr(su, SIOCSIFADDR, "lo:4", AF_INET, "10.1.2.5") == ENOTTY);

    // A rename relabels: the first address takes the name, an alias keeps
    // its suffix, another gets ":<n>".
    TRY(56, rename_(s4, "lo", "q") == 0 && if_nametoindex("q") == 1 && if_nametoindex("lo") == 0);
    TRY(57, link_(1, &fl, name, &mtu, &ql) == 0 && !strcmp(name, "q"));
    TRY(58, conf(s4, 400, out) == 200 && !strcmp(out, "q=127.0.0.1 q:2=10.9.0.1 q:1=10.1.2.3 q:4=10.9.0.2 q:5=10.1.7.7"));
    TRY(59, rename_(su, "q", "x%d") == 0 && if_nametoindex("x0") == 1);
    TRY(60, rename_(s4, "x0", "a:b") == EINVAL && rename_(s4, "x0", "") == EINVAL && rename_(s4, "x0", "x0") == 0 &&
                rename_(s4, "nope", "lo") == ENODEV && rename_(s4, "x0", "y%s") == EINVAL);
    TRY(61, rename_(s4, "x0", "lo") == 0 && !strcmp(addr(SIOCGIFADDR, "lo:1", 0), "10.1.2.3"));

    TRY(62, setFlags(s4, "lo:9", 0) == EADDRNOTAVAIL);
    TRY(63, setFlags(s4, "lo:1", 0) == 0 && !strcmp(addr(SIOCGIFADDR, "lo:1", 0), "E99") &&
                flags("lo") == (IFF_UP | IFF_LOOPBACK | IFF_RUNNING));
    TRY(69, conf(s4, 400, out) == 120 && !strcmp(out, "lo=127.0.0.1 lo:2=10.9.0.1 lo:4=10.9.0.2"));

    TRY(64, setHW("lo", 1, "\2\1\2\3\4\5") == EINVAL && setHW("lo", 772, "\1\1\2\3\4\5") == EADDRNOTAVAIL &&
                setHW("lo", 772, "\0\0\0\0\0\0") == 0);
    TRY(65, setHW("lo", 772, "\2\1\2\3\4\5") == 0);
    struct ifreq r;
    TRY(66, io(s4, SIOCGIFHWADDR, "lo", &r) == 0 && !memcmp(r.ifr_hwaddr.sa_data, "\2\1\2\3\4\5", 6));
    TRY(67, setInt(SIOCSIFMETRIC, "lo", 1) == EOPNOTSUPP && setInt(SIOCSIFMETRIC, "nope", 1) == ENODEV &&
                io(s4, SIOCSIFSLAVE, "lo", &r) == EINVAL);
    TRY(68, setInt(SIOCSIFTXQLEN, "lo", 5) == EPERM && io(s4, SIOCSIFMAP, "lo", &r) == EPERM &&
                io(s4, SIOCSIFPFLAGS, "lo", &r) == EINVAL);

    TRY(70, in6(SIOCSIFADDR, "fd00::1", 64, 1) == 0 && in6(SIOCSIFADDR, "fd00::1", 64, 1) == EEXIST);
    TRY(71, in6(SIOCSIFADDR, "fd00::2", 129, 1) == EINVAL && in6(SIOCSIFADDR, "fd00::2", 64, 7) == ENODEV &&
                in6(SIOCSIFADDR, "ff02::1", 64, 1) == EADDRNOTAVAIL);
    TRY(72, addrs(AF_INET6, out) == 0 && strstr(out, "1:fd00::1/64\n"));
    TRY(73, in6(SIOCDIFADDR, "fd00::1", 48, 1) == EADDRNOTAVAIL && in6(SIOCDIFADDR, "fd00::1", 64, 1) == 0 &&
                in6(SIOCDIFADDR, "fd00::1", 64, 1) == EADDRNOTAVAIL && in6(SIOCSIFDSTADDR, "fd00::1", 64, 1) == ENODEV);

    // Down, lo keeps its IPv4 addresses and loses ::1.
    TRY(74, setFlags(s4, "lo", 0) == 0 && flags("lo") == IFF_LOOPBACK);
    TRY(75, addrs(AF_INET6, out) == 0 && !strcmp(out, ""));
    TRY(76, !strcmp(addr(SIOCGIFADDR, "lo", 0), "127.0.0.1"));
    return 0;
}

// noAdmin checks that without CAP_NET_ADMIN every setter is EPERM before it
// looks at the family or the device, and the getters still answer.
static int noAdmin(void) {
    struct ifreq r;
    TRY(80, dropCap(CAP_NET_ADMIN) == 0);
    TRY(81, setFlags(s4, "lo", IFF_UP) == EPERM && setFlags(su, "lo", IFF_UP) == EPERM && setFlags(s4, "nope", 0) == EPERM);
    TRY(82, setInt(SIOCSIFMTU, "nope", 1500) == EPERM && rename_(s4, "lo", "lo0") == EPERM &&
                setHW("lo", 772, "\2\1\2\3\4\6") == EPERM && setInt(SIOCSIFMETRIC, "lo", 1) == EPERM);
    TRY(83, setAddr(s4, SIOCSIFADDR, "nope", AF_INET6, "10.1.2.5") == EPERM &&
                setAddr(s4, SIOCSIFNETMASK, "lo", AF_INET, "255.0.0.0") == EPERM);
    TRY(84, in6(SIOCSIFADDR, "fd00::3", 64, 1) == EPERM && in6(SIOCDIFADDR, "fd00::3", 64, 9) == EPERM);
    TRY(85, flags("lo") == IFF_LOOPBACK && !strcmp(addr(SIOCGIFADDR, "lo", 0), "127.0.0.1") &&
                io(s4, SIOCGIFINDEX, "lo", &r) == 0 && r.ifr_ifindex == 1);
    return 0;
}

static int child(void) {
    int r;
    TRY(90, enter() == 0);
    TRY(91, open_() == 0);
    if ((r = fresh())) return r;
    if ((r = up())) return r;
    if ((r = set())) return r;
    return in(noAdmin);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int st;
    CHECK((st = in(child)) == 0, "interface ioctls in a new network namespace: step %d", st);
    DONE();
}
