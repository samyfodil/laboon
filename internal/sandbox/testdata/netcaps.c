// netcaps.c -- the network capabilities are checked as Linux checks them,
// over the user namespace owning the socket's network namespace: binding a
// port below that namespace's ip_unprivileged_port_start needs
// CAP_NET_BIND_SERVICE; a raw INET or a packet socket CAP_NET_RAW; an
// rtnetlink change, any nfnetlink message and SIOCSIFFLAGS CAP_NET_ADMIN (a
// netlink message of both its sender and the socket's opener); SO_MARK, an
// SO_PRIORITY outside 0-6 and IP_TRANSPARENT CAP_NET_RAW or CAP_NET_ADMIN;
// SO_RCVBUFFORCE and SO_DEBUG CAP_NET_ADMIN in the initial user namespace,
// and loading a BPF program CAP_BPF or CAP_SYS_ADMIN there.
// ip_unprivileged_port_start is each network namespace's own, written by its
// CAP_NET_ADMIN or the global root. Run natively under
// `unshare --map-auto -r -n`; laboon runs it as the global root.
#include "t.h"
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>

#ifndef SO_RCVBUFFORCE
#define SO_RCVBUFFORCE 33
#endif
#ifndef SO_MARK
#define SO_MARK 36
#endif
#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT 19
#endif

static int wrf(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)), e = errno;
    close(fd);
    return r < 0 ? e : 0;
}

static const char *portStart = "/proc/sys/net/ipv4/ip_unprivileged_port_start";

static int rdPortStart(void) {
    char b[32] = {0};
    int fd = open(portStart, O_RDONLY);
    if (fd < 0) return -1;
    int n = read(fd, b, sizeof b - 1);
    close(fd);
    return n > 0 ? atoi(b) : -1;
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

static int globalRoot(void) {
    char m[128] = {0};
    int fd = open("/proc/self/uid_map", O_RDONLY);
    if (fd < 0) return 0;
    read(fd, m, sizeof m - 1);
    close(fd);
    unsigned a, b, c;
    return geteuid() == 0 && sscanf(m, "%u %u %u", &a, &b, &c) == 3 && a == 0 && b == 0 && c == 4294967295u;
}

static int root;

// bind4 binds a new socket of type to 127.0.0.1:port: 0 or the errno.
static int bind4(int type, int port) {
    int s = socket(AF_INET, type, 0);
    if (s < 0) return 1000 + errno;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int r = e(bind(s, (void *)&a, sizeof a));
    close(s);
    return r;
}

static int bind6(int port) {
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s < 0) return 1000 + errno;
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    int r = e(bind(s, (void *)&a, sizeof a));
    close(s);
    return r;
}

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

// nlAddr sends RTM_NEWADDR of 10.77.0.1/24 on lo through s, acked, and
// returns the ack's error (0, or a negative errno).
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
    memcpy(req.addr, (unsigned char[]){10, 77, 0, 1}, 4);
    if (send(s, &req, sizeof req, 0) < 0) return 1000;
    char buf[4096];
    int n = recv(s, buf, sizeof buf, 0);
    struct nlmsghdr *h = (void *)buf;
    if (n < (int)sizeof *h || h->nlmsg_type != NLMSG_ERROR) return 1001;
    return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
}

// nlDump dumps the links through s: 0 when it ends with NLMSG_DONE, else
// the error.
static int nlDump(int s) {
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
    } req;
    memset(&req, 0, sizeof req);
    req.nh.nlmsg_len = sizeof req;
    req.nh.nlmsg_type = RTM_GETLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq = 8;
    if (send(s, &req, sizeof req, 0) < 0) return 1000;
    char buf[16384];
    for (;;) {
        int n = recv(s, buf, sizeof buf, 0);
        if (n <= 0) return 1001;
        for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE) return 0;
            if (h->nlmsg_type == NLMSG_ERROR) return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
        }
    }
}

// nftGet asks for the nftables tables: 0 when the dump ends, else the error.
static int nftGet(void) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (s < 0) return 1000 + errno;
    struct {
        struct nlmsghdr nh;
        struct nfgenmsg nf;
    } req;
    memset(&req, 0, sizeof req);
    req.nh.nlmsg_len = sizeof req;
    req.nh.nlmsg_type = NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_GETTABLE;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq = 9;
    req.nf.nfgen_family = AF_UNSPEC;
    int r = 1001;
    if (send(s, &req, sizeof req, 0) == sizeof req) {
        char buf[16384];
        for (r = 1002; r == 1002;) {
            int n = recv(s, buf, sizeof buf, 0);
            if (n <= 0) break;
            for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
                if (h->nlmsg_type == NLMSG_DONE) r = 0;
                if (h->nlmsg_type == NLMSG_ERROR) r = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
            }
        }
    }
    close(s);
    return r;
}

static int rtnl(void) { return socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); }

static int opt(int level, int name, int v) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 1000 + errno;
    int r = e(setsockopt(s, level, name, &v, sizeof v));
    close(s);
    return r;
}

static int bpfLoad(void) {
    struct bpf_insn insns[] = {
        {.code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .imm = 1},
        {.code = BPF_JMP | BPF_EXIT},
    };
    union bpf_attr a;
    memset(&a, 0, sizeof a);
    a.prog_type = BPF_PROG_TYPE_CGROUP_DEVICE;
    a.insn_cnt = 2;
    a.insns = (unsigned long)insns;
    a.license = (unsigned long)"GPL";
    int fd = syscall(SYS_bpf, BPF_PROG_LOAD, &a, sizeof a);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}

static int bpfQuery(void) {
    int cg = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY);
    union bpf_attr a;
    memset(&a, 0, sizeof a);
    a.query.target_fd = cg;
    a.query.attach_type = BPF_CGROUP_DEVICE;
    int r = e(syscall(SYS_bpf, BPF_PROG_QUERY, &a, sizeof a));
    close(cg);
    return r;
}

static int noBindService(void) {
    TRY(10, setcap(CAP_NET_BIND_SERVICE, 0) == 0);
    TRY(11, bind4(SOCK_STREAM, 80) == EACCES);
    TRY(12, bind4(SOCK_DGRAM, 81) == EACCES);
    TRY(13, bind6(80) == EACCES);
    TRY(14, bind4(SOCK_STREAM, 1024) == 0 && bind4(SOCK_DGRAM, 1025) == 0 && bind4(SOCK_STREAM, 0) == 0);
    TRY(15, wrf(portStart, "80") == 0 && rdPortStart() == 80);
    TRY(16, bind4(SOCK_STREAM, 80) == 0 && bind4(SOCK_STREAM, 79) == EACCES);
    TRY(17, wrf(portStart, "1024") == 0);
    return 0;
}

static int noNetRaw(void) {
    TRY(20, setcap(CAP_NET_RAW, 0) == 0);
    TRY(21, socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) < 0 && errno == EPERM);
    TRY(22, socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) < 0 && errno == EPERM);
    TRY(23, socket(AF_PACKET, SOCK_RAW, htons(3)) < 0 && errno == EPERM);
    TRY(24, socket(AF_INET, SOCK_RAW, 0) < 0 && errno == EPROTONOSUPPORT);
    TRY(25, opt(SOL_SOCKET, SO_MARK, 1) == 0 && opt(SOL_SOCKET, SO_PRIORITY, 7) == 0);
    return 0;
}

static int noNetAdmin(void) {
    int s = rtnl();
    TRY(30, s >= 0);
    TRY(31, setcap(CAP_NET_ADMIN, 0) == 0);
    TRY(32, nlDump(s) == 0);
    TRY(33, nlAddr(s) == -EPERM);
    int t = rtnl();
    TRY(34, t >= 0 && nlAddr(t) == -EPERM);
    TRY(35, setcap(CAP_NET_ADMIN, 1) == 0);
    TRY(36, nlAddr(t) == -EPERM);
    TRY(37, nlAddr(s) == 0);
    TRY(38, setcap(CAP_NET_ADMIN, 0) == 0);
    TRY(39, nftGet() == -EPERM);
    TRY(40, loUp() == EPERM);
    TRY(41, opt(SOL_SOCKET, SO_RCVBUFFORCE, 1 << 16) == EPERM);
    TRY(42, opt(SOL_SOCKET, SO_DEBUG, 1) == EACCES);
    TRY(43, opt(SOL_SOCKET, SO_MARK, 1) == 0 && opt(SOL_SOCKET, SO_PRIORITY, 7) == 0 && opt(SOL_IP, IP_TRANSPARENT, 1) == 0);
    TRY(44, setcap(CAP_NET_RAW, 0) == 0);
    TRY(45, opt(SOL_SOCKET, SO_MARK, 1) == EPERM);
    TRY(46, opt(SOL_SOCKET, SO_PRIORITY, 7) == EPERM && opt(SOL_SOCKET, SO_PRIORITY, -1) == EPERM);
    TRY(47, opt(SOL_SOCKET, SO_PRIORITY, 6) == 0 && opt(SOL_SOCKET, SO_PRIORITY, 0) == 0);
    TRY(48, opt(SOL_IP, IP_TRANSPARENT, 1) == EPERM && opt(SOL_IP, IP_TRANSPARENT, 0) == 0);
    TRY(49, wrf(portStart, "1024") == (root ? 0 : EACCES));
    struct stat st;
    TRY(50, stat(portStart, &st) == 0 && st.st_uid == 0 && (st.st_mode & 0777) == 0644);
    TRY(51, close(s) == 0 && close(t) == 0);
    return 0;
}

// Root of a new user namespace holds no capability over the network
// namespace its parent owns, nor in the initial user namespace.
static int childUser(void) {
    TRY(60, enter() == 0);
    TRY(61, bind4(SOCK_STREAM, 80) == EACCES);
    TRY(62, socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) < 0 && errno == EPERM);
    TRY(63, socket(AF_PACKET, SOCK_RAW, htons(3)) < 0 && errno == EPERM);
    int s = rtnl();
    TRY(64, s >= 0 && nlDump(s) == 0 && nlAddr(s) == -EPERM);
    TRY(65, nftGet() == -EPERM);
    TRY(66, loUp() == EPERM);
    TRY(67, opt(SOL_SOCKET, SO_MARK, 1) == EPERM && opt(SOL_SOCKET, SO_PRIORITY, 7) == EPERM);
    TRY(68, wrf(portStart, "1024") == (root ? 0 : EACCES));
    TRY(69, bpfLoad() == EPERM && bpfQuery() == EPERM);
    return 0;
}

// Root of a new user namespace owns the network namespace it then makes: its
// own ip_unprivileged_port_start, at the default, and every network
// capability over it, but none in the initial user namespace.
static int childNet(void) {
    TRY(70, enter() == 0);
    TRY(71, unshare(CLONE_NEWNET) == 0);
    TRY(72, rdPortStart() == 1024);
    TRY(73, loUp() == 0);
    TRY(74, bind4(SOCK_STREAM, 80) == 0 && bind6(80) == 0);
    int s = rtnl();
    TRY(75, s >= 0 && nlAddr(s) == 0);
    TRY(76, nftGet() == 0);
    TRY(77, opt(SOL_SOCKET, SO_MARK, 1) == 0 && opt(SOL_SOCKET, SO_PRIORITY, 7) == 0 && opt(SOL_IP, IP_TRANSPARENT, 1) == 0);
    TRY(78, opt(SOL_SOCKET, SO_RCVBUFFORCE, 1 << 16) == EPERM);
    TRY(79, wrf(portStart, "100") == 0 && rdPortStart() == 100);
    TRY(80, wrf(portStart, "40000") == EINVAL && wrf(portStart, "70000") == EINVAL && wrf(portStart, "-1") == EINVAL &&
                wrf(portStart, "x") == EINVAL && rdPortStart() == 100);
    TRY(81, bind4(SOCK_STREAM, 99) == 0);
    TRY(82, bpfLoad() == EPERM);
    return 0;
}

// The global root without CAP_BPF and CAP_SYS_ADMIN may not load a BPF
// program; with them it may.
static int noBpf(void) {
    if (root) {
        TRY(90, bpfLoad() == 0);
    }
    TRY(91, setcap(CAP_SYS_ADMIN, 0) == 0 && setcap(CAP_BPF, 0) == 0);
    TRY(92, bpfLoad() == EPERM);
    TRY(93, setcap(CAP_NET_ADMIN, 0) == 0 && bpfQuery() == EPERM);
    return 0;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    root = globalRoot();
    CHECK(loUp() == 0, "bring lo up");
    CHECK(rdPortStart() == 1024, "ip_unprivileged_port_start %d", rdPortStart());
    CHECK(bind4(SOCK_STREAM, 80) == 0 && bind4(SOCK_DGRAM, 80) == 0, "root binds port 80");
    CHECK(wrf(portStart, "80") == 0 && rdPortStart() == 80, "root sets ip_unprivileged_port_start");
    int st;
    CHECK((st = in(childNet)) == 0, "a new user and network namespace: step %d", st);
    CHECK(wrf(portStart, "1024") == 0 && rdPortStart() == 1024, "the namespace keeps its own value");
    CHECK((st = in(noBindService)) == 0, "without CAP_NET_BIND_SERVICE: step %d", st);
    CHECK((st = in(noNetRaw)) == 0, "without CAP_NET_RAW: step %d", st);
    CHECK((st = in(noNetAdmin)) == 0, "without CAP_NET_ADMIN: step %d", st);
    CHECK((st = in(childUser)) == 0, "a new user namespace: step %d", st);
    CHECK((st = in(noBpf)) == 0, "BPF: step %d", st);
    DONE();
}
