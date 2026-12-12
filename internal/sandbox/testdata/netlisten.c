// netlisten.c -- a TCP listener and a datagram socket on port argv[1], both
// bound to the IPv4 wildcard. A client in the run reaches both on
// 127.0.0.1. Once it prints READY it waits for its input to end, then checks
// that nothing reached either socket from outside the run.
#include "t.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

static struct sockaddr_in at(int port, unsigned ip) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(ip)};
    return a;
}

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    int port = atoi(argv[1]);
    struct sockaddr_in any = at(port, INADDR_ANY), lo = at(port, INADDR_LOOPBACK);
    int one = 1;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    CHECK(bind(l, (void *)&any, sizeof any) == 0, "bind tcp");
    CHECK(listen(l, 8) == 0, "listen");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(bind(u, (void *)&any, sizeof any) == 0, "bind udp");
    struct sockaddr_in name;
    socklen_t nl = sizeof name;
    CHECK(getsockname(u, (void *)&name, &nl) == 0 && ntohs(name.sin_port) == port, "udp name %d", ntohs(name.sin_port));

    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&lo, sizeof lo) == 0, "connect from the run");
    int a = accept(l, 0, 0);
    CHECK(a >= 0, "accept from the run");
    close(a);
    close(c);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(sendto(s, "in", 2, 0, (void *)&lo, sizeof lo) == 2, "udp from the run");
    char b[64];
    CHECK(recv(u, b, sizeof b, 0) == 2, "udp from the run received");
    close(s);

    printf("READY\n");
    fflush(stdout);
    while (read(0, b, sizeof b) > 0)
        ;
    fcntl(l, F_SETFL, O_NONBLOCK);
    errno = 0;
    CHECK(accept(l, 0, 0) < 0 && errno == EAGAIN, "a connection from outside the run");
    errno = 0;
    CHECK(recv(u, b, sizeof b, MSG_DONTWAIT) < 0 && errno == EAGAIN, "a datagram from outside the run");
    DONE();
}
