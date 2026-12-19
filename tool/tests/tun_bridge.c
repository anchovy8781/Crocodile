/*
 * Test helper, never shipped. Gives the JVM tests a REAL kernel TCP/IP stack to talk to.
 *
 *   unshare -n tun_bridge <ipv4-address> -- <command> [args...]
 *
 * Inside the (new) network namespace it
 *   1. creates a TUN device "tun0" (no packet-info header) with <ipv4-address>/24 and MTU 1500
 *      (or the value of the environment variable TUN_MTU),
 *   2. makes tun0 the default route, brings "lo" up,
 *   3. starts <command> in that namespace (its stdout goes to this program's stderr),
 *   4. copies every IP packet the kernel sends to tun0 to stdout as  [u16 big-endian length][packet]
 *      and every  [u16 length][packet]  frame read from stdin into tun0.
 *
 * So the JVM sees exactly what an Android VPN service sees on its TUN descriptor, and whatever
 * the JVM writes back is handed to the Linux kernel as if it came from the network.
 * It exits with the command's exit status once the command has ended and the pipes are drained.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <net/route.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_PKT 65535

static void die(const char *what) {
    fprintf(stderr, "tun_bridge: %s: %s\n", what, strerror(errno));
    exit(111);
}

static void set_addr(int s, const char *ifname, int req, const char *ip) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, ip, &sin->sin_addr) != 1) die("inet_pton");
    if (ioctl(s, req, &ifr) < 0) die("ioctl set address");
}

static void if_up(int s, const char *ifname, int mtu) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (mtu > 0) {
        ifr.ifr_mtu = mtu;
        if (ioctl(s, SIOCSIFMTU, &ifr) < 0) die("SIOCSIFMTU");
    }
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) die("SIOCGIFFLAGS");
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0) die("SIOCSIFFLAGS");
}

static int write_all(int fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* Reads exactly n bytes; returns 0 on success, 1 on EOF at the first byte, -1 on error/short EOF. */
static int read_full(int fd, void *buf, size_t n) {
    char *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return got == 0 ? 1 : -1;
        got += (size_t)r;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4 || strcmp(argv[2], "--") != 0) {
        fprintf(stderr, "usage: %s <ipv4-address> -- <command> [args...]\n", argv[0]);
        return 2;
    }
    const char *addr = argv[1];

    int tun = open("/dev/net/tun", O_RDWR);
    if (tun < 0) die("open /dev/net/tun");
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, "tun0", IFNAMSIZ - 1);
    if (ioctl(tun, TUNSETIFF, &ifr) < 0) die("TUNSETIFF");

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) die("socket");
    set_addr(s, "tun0", SIOCSIFADDR, addr);
    set_addr(s, "tun0", SIOCSIFNETMASK, "255.255.255.0");
    int mtu = 1500;
    const char *mtu_env = getenv("TUN_MTU");
    if (mtu_env != NULL && atoi(mtu_env) >= 576 && atoi(mtu_env) <= 65000) mtu = atoi(mtu_env);
    if_up(s, "tun0", mtu);
    if_up(s, "lo", 0);

    struct rtentry rt;
    memset(&rt, 0, sizeof rt);
    ((struct sockaddr_in *)&rt.rt_dst)->sin_family = AF_INET;
    ((struct sockaddr_in *)&rt.rt_genmask)->sin_family = AF_INET;
    rt.rt_flags = RTF_UP;
    rt.rt_dev = "tun0";
    if (ioctl(s, SIOCADDRT, &rt) < 0) die("SIOCADDRT default route");
    close(s);

    pid_t child = fork();
    if (child < 0) die("fork");
    if (child == 0) {
        dup2(2, 1); /* the command's stdout must not mix with the packet frames */
        close(tun);
        execvp(argv[3], &argv[3]);
        fprintf(stderr, "tun_bridge: exec %s: %s\n", argv[3], strerror(errno));
        _exit(127);
    }

    signal(SIGPIPE, SIG_IGN);
    static unsigned char pkt[MAX_PKT];
    int child_status = -1, child_done = 0, stdin_open = 1;
    int idle_after_exit = 0;

    for (;;) {
        struct pollfd fds[2];
        fds[0].fd = tun;
        fds[0].events = POLLIN;
        fds[1].fd = stdin_open ? 0 : -1;
        fds[1].events = POLLIN;
        int pr = poll(fds, 2, 50);
        if (pr < 0 && errno != EINTR) die("poll");

        if (pr > 0 && (fds[0].revents & POLLIN)) {
            ssize_t n = read(tun, pkt, sizeof pkt);
            if (n > 0) {
                unsigned char hdr[2] = {(unsigned char)(n >> 8), (unsigned char)n};
                if (write_all(1, hdr, 2) < 0 || write_all(1, pkt, (size_t)n) < 0) {
                    if (!child_done) kill(child, SIGKILL);
                    stdin_open = 0;
                }
            }
        }
        if (pr > 0 && stdin_open && (fds[1].revents & (POLLIN | POLLHUP))) {
            unsigned char hdr[2];
            int rc = read_full(0, hdr, 2);
            if (rc != 0) {
                stdin_open = 0; /* the JVM side went away */
            } else {
                size_t len = ((size_t)hdr[0] << 8) | hdr[1];
                if (read_full(0, pkt, len) != 0) {
                    stdin_open = 0;
                } else if (write(tun, pkt, len) < 0) {
                    fprintf(stderr, "tun_bridge: write to tun failed: %s\n", strerror(errno));
                }
            }
        }

        if (!child_done) {
            int st;
            pid_t w = waitpid(child, &st, WNOHANG);
            if (w == child) {
                child_done = 1;
                child_status = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
            }
        }
        if (child_done) {
            /* give the kernel and the JVM a moment to finish the last exchanges (FIN/ACK) */
            if (pr == 0) idle_after_exit++;
            else idle_after_exit = 0;
            if (idle_after_exit >= 4 || !stdin_open) break;
        }
        if (!stdin_open && !child_done) {
            kill(child, SIGKILL);
        }
    }
    return child_status < 0 ? 1 : child_status;
}
