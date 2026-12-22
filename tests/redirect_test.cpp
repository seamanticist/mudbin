// redirect_test -- a guest in a redirected netns: every TCP connection off its
// loopback reaches the supervisor's listener with its original destination,
// DNS reaches the DNS socket and its reply finds the way back, other UDP is
// refused at once, and the guest's own loopback is its own. IPv4 and IPv6.

#include "harness.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <string>
#include <vector>

#if defined(__linux__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "mudbin/plan/compile.hpp"
#include "mudbin/plan/spawn.hpp"
#include "mudbin/policy/profiles.hpp"

using namespace mud;
using namespace mud::test;

#if defined(__linux__)
namespace {

// a hang guard only: every expected answer is immediate.
void guard(int fd) {
    timeval tv{5, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

// ip:port as a sockaddr of the right family.
struct Addr {
    sockaddr_storage ss{};
    socklen_t len{};
    int family{};
    const sockaddr* get() const { return reinterpret_cast<const sockaddr*>(&ss); }
};
Addr addr(const char* ip, std::uint16_t port) {
    Addr a;
    if (std::strchr(ip, ':')) {
        auto* s6 = reinterpret_cast<sockaddr_in6*>(&a.ss);
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        ::inet_pton(AF_INET6, ip, &s6->sin6_addr);
        a.len = sizeof *s6;
        a.family = AF_INET6;
    } else {
        auto* s4 = reinterpret_cast<sockaddr_in*>(&a.ss);
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        ::inet_pton(AF_INET, ip, &s4->sin_addr);
        a.len = sizeof *s4;
        a.family = AF_INET;
    }
    return a;
}

// TCP to ip:port; 0 when the supervisor answered "ok", else errno.
int tcp(const char* ip, std::uint16_t port) {
    const auto a = addr(ip, port);
    const int s = ::socket(a.family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    guard(s);
    int rc = ::connect(s, a.get(), a.len) == 0 ? 0 : errno;
    char buf[3] = {};
    if (rc == 0 && ::read(s, buf, 2) != 2) rc = EPROTO;
    if (rc == 0 && std::strcmp(buf, "ok") != 0) rc = EPROTO;
    ::close(s);
    return rc;
}

// UDP query to ip:53, answered with "a" + the query; 0 when it came back.
int dns(const char* ip, const char* q) {
    const auto a = addr(ip, 53);
    const int s = ::socket(a.family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    guard(s);
    char buf[32] = {};
    int rc = ::sendto(s, q, std::strlen(q), 0, a.get(), a.len) < 0 ? errno : 0;
    if (rc == 0 && ::recv(s, buf, sizeof buf - 1, 0) < 0) rc = errno;
    if (rc == 0 && (buf[0] != 'a' || std::strcmp(buf + 1, q) != 0)) rc = EPROTO;
    ::close(s);
    return rc;
}

// UDP off the loopback, not DNS: refused at once. The reject drops the packet
// in OUTPUT (send() may fail) and queues an ICMP error: recv() sees ECONNREFUSED.
bool udp_refused(const char* ip) {
    const auto a = addr(ip, 443);
    const int s = ::socket(a.family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    guard(s);
    char b = 0;
    const bool connected = ::connect(s, a.get(), a.len) == 0;
    const int send_errno = ::send(s, "x", 1, 0) < 0 ? errno : 0;
    const bool ok = connected && ::recv(s, &b, 1, 0) < 0 && errno == ECONNREFUSED;
    if (!ok) std::fprintf(stderr, "  udp %s: send errno %d, recv errno %d\n", ip, send_errno, errno);
    ::close(s);
    return ok;
}

int guest() {
    if (tcp("192.0.2.7", 22) != 0) return 10;                  // redirected, original kept
    if (tcp("140.82.112.3", 443) != 0) return 11;
    if (tcp("127.0.0.1", 9) != ECONNREFUSED) return 12;       // own loopback: not redirected
    if (dns("127.0.0.53", "q1") != 0) return 13;               // the stub address, redirected
    if (dns("1.1.1.1", "q2") != 0) return 14;
    if (!udp_refused("192.0.2.7")) return 15;
    if (tcp("2001:db8::7", 22) != 0) return 20;                // IPv6: the same, on ::1
    if (tcp("::1", 9) != ECONNREFUSED) return 21;
    if (dns("::1", "q3") != 0) return 22;
    if (dns("2606:4700:4700::1111", "q4") != 0) return 23;
    if (!udp_refused("2001:db8::7")) return 24;
    return 0;
}

}  // namespace
#endif

int main(int argc, char** argv) {
#if defined(__linux__)
    if (argc >= 2 && std::strcmp(argv[1], "guest") == 0) return guest();
    const auto host = probe_host();
    if (!host.user_namespaces || !host.net_namespaces || host.landlock_abi < kLandlockAbiFloor)
        return skip("redirect_test", "no user/net namespaces or landlock ABI 12");

    static char self[4096];
    const ssize_t n = ::readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return 1;
    self[n] = '\0';
    std::string dir{self};
    dir.resize(dir.rfind('/'));
    auto d = Policy<Draft>{}.ro_bind("/usr", "/usr");
    for (const char* p : {"/lib", "/lib64", "/bin"}) d = std::move(d).bind_try(p, p);
    auto c = compile(std::move(d).ro_bind(dir, dir).proc_fs("/proc").dev_fs("/dev")
                         .connect("", 0).redirected_netns(/*ipv6=*/true)
                         .syscall_profile(profiles::compiler_with_network()).seal(), host);
    CHECK(c.has_value());
    if (!c) return finish("redirect_test");
    const char* args[] = {self, "guest", nullptr};
    const auto open_fds = [] {
        return std::distance(std::filesystem::directory_iterator{"/proc/self/fd"}, std::filesystem::directory_iterator{});
    };
    const auto before = open_fds();
    auto sp = spawn(c->plan, Command{self, args, nullptr});
    CHECK(sp.has_value());
    if (!sp) {
        std::fprintf(stderr, "  spawn: %.*s (%s)\n", static_cast<int>(sp.error().mechanism.size()),
                     sp.error().mechanism.data(), std::strerror(sp.error().sys_errno));
        return finish("redirect_test");
    }
    CHECK(sp->proxy_listen_fd >= 0);
    CHECK(sp->dns_fd >= 0);
    CHECK(sp->proxy6_listen_fd >= 0);
    CHECK(sp->dns6_fd >= 0);
    // the five handed over (these four and the pidfd), no copies, none for a later child.
    CHECK(open_fds() - before == 5);
    for (int fd : {sp->proxy_listen_fd, sp->dns_fd, sp->proxy6_listen_fd, sp->dns6_fd})
        CHECK((::fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);

    // the supervisor: answer until the guest exits.
    std::vector<std::string> seen;
    int dns_queries = 0;
    for (bool running = true; running;) {
        pollfd p[5] = {{sp->pidfd, POLLIN, 0}, {sp->proxy_listen_fd, POLLIN, 0}, {sp->proxy6_listen_fd, POLLIN, 0},
                       {sp->dns_fd, POLLIN, 0}, {sp->dns6_fd, POLLIN, 0}};
        if (::poll(p, 5, 10000) <= 0) break;                       // hang guard
        for (int k : {1, 2}) {
            if (!(p[k].revents & POLLIN)) continue;
            const int s = ::accept4(p[k].fd, nullptr, nullptr, SOCK_CLOEXEC);
            sockaddr_in6 orig{};   // large enough for either family
            socklen_t len = sizeof orig;
            const bool six = k == 2;
            if (s >= 0 && ::getsockopt(s, six ? SOL_IPV6 : SOL_IP, 80 /* (IP6T_)SO_ORIGINAL_DST */, &orig, &len) == 0) {
                char ip[INET6_ADDRSTRLEN] = {};
                if (six) ::inet_ntop(AF_INET6, &orig.sin6_addr, ip, sizeof ip);
                else ::inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(&orig)->sin_addr, ip, sizeof ip);
                seen.push_back(std::string{ip} + ":" + std::to_string(ntohs(orig.sin6_port)));
                (void)!::write(s, "ok", 2);
            }
            if (s >= 0) ::close(s);
        }
        for (int k : {3, 4}) {
            if (!(p[k].revents & POLLIN)) continue;
            char q[64] = {'a'};
            sockaddr_storage from{};
            socklen_t fl = sizeof from;
            const ssize_t got = ::recvfrom(p[k].fd, q + 1, sizeof q - 2, 0, reinterpret_cast<sockaddr*>(&from), &fl);
            if (got > 0) {
                ++dns_queries;
                (void)!::sendto(p[k].fd, q, static_cast<std::size_t>(got) + 1, 0, reinterpret_cast<sockaddr*>(&from), fl);
            }
        }
        running = !(p[0].revents & POLLIN);
    }
    int st = 0;
    ::waitpid(sp->pid, &st, 0);
    const int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    if (code != 0) std::fprintf(stderr, "  redirect_test: guest code %d\n", code);
    CHECK(code == 0);
    CHECK((seen == std::vector<std::string>{"192.0.2.7:22", "140.82.112.3:443", "2001:db8::7:22"}));
    CHECK(dns_queries == 4);
#endif
    return finish("redirect_test");
}
