// redirect_test -- a guest in a redirected netns: every TCP connection off its
// loopback reaches the supervisor's listener with its original destination,
// DNS reaches the DNS socket and its reply finds the way back, other UDP is
// refused at once, IPv6 has no route, and the guest's own loopback is its own.

#include "harness.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if defined(__linux__)
#include <arpa/inet.h>
#include <netinet/in.h>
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

sockaddr_in v4(const char* ip, std::uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    ::inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

// TCP to ip:port; 0 when the supervisor answered "ok", else errno.
int tcp(const char* ip, std::uint16_t port) {
    const int s = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    guard(s);
    const auto a = v4(ip, port);
    int rc = ::connect(s, reinterpret_cast<const sockaddr*>(&a), sizeof a) == 0 ? 0 : errno;
    char buf[3] = {};
    if (rc == 0 && ::read(s, buf, 2) != 2) rc = EPROTO;
    if (rc == 0 && std::strcmp(buf, "ok") != 0) rc = EPROTO;
    ::close(s);
    return rc;
}

// UDP query to ip:53, answered with "a" + the query; 0 when it came back.
int dns(const char* ip, const char* q) {
    const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    guard(s);
    const auto a = v4(ip, 53);
    char buf[32] = {};
    int rc = ::sendto(s, q, std::strlen(q), 0, reinterpret_cast<const sockaddr*>(&a), sizeof a) < 0 ? errno : 0;
    if (rc == 0 && ::recv(s, buf, sizeof buf - 1, 0) < 0) rc = errno;
    if (rc == 0 && (buf[0] != 'a' || std::strcmp(buf + 1, q) != 0)) rc = EPROTO;
    ::close(s);
    return rc;
}

int guest() {
    if (tcp("192.0.2.7", 22) != 0) return 10;                  // redirected, original kept
    if (tcp("140.82.112.3", 443) != 0) return 11;
    if (tcp("127.0.0.1", 9) != ECONNREFUSED) return 12;       // own loopback: not redirected
    if (dns("127.0.0.53", "q1") != 0) return 13;               // the stub address, redirected
    if (dns("1.1.1.1", "q2") != 0) return 14;
    {
        const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);   // other UDP: refused
        guard(s);
        const auto a = v4("192.0.2.7", 443);
        char b = 0;
        if (::connect(s, reinterpret_cast<const sockaddr*>(&a), sizeof a) != 0) return 15;
        (void)!::send(s, "x", 1, 0);
        if (::recv(s, &b, 1, 0) >= 0 || errno != ECONNREFUSED) return 16;
        ::close(s);
    }
    {
        const int s = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);  // IPv6: no route
        sockaddr_in6 a{};
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(80);
        ::inet_pton(AF_INET6, "2001:db8::1", &a.sin6_addr);
        if (::connect(s, reinterpret_cast<const sockaddr*>(&a), sizeof a) == 0 || errno != ENETUNREACH) return 17;
        ::close(s);
    }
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
                         .connect("", 0).redirected_netns()
                         .syscall_profile(profiles::compiler_with_network()).seal(), host);
    CHECK(c.has_value());
    if (!c) return finish("redirect_test");
    const char* args[] = {self, "guest", nullptr};
    auto sp = spawn(c->plan, Command{self, args, nullptr});
    CHECK(sp.has_value());
    if (!sp) {
        std::fprintf(stderr, "  spawn: %.*s (%s)\n", static_cast<int>(sp.error().mechanism.size()),
                     sp.error().mechanism.data(), std::strerror(sp.error().sys_errno));
        return finish("redirect_test");
    }
    CHECK(sp->proxy_listen_fd >= 0);
    CHECK(sp->dns_fd >= 0);

    // the supervisor: answer until the guest exits.
    std::vector<std::string> seen;
    int dns_queries = 0;
    for (bool running = true; running;) {
        pollfd p[3] = {{sp->pidfd, POLLIN, 0}, {sp->proxy_listen_fd, POLLIN, 0}, {sp->dns_fd, POLLIN, 0}};
        if (::poll(p, 3, 10000) <= 0) break;                       // hang guard
        if (p[1].revents & POLLIN) {
            const int s = ::accept4(sp->proxy_listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            sockaddr_in orig{};
            socklen_t len = sizeof orig;
            if (s >= 0 && ::getsockopt(s, SOL_IP, 80 /* SO_ORIGINAL_DST */, &orig, &len) == 0) {
                char ip[INET_ADDRSTRLEN] = {};
                ::inet_ntop(AF_INET, &orig.sin_addr, ip, sizeof ip);
                seen.push_back(std::string{ip} + ":" + std::to_string(ntohs(orig.sin_port)));
                (void)!::write(s, "ok", 2);
            }
            if (s >= 0) ::close(s);
        }
        if (p[2].revents & POLLIN) {
            char q[64] = {'a'};
            sockaddr_storage from{};
            socklen_t fl = sizeof from;
            const ssize_t got = ::recvfrom(sp->dns_fd, q + 1, sizeof q - 2, 0, reinterpret_cast<sockaddr*>(&from), &fl);
            if (got > 0) {
                ++dns_queries;
                (void)!::sendto(sp->dns_fd, q, static_cast<std::size_t>(got) + 1, 0, reinterpret_cast<sockaddr*>(&from), fl);
            }
        }
        running = !(p[0].revents & POLLIN);
    }
    int st = 0;
    ::waitpid(sp->pid, &st, 0);
    const int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    if (code != 0) std::fprintf(stderr, "  redirect_test: guest code %d\n", code);
    CHECK(code == 0);
    CHECK((seen == std::vector<std::string>{"192.0.2.7:22", "140.82.112.3:443"}));
    CHECK(dns_queries == 2);
#endif
    return finish("redirect_test");
}
