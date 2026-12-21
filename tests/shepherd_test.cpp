// shepherd_test -- the pid-1 shepherd reaps every orphan in its namespace.
//
// pid 1 of the sandbox's pid namespace inherits every process whose parent
// exits first (a daemon's double fork, wl-copy's clipboard server). The
// shepherd used to wait on the guest only, so those stayed zombies until the
// whole sandbox ended. The guest here makes such an orphan, lets it exit, and
// requires it to be reaped while the guest is still running.

#include "harness.hpp"

#include <cstring>

#if defined(__linux__)
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/syscall.h>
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

constexpr SysNr kPidfdOpen = 434;   // same number on x86_64 and aarch64

// Guest side. 0: the orphan was reaped; 1: it is still a zombie; 2: setup
// failed; 4: the guest is not pid 2, so no shepherd is in play.
int reap_probe() {
    if (::getpid() != 2) return 4;
    int gate[2], pidp[2];
    if (::pipe2(gate, O_CLOEXEC) != 0 || ::pipe2(pidp, O_CLOEXEC) != 0) return 2;

    // child forks the future orphan, reports its pid and exits, so the orphan's
    // parent becomes pid 1. the orphan blocks on `gate` until the guest closes it.
    const pid_t child = ::fork();
    if (child < 0) return 2;
    if (child == 0) {
        const pid_t orphan = ::fork();
        if (orphan == 0) {
            ::close(gate[1]);
            char b;
            (void)!::read(gate[0], &b, 1);
            ::_exit(0);
        }
        (void)!::write(pidp[1], &orphan, sizeof orphan);
        ::_exit(orphan > 0 ? 0 : 1);
    }
    ::close(pidp[1]);
    ::close(gate[0]);
    pid_t orphan = -1;
    if (::read(pidp[0], &orphan, sizeof orphan) != sizeof orphan || orphan <= 0) return 2;
    int st = 0;
    if (::waitpid(child, &st, 0) != child) return 2;

    // the orphan is alive (blocked on gate) and now pid 1's child.
    const int pidfd = static_cast<int>(::syscall(kPidfdOpen, orphan, 0));
    if (pidfd < 0) return 2;
    ::close(gate[1]);   // the last write end: the orphan reads EOF and exits

    // a pidfd reports POLLHUP once its task is reaped (Linux >= 6.9); older
    // kernels never wake, so the bound is a fail-safe and kill(0) decides.
    pollfd p{pidfd, 0, 0};
    (void)::poll(&p, 1, 10'000);
    return (::kill(orphan, 0) != 0 && errno == ESRCH) ? 0 : 1;
}

}  // namespace
#endif

int main(int argc, char** argv) {
#if defined(__linux__)
    if (argc >= 3 && std::strcmp(argv[1], "probe") == 0)
        return std::strcmp(argv[2], "reap") == 0 ? reap_probe() : 3;

    const auto host = probe_host();
    if (host.landlock_abi < kLandlockAbiFloor || !host.user_namespaces ||
        !host.mount_namespaces || !host.pid_namespaces)
        return skip("shepherd_test", "no landlock or user/mount/pid namespaces");

    static char self[4096];
    const ssize_t n = ::readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return 1;
    self[n] = '\0';
    static char dir[4096];
    std::snprintf(dir, sizeof dir, "%s", self);
    if (char* s = std::strrchr(dir, '/')) *s = '\0';
    static char inner[4096];
    const char* base = std::strrchr(self, '/');
    std::snprintf(inner, sizeof inner, "/app%s", base ? base : "/shepherd_test");

    // the test binary is bound at /app so the build tree's path is not recreated.
    auto sc = profiles::compiler();
    sc.allow(kPidfdOpen);
    auto d = Policy<Draft>{}.ro_bind("/usr", "/usr").ro_bind(dir, "/app");
    for (const char* p : {"/lib", "/lib64", "/bin"}) d = std::move(d).bind_try(p, p);
    d = std::move(d).workdir("/").syscall_profile(sc);
    auto c = compile(std::move(d).seal(), host);
    CHECK(c.has_value());
    if (!c) return finish("shepherd_test");

    const char* args[] = {inner, "probe", "reap", nullptr};
    Command cmd{inner, args, nullptr};
    auto sp = spawn(c->plan, cmd);
    CHECK(sp.has_value());
    if (!sp) return finish("shepherd_test");
    int st = 0;
    ::waitpid(sp->pid, &st, 0);
    if (sp->pidfd >= 0) ::close(sp->pidfd);
    const int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    if (code != 0) std::fprintf(stderr, "  reap probe: %d (1 = orphan left a zombie)\n", code);
    CHECK(code == 0);
#endif
    return finish("shepherd_test");
}
