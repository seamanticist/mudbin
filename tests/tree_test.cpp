// tree_test -- a command enters the tree its session built, under a Landlock harness.
//
// The shape jibe runs: a session (mount-capable setup) builds a command tree and
// hands it over as fd 3 (Policy::command_tree). Its guest, the "harness", puts
// itself under Landlock ABI 12 with exactly setup_needs() of the command plan,
// then spawns a command compiled with enter_tree(). The command copies the tree
// and runs in it; this checks what it sees.

#include "harness.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if defined(__linux__)
#include <fcntl.h>
#include <pty.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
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

constexpr int kTreeFd = 3;

// argv layout shared by every mode: self MODE WS SELF_DIR
struct Args {
    std::string ws, self_dir;
};

#if defined(__aarch64__)
constexpr SysNr kIoctl = 29;
#else
constexpr SysNr kIoctl = 16;
#endif

// The command tree, the same policy for the session (to build) and the harness
// (to enter): read-only system roots, this binary, the workspace with a mask and
// a read-only pin, and the session's /proc and /tmp.
Policy<Draft> tree(const Args& a) {
    auto calls = profiles::compiler();
    profiles::add_private_ptys(calls, kIoctl);
    auto d = Policy<Draft>{}.ro_bind("/usr", "/usr");
    for (const char* p : {"/lib", "/lib64", "/bin"}) d = std::move(d).bind_try(p, p);
    return std::move(d)
        .ro_bind(a.self_dir, a.self_dir)
        .bind(a.ws, a.ws)
        .mask(a.ws + "/.env")
        .ro_bind(a.ws + "/pin.txt", a.ws + "/pin.txt")
        .bind("/proc", "/proc")
        .bind("/tmp", "/tmp")
        .dev_fs("/dev")
        .workdir(a.ws)
        .new_session()
        .syscall_profile(std::move(calls));
}

// a program on its own pty, as pexpect or script(1) runs one: the child's /dev/tty is that
// pty, it cannot type into it (TIOCSTI), and what it writes reaches the parent.
int own_pty() {
    int master = -1;
    const pid_t pid = ::forkpty(&master, nullptr, nullptr, nullptr);
    if (pid < 0) return 30;
    if (pid == 0) {
        const int tty = ::open("/dev/tty", O_RDWR | O_CLOEXEC);
        if (tty < 0) ::_exit(31);
        if (!::isatty(tty)) ::_exit(36);
        char c = 'x';
        if (::ioctl(tty, TIOCSTI, &c) == 0 || errno != EPERM) ::_exit(32);
        ::_exit(::write(tty, "p", 1) == 1 ? 0 : 33);
    }
    char got = 0;
    const bool read_ok = ::read(master, &got, 1) == 1 && got == 'p';
    int st = 0;
    ::waitpid(pid, &st, 0);
    ::close(master);
    if (!WIFEXITED(st)) return 34;
    if (WEXITSTATUS(st) != 0) return WEXITSTATUS(st);
    return read_ok ? 0 : 35;
}

// What the command sees. 0 = as designed; each other code names one failure.
int view(const Args& a) {
    struct stat st{};
    if (::access("/etc/passwd", F_OK) == 0) return 10;              // not in the tree
    if (::access("/dev/mem", F_OK) == 0) return 11;                 // minimal /dev
    if (::lstat((a.ws + "/.env").c_str(), &st) != 0 || st.st_size != 0 || st.st_mtime != 0) return 12;
    if (::open((a.ws + "/pin.txt").c_str(), O_WRONLY | O_CLOEXEC) >= 0 || errno != EROFS) return 13;
    const int w = ::open((a.ws + "/made.txt").c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    if (w < 0) return 14;                                             // workspace writable
    ::close(w);
    const int t = ::open("/tmp/from_command", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    if (t < 0) return 15;                                             // session /tmp shared
    ::close(t);
    char buf[8];
    const int late = ::open((a.ws + "/late.pem").c_str(), O_RDONLY | O_CLOEXEC);
    if (late >= 0) {                                                  // residual mask: Landlock
        const bool leaked = ::read(late, buf, sizeof buf) > 0;
        ::close(late);
        if (leaked) return 16;
    }
    if (::access("/proc/self/status", R_OK) != 0) return 17;          // session procfs bound in
    return own_pty();
}

// Landlock ABI 12 as jibe's harness applies it: fs handled with a few rules,
// the tree's root through its fd, and exactly the command setup's needs.
int confine_harness(const Args& a, const SetupNeeds& needs) {
    struct Attr { std::uint64_t fs, net, scoped, qfs, qnet, qscoped, perms; } attr{};
    attr.fs = (1ull << 17) - 1;
    attr.perms = 3;   // namespace use, capability use
    const long rs = ::syscall(444, &attr, sizeof attr, 0);
    if (rs < 0) return errno;
    const int fd = static_cast<int>(rs);
    struct [[gnu::packed]] Path { std::uint64_t allowed; std::int32_t parent; };
    constexpr std::uint64_t kRead = (1ull << 0) | (1ull << 2) | (1ull << 3);
    constexpr std::uint64_t kFile = (1ull << 0) | (1ull << 1) | (1ull << 2) | (1ull << 14) | (1ull << 15);
    const auto rule = [&](int dir, std::uint64_t rights) {
        Path p{rights, dir};
        return dir >= 0 && ::syscall(445, fd, 1, &p, 0) == 0;
    };
    bool ok = rule(::open("/", O_PATH | O_CLOEXEC), kRead) && rule(kTreeFd, kRead) &&
              rule(::open(a.ws.c_str(), O_PATH | O_CLOEXEC), (1ull << 17) - 1) &&
              rule(::open("/tmp", O_PATH | O_CLOEXEC), (1ull << 17) - 1) &&
              rule(::open("/proc", O_PATH | O_CLOEXEC), (1ull << 17) - 1) &&
              rule(::open("/dev/null", O_PATH | O_CLOEXEC), kFile) &&
              rule(::openat(kTreeFd, "dev", O_PATH | O_CLOEXEC), kFile | kRead);
    struct Perm { std::uint64_t perms, allowed, quiet; };
    const Perm ns{1, needs.namespaces.bits(), 0}, caps{2, needs.caps.bits(), 0};
    ok = ok && (ns.allowed == 0 || ::syscall(445, fd, 3, &ns, 0) == 0) &&
         (caps.allowed == 0 || ::syscall(445, fd, 4, &caps, 0) == 0);
    const long r = ok ? ::syscall(446, fd, 1u << 4 /* NO_NEW_PRIVS */) : -1;
    const int e = errno;
    ::close(fd);
    return r < 0 ? (e ? e : EINVAL) : 0;
}

bool holds(const std::string& path, std::string_view text) {
    char buf[16]{};
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const ssize_t n = ::read(fd, buf, sizeof buf);
    ::close(fd);
    return n > 0 && std::string_view{buf, static_cast<std::size_t>(n)}.starts_with(text);
}
void put(const std::string& path, const char* text) {
    const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) { (void)!::write(fd, text, std::strlen(text)); ::close(fd); }
}

// Two commands against the secrets that appeared after the tree was built (late.pem, a/key).
// Pipes carry the turns: kIn is waited on, kOut says "done".
constexpr int kIn = 8, kOut = 9;
void wait_turn() { char c; (void)!::read(kIn, &c, 1); }
void end_turn() { (void)!::write(kOut, "x", 1); }

// A command that stays: it makes a folder, waits until a later command runs, then tries to move
// the secrets into it. The later command was given that folder to read; this one was not.
int hide(const Args& a) {
    ::mkdir((a.ws + "/d").c_str(), 0700);
    end_turn();
    wait_turn();
    const bool moved = ::rename((a.ws + "/late.pem").c_str(), (a.ws + "/d/late.pem").c_str()) == 0 ||
                       ::link((a.ws + "/late.pem").c_str(), (a.ws + "/d/late.pem").c_str()) == 0;
    const bool dir = ::rename((a.ws + "/a").c_str(), (a.ws + "/d/a").c_str()) == 0;
    end_turn();
    return moved || dir ? 1 : 0;
}
int peek(const Args& a) {
    end_turn();
    wait_turn();
    return holds(a.ws + "/d/late.pem", "late") ? 40 : holds(a.ws + "/d/a/key", "deep") ? 41 : 0;
}
// A command that swaps names while another is being started.
int swap(const Args& a) {
    const auto exchange = [&](const char* x, const char* y) {
        return ::renameat2(AT_FDCWD, (a.ws + x).c_str(), AT_FDCWD, (a.ws + y).c_str(), RENAME_EXCHANGE) == 0;
    };
    return exchange("/late.pem", "/notes.txt") && exchange("/a", "/b") ? 0 : 1;
}
int swapped(const Args& a) {
    if (holds(a.ws + "/notes.txt", "late") || holds(a.ws + "/late.pem", "late")) return 42;
    if (holds(a.ws + "/b/key", "deep") || holds(a.ws + "/a/key", "deep")) return 43;
    return holds(a.ws + "/ok.txt", "fine") ? 0 : 44;   // ordinary files still read
}

// The harness's side: 0, or the code of the attack that worked.
int late_attacks(const Args& a, const char* self, const HostCapabilities& host) {
    put(a.ws + "/notes.txt", "notes");
    put(a.ws + "/ok.txt", "fine");
    for (const char* d : {"/a", "/b"}) ::mkdir((a.ws + d).c_str(), 0700);
    put(a.ws + "/a/key", "deep");
    put(a.ws + "/b/key", "plain");
    std::vector<FileId> withheld;   // both secrets and the folders above them
    for (const char* n : {"/late.pem", "/a/key", "/a", ""}) {
        struct stat st{};
        if (::lstat((a.ws + n).c_str(), &st) != 0) return 26;
        withheld.push_back({st.st_dev, st.st_ino});
    }
    const auto plan = [&] {
        auto d = tree(a).enter_tree();
        for (const char* n : {"/late.pem", "/a/key"}) d = std::move(d).mask(a.ws + n).deny(a.ws + n);
        d = std::move(d).withhold(withheld);
        return compile(std::move(d).seal(), host);
    };
    const auto start = [&](const Compiled& c, const char* mode, int in, int out) -> pid_t {
        const char* argv[] = {self, mode, a.ws.c_str(), a.self_dir.c_str(), nullptr};
        Command cmd{self, argv, nullptr};
        cmd.tree_fd = kTreeFd;
        if (in >= 0) {
            cmd.fds[0] = {in, kIn};
            cmd.fds[1] = {out, kOut};
            cmd.fd_count = 2;
        }
        auto sp = spawn(c.plan, cmd);
        return sp ? sp->pid : -1;
    };
    const auto code = [](pid_t pid) {
        int st = 0;
        return pid > 0 && ::waitpid(pid, &st, 0) == pid && WIFEXITED(st) ? WEXITSTATUS(st) : 25;
    };

    int up[2], to_hide[2], to_peek[2];
    if (::pipe2(up, O_CLOEXEC) || ::pipe2(to_hide, O_CLOEXEC) || ::pipe2(to_peek, O_CLOEXEC)) return 26;
    const auto first = plan();
    if (!first) return 27;
    // `hide` says it is ready on to_peek; the harness takes that turn before it compiles the second.
    const pid_t hider = start(*first, "hide", to_hide[0], to_peek[1]);
    char c;
    if (::read(to_peek[0], &c, 1) != 1) return 28;
    const auto second = plan();
    if (!second) return 27;
    const int saw = code(start(*second, "peek", to_peek[0], to_hide[1]));
    (void)code(hider);
    if (saw != 0) return saw;

    const auto victim = plan();   // the names as they are now...
    if (!victim) return 27;
    if (code(start(*victim, "swap", -1, -1)) != 0) return 29;
    return code(start(*victim, "swapped", -1, -1));   // ...opened after the swap
}

// The session's guest: confine, then run the command in the tree.
int harness(const Args& a, const char* self) {
    struct stat st{};
    if (::fstat(kTreeFd, &st) != 0) return 20;                       // the tree was handed over
    auto host = probe_host();
    host.mount_namespaces = false;   // as under a Landlocked harness
    host.cgroups = cgroup::Availability::absent;
    // a secret that appears after the tree was built: only Landlock can cover it.
    const int late = ::open((a.ws + "/late.pem").c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    if (late >= 0) { (void)!::write(late, "late\n", 5); ::close(late); }
    // masked and denied, as jibe says it: the policy lists the mask, the tree lacks it.
    auto c = compile(tree(a).mask(a.ws + "/late.pem").enter_tree().deny(a.ws + "/late.pem").seal(), host);
    if (!c) {
        std::fprintf(stderr, "  harness compile: %.*s (errno %d); host userns %d landlock %u\n",
                     static_cast<int>(c.error().mechanism.size()), c.error().mechanism.data(),
                     c.error().sys_errno, host.user_namespaces, host.landlock_abi);
        return 21;
    }
    if (const int e = confine_harness(a, setup_needs(c->plan)); e != 0) {
        std::fprintf(stderr, "  harness confine: %s\n", std::strerror(e));
        return 22;
    }
    const char* argv[] = {self, "view", a.ws.c_str(), a.self_dir.c_str(), nullptr};
    Command cmd{self, argv, nullptr};
    cmd.tree_fd = kTreeFd;
    auto sp = spawn(c->plan, cmd);
    if (!sp) {
        std::fprintf(stderr, "  command: %.*s (%s)\n", static_cast<int>(sp.error().mechanism.size()),
                     sp.error().mechanism.data(), std::strerror(sp.error().sys_errno));
        return 23;
    }
    int ws = 0;
    ::waitpid(sp->pid, &ws, 0);
    const int seen = WIFEXITED(ws) ? WEXITSTATUS(ws) : 24;
    return seen != 0 ? seen : late_attacks(a, self, host);
}

}  // namespace
#endif

int main(int argc, char** argv) {
#if defined(__linux__)
    if (argc >= 4 && std::strcmp(argv[1], "view") == 0) return view({argv[2], argv[3]});
    if (argc >= 4 && std::strcmp(argv[1], "hide") == 0) return hide({argv[2], argv[3]});
    if (argc >= 4 && std::strcmp(argv[1], "peek") == 0) return peek({argv[2], argv[3]});
    if (argc >= 4 && std::strcmp(argv[1], "swap") == 0) return swap({argv[2], argv[3]});
    if (argc >= 4 && std::strcmp(argv[1], "swapped") == 0) return swapped({argv[2], argv[3]});
    if (argc >= 4 && std::strcmp(argv[1], "harness") == 0) return harness({argv[2], argv[3]}, argv[0]);

    const auto host = probe_host();
    if (host.landlock_abi < kLandlockAbiFloor || !host.user_namespaces || !host.mount_namespaces ||
        !host.pid_namespaces)
        return skip("tree_test", "no landlock ABI 12 or user/mount/pid namespaces");

    static char self[4096];
    const ssize_t n = ::readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return 1;
    self[n] = '\0';
    std::string self_dir{self};
    self_dir.resize(self_dir.rfind('/'));
    // beside the binary, not under /tmp: the session replaces /tmp with its own.
    std::string root_s = self_dir + "/tree-XXXXXX";
    char* root = root_s.data();
    if (!::mkdtemp(root)) return 1;
    const Args a{std::string{root} + "/ws", self_dir};
    const std::string sess_tmp = std::string{root} + "/tmp";
    ::mkdir(a.ws.c_str(), 0755);
    ::mkdir(sess_tmp.c_str(), 0755);
    for (const char* f : {"/.env", "/pin.txt"}) {
        const int fd = ::open((a.ws + f).c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
        if (fd >= 0) { (void)!::write(fd, "secret\n", 7); ::close(fd); }
    }

    // the session, as jibe builds it: the host tree, its own /tmp, the pin ro.
    // it delegates what the harness's command setup needs, as the harness sees the host.
    auto cmd_host = host;
    cmd_host.mount_namespaces = false;
    cmd_host.cgroups = cgroup::Availability::absent;
    const auto cmd_plan = compile(tree(a).enter_tree().seal(), cmd_host);
    CHECK(cmd_plan.has_value());
    const SetupNeeds needs = cmd_plan ? setup_needs(cmd_plan->plan) : SetupNeeds{};
    auto session = Policy<Draft>{}
                       .dev_bind("/", "/")
                       .proc_fs("/proc", ProcView::ptraceable)
                       .bind(sess_tmp, "/tmp")
                       .bind_try(a.ws + "/pin.txt", a.ws + "/pin.txt", /*ro=*/true)
                       .command_tree(tree(a).seal(), kTreeFd)
                       .delegate(needs.namespaces, needs.caps)
                       .syscall_profile(SyscallPolicy::everything())   // as jibe's: Landlock is the harness's wall
                       .seal();
    auto c = compile(session, host);
    CHECK(c.has_value());
    if (c) {
        const char* args[] = {self, "harness", a.ws.c_str(), a.self_dir.c_str(), nullptr};
        Command cmd{self, args, nullptr};
        auto sp = spawn(c->plan, cmd);
        CHECK(sp.has_value());
        if (sp) {
            int st = 0;
            ::waitpid(sp->pid, &st, 0);
            const int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
            if (code != 0) std::fprintf(stderr, "  tree_test: code %d (1x: the view, 2x: the harness, 3x: a pty, 4x: a late secret read)\n", code);
            CHECK(code == 0);
            // the command's /tmp file landed in the session's /tmp.
            CHECK(::access((sess_tmp + "/from_command").c_str(), F_OK) == 0);
        }
    }
    std::string cmd = "rm -rf ";
    cmd += root;
    (void)!std::system(cmd.c_str());
#endif
    return finish("tree_test");
}
