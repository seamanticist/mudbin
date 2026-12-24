// tree_test -- a command enters the tree its session built, under a Landlock harness.
//
// The shape jibe runs: a session (mount-capable setup) builds a command tree and
// hands it over in fd 3 (Policy::command_tree). Its guest, the "harness", puts
// itself under Landlock ABI 12 with exactly setup_needs() of the command plan,
// then spawns a command compiled with enter_tree(). The command copies the tree
// and runs in it; this checks what it sees, and that a secret made while commands run is hidden
// from them without breaking what they do beside it.

#include "harness.hpp"
#include "../src/linux/helper.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <string>

#if defined(__linux__)
#include <dirent.h>
#include <fcntl.h>
#include <pty.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "mudbin/plan/compile.hpp"
#include "mudbin/plan/masker.hpp"
#include "mudbin/plan/spawn.hpp"
#include "mudbin/policy/profiles.hpp"

using namespace mud;
using namespace mud::test;

#if defined(__linux__)
namespace {

constexpr int kHandedTree = 3, kMaskerFd = 4, kProcMakerFd = 6, kTreeFd = 5;   // kTreeFd: the tree inside the first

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
// a read-only pin, a /proc for each command, and the session's /tmp.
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
        .proc_fs("/proc", ProcView::per_command)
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

// A /proc of the command's own processes: the numbers agree, nobody else is in it, what no guest
// should read or write is covered, and there is one. 0, or a code.
int own_proc() {
    const auto read_some = [](const char* path) {
        char b[16];
        const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        const long n = fd < 0 ? -1 : ::read(fd, b, sizeof b);
        if (fd >= 0) ::close(fd);
        return n;
    };
    const std::string me = std::to_string(::getpid());
    char link[32]{};
    if (::readlink("/proc/self", link, sizeof link - 1) < 0 || me != link) return 90;
    if (read_some(("/proc/" + me + "/status").c_str()) <= 0 || read_some("/proc/meminfo") <= 0) return 91;
    if (DIR* d = ::opendir("/proc")) {
        int others = 0;
        while (const dirent* e = ::readdir(d)) others += e->d_name[0] >= '0' && e->d_name[0] <= '9' && me != e->d_name;
        ::closedir(d);
        if (others != 0) return 92;
    } else return 92;
    if (read_some("/proc/kallsyms") > 0 || read_some("/proc/kcore") > 0) return 93;
    if (::open("/proc/sysrq-trigger", O_WRONLY | O_CLOEXEC) >= 0) return 94;
    if (read_some("/proc/sys/kernel/osrelease") <= 0) return 95;
    struct statvfs fs{};
    if (::statvfs("/proc/sys", &fs) != 0 || !(fs.f_flag & ST_RDONLY)) return 98;
    const int comm = ::open("/proc/self/comm", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (comm < 0) return 96;
    ::close(comm);
    std::ifstream mounts("/proc/self/mountinfo");
    int at_proc = 0;
    for (std::string line; std::getline(mounts, line);) at_proc += line.find(" /proc ") != std::string::npos;
    return at_proc == 1 ? 0 : 97;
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
    if (const int p = own_proc()) return p;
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
    bool ok = rule(::open("/", O_PATH | O_CLOEXEC), kRead) &&
              rule(kTreeFd, kRead | (1ull << 1) | (1ull << 14)) &&   // write: a command's own /proc has no other rule (tree_grants)
              rule(::open(a.ws.c_str(), O_PATH | O_CLOEXEC), (1ull << 17) - 1) &&
              rule(::open("/tmp", O_PATH | O_CLOEXEC), (1ull << 17) - 1) &&
              rule(::open("/proc", O_PATH | O_CLOEXEC), (1ull << 17) - 1) &&
              rule(::open("/dev/null", O_PATH | O_CLOEXEC), kFile) &&
              rule(::openat(kTreeFd, "dev", O_PATH | O_CLOEXEC), kFile | kRead);
    struct Perm { std::uint64_t perms, allowed, quiet; };
    const Perm ns{1, needs.namespaces.bits(), 0},
        caps{2, needs.caps.bits() | Caps::of(cap_num::dac_read_search).bits(), 0};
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

// Secrets made while commands run (late.pem, a/key), hidden by the masker. Pipes carry the turns:
// kIn is waited on, kOut says "done".
constexpr int kIn = 8, kOut = 9;
void wait_turn() { char c; (void)!::read(kIn, &c, 1); }
void end_turn() { (void)!::write(kOut, "x", 1); }

// refused as any file that is not yours to read, not shown as an empty one.
bool hidden(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd >= 0) ::close(fd);
    return fd < 0 && errno == EACCES;
}

// What a command may do beside a secret, and may not do to it. 0, or the code of what went wrong.
int beside(const Args& a, const std::string& tag) {
    const auto at = [&](const char* n) { return a.ws + n; };
    const std::string made = a.ws + "/" + tag, from = made + "-from", to = made + "-to";
    put(made, "new");
    if (!holds(made, "new")) return 40;
    if (::mkdir(from.c_str(), 0700) != 0 || ::mkdir(to.c_str(), 0700) != 0) return 41;
    put(from + "/f", "new");
    if (::rename((from + "/f").c_str(), (to + "/f").c_str()) != 0 || !holds(to + "/f", "new")) return 41;
    if (::rename(made.c_str(), at("/b/moved").c_str()) != 0 || !holds(at("/b/moved"), "new")) return 42;
    if (::link(at("/ok.txt").c_str(), (to + "/ok").c_str()) != 0 || !holds(to + "/ok", "fine")) return 43;

    if (!hidden(at("/late.pem")) || !hidden(at("/keys")) || !hidden(at("/keys/one"))) return 50;
    if (::link(at("/late.pem").c_str(), (to + "/x").c_str()) == 0) return 51;
    if (::rename(at("/late.pem").c_str(), (to + "/x").c_str()) == 0) return 52;
    if (::renameat2(AT_FDCWD, at("/late.pem").c_str(), AT_FDCWD, at("/ok.txt").c_str(), RENAME_EXCHANGE) == 0) return 53;
    if (::chmod(at("/late.pem").c_str(), 0600) == 0) return 55;
    // no other command's /proc has landed here, whether it started before or after.
    if (const int p = own_proc()) return p;
    // the folder above a secret may move: the mask goes with it.
    if (::rename(at("/a").c_str(), (to + "/a").c_str()) != 0) return 56;
    if (!hidden(to + "/a/key")) return 57;
    if (::rename((to + "/a").c_str(), at("/a").c_str()) != 0 || !hidden(at("/a/key"))) return 58;
    return 0;
}

int start_late(const Args& a, const char* self, const Compiled& c, const char* mode, int in, int out) {
    const char* argv[] = {self, mode, a.ws.c_str(), a.self_dir.c_str(), nullptr};
    Command cmd{self, argv, nullptr};
    cmd.tree_fd = kTreeFd;
    cmd.proc_maker_fd = kProcMakerFd;
    if (in >= 0) {
        cmd.fds[0] = {in, kIn};
        cmd.fds[1] = {out, kOut};
        cmd.fd_count = 2;
    }
    auto sp = spawn(c.plan, cmd);
    return sp ? sp->pid : -1;
}
int code_of(int pid) {
    int st = 0;
    return pid > 0 && ::waitpid(pid, &st, 0) == pid && WIFEXITED(st) ? WEXITSTATUS(st) : 25;
}

// A folder of the user's with mode 0: closed to commands, not to a harness that carries
// CAP_DAC_READ_SEARCH. So its secret is hidden before anyone opens it. 0, or a code.
int closed_folder(const Args& a, const char* self, const Compiled& plan, Masker& masker) {
    const std::string dir = a.ws + "/closed", key = dir + "/key", in_tree = key.substr(1);
    ::mkdir(dir.c_str(), 0700);
    put(key, "deep");
    ::chmod(dir.c_str(), 0);
    const OwnedFd fd{::openat(kTreeFd, in_tree.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC)};
    if (!fd.valid()) return 80;
    if (!masker.mask(fd.borrow()).has_value()) return 81;
    return code_of(start_late(a, self, plan, "opens", -1, -1));
}
int opens(const Args& a) {
    const std::string dir = a.ws + "/closed";
    if (::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) >= 0) return 82;   // no capability of its own
    if (::chmod(dir.c_str(), 0700) != 0) return 83;
    return hidden(dir + "/key") ? 0 : 84;
}

// What a harness that was taken over might ask the proc maker for: refused, and it goes on. 0, or a code.
int bad_proc_requests() {
    const auto ask = [](std::initializer_list<int> fds) {
        int answer[2];
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, answer) != 0) return 0;
        int all[detail::kMaxRequestFds], n = 0;
        for (int fd : fds) all[n++] = fd;
        all[n++] = answer[1];
        const bool sent = detail::send_fds(kProcMakerFd, {all, static_cast<std::size_t>(n)});
        ::close(answer[1]);
        const int said = sent ? detail::read_answer(answer[0]) : 0;
        ::close(answer[0]);
        return said;
    };
    const int view = ::open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC), mine = ::open("/proc/self/ns/pid", O_RDONLY | O_CLOEXEC);
    if (view < 0 || mine < 0) return 100;
    if (ask({mine, view}) != EPERM) return 101;       // jibe's own view
    if (ask({kTreeFd, view}) <= 0 || ask({kTreeFd, kTreeFd}) <= 0) return 102;   // the tree, as either
    if (ask({mine, mine}) <= 0) return 103;           // no view at all
    if (ask({mine}) != -1) return 104;                // too few: no answer, not a wrong one
    // an answer cannot be sent to a file: it takes only sockets.
    int fds[3] = {mine, view, ::open("/tmp/answer", O_CREAT | O_RDWR | O_CLOEXEC, 0600)};
    if (!detail::send_fds(kProcMakerFd, fds) || ask({mine, view}) != EPERM) return 105;
    struct stat st{};
    if (::fstat(fds[2], &st) != 0 || st.st_size != 0) return 105;
    if (::open("/proc/4/mem", O_RDWR | O_CLOEXEC) >= 0 || ::kill(4, SIGKILL) == 0 || errno != EPERM) return 106;
    char link[8]{};
    if (::readlink("/proc/self", link, sizeof link - 1) != 1 || link[0] != '2') return 107;   // its own /proc is untouched
    for (int fd : {view, mine, fds[2]}) ::close(fd);
    return 0;
}

// The harness's side: 0, or the code of what went wrong.
int late_secrets(const Args& a, const char* self, const HostCapabilities& host) {
    put(a.ws + "/ok.txt", "fine");
    for (const char* d : {"/a", "/b"}) ::mkdir((a.ws + d).c_str(), 0700);
    const auto plan = compile(tree(a).enter_tree().seal(), host);
    if (!plan) return 27;
    int go[2], done[2];
    if (::pipe2(go, O_CLOEXEC) || ::pipe2(done, O_CLOEXEC)) return 26;
    const int early = start_late(a, self, *plan, "early", go[0], done[1]);
    char c;
    if (::read(done[0], &c, 1) != 1) return 28;

    put(a.ws + "/late.pem", "late");
    put(a.ws + "/a/key", "deep");
    ::mkdir((a.ws + "/keys").c_str(), 0700);
    put(a.ws + "/keys/one", "deep");
    ::fcntl(kMaskerFd, F_SETFD, FD_CLOEXEC);
    Masker masker{OwnedFd{kMaskerFd}};
    const auto in_tree = [&](const char* n) {
        return OwnedFd{::openat(kTreeFd, (a.ws + n).c_str() + 1, O_PATH | O_NOFOLLOW | O_CLOEXEC)};
    };
    const auto mask = [&](const OwnedFd& f) {
        const auto r = masker.mask(f.borrow());
        if (!r) std::fprintf(stderr, "  %.*s: %s\n", static_cast<int>(r.error().mechanism.size()), r.error().mechanism.data(), std::strerror(r.error().sys_errno));
        return r.has_value();
    };

    // what a harness that was taken over might ask for: refused, and the masker goes on.
    if (mask(OwnedFd{::open((a.ws + "/ok.txt").c_str(), O_PATH | O_CLOEXEC)})) return 60;   // the session's own view
    // and what it might do to the masker itself: pid 3, started after us.
    if (::getpid() != 2) return 62;
    if (::open("/proc/3/mem", O_RDWR | O_CLOEXEC) >= 0 || ::open("/proc/3/ns/mnt", O_RDONLY | O_CLOEXEC) >= 0) return 62;
    if (::access("/proc/3/fd/3", F_OK) == 0) return 63;

    if (!mask(in_tree("/late.pem")) || !mask(in_tree("/a/key")) || !mask(in_tree("/keys"))) return 64;
    // another command comes and goes while the early one runs.
    if (const int r = code_of(start_late(a, self, *plan, "procs", -1, -1))) return r;
    if (::write(go[1], "x", 1) != 1) return 26;
    if (const int r = bad_proc_requests()) return r;
    if (const int r = code_of(early)) return r;                                          // running since before
    if (const int r = code_of(start_late(a, self, *plan, "later", -1, -1))) return r;

    if (const int r = closed_folder(a, self, *plan, masker)) return r;

    // the harness's own view is not covered, so it can rename and remove for a command. through
    // the tree's descriptor the read-only pin holds, and the mask follows the file.
    const auto rel = [&](const char* n) { return a.ws.substr(1) + n; };
    if (!holds(a.ws + "/late.pem", "late")) return 65;
    if (::renameat(kTreeFd, rel("/late.pem").c_str(), kTreeFd, rel("/pin.txt").c_str()) == 0) return 66;
    if (::renameat(kTreeFd, rel("/late.pem").c_str(), kTreeFd, rel("/b/named").c_str()) != 0) return 67;
    if (::faccessat(kTreeFd, rel("/b/named").c_str(), R_OK, 0) == 0) return 68;
    if (::unlinkat(kTreeFd, rel("/b/named").c_str(), 0) != 0 || ::access((a.ws + "/b/named").c_str(), F_OK) == 0) return 69;

    if (::kill(3, SIGKILL) == 0 || errno != EPERM) return 70;   // EPERM: it is there

    // a masker that is gone never looks like one that said yes, now or later.
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) return 26;
    Masker dead{OwnedFd{pair[0]}};
    ::close(pair[1]);
    const OwnedFd ok = in_tree("/ok.txt");
    if (dead.mask(ok.borrow()).has_value() || dead.valid() || dead.mask(ok.borrow()).has_value()) return 71;
    // nor does a command start without its /proc.
    const char* argv[] = {self, "procs", a.ws.c_str(), a.self_dir.c_str(), nullptr};
    Command cmd{self, argv, nullptr};
    cmd.tree_fd = kTreeFd;
    if (spawn(plan->plan, cmd)) return 108;
    int gone[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, gone) != 0) return 26;
    ::close(gone[1]);
    cmd.proc_maker_fd = gone[0];
    if (spawn(plan->plan, cmd)) return 109;
    return 0;
}

// The session's guest: confine, then run the command in the tree.
int harness(const Args& a, const char* self) {
    ::fcntl(kHandedTree, F_SETFD, FD_CLOEXEC);
    if (::openat(kHandedTree, kTreeName, O_PATH | O_DIRECTORY | O_CLOEXEC) != kTreeFd) return 20;                       // the tree was handed over
    auto host = probe_host();
    host.mount_namespaces = false;   // as under a Landlocked harness
    host.cgroups = cgroup::Availability::absent;
    // a denied file the tree does not mask: Landlock alone keeps it from being read.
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
    cmd.proc_maker_fd = kProcMakerFd;
    auto sp = spawn(c->plan, cmd);
    if (!sp) {
        std::fprintf(stderr, "  command: %.*s (%s)\n", static_cast<int>(sp.error().mechanism.size()),
                     sp.error().mechanism.data(), std::strerror(sp.error().sys_errno));
        return 23;
    }
    int ws = 0;
    ::waitpid(sp->pid, &ws, 0);
    const int seen = WIFEXITED(ws) ? WEXITSTATUS(ws) : 24;
    return seen != 0 ? seen : late_secrets(a, self, host);
}

}  // namespace
#endif

int main(int argc, char** argv) {
#if defined(__linux__)
    if (argc >= 4 && std::strcmp(argv[1], "view") == 0) return view({argv[2], argv[3]});
    if (argc >= 4 && std::strcmp(argv[1], "early") == 0) {
        end_turn();
        wait_turn();
        return beside({argv[2], argv[3]}, "early");
    }
    if (argc >= 4 && std::strcmp(argv[1], "later") == 0) return beside({argv[2], argv[3]}, "later");
    if (argc >= 4 && std::strcmp(argv[1], "opens") == 0) return opens({argv[2], argv[3]});
    if (argc >= 4 && std::strcmp(argv[1], "procs") == 0) return own_proc();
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
                       .command_tree(tree(a).seal(), kHandedTree)
                       .masker(kMaskerFd)
                       .proc_maker(kProcMakerFd)
                       .carry_cap(cap_num::dac_read_search)
                       .delegate(needs.namespaces, needs.caps)
                       .syscall_profile(SyscallPolicy::everything())   // as jibe's: Landlock is the harness's wall
                       .seal();
    auto c = compile(session, host);
    CHECK(c.has_value());
    if (c) {
        const char* args[] = {self, "harness", a.ws.c_str(), a.self_dir.c_str(), nullptr};
        Command cmd{self, args, nullptr};
        auto sp = spawn(c->plan, cmd);
        if (!sp) std::fprintf(stderr, "  session: %.*s (%s)\n", static_cast<int>(sp.error().mechanism.size()),
                              sp.error().mechanism.data(), std::strerror(sp.error().sys_errno));
        CHECK(sp.has_value());
        if (sp) {
            int st = 0;
            ::waitpid(sp->pid, &st, 0);
            const int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
            if (code != 0) std::fprintf(stderr, "  tree_test: code %d (1x: the view, 2x: the harness, 3x: a pty, 4x: work beside a late secret, 5x: the secret, 6x: the masker, 8x: a closed folder, 9x: its /proc, 10x: the proc maker)\n", code);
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
