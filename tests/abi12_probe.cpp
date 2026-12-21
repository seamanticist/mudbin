// abi12_probe -- host-only probe for Landlock ABI 12 and design C (not a ctest).
//
// Part T (design C): a session-like process builds a command tree, a harness-like
// process (no caps, Landlock with namespace/capability allowlists) forks commands
// that copy the tree with open_tree(OPEN_TREE_NAMESPACE) and setns into it, from an
// attached path and from a detached fd. Inside: the view (E3), the cost (E4), then
// a guest layer that allows no namespace and no capability (A1).
// Part M (A3): which namespaces and capabilities mudbin's per-command setup needs
// under a mountless harness layer, by removing one member at a time.
//
// Run as a normal user on Linux >= 7.4:  ./abi12_probe   (exit 0 = no FAIL lines)

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include "mudbin/plan/compile.hpp"
#include "mudbin/plan/spawn.hpp"
#include "mudbin/policy/profiles.hpp"

using u64 = std::uint64_t;

namespace ll {
constexpr long kCreate = 444, kAddRule = 445, kRestrict = 446;
struct RulesetAttr { u64 fs, net, scoped, quiet_fs, quiet_net, quiet_scoped, permissions; };
struct PathBeneath { u64 allowed; std::int32_t fd; } __attribute__((packed));
struct PermAttr { u64 permissions, allowed, quiet; };   // namespace and capability rules
constexpr u64 kFsAll = (1ull << 17) - 1;
constexpr u64 kFsRead = (1ull << 0) | (1ull << 2) | (1ull << 3);   // execute, read file, read dir
constexpr u64 kFsMakeBlock = 1ull << 11;
// rights valid on a non-directory: execute, write, read, truncate, ioctl_dev.
constexpr u64 kFsFile = (1ull << 0) | (1ull << 1) | (1ull << 2) | (1ull << 14) | (1ull << 15);
constexpr u64 kPermNs = 1ull << 0, kPermCap = 1ull << 1;
constexpr int kRulePath = 1, kRuleNs = 3, kRuleCap = 4;
constexpr unsigned kRestrictNoNewPrivs = 1u << 4;
}  // namespace ll

namespace k {
constexpr long kOpenTree = 428, kFsopen = 430, kClone3 = 435;
constexpr unsigned kTreeClone = 1, kTreeNamespace = 2;
constexpr unsigned kAtRecursive = 0x8000, kAtEmptyPath = 0x1000;
constexpr u64 kNewNs = 0x00020000, kNewCgroup = 0x02000000, kNewUts = 0x04000000,
              kNewIpc = 0x08000000, kNewUser = 0x10000000, kNewPid = 0x20000000,
              kNewNet = 0x40000000, kNewTime = 0x00000080;
constexpr u64 kAllNs = kNewNs | kNewCgroup | kNewUts | kNewIpc | kNewUser | kNewPid | kNewNet | kNewTime;
constexpr int kLastCap = 40;
constexpr const char* kCapNames[] = {
    "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID",
    "SETPCAP", "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW",
    "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT",
    "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD",
    "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG",
    "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE"};
constexpr std::pair<u64, const char*> kNsNames[] = {
    {kNewUser, "USER"}, {kNewNs, "NS"}, {kNewPid, "PID"}, {kNewUts, "UTS"},
    {kNewIpc, "IPC"}, {kNewCgroup, "CGROUP"}, {kNewNet, "NET"}, {kNewTime, "TIME"}};
constexpr u64 cap(int c) { return 1ull << c; }
}  // namespace k

namespace {

int g_fail = 0;

void ok(bool good, const char* what, int err = 0) {
    if (good) std::printf("  ok    %s\n", what);
    else {
        ++g_fail;
        if (err) std::printf("  FAIL  %s (%s)\n", what, std::strerror(err));
        else std::printf("  FAIL  %s\n", what);
    }
    std::fflush(stdout);
}

// rc < 0 with errno == want.
void denied(long rc, int want, const char* what) {
    const int e = errno;
    char line[256];
    std::snprintf(line, sizeof line, "%s -> %s", what, rc < 0 ? std::strerror(e) : "succeeded");
    ok(rc < 0 && e == want, line);
}

bool write_file(const char* path, const char* text) {
    const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const auto n = static_cast<ssize_t>(std::strlen(text));
    const bool good = ::write(fd, text, static_cast<std::size_t>(n)) == n;
    ::close(fd);
    return good;
}

bool map_self(uid_t u, gid_t g) {
    char buf[64];
    if (!write_file("/proc/self/setgroups", "deny")) return false;
    std::snprintf(buf, sizeof buf, "%u %u 1", u, u);
    if (!write_file("/proc/self/uid_map", buf)) return false;
    std::snprintf(buf, sizeof buf, "%u %u 1", g, g);
    return write_file("/proc/self/gid_map", buf);
}

struct Layer {
    u64 fs{0};
    std::vector<std::pair<int, u64>> paths;   // O_PATH fd, rights
    u64 ns_allow{0}, cap_allow{0};
    bool permissions{true};
};

// 0 or errno.
int enforce(const Layer& l) {
    ll::RulesetAttr attr{};
    attr.fs = l.fs;
    attr.permissions = l.permissions ? (ll::kPermNs | ll::kPermCap) : 0;
    const long rs = ::syscall(ll::kCreate, &attr, sizeof attr, 0);
    if (rs < 0) return errno;
    const int fd = static_cast<int>(rs);
    for (const auto& [pfd, rights] : l.paths) {
        ll::PathBeneath pb{rights & l.fs, pfd};
        if (::syscall(ll::kAddRule, fd, ll::kRulePath, &pb, 0) < 0) { const int e = errno; ::close(fd); return e; }
    }
    if (l.permissions && l.ns_allow) {
        ll::PermAttr a{ll::kPermNs, l.ns_allow, 0};
        if (::syscall(ll::kAddRule, fd, ll::kRuleNs, &a, 0) < 0) { const int e = errno; ::close(fd); return e; }
    }
    if (l.permissions && l.cap_allow) {
        ll::PermAttr a{ll::kPermCap, l.cap_allow, 0};
        if (::syscall(ll::kAddRule, fd, ll::kRuleCap, &a, 0) < 0) { const int e = errno; ::close(fd); return e; }
    }
    const long r = ::syscall(ll::kRestrict, fd, ll::kRestrictNoNewPrivs);
    const int e = errno;
    ::close(fd);
    return r < 0 ? e : 0;
}

int opath(const char* p) { return ::open(p, O_PATH | O_CLOEXEC); }

bool drop_all_caps() {
    struct { std::uint32_t version; int pid; } hdr{0x20080522, 0};
    struct { std::uint32_t eff, perm, inh; } data[2]{};
    return ::syscall(SYS_capset, &hdr, data) == 0;
}

// a read-only bind keeps the flags the kernel locked on the source mount.
bool remount_ro(const char* dst) {
    struct statvfs sv{};
    if (::statvfs(dst, &sv) != 0) return false;
    unsigned long f = MS_REMOUNT | MS_BIND | MS_RDONLY;
    if (sv.f_flag & ST_NOSUID) f |= MS_NOSUID;
    if (sv.f_flag & ST_NODEV) f |= MS_NODEV;
    if (sv.f_flag & ST_NOEXEC) f |= MS_NOEXEC;
    if (sv.f_flag & ST_NOATIME) f |= MS_NOATIME;
    if (sv.f_flag & ST_NODIRATIME) f |= MS_NODIRATIME;
    if (sv.f_flag & ST_RELATIME) f |= MS_RELATIME;
    return ::mount(nullptr, dst, nullptr, f, nullptr) == 0;
}

double now_us() {
    timespec t{};
    ::clock_gettime(CLOCK_MONOTONIC, &t);
    return static_cast<double>(t.tv_sec) * 1e6 + static_cast<double>(t.tv_nsec) / 1e3;
}

int entries(const char* dir) {
    DIR* d = ::opendir(dir);
    if (!d) return -1;
    int n = 0;
    while (dirent* e = ::readdir(d))
        if (std::strcmp(e->d_name, ".") != 0 && std::strcmp(e->d_name, "..") != 0) ++n;
    ::closedir(d);
    return n;
}

// ---- part T: a command entering the tree ---------------------------------------

struct Source { const char* label; const char* path; int fd; };

int command(const Source& src, uid_t uid, gid_t gid) {
    std::printf(" command, tree from %s\n", src.label);
    if (::unshare(CLONE_NEWUSER) != 0) { ok(false, "unshare(USER) under the harness layer", errno); return g_fail; }
    ok(map_self(uid, gid), "id maps written");
    const int uts = ::open("/proc/self/ns/uts", O_RDONLY | O_CLOEXEC);   // for the setns check later

    const unsigned flags = k::kTreeNamespace | k::kAtRecursive | O_CLOEXEC;
    const auto copy = [&] {
        return src.fd >= 0 ? ::syscall(k::kOpenTree, src.fd, "", flags | k::kAtEmptyPath)
                           : ::syscall(k::kOpenTree, AT_FDCWD, src.path, flags);
    };
    constexpr int kRounds = 200;
    const double t0 = now_us();
    for (int i = 0; i < kRounds; ++i) { const long f = copy(); if (f >= 0) ::close(static_cast<int>(f)); }
    const double per_copy = (now_us() - t0) / kRounds;
    const long ns = copy();
    ok(ns >= 0, "E1 open_tree(OPEN_TREE_NAMESPACE | AT_RECURSIVE)", ns < 0 ? errno : 0);
    if (ns < 0) return g_fail;
    const double t1 = now_us();
    const int sr = ::setns(static_cast<int>(ns), CLONE_NEWNS);
    const double t_setns = now_us() - t1;
    ok(sr == 0, "E1 setns(CLONE_NEWNS)", sr ? errno : 0);
    if (sr != 0) return g_fail;
    std::printf("  E4    open_tree copy %.1f us (mean of %d), setns %.1f us\n", per_copy, kRounds, t_setns);

    char cwd[256] = {};
    ok(::getcwd(cwd, sizeof cwd) && std::strcmp(cwd, "/") == 0, "E3 cwd is the tree's root");
    struct stat a{}, b{};
    ok(::stat("/", &a) == 0 && ::stat("/..", &b) == 0 && a.st_ino == b.st_ino && a.st_dev == b.st_dev,
       "E3 /.. is / (no way above the tree)");
    denied(::access("/etc", F_OK), ENOENT, "E3 /etc absent");
    denied(::access("/dev/mem", F_OK), ENOENT, "E3 /dev/mem absent");
    const pid_t p = ::fork();
    if (p == 0) { ::execl("/usr/bin/true", "true", nullptr); ::_exit(127); }
    int st = 0;
    ::waitpid(p, &st, 0);
    ok(WIFEXITED(st) && WEXITSTATUS(st) == 0, "E3 /usr/bin/true runs in the tree");
    int f = ::open("/ws/new.txt", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    ok(f >= 0, "E3 workspace writable", f < 0 ? errno : 0);
    if (f >= 0) ::close(f);
    const int n = entries("/ws/secret");
    std::printf("  info  mask /ws/secret: %s\n", n == 0 ? "empty" : n < 0 ? std::strerror(errno) : "HAS ENTRIES");
    ok(n <= 0 && ::access("/ws/secret/key.txt", F_OK) != 0, "E3 masked file not reachable");
    denied(::open("/ws/pin.txt", O_WRONLY | O_CLOEXEC), EROFS, "E3 pin write");
    // the copy is foreign, so its mounts are MNT_LOCKED: can_umount refuses with EINVAL before any LSM.
    denied(::umount2("/ws/secret", MNT_DETACH), EINVAL, "E3 umount of a mask (locked)");
    f = ::open("/tmp/x", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    ok(f >= 0, "E3 /tmp writable", f < 0 ? errno : 0);
    if (f >= 0) ::close(f);
    struct statfs sf{};
    if (::statfs("/tmp", &sf) == 0)
        std::printf("  info  /tmp size %llu KiB\n",
                    static_cast<unsigned long long>(sf.f_blocks) * static_cast<unsigned long long>(sf.f_bsize) / 1024);
    f = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
    ok(f >= 0, "E3 /dev/null writable", f < 0 ? errno : 0);
    if (f >= 0) ::close(f);

    // controls: the capability and namespace work before the guest layer.
    std::printf("  info  /proc in the tree: %s\n", ::access("/proc", F_OK) == 0 ? "present" : "absent (not bound in this tree)");
    ok(::chroot(".") == 0, "A1 control: chroot(.) works before the guest layer", errno);

    Layer guest;   // no filesystem rights handled: only namespaces and capabilities
    const int e = enforce(guest);
    ok(e == 0, "A1 guest layer allowing no namespace and no capability", e);
    denied(::chroot("."), EPERM, "A1 chroot(.) (CAP_SYS_CHROOT)");
    denied(::unshare(CLONE_NEWUSER), EPERM, "A1 unshare(USER)");
    struct { u64 flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup; } ca{};
    ca.flags = k::kNewUser;
    ca.exit_signal = SIGCHLD;
    const long c3 = ::syscall(k::kClone3, &ca, sizeof ca);
    if (c3 == 0) ::_exit(0);
    if (c3 > 0) ::waitpid(static_cast<pid_t>(c3), nullptr, 0);
    denied(c3, EPERM, "A1 clone3(USER)");
    denied(::syscall(k::kOpenTree, AT_FDCWD, "/", k::kTreeNamespace | k::kAtRecursive), EPERM, "A1 open_tree(NAMESPACE)");
    denied(::syscall(k::kOpenTree, AT_FDCWD, "/tmp", k::kTreeClone), EPERM, "A1 open_tree(CLONE)");
    denied(::syscall(k::kFsopen, "tmpfs", 0), EPERM, "A1 fsopen(tmpfs)");
    if (uts >= 0) denied(::setns(uts, CLONE_NEWUTS), EPERM, "A1 setns(UTS)");
    return g_fail;
}

// The session-like process: builds the tree, then runs the harness and its commands.
int session(const char* root, uid_t uid, gid_t gid) {
    char ws[512], stage[512], p[600];
    std::snprintf(ws, sizeof ws, "%s/ws", root);
    std::snprintf(stage, sizeof stage, "%s/stage", root);
    if (::unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0 || !map_self(uid, gid)) { ok(false, "session namespaces", errno); return g_fail; }
    if (::mount("none", "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) { ok(false, "rprivate", errno); return g_fail; }

    bool built = ::mount("tmpfs", stage, "tmpfs", 0, "size=1m,mode=0755") == 0;
    for (const char* d : {"usr", "ws", "tmp", "dev"}) {
        std::snprintf(p, sizeof p, "%s/%s", stage, d);
        built = built && ::mkdir(p, 0755) == 0;
    }
    std::snprintf(p, sizeof p, "%s/usr", stage);
    built = built && ::mount("/usr", p, nullptr, MS_BIND | MS_REC, nullptr) == 0 && remount_ro(p);
    for (const char* top : {"/bin", "/lib", "/lib64", "/sbin"}) {
        char target[256] = {};
        std::snprintf(p, sizeof p, "%s%s", stage, top);
        if (::readlink(top, target, sizeof target - 1) > 0) built = built && ::symlink(target, p) == 0;
        else if (::access(top, F_OK) == 0)
            built = built && ::mkdir(p, 0755) == 0 && ::mount(top, p, nullptr, MS_BIND | MS_REC, nullptr) == 0 && remount_ro(p);
    }
    std::snprintf(p, sizeof p, "%s/ws", stage);
    built = built && ::mount(ws, p, nullptr, MS_BIND, nullptr) == 0;
    std::snprintf(p, sizeof p, "%s/ws/secret", stage);
    built = built && ::mount("tmpfs", p, "tmpfs", MS_RDONLY, "size=4k,mode=0555") == 0;
    char pin[600];
    std::snprintf(pin, sizeof pin, "%s/pin.txt", ws);
    std::snprintf(p, sizeof p, "%s/ws/pin.txt", stage);
    built = built && ::mount(pin, p, nullptr, MS_BIND, nullptr) == 0 && remount_ro(p);
    std::snprintf(p, sizeof p, "%s/tmp", stage);
    built = built && ::mount("tmpfs", p, "tmpfs", 0, "size=8m,mode=01777") == 0;
    std::snprintf(p, sizeof p, "%s/dev/null", stage);
    const int t = ::open(p, O_CREAT | O_WRONLY | O_CLOEXEC, 0666);
    if (t >= 0) ::close(t);
    built = built && ::mount("/dev/null", p, nullptr, MS_BIND, nullptr) == 0;
    ok(built, "session built the command tree", built ? 0 : errno);
    if (!built) return g_fail;

    const long detached = ::syscall(k::kOpenTree, AT_FDCWD, stage, k::kTreeClone | k::kAtRecursive);
    ok(detached >= 0, "session took a detached copy (OPEN_TREE_CLONE)", detached < 0 ? errno : 0);

    // grants the harness carries for its commands; inode-based, so each bound root is named.
    std::snprintf(p, sizeof p, "%s/tmp", stage);
    Layer harness;
    harness.fs = ll::kFsAll;
    harness.paths = {{opath("/"), ll::kFsRead}, {opath("/usr"), ll::kFsRead}, {opath("/proc"), ll::kFsAll},
                     {opath("/dev/null"), ll::kFsFile}, {opath(ws), ll::kFsAll}, {opath(stage), ll::kFsRead},
                     {opath(p), ll::kFsAll}};
    for (const char* top : {"/lib", "/lib64", "/bin", "/sbin"})
        if (const int fd = opath(top); fd >= 0) harness.paths.push_back({fd, ll::kFsRead});
    harness.ns_allow = k::kNewUser | k::kNewNs;
    harness.cap_allow = k::cap(21) | k::cap(18);   // SYS_ADMIN (open_tree, setns), SYS_CHROOT (setns)

    const auto run = [&](const Source& s) {
        const pid_t h = ::fork();
        if (h == 0) {
            g_fail = 0;
            if (!drop_all_caps()) { ok(false, "harness dropped its capabilities", errno); ::_exit(1); }
            const int e = enforce(harness);
            if (e) { ok(false, "harness layer", e); ::_exit(1); }
            ::_exit(command(s, uid, gid));
        }
        int st = 0;
        ::waitpid(h, &st, 0);
        g_fail += WIFEXITED(st) ? WEXITSTATUS(st) : 1;
    };
    run({"an attached path (b)", stage, -1});
    ::umount2(stage, MNT_DETACH);   // the detached copy must not depend on the staging mount
    if (detached >= 0) run({"a detached fd (a), staging unmounted", nullptr, static_cast<int>(detached)});
    return g_fail;
}

// ---- part M: what mudbin's command setup needs --------------------------------

bool trial(const mud::Plan& plan, u64 ns_allow, u64 cap_allow, bool quiet) {
    const pid_t t = ::fork();
    if (t == 0) {
        Layer harness;
        harness.fs = ll::kFsMakeBlock;   // any handled fs right denies mounts: mudbin goes mountless
        harness.paths = {};
        harness.ns_allow = ns_allow;
        harness.cap_allow = cap_allow;
        if (enforce(harness)) ::_exit(2);
        const char* argv[] = {"/usr/bin/true", nullptr};
        const char* envp[] = {nullptr};
        mud::Command cmd{"/usr/bin/true", argv, envp};
        auto sp = mud::spawn(plan, cmd);
        if (!sp) {
            if (!quiet)
                std::printf("        spawn: %.*s (%s)\n", static_cast<int>(sp.error().mechanism.size()),
                            sp.error().mechanism.data(), std::strerror(sp.error().sys_errno));
            ::_exit(1);
        }
        int st = 0;
        ::waitpid(sp->pid, &st, 0);
        if (!quiet && !(WIFEXITED(st) && WEXITSTATUS(st) == 0))
            std::printf("        guest status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st));
        ::_exit(WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : 1);
    }
    int st = 0;
    ::waitpid(t, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

void print_set(const char* label, u64 ns, u64 caps) {
    std::printf("  %s namespaces:", label);
    for (const auto& [bit, name] : k::kNsNames) if (ns & bit) std::printf(" %s", name);
    std::printf("; capabilities:");
    for (int cp = 0; cp <= k::kLastCap; ++cp) if (caps & k::cap(cp)) std::printf(" CAP_%s", k::kCapNames[cp]);
    std::printf("\n");
}

// setup_needs(plan) must be enough (the command runs) and minimal (without any one member it does not).
void verify(const mud::Plan& plan, const char* label) {
    std::printf(" plan: %s\n", label);
    const auto needs = mud::setup_needs(plan);
    const u64 ns = needs.namespaces.bits(), caps = needs.caps.bits();
    print_set("setup_needs", ns, caps);
    ok(trial(plan, k::kAllNs, (1ull << (k::kLastCap + 1)) - 1, false), "M control: runs with everything allowed");
    ok(trial(plan, ns, caps, false), "M enough: runs with exactly setup_needs");
    for (const auto& [bit, name] : k::kNsNames) {
        if (!(ns & bit)) continue;
        char line[96];
        std::snprintf(line, sizeof line, "M minimal: fails without namespace %s", name);
        ok(!trial(plan, ns & ~bit, caps, true), line);
    }
    for (int cp = 0; cp <= k::kLastCap; ++cp) {
        if (!(caps & k::cap(cp))) continue;
        char line[96];
        std::snprintf(line, sizeof line, "M minimal: fails without CAP_%s", k::kCapNames[cp]);
        ok(!trial(plan, ns, caps & ~k::cap(cp), true), line);
    }
}

int measure() {
    using namespace mud::literals;
    auto host = mud::probe_host();
    host.mount_namespaces = false;   // as under jibe's harness
    std::printf("  info  host: user %d pid %d net %d uts %d ipc %d cgroupns %d cgroups %d\n", host.user_namespaces,
                host.pid_namespaces, host.net_namespaces, host.uts_namespaces, host.ipc_namespaces,
                host.cgroup_namespaces, static_cast<int>(host.cgroups));
    const auto base = [] {
        auto d = mud::Policy<mud::Draft>{}.ro_bind("/usr", "/usr");
        for (const char* p : {"/lib", "/lib64", "/bin"}) d = std::move(d).bind_try(p, p);
        return std::move(d).workdir("/").new_session().die_with_parent();
    };
    auto brokered = mud::profiles::compiler();
    brokered.notify(41);   // socket: the plan installs a listener; true never calls it
    struct Case { const char* label; mud::Result<mud::Compiled> c; };
    Case cases[] = {
        {"network None", mud::compile(base().syscall_profile(mud::profiles::compiler()).seal(), host)},
        {"network Full (proxied netns, jibe's default)",
         mud::compile(base().connect("", 0).proxied_netns(3128)
                          .syscall_profile(mud::profiles::compiler_with_network()).seal(), host)},
        {"memory limit (cgroup when delegated)",
         mud::compile(base().memory(256_MB).syscall_profile(mud::profiles::compiler()).seal(), host)},
        {"broker (seccomp listener)", mud::compile(base().syscall_profile(brokered).seal(), host)},
        {"hostname", mud::compile(base().hostname("box").syscall_profile(mud::profiles::compiler()).seal(), host)},
        {"own uid/gid set", mud::compile(base().uid(::getuid()).gid(::getgid())
                                             .syscall_profile(mud::profiles::compiler()).seal(), host)},
    };
    for (auto& c : cases) {
        if (!c.c) { ok(false, c.label); continue; }
        verify(c.c->plan, c.label);
    }
    return g_fail;
}

int in_child(int (*fn)()) {
    std::fflush(stdout);
    const pid_t c = ::fork();
    if (c == 0) ::_exit(fn());
    int st = 0;
    ::waitpid(c, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

}  // namespace

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);   // children leave with _exit
    utsname u{};
    ::uname(&u);
    const long abi = ::syscall(ll::kCreate, nullptr, 0, 1);
    std::printf("abi12_probe: kernel %s, Landlock ABI %ld\n", u.release, abi);
    if (abi < 12) { std::printf("needs Landlock ABI 12 (Linux 7.4)\n"); return 2; }

    char root[] = "/tmp/mud-abi12-XXXXXX";
    if (!::mkdtemp(root)) return 2;
    static char s_root[sizeof root];
    std::memcpy(s_root, root, sizeof root);
    char p[600];
    for (const char* d : {"ws", "ws/secret", "stage"}) {
        std::snprintf(p, sizeof p, "%s/%s", root, d);
        ::mkdir(p, 0755);
    }
    for (const char* f : {"ws/secret/key.txt", "ws/pin.txt"}) {
        std::snprintf(p, sizeof p, "%s/%s", root, f);
        const int fd = ::open(p, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
        if (fd >= 0) { (void)!::write(fd, "x\n", 2); ::close(fd); }
    }
    static uid_t s_uid = ::getuid();
    static gid_t s_gid = ::getgid();

    std::printf("== T: design C under a harness layer (namespaces USER|NS, caps SYS_ADMIN|SYS_CHROOT)\n");
    int fails = in_child([] { return session(s_root, s_uid, s_gid); });
    std::printf("== M: setup_needs(plan) is enough and minimal, under a mountless harness layer\n");
    fails += in_child([] { return measure(); });

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::printf("== %s (%d FAIL)\n", fails ? "FAILED" : "ok", fails);
    return fails ? 1 : 0;
}
