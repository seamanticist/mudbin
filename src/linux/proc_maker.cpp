// gives a command a /proc of its own processes. a command's setup is under its spawner's
// landlock, which refuses every mount.
//
// a request is two namespaces, never a mount: whose processes, and into which view. so all a
// caller that was taken over can have is a /proc, at /proc, of processes it may already trace,
// in a view that is not the session's own. the view is entered before anything of the command
// runs, one fixed path is resolved there, and nothing is loaded or read.
//
// it keeps CAP_SYS_ADMIN and CAP_SYS_CHROOT (setns) in the session's user namespace, and twelve syscalls.
#include "proc_maker.hpp"

#include "helper.hpp"

#include <cerrno>
#include <cstdint>

#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "mudbin/plan/proc_covers.hpp"

namespace mud::detail {
namespace {

constexpr long kClone = 1, kRecursive = 0x8000, kEmptyPath = 0x1000;   // OPEN_TREE_CLONE, AT_*
constexpr long kEmptyFrom = 0x4;                                       // MOVE_MOUNT_F_EMPTY_PATH
constexpr const char* kEmptyFile = "/empty";

// set once, before the first request, in a process that has one thread.
int g_room = -1, g_bare_proc = -1;
struct ::stat g_session_view{};

// this process's own namespaces, without needing a /proc.
int own_namespace(unsigned long which) {
    const long self = ::syscall(SYS_pidfd_open, ::syscall(SYS_getpid), 0);
    if (self < 0) return -1;
    const int ns = ::ioctl(static_cast<int>(self), which, 0);   // any other argument is EINVAL
    const int e = errno;
    ::syscall(SYS_close, self);
    errno = e;
    return ns;
}
constexpr unsigned long kGetMountNs = _IO(0xFF, 3), kGetPidNs = _IO(0xFF, 5);   // PIDFD_GET_*_NAMESPACE

// a detached /proc of `processes` (-1: our own). hidepid: only what the reader may trace.
long new_proc(int processes) {
    constexpr long kCloexec = 1, kSetString = 1, kSetFd = 5, kCreate = 6;   // FS*_CLOEXEC, FSCONFIG_*
    const long fs = ::syscall(kFsopen, "proc", kCloexec);
    if (fs < 0) return -1;
    long proc = -1;
    if ((processes < 0 || ::syscall(kFsconfig, fs, kSetFd, "pidns", nullptr, processes) == 0) &&
        ::syscall(kFsconfig, fs, kSetString, "hidepid", "ptraceable", 0) == 0 &&
        ::syscall(kFsconfig, fs, kCreate, nullptr, nullptr, 0) == 0)
        proc = ::syscall(kFsmount, fs, kCloexec, kMountHardened & ~1ull);
    const int e = errno;
    ::syscall(SYS_close, fs);
    errno = e;
    return proc;
}

int attach(long from, int dir, const char* at) {
    return ::syscall(kMoveMount, from, "", dir, at, kEmptyFrom) < 0 ? errno : 0;
}

// the entries no guest should read or write, and /proc/sys read-only. on the detached mount, so
// the command never has it without them.
int cover_leaks(long proc) {
    const auto cover_one = [proc](const char* leak) {
        const long cover = ::syscall(kOpenTree, AT_FDCWD, kEmptyFile, kClone | O_CLOEXEC);
        if (cover < 0) return errno;
        const int e = attach(cover, static_cast<int>(proc), leak);
        ::syscall(SYS_close, cover);
        return e == ENOENT ? 0 : e;   // this kernel has no such entry
    };
    for (const char* leak : kProcReadLeaks) if (const int e = cover_one(leak)) return e;
    for (const char* danger : kProcWriteDangers) if (const int e = cover_one(danger)) return e;
    const long sys = ::syscall(kOpenTree, proc, "sys", kClone | kRecursive | O_CLOEXEC);
    if (sys < 0) return errno;
    const struct { std::uint64_t set, clear, propagation, userns_fd; } attr{kMountHardened, 0, 0, 0};
    int e = ::syscall(kMountSetattr, sys, "", kEmptyPath | kRecursive, &attr, sizeof attr) < 0 ? errno : 0;
    if (e == 0) e = attach(sys, static_cast<int>(proc), "sys");
    ::syscall(SYS_close, sys);
    return e;
}

// the kernel makes a /proc only for someone who already sees one without covers. it is here,
// where nobody else is, so the session's own can keep its covers.
int furnish() {
    if (::syscall(SYS_mkdirat, AT_FDCWD, "/proc", 0755) < 0) return errno;
    if (const int e = attach(g_bare_proc, AT_FDCWD, "/proc")) return e;
    ::syscall(SYS_close, g_bare_proc);
    const long file = ::syscall(SYS_openat, AT_FDCWD, kEmptyFile, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0444);
    if (file < 0) return errno;
    ::syscall(SYS_close, file);
    g_room = own_namespace(kGetMountNs);
    return g_room < 0 ? errno : 0;
}

int give_proc(const int* fds) {
    const int processes = fds[0], view = fds[1];
    // never the session's own view: there it would be a mount made for a guest that may not mount.
    struct ::stat st{};
    if (::syscall(SYS_fstat, view, &st) < 0) return errno;
    if (st.st_dev == g_session_view.st_dev && st.st_ino == g_session_view.st_ino) return EPERM;
    const long proc = new_proc(processes);
    if (proc < 0) return errno;
    int e = cover_leaks(proc);
    if (e == 0 && ::syscall(SYS_setns, view, CLONE_NEWNS) < 0) e = errno;
    else if (e == 0) {
        e = attach(proc, AT_FDCWD, "/proc");
        // it must not stay in a command's view, nor answer from there.
        if (::syscall(SYS_setns, g_room, CLONE_NEWNS) < 0) ::syscall(SYS_exit_group, 1);
    }
    ::syscall(SYS_close, proc);
    return e;
}

constexpr std::uint32_t kCalls[] = {
    SYS_recvmsg, SYS_fstat, static_cast<std::uint32_t>(kFsopen), static_cast<std::uint32_t>(kFsconfig),
    static_cast<std::uint32_t>(kFsmount), static_cast<std::uint32_t>(kOpenTree),
    static_cast<std::uint32_t>(kMountSetattr), static_cast<std::uint32_t>(kMoveMount), SYS_setns,
    SYS_sendto, SYS_close, SYS_exit_group};
constexpr Role kProcMaker{1u << CAP_SYS_ADMIN | 1u << CAP_SYS_CHROOT, kCalls, furnish, give_proc, 3, true};

}  // namespace

[[noreturn]] void run_proc_maker(int socket) {
    int failed = 0;
    const int view = own_namespace(kGetMountNs);
    if (view < 0 || ::syscall(SYS_fstat, view, &g_session_view) < 0) failed = errno;
    if (view >= 0) ::syscall(SYS_close, view);
    if (!failed && (g_bare_proc = static_cast<int>(new_proc(-1))) < 0) failed = errno;
    if (failed) {
        (void)::write(socket, &failed, sizeof failed);
        for (;;) ::syscall(SYS_exit_group, 0);
    }
    run_helper(kProcMaker, socket);
}

int request_proc(int socket, int view) {
    const int processes = own_namespace(kGetPidNs);
    if (processes < 0) return errno;
    int answer[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, answer) != 0) return errno;
    const int fds[3] = {processes, view, answer[1]};
    int e = send_fds(socket, fds) ? 0 : errno;
    ::close(answer[1]);   // a helper that dies closes the only other one
    ::close(processes);
    if (e == 0 && (e = read_answer(answer[0])) < 0) e = errno;
    ::close(answer[0]);
    return e;
}

}  // namespace mud::detail
