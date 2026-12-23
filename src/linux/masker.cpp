// what the masker keeps once it answers: CAP_SYS_ADMIN in the session's user namespace, an empty
// read-only view, one socket, and six syscalls. a caller that was taken over can blank files in
// trees whose commands it already controls, and nothing else: the kernel refuses a target
// outside those trees, and there is no request to uncover one.
#include "mudbin/plan/masker.hpp"

#include "masker.hpp"

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

namespace mud {
namespace {

constexpr long kOpenTree = 428, kMoveMount = 429, kFsopen = 430, kFsconfig = 431, kFsmount = 432,
               kMountSetattr = 442;
constexpr const char *kMask = "/mask", *kFolderMask = "/folder";
constexpr int kAnswerMs = 10'000;   // two syscalls of work: past this it is stuck

#if defined(__x86_64__)
constexpr std::uint32_t kArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
constexpr std::uint32_t kArch = AUDIT_ARCH_AARCH64;
#elif defined(__i386__)
constexpr std::uint32_t kArch = AUDIT_ARCH_I386;
#endif

union OneFd {
    char buf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr align;
};

struct msghdr one_fd_message(struct iovec& byte, OneFd& control) {
    struct msghdr m{};
    m.msg_iov = &byte;
    m.msg_iovlen = 1;
    m.msg_control = control.buf;
    m.msg_controllen = sizeof control.buf;
    return m;
}

// an empty view of our own: an unreadable file and folder on a read-only tmpfs. 0 or an errno.
int enter_empty_view() {
    constexpr long kCloexec = 1, kNamespace = 2;   // FSOPEN_/FSMOUNT_CLOEXEC, FSMOUNT_NAMESPACE
    constexpr long kCreate = 6;                    // FSCONFIG_CMD_CREATE
    const long fs = ::syscall(kFsopen, "tmpfs", kCloexec);
    if (fs < 0 || ::syscall(kFsconfig, fs, kCreate, nullptr, nullptr, 0) < 0) return errno;
    const long view = ::syscall(kFsmount, fs, kCloexec | kNamespace, 0);
    if (view < 0 || ::syscall(SYS_setns, view, CLONE_NEWNS) < 0) return errno;
    // mode 0: "permission denied", as the kernel says for any file that is not yours to read.
    const long file = ::syscall(SYS_openat, AT_FDCWD, kMask, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0);
    if (file < 0) return errno;
    const long epoch[4] = {0, 0, 0, 0};
    if (::syscall(SYS_utimensat, file, nullptr, epoch, 0) < 0) return errno;
    if (::syscall(SYS_mkdirat, AT_FDCWD, kFolderMask, 0) < 0 ||
        ::syscall(SYS_utimensat, AT_FDCWD, kFolderMask, epoch, 0) < 0) return errno;
    if (::close(static_cast<int>(file)) < 0) return errno;
    // rdonly, nosuid, nodev, noexec: each copy of the mask inherits them.
    const struct { std::uint64_t set, clear, propagation, userns_fd; } attr{0xf, 0, 0, 0};
    return ::syscall(kMountSetattr, AT_FDCWD, "/", 0, &attr, sizeof attr) < 0 ? errno : 0;
}

int keep_sys_admin_only() {
    struct __user_cap_header_struct h{_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2]{};
    d[0].effective = d[0].permitted = 1u << CAP_SYS_ADMIN;
    return ::syscall(SYS_capset, &h, d) < 0 ? errno : 0;
}

int allow_six_calls() {
    constexpr std::uint16_t kLoad = BPF_LD | BPF_W | BPF_ABS, kEqual = BPF_JMP | BPF_JEQ | BPF_K,
                            kReturn = BPF_RET | BPF_K;
    static constexpr struct sock_filter prog[] = {
        {kLoad, 0, 0, offsetof(struct seccomp_data, arch)},
        {kEqual, 0, 7, kArch},
        {kLoad, 0, 0, offsetof(struct seccomp_data, nr)},
        {kEqual, 6, 0, SYS_recvmsg},
        {kEqual, 5, 0, static_cast<std::uint32_t>(kOpenTree)},
        {kEqual, 4, 0, static_cast<std::uint32_t>(kMoveMount)},
        {kEqual, 3, 0, SYS_write},
        {kEqual, 2, 0, SYS_close},
        {kEqual, 1, 0, SYS_exit_group},
        {kReturn, 0, 0, SECCOMP_RET_KILL_PROCESS},
        {kReturn, 0, 0, SECCOMP_RET_ALLOW},
    };
    const struct sock_fprog p{std::size(prog), const_cast<struct sock_filter*>(prog)};
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return errno;
    return ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) < 0 ? errno : 0;
}

int confine() {
    // a ^C meant for the program in front must not take the masks' maker with it.
    const std::uint64_t every = ~0ull;
    if (::syscall(SYS_rt_sigprocmask, SIG_BLOCK, &every, nullptr, sizeof every) < 0) return errno;
    if (const int e = enter_empty_view()) return e;
    if (const int e = keep_sys_admin_only()) return e;
    if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0) return errno;
    return allow_six_calls();
}

int cover_with(const char* with, int target) {
    constexpr long kClone = 1;                       // OPEN_TREE_CLONE
    constexpr long kEmptyFrom = 0x4, kEmptyTo = 0x40;   // MOVE_MOUNT_[FT]_EMPTY_PATH
    const long mask = ::syscall(kOpenTree, AT_FDCWD, with, kClone | O_CLOEXEC);
    if (mask < 0) return errno;
    const int e = ::syscall(kMoveMount, mask, "", target, "", kEmptyFrom | kEmptyTo) < 0 ? errno : 0;
    ::syscall(SYS_close, mask);
    return e;
}

int cover(int target) {
    const int e = cover_with(kMask, target);
    return e == EINVAL ? cover_with(kFolderMask, target) : e;   // what a file over a folder gets, among others
}

// one request. false: the other end is gone.
bool serve(int socket) {
    char byte = 0;
    struct iovec iov{&byte, 1};
    OneFd control{};
    struct msghdr m = one_fd_message(iov, control);
    const long n = ::syscall(SYS_recvmsg, socket, &m, MSG_CMSG_CLOEXEC);
    if (n < 0) return errno == EINTR;
    if (n == 0) return false;
    int target = -1;
    if (const struct cmsghdr* c = CMSG_FIRSTHDR(&m);
        c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(sizeof target))
        std::memcpy(&target, CMSG_DATA(c), sizeof target);
    const int answer = target < 0 || (m.msg_flags & MSG_CTRUNC) ? EINVAL : cover(target);
    if (target >= 0) ::syscall(SYS_close, target);
    return ::syscall(SYS_write, socket, &answer, sizeof answer) == static_cast<long>(sizeof answer);
}

}  // namespace

[[noreturn]] void detail::run_masker(int socket) {
    const int ready = confine();
    bool going = ::syscall(SYS_write, socket, &ready, sizeof ready) == static_cast<long>(sizeof ready) && ready == 0;
    while (going) going = serve(socket);
    for (;;) ::syscall(SYS_exit_group, 0);
}

Status Masker::mask(BorrowedFd file) {
    const auto gone = [&](int err) {
        socket_.reset();
        return std::unexpected(Error{Errc::io_error, "masker: no answer", err});
    };
    if (!socket_.valid()) return gone(EPIPE);
    char byte = 'm';
    struct iovec iov{&byte, 1};
    OneFd control{};
    struct msghdr m = one_fd_message(iov, control);
    struct cmsghdr* c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    const int fd = file.get();
    std::memcpy(CMSG_DATA(c), &fd, sizeof fd);
    ssize_t n;
    do n = ::sendmsg(socket_.get(), &m, MSG_NOSIGNAL);
    while (n < 0 && errno == EINTR);
    if (n != 1) return gone(errno);
    struct pollfd p{socket_.get(), POLLIN, 0};
    int ready;
    do ready = ::poll(&p, 1, kAnswerMs);
    while (ready < 0 && errno == EINTR);
    if (ready <= 0) return gone(ready == 0 ? ETIMEDOUT : errno);
    int answer = 0;
    do n = ::recv(socket_.get(), &answer, sizeof answer, 0);
    while (n < 0 && errno == EINTR);
    if (n != static_cast<ssize_t>(sizeof answer)) return gone(n < 0 ? errno : EPIPE);
    if (answer != 0) return std::unexpected(Error{Errc::permission_denied, "masker: refused", answer});
    return {};
}

}  // namespace mud
