#include "helper.hpp"

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstring>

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

namespace mud::detail {
namespace {

#if defined(__x86_64__)
constexpr std::uint32_t kArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
constexpr std::uint32_t kArch = AUDIT_ARCH_AARCH64;
#elif defined(__i386__)
constexpr std::uint32_t kArch = AUDIT_ARCH_I386;
#endif

struct Message {
    char byte = 'r';
    struct iovec iov{&byte, 1};
    struct msghdr hdr{};
    union {
        char buf[CMSG_SPACE(kMaxRequestFds * sizeof(int))];
        struct cmsghdr align;
    } control{};
    explicit Message(std::size_t fds) {
        hdr.msg_iov = &iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = control.buf;
        hdr.msg_controllen = CMSG_SPACE(fds * sizeof(int));
    }
};

int enter_empty_view(int (*furnish)()) {
    constexpr long kCloexec = 1, kNamespace = 2;   // FSOPEN_/FSMOUNT_CLOEXEC, FSMOUNT_NAMESPACE
    constexpr long kCreate = 6;                    // FSCONFIG_CMD_CREATE
    const long fs = ::syscall(kFsopen, "tmpfs", kCloexec);
    if (fs < 0 || ::syscall(kFsconfig, fs, kCreate, nullptr, nullptr, 0) < 0) return errno;
    const long view = ::syscall(kFsmount, fs, kCloexec | kNamespace, 0);
    if (view < 0) return errno;
    if (::syscall(SYS_setns, view, CLONE_NEWNS) < 0) return errno;
    ::syscall(SYS_close, fs);
    ::syscall(SYS_close, view);
    if (const int e = furnish()) return e;
    const struct { std::uint64_t set, clear, propagation, userns_fd; } attr{kMountHardened, 0, 0, 0};
    return ::syscall(kMountSetattr, AT_FDCWD, "/", 0, &attr, sizeof attr) < 0 ? errno : 0;
}

int keep_caps(std::uint32_t caps) {
    struct __user_cap_header_struct h{_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2]{};
    d[0].effective = d[0].permitted = caps;
    return ::syscall(SYS_capset, &h, d) < 0 ? errno : 0;
}

int allow_only(std::span<const std::uint32_t> calls) {
    constexpr std::uint16_t kLoad = BPF_LD | BPF_W | BPF_ABS, kEqual = BPF_JMP | BPF_JEQ | BPF_K,
                            kReturn = BPF_RET | BPF_K;
    constexpr std::size_t kMax = 16;
    if (calls.size() > kMax) return E2BIG;
    struct sock_filter prog[kMax + 6];
    std::size_t n = 0;
    prog[n++] = {kLoad, 0, 0, offsetof(struct seccomp_data, arch)};
    prog[n++] = {kEqual, 1, 0, kArch};
    prog[n++] = {kReturn, 0, 0, SECCOMP_RET_KILL_PROCESS};
    prog[n++] = {kLoad, 0, 0, offsetof(struct seccomp_data, nr)};
    // a match jumps over the calls left and the kill.
    for (std::size_t k = 0; k < calls.size(); ++k)
        prog[n++] = {kEqual, static_cast<std::uint8_t>(calls.size() - k), 0, calls[k]};
    prog[n++] = {kReturn, 0, 0, SECCOMP_RET_KILL_PROCESS};
    prog[n++] = {kReturn, 0, 0, SECCOMP_RET_ALLOW};
    const struct sock_fprog p{static_cast<unsigned short>(n), prog};
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return errno;
    return ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) < 0 ? errno : 0;
}

int confine(const Role& role) {
    // a ^C meant for the program in front must not take its helpers with it.
    const std::uint64_t every = ~0ull;
    if (::syscall(SYS_rt_sigprocmask, SIG_BLOCK, &every, nullptr, sizeof every) < 0) return errno;
    if (const int e = enter_empty_view(role.furnish)) return e;
    if (const int e = keep_caps(role.caps)) return e;
    if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0) return errno;
    return allow_only(role.syscalls);
}

// `to` may come from the asker: sendto takes nothing but a socket, so it cannot be a file that
// acts on what a privileged writer writes, and it does not wait.
bool answer_on(int to, int answer) {
    return ::syscall(SYS_sendto, to, &answer, sizeof answer, MSG_NOSIGNAL | MSG_DONTWAIT, nullptr, 0) ==
           static_cast<long>(sizeof answer);
}

// one request. false: the other end is gone.
bool serve(const Role& role, int socket) {
    Message m{kMaxRequestFds};
    const long n = ::syscall(SYS_recvmsg, socket, &m.hdr, MSG_CMSG_CLOEXEC);
    if (n < 0) return errno == EINTR;
    if (n == 0) return false;
    int fds[kMaxRequestFds] = {-1, -1, -1};
    int count = 0;
    if (const struct cmsghdr* c = CMSG_FIRSTHDR(&m.hdr);
        c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && c->cmsg_len >= CMSG_LEN(0)) {
        count = static_cast<int>((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        if (count > kMaxRequestFds) count = kMaxRequestFds;
        std::memcpy(fds, CMSG_DATA(c), static_cast<std::size_t>(count) * sizeof(int));
    }
    const bool right = count == role.fd_count && !(m.hdr.msg_flags & MSG_CTRUNC);
    const int answer = right ? role.serve(fds) : EINVAL;
    // with nowhere to answer, the asker sees its end close.
    const int to = !role.answer_on_last_fd ? socket : right ? fds[count - 1] : -1;
    const bool told = to >= 0 && answer_on(to, answer);
    for (int k = 0; k < count; ++k) ::syscall(SYS_close, fds[k]);
    return told || role.answer_on_last_fd;   // one asker that left is not the end
}

}  // namespace

[[noreturn]] void run_helper(const Role& role, int socket) {
    const int ready = confine(role);
    bool going = answer_on(socket, ready) && ready == 0;
    while (going) going = serve(role, socket);
    for (;;) ::syscall(SYS_exit_group, 0);
}

bool send_fds(int socket, std::span<const int> fds) {
    if (fds.empty() || fds.size() > static_cast<std::size_t>(kMaxRequestFds)) { errno = EINVAL; return false; }
    Message m{fds.size()};
    struct cmsghdr* c = CMSG_FIRSTHDR(&m.hdr);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(fds.size() * sizeof(int));
    std::memcpy(CMSG_DATA(c), fds.data(), fds.size() * sizeof(int));
    ssize_t n;
    do n = ::sendmsg(socket, &m.hdr, MSG_NOSIGNAL);
    while (n < 0 && errno == EINTR);
    return n == 1;
}

int read_answer(int socket) {
    struct pollfd p{socket, POLLIN, 0};
    int ready;
    do ready = ::poll(&p, 1, kHelperAnswerMs);
    while (ready < 0 && errno == EINTR);
    if (ready <= 0) {
        if (ready == 0) errno = ETIMEDOUT;
        return -1;
    }
    int answer = 0;
    ssize_t n;
    do n = ::recv(socket, &answer, sizeof answer, 0);
    while (n < 0 && errno == EINTR);
    if (n != static_cast<ssize_t>(sizeof answer)) {
        if (n >= 0) errno = EPIPE;
        return -1;
    }
    return answer;
}

}  // namespace mud::detail
