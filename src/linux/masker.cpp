// what the masker keeps once it answers: CAP_SYS_ADMIN in the session's user namespace, an empty
// read-only view, one socket, and six syscalls. a caller that was taken over can blank files in
// trees whose commands it already controls, and nothing else: the kernel refuses a target
// outside those trees, and there is no request to uncover one.
#include "mudbin/plan/masker.hpp"

#include "helper.hpp"
#include "masker.hpp"

#include <cerrno>

#include <fcntl.h>
#include <linux/capability.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace mud {
namespace {

using namespace detail;

constexpr const char *kMask = "/mask", *kFolderMask = "/folder";

// an unreadable file and folder. mode 0: "permission denied", as for any file not yours to read.
int make_masks() {
    const long file = ::syscall(SYS_openat, AT_FDCWD, kMask, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0);
    if (file < 0) return errno;
    const long epoch[4] = {0, 0, 0, 0};
    if (::syscall(SYS_utimensat, file, nullptr, epoch, 0) < 0) return errno;
    if (::syscall(SYS_mkdirat, AT_FDCWD, kFolderMask, 0) < 0 ||
        ::syscall(SYS_utimensat, AT_FDCWD, kFolderMask, epoch, 0) < 0) return errno;
    return ::syscall(SYS_close, file) < 0 ? errno : 0;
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

int cover(const int* fds) {
    const int e = cover_with(kMask, fds[0]);
    return e == EINVAL ? cover_with(kFolderMask, fds[0]) : e;   // what a file over a folder gets, among others
}

constexpr std::uint32_t kCalls[] = {SYS_recvmsg, static_cast<std::uint32_t>(kOpenTree),
                                    static_cast<std::uint32_t>(kMoveMount), SYS_sendto, SYS_close, SYS_exit_group};
constexpr Role kMasker{1u << CAP_SYS_ADMIN, kCalls, make_masks, cover, 1, false};

}  // namespace

[[noreturn]] void detail::run_masker(int socket) { run_helper(kMasker, socket); }

Status Masker::mask(BorrowedFd file) {
    const auto gone = [&](int err) {
        socket_.reset();
        return std::unexpected(Error{Errc::io_error, "masker: no answer", err});
    };
    if (!socket_.valid()) return gone(EPIPE);
    const int fd[1] = {file.get()};
    if (!detail::send_fds(socket_.get(), fd)) return gone(errno);
    const int answer = detail::read_answer(socket_.get());
    if (answer < 0) return gone(errno);
    if (answer != 0) return std::unexpected(Error{Errc::permission_denied, "masker: refused", answer});
    return {};
}

}  // namespace mud
