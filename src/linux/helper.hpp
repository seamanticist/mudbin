#pragma once

// what the processes beside a guest have in common (masker.cpp, proc_maker.cpp): each does one
// thing the guest may not, on request. shared code, never a shared process: a helper holds
// only what its own job needs.

#include <cstdint>
#include <span>

namespace mud::detail {

inline constexpr long kOpenTree = 428, kMoveMount = 429, kFsopen = 430, kFsconfig = 431, kFsmount = 432,
                      kMountSetattr = 442;
inline constexpr std::uint64_t kMountHardened = 0xf;   // rdonly, nosuid, nodev, noexec
inline constexpr int kMaxRequestFds = 3;
inline constexpr int kHelperAnswerMs = 10'000;   // microseconds of work: past this it is stuck

struct Role {
    std::uint32_t caps;                        // 1 << CAP_*
    std::span<const std::uint32_t> syscalls;   // all it may call once it answers
    int (*furnish)();                          // puts what the job needs into its empty view
    // one request with exactly `fd_count` descriptors (closed by the caller). 0 or an errno.
    int (*serve)(const int* fds);
    int fd_count;
    bool answer_on_last_fd;   // else on the socket itself
};

// the helper's whole life, in a process of its own: an empty read-only view, its capabilities,
// not dumpable, its syscalls. says 0 on `socket` once all of that holds, or the errno of what
// failed, then answers requests until the last other end closes.
[[noreturn]] void run_helper(const Role& role, int socket);

// the asking side, usable after a fork. false with errno.
[[nodiscard]] bool send_fds(int socket, std::span<const int> fds);
// an answer: 0 or the helper's errno, -1 with errno when none came in time.
[[nodiscard]] int read_answer(int socket);

}  // namespace mud::detail
