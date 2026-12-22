#pragma once

// what the child tells spawn() before its exec, read by the parent. up to two messages: the
// proxy listener ('P', sent first when the plan opens one), then the broker's listener, a
// failure report, or EOF once the guest runs. one deadline covers all of it.

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <ctime>

#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>

namespace mud::detail {

// the child's failure report. it writes these bytes as they are: same process image.
struct SetupFailure {
    int stage;  // 0 = setup, 1 = exec
    int code;
    int sys_errno;
    char mech[32];
};

struct SetupReport {
    bool timed_out{false};
    long bytes{0};          // of the last message; 0 = EOF, the guest runs
    SetupFailure failure{};
    int notify_fd{-1};
    int proxy_fd{-1}, dns_fd{-1}, proxy6_fd{-1}, dns6_fd{-1};
    std::uint16_t proxy_port{0};
    std::uint64_t proxy_netns_ino{0};
};

inline std::int64_t monotonic_ms() {
    struct timespec t{};
    ::clock_gettime(CLOCK_MONOTONIC, &t);
    return std::int64_t{t.tv_sec} * 1000 + t.tv_nsec / 1'000'000;
}

// false when nothing arrived on `fd` by `deadline` (monotonic_ms). what is already there counts.
inline bool readable_by(int fd, std::int64_t deadline) {
    for (;;) {
        const std::int64_t left = deadline - monotonic_ms();
        struct pollfd p{fd, POLLIN, 0};
        const int r = ::poll(&p, 1, left > 0 ? static_cast<int>(left) : 0);
        if (r > 0) return true;
        if (r == 0) return false;
        if (errno != EINTR) return true;   // let the read report it
    }
}

// read the child's report. `proxied`: the plan opens a proxy listener, so a 'P' may come first.
inline SetupReport receive_setup(int fd, bool proxied, std::int64_t deadline) {
    SetupReport out;
    if (!readable_by(fd, deadline)) {
        out.timed_out = true;
        return out;
    }
    // peek at the bytes alone: asking for the descriptors too would install a copy of each,
    // which nobody would ever close.
    if (proxied) {
        char tag[11] = {};
        ssize_t pn;
        do pn = ::recv(fd, tag, sizeof tag, MSG_PEEK);
        while (pn < 0 && errno == EINTR);
        if (pn == sizeof tag && tag[0] == 'P') {
            struct iovec piov{tag, sizeof tag};
            union {
                char buf[CMSG_SPACE(4 * sizeof(int))];
                struct cmsghdr align;
            } pu{};
            struct msghdr pmsg{};
            pmsg.msg_iov = &piov;
            pmsg.msg_iovlen = 1;
            pmsg.msg_control = pu.buf;
            pmsg.msg_controllen = sizeof pu.buf;
            do pn = ::recvmsg(fd, &pmsg, MSG_CMSG_CLOEXEC);
            while (pn < 0 && errno == EINTR);
            if (pn == sizeof tag && !(pmsg.msg_flags & MSG_CTRUNC))
                if (struct cmsghdr* cm = CMSG_FIRSTHDR(&pmsg);
                    cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                    (cm->cmsg_len == CMSG_LEN(sizeof(int)) || cm->cmsg_len == CMSG_LEN(2 * sizeof(int)) ||
                     cm->cmsg_len == CMSG_LEN(4 * sizeof(int)))) {
                    int got[4] = {-1, -1, -1, -1};
                    std::memcpy(got, CMSG_DATA(cm), cm->cmsg_len - CMSG_LEN(0));
                    out.proxy_fd = got[0];
                    out.dns_fd = got[1];
                    out.proxy6_fd = got[2];
                    out.dns6_fd = got[3];
                    out.proxy_port = static_cast<std::uint16_t>(
                        (static_cast<unsigned char>(tag[1])) |
                        (static_cast<unsigned char>(tag[2]) << 8));
                    for (int k = 0; k < 8; ++k)
                        out.proxy_netns_ino |= static_cast<std::uint64_t>(
                                                   static_cast<unsigned char>(tag[3 + k]))
                                               << (8 * k);
                }
            // the mounts come after the listener, and they are what can hang.
            if (!readable_by(fd, deadline)) {
                out.timed_out = true;
                return out;
            }
        }
    }
    struct iovec iov{&out.failure, sizeof out.failure};
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u{};
    struct msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof u.buf;
    ssize_t n;
    do n = ::recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    while (n < 0 && errno == EINTR);
    out.bytes = n;
    // exactly one SCM_RIGHTS message carrying one fd is ever sent, so check that header fully
    // instead of walking a list. a truncated control buffer dropped the fd: treat as none.
    if (n > 0 && !(msg.msg_flags & MSG_CTRUNC))
        if (struct cmsghdr* cm = CMSG_FIRSTHDR(&msg);
            cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
            cm->cmsg_len == CMSG_LEN(sizeof(int)))
            std::memcpy(&out.notify_fd, CMSG_DATA(cm), sizeof(int));
    return out;
}

}  // namespace mud::detail
