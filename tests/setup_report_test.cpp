// setup_report_test -- the parent's side of spawn()'s setup report, over a plain socketpair.
//
// The setup limit used to cover only the first message. With a network that is the proxy
// listener, sent before the mounts, so a setup that hung on a dead mount blocked spawn() for
// good. The timer here has always run out: what was sent must still be read, and what was not
// must end the wait at once.

#include "harness.hpp"

#include <cstring>

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../src/linux/setup_report.hpp"

using namespace mud;
using namespace mud::test;

namespace {

// `len` bytes with one descriptor attached, as the child sends them.
bool send_with_fd(int to, const char* bytes, std::size_t len, int fd) {
    struct iovec iov{const_cast<char*>(bytes), len};
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u{};
    struct msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof u.buf;
    struct cmsghdr* cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof fd);
    std::memcpy(CMSG_DATA(cm), &fd, sizeof fd);
    return ::sendmsg(to, &msg, 0) == static_cast<ssize_t>(len);
}

struct Pair {
    int parent{-1}, child{-1};
    Pair() {
        int s[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, s) == 0) parent = s[0], child = s[1];
    }
    Pair(const Pair&) = delete;
    Pair& operator=(const Pair&) = delete;
    ~Pair() {
        ::close(parent);
        if (child >= 0) ::close(child);
    }
    void hang_up() {
        ::close(child);
        child = -1;
    }
};

constexpr char kListener[11] = {'P', 0x34, 0x12, 7};

}  // namespace

int main() {
    const int null = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    CHECK(null >= 0);
    Pair rung;   // stands for a timer that has run out: readable from the start
    CHECK(::write(rung.child, "x", 1) == 1);
    const int past = rung.parent;

    {   // nothing at all
        Pair p;
        CHECK(detail::receive_setup(p.parent, false, past).timed_out);
        CHECK(detail::receive_setup(p.parent, true, past).timed_out);
    }
    {   // the listener, then silence: the case that blocked for good
        Pair p;
        CHECK(send_with_fd(p.child, kListener, sizeof kListener, null));
        const auto r = detail::receive_setup(p.parent, true, past);
        CHECK(r.timed_out);
        CHECK(r.proxy_fd >= 0);   // the caller still has it to close
        CHECK(r.proxy_port == 0x1234);
        CHECK(r.proxy_netns_ino == 7);
        ::close(r.proxy_fd);
    }
    {   // the listener, then the exec closes the socket
        Pair p;
        CHECK(send_with_fd(p.child, kListener, sizeof kListener, null));
        p.hang_up();
        const auto r = detail::receive_setup(p.parent, true, past);
        CHECK(!r.timed_out);
        CHECK(r.bytes == 0);
        CHECK(r.proxy_fd >= 0);
        ::close(r.proxy_fd);
    }
    {   // the listener, then the broker's
        Pair p;
        CHECK(send_with_fd(p.child, kListener, sizeof kListener, null));
        CHECK(send_with_fd(p.child, "L", 1, null));
        const auto r = detail::receive_setup(p.parent, true, past);
        CHECK(!r.timed_out);
        CHECK(r.bytes == 1);
        CHECK(r.proxy_fd >= 0);
        CHECK(r.notify_fd >= 0);
        ::close(r.proxy_fd);
        ::close(r.notify_fd);
    }
    {   // a failure report where a listener was expected
        Pair p;
        detail::SetupFailure f{};
        f.code = 3;
        f.sys_errno = EPERM;
        std::strcpy(f.mech, "unshare");
        CHECK(::write(p.child, &f, sizeof f) == static_cast<ssize_t>(sizeof f));
        const auto r = detail::receive_setup(p.parent, true, past);
        CHECK(!r.timed_out);
        CHECK(r.bytes == static_cast<long>(sizeof f));
        CHECK(r.failure.sys_errno == EPERM);
        CHECK(std::strcmp(r.failure.mech, "unshare") == 0);
        CHECK(r.proxy_fd == -1);
        CHECK(r.notify_fd == -1);
    }
    ::close(null);
    return finish("setup_report_test");
}
