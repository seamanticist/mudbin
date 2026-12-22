// netlink messages built on the stack, for the setup path (post-fork: no
// allocation). Attributes are 4-byte aligned (NLA_ALIGN); nests are closed by
// patching their length. A message that does not fit sets `overflow`, and the
// caller refuses to send it.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace mud::nl {

inline constexpr std::uint16_t kRequest = 0x1, kAck = 0x4, kExcl = 0x200, kCreate = 0x400, kAppend = 0x800;
inline constexpr std::uint16_t kMsgError = 2;

struct Buf {
    alignas(4) unsigned char data[8192];   // both nftables tables go in one batch
    std::size_t len = 0;
    bool overflow = false;

    void* reserve(std::size_t n) {
        const std::size_t padded = (n + 3) & ~std::size_t{3};
        if (overflow || len + padded > sizeof data) { overflow = true; return nullptr; }
        void* p = data + len;
        std::memset(p, 0, padded);
        len += padded;
        return p;
    }
    void put(const void* src, std::size_t n) {
        if (void* p = reserve(n)) std::memcpy(p, src, n);
    }
    // nlmsghdr; returns the header's offset for end_msg.
    std::size_t begin_msg(std::uint16_t type, std::uint16_t flags, std::uint32_t seq) {
        const std::size_t at = len;
        struct { std::uint32_t len; std::uint16_t type, flags; std::uint32_t seq, pid; } h{0, type, flags, seq, 0};
        put(&h, sizeof h);
        return at;
    }
    void end_msg(std::size_t at) { patch_len32(at, len - at); }
    void attr(std::uint16_t type, const void* payload, std::size_t n) {
        const std::uint16_t total = static_cast<std::uint16_t>(4 + n);
        const std::uint16_t hdr[2] = {total, type};
        if (void* p = reserve(4 + n)) {
            std::memcpy(p, hdr, sizeof hdr);
            if (n) std::memcpy(static_cast<unsigned char*>(p) + 4, payload, n);
        }
    }
    void attr_str(std::uint16_t type, const char* s) { attr(type, s, std::strlen(s) + 1); }
    void attr_u32(std::uint16_t type, std::uint32_t v) { attr(type, &v, sizeof v); }
    // big-endian u32, as nftables wants every integer attribute
    void attr_be32(std::uint16_t type, std::uint32_t v) {
        const unsigned char b[4] = {static_cast<unsigned char>(v >> 24), static_cast<unsigned char>(v >> 16),
                                    static_cast<unsigned char>(v >> 8), static_cast<unsigned char>(v)};
        attr(type, b, sizeof b);
    }
    std::size_t nest(std::uint16_t type) {
        const std::size_t at = len;
        attr(static_cast<std::uint16_t>(type | 0x8000), nullptr, 0);   // NLA_F_NESTED
        return at;
    }
    void end_nest(std::size_t at) {
        if (overflow) return;
        const std::uint16_t n = static_cast<std::uint16_t>(len - at);
        std::memcpy(data + at, &n, sizeof n);
    }

  private:
    void patch_len32(std::size_t at, std::size_t n) {
        if (overflow) return;
        const std::uint32_t v = static_cast<std::uint32_t>(n);
        std::memcpy(data + at, &v, sizeof v);
    }
};

}  // namespace mud::nl
