// mudbin: which file, not which name.
//
// a path can be made to name another file at any moment; the pair of device and inode cannot
// while the file exists. used where a rule must not land on a file however it is called.
#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace mud {

struct FileId {
    std::uint64_t dev{0};   // st_dev
    std::uint64_t ino{0};   // st_ino
    friend constexpr auto operator<=>(const FileId&, const FileId&) = default;
};

// the i-th id of a packed array inside a plan, which promises no alignment.
inline FileId id_at(std::span<const std::byte> packed, std::size_t i) {
    FileId id;
    std::memcpy(&id, packed.data() + i * sizeof id, sizeof id);
    return id;
}

// is `want` among `count` ids sorted ascending? `at(i)` gives the i-th.
template <class At>
constexpr bool sorted_contains(At at, std::size_t count, FileId want) {
    std::size_t lo = 0, hi = count;
    while (lo < hi) {
        const std::size_t mid = lo + (hi - lo) / 2;
        const FileId got = at(mid);
        if (got == want) return true;
        if (got < want) lo = mid + 1;
        else hi = mid;
    }
    return false;
}

namespace detail {
// evidence: small model (every sorted set of ids over dev and ino in 0..2, against every id)
constexpr bool sorted_contains_laws() {
    for (unsigned set = 0; set < 1u << 9; ++set) {
        FileId ids[9];
        std::size_t n = 0;
        for (unsigned k = 0; k < 9; ++k)
            if (set & (1u << k)) ids[n++] = FileId{k / 3, k % 3};
        for (unsigned k = 0; k < 9; ++k)
            if (sorted_contains([&](std::size_t i) { return ids[i]; }, n, FileId{k / 3, k % 3}) !=
                ((set & (1u << k)) != 0))
                return false;
    }
    return true;
}
static_assert(sorted_contains_laws());
}  // namespace detail

}  // namespace mud
