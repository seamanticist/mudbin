#pragma once

namespace mud::detail {

// the masker's whole life, in a process of its own. says 0 on `socket` once it is confined, or
// the errno of what failed, then answers requests until the last other end closes.
[[noreturn]] void run_masker(int socket);

}  // namespace mud::detail
