#pragma once

namespace mud::detail {

// the proc maker's whole life, in a process of its own: see run_helper.
[[noreturn]] void run_proc_maker(int socket);

// from a command's setup, inside its view (`view`, a mount namespace of its own): a /proc of its
// own processes, at /proc. 0 or an errno. usable after a fork.
[[nodiscard]] int request_proc(int socket, int view);

}  // namespace mud::detail
