// mudbin: hide a file in the command trees while commands run.
//
// landlock only allows, so "the folder but not this file" costs a rule per neighbour and breaks
// ordinary work beside it. a mount hides exactly one file, but a guest under landlock cannot
// mount. Policy::masker starts a process beside the guest that can: it takes a descriptor and
// covers that file (or folder) with an empty one nobody can read. it cannot uncover, takes no path, and its
// own view is empty. see src/linux/masker.cpp for what it keeps.
#pragma once

#include <utility>

#include "mudbin/core/error.hpp"
#include "mudbin/core/fd.hpp"

namespace mud {

// the guest's end of the socket. a request that gets no clear answer closes it, so a late
// answer cannot be taken for the next request's: from then on every request fails.
class Masker {
  public:
    explicit Masker(OwnedFd socket) : socket_(std::move(socket)) {}

    bool valid() const { return socket_.valid(); }

    // `file`: opened through a command tree's descriptor (O_PATH is enough). commands running
    // in that tree and later ones see the mask; what they already opened stays open.
    [[nodiscard]] Status mask(BorrowedFd file);

  private:
    OwnedFd socket_;
};

}  // namespace mud
