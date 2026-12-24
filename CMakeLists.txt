cmake_minimum_required(VERSION 3.25)
project(mudbin LANGUAGES CXX VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# mudbin is built on std::expected -- Result<T> and Status are aliases for it,
# and every fallible operation returns one. a toolchain without it fails with a
# few hundred lines of "no template named 'Result'", which says nothing useful.
#
# this check exists because CI hit exactly that: Ubuntu's default clang pairs
# with a libstdc++ too old for <expected>, and the build failed deep in
# bpf/emit.cpp rather than at configure time with a sentence anyone could act
# on. -std=c++23 alone does not imply the LIBRARY has it.
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_FLAGS "-std=c++23")
check_cxx_source_compiles("
  #include <expected>
  int main() { std::expected<int, char> e{1}; return e.has_value() ? 0 : 1; }
" MUDBIN_HAS_EXPECTED)
unset(CMAKE_REQUIRED_FLAGS)
if(NOT MUDBIN_HAS_EXPECTED)
  message(FATAL_ERROR
    "this compiler's standard library has no working <expected>.\n"
    "mudbin needs it: Result<T> and Status are aliases for std::expected.\n"
    "known-good: gcc 13+, or clang 17+ built against libstdc++ 13+ or libc++ 16+.\n"
    "with clang on a distro whose default libstdc++ is older, either install a\n"
    "newer libstdc++ or add -stdlib=libc++ to CMAKE_CXX_FLAGS.")
endif()

option(MUDBIN_TESTS "build tests" ON)

# Linux only (x86_64, aarch64).
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "mudbin builds on Linux only")
endif()

add_library(mudbin STATIC
  src/bpf/emit.cpp
  src/plan/compile.cpp
  src/plan/probe.cpp
  src/linux/cgroup.cpp
  src/broker/notify.cpp
  src/core/fd.cpp
  src/linux/apply.cpp
  src/linux/spawn.cpp
  src/linux/helper.cpp
  src/linux/masker.cpp
  src/linux/proc_maker.cpp
)
target_include_directories(mudbin PUBLIC include)
target_compile_options(mudbin PRIVATE
  -Wall -Wextra -Wconversion -Wshadow -Wold-style-cast
  -fno-exceptions -fno-rtti)
# the whole point: no libseccomp, no libcap, no libmount. raw syscalls only.
target_link_libraries(mudbin PUBLIC)

add_executable(mudbin-audit tools/mudbin_audit.cpp)
target_link_libraries(mudbin-audit PRIVATE mudbin)

add_executable(mudbin-run tools/mudbin_run.cpp)
target_link_libraries(mudbin-run PRIVATE mudbin)

if(MUDBIN_TESTS)
  enable_testing()
  add_library(mudbin_test_support INTERFACE)
  target_include_directories(mudbin_test_support INTERFACE tests/support)

  function(mudbin_test name)
    add_executable(${name} tests/${name}.cpp)
    target_link_libraries(${name} PRIVATE mudbin mudbin_test_support)
    target_compile_options(${name} PRIVATE
      -Wall -Wextra -fno-exceptions -fno-rtti)
    add_test(NAME ${name} COMMAND ${name})
  endfunction()

  mudbin_test(lattice_laws_test)
  mudbin_test(fs_algebra_test)
  mudbin_test(path_shape_test)
  mudbin_test(bpf_emit_test)
  mudbin_test(policy_typestate_test)
  mudbin_test(readme_example_test)
  mudbin_test(plan_test)
  mudbin_test(mount_algebra_test)
  # masks without a mount namespace: plan checks everywhere, live attacks
  # when run under `bwrap --unshare-user --disable-userns` (CI does).
  mudbin_test(mask_landlock_test)
  mudbin_test(net_landlock_test)
  mudbin_test(stdin_eof_test)
  mudbin_test(setup_report_test)
  mudbin_test(shepherd_test)
  mudbin_test(tree_test)
  mudbin_test(redirect_test)
  # host-only probe for Landlock ABI 12 and the per-command tree; run by hand, not by ctest.
  add_executable(abi12_probe tests/abi12_probe.cpp)
  target_link_libraries(abi12_probe PRIVATE mudbin mudbin_test_support)
  target_compile_options(abi12_probe PRIVATE -Wall -Wextra -fno-exceptions -fno-rtti)
  mudbin_test(shapes_test)
  mudbin_test(compile_fuzz_test)

  # the syscall tables get an extra translation unit: it compiles the aarch64
  # profile block on whatever host is building, so those ~130 numbers are
  # actually exercised rather than just present.
  add_executable(syscall_table_test tests/syscall_table_test.cpp
                                    tests/profiles_aarch64.cpp)
  target_link_libraries(syscall_table_test PRIVATE mudbin mudbin_test_support)
  target_compile_options(syscall_table_test PRIVATE
    -Wall -Wextra -fno-exceptions -fno-rtti)
  add_test(NAME syscall_table_test COMMAND syscall_table_test)

  # the aarch64 tables have never executed -- no hardware, no cross toolchain --
  # so they get a second, INDEPENDENT check: dump what they permit and resolve
  # every number through the kernel's own header. the C++ test above shares an
  # author (and any misreading) with the tables; this does not.
  add_executable(mud_dump_aarch64 tests/dump_aarch64.cpp)
  target_link_libraries(mud_dump_aarch64 PRIVATE mudbin)
  add_test(NAME aarch64_audit
           COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/aarch64_audit.sh
                   $<TARGET_FILE:mud_dump_aarch64>)
  # the same independent check for x86_64 and i386, plus parity: the two
  # ABIs' profiles must allow the same calls by name.
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    add_executable(mud_dump_x86 tests/dump_x86.cpp)
    target_link_libraries(mud_dump_x86 PRIVATE mudbin)
    add_test(NAME x86_audit
             COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/x86_audit.sh
                     $<TARGET_FILE:mud_dump_x86>)
  endif()
  add_test(NAME mechanism_audit
           COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/mechanism_audit.sh ${CMAKE_CURRENT_SOURCE_DIR})
  mudbin_test(escape_test)
  mudbin_test(escape_corpus_test)
  mudbin_test(mount_test)
  # the embedder's path: spawn() with a caller-owned pipe and the caller's own
  # wait. this is what makes mudbin a library rather than a subprocess, so it
  # gets a test of its own.
  mudbin_test(embed_test)
  mudbin_test(cgroup_test)
  mudbin_test(broker_test)
  # the private-netns handoff: a guest in its own network namespace, and the
  # listener its setup opened there, accepted from outside.
  mudbin_test(proxy_netns_live)

  # differential conformance against the real bwrap. skips itself when bwrap
  # is not installed, because the whole point is comparing against it rather
  # than against our own idea of what it does.
  add_test(NAME conformance
           COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/conformance.sh
                   $<TARGET_FILE:mudbin-run>)
endif()
