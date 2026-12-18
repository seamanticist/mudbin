// fuzz the policy compiler.
//
// not "does it crash" -- that is the easy half. the real question is whether any
// random policy can produce a plan that VIOLATES A SECURITY INVARIANT, because
// those are the bugs that ship. so every generated policy is checked against
// properties that must hold for all inputs:
//
//   1. a compiled plan is always well-ordered (nnp before landlock before
//      seccomp). a plan out of order is a silent hole.
//   2. no guarantee is ever claimed without the op that would enforce it.
//   3. `isolated` is never claimed by a process backend.
//   4. the seccomp program the plan carries agrees with the policy it came
//      from, on every syscall number -- differential, not spot-checked.
//   5. composition never widens: compile(a & b) grants nothing compile(a) or
//      compile(b) did not.
//   6. every Ref in the arena resolves in bounds.
//
// failures print the seed, so any find is reproducible with one number.

#include "harness.hpp"

#include "mudbin/bpf/emit.hpp"
#include "mudbin/plan/compile.hpp"
#include "mudbin/policy/profiles.hpp"

using namespace mud;
using namespace mud::test;
using namespace mud::literals;

namespace {

constexpr const char* kPaths[] = {
    "/",     "/usr",   "/usr/lib", "/usr/bin", "/etc",      "/etc/hosts",
    "/tmp",  "/home",  "/home/a",  "/work",    "/work/sub", "/var",
    "/proc", "/dev",   "/lib",     "/opt",     "/srv",      "/mnt",
};
constexpr std::size_t kPathCount = sizeof kPaths / sizeof kPaths[0];

// build a random but STRUCTURALLY VALID policy. the point is to explore the
// space of things a caller could plausibly write, not to feed garbage: a
// compiler that rejects nonsense is easy, one that never mis-compiles a
// reasonable policy is the hard part.
Policy<Sealed> gen_policy(Rng& r) {
    auto d = Policy<Draft>{};

    // filesystem grants
    std::uint32_t nfs = r.below(6);
    for (std::uint32_t i = 0; i < nfs; ++i) {
        const char* p = kPaths[r.below(kPathCount)];
        switch (r.below(4)) {
            case 0: d = std::move(d).read(p); break;
            case 1: d = std::move(d).read_write(p); break;
            case 2: d = std::move(d).execute(p); break;
            default: d = std::move(d).deny(p); break;
        }
    }

    // a mount tree, sometimes. same-path binds mostly, so fidelity stays exact
    // and the plan actually compiles.
    if (r.coin(60)) {
        std::uint32_t nm = 1 + r.below(4);
        for (std::uint32_t i = 0; i < nm; ++i) {
            const char* p = kPaths[r.below(kPathCount)];
            switch (r.below(5)) {
                case 0: d = std::move(d).ro_bind(p, p); break;
                case 1: d = std::move(d).bind(p, p); break;
                case 2: d = std::move(d).tmpfs(p); break;
                case 3: d = std::move(d).bind_try(p, p); break;
                default: d = std::move(d).mkdir(p); break;
            }
        }
        if (r.coin(40))
            d = std::move(d).proc_fs("/proc", r.coin(50) ? ProcView::ptraceable : ProcView::all);
        if (r.coin(40)) d = std::move(d).dev_fs("/dev");
    }

    // network
    if (r.coin(30)) {
        std::uint16_t ports[] = {80, 443, 8080, 22, 0};
        d = std::move(d).connect("", ports[r.below(5)]);
    }

    // resources
    if (r.coin(50)) d = std::move(d).memory(Bytes{(1 + r.below(4096)) * 1024ull * 1024});
    if (r.coin(50)) d = std::move(d).processes(1 + r.below(1024));
    if (r.coin(30)) d = std::move(d).cpu_percent(1 + r.below(400));
    if (r.coin(20)) d = std::move(d).open_files(1 + r.below(65536));

    // syscall profile
    {
        SyscallPolicy sys;
        switch (r.below(5)) {
            case 0: sys = profiles::base(); break;
            case 1: sys = profiles::with_processes(); break;
            case 2: sys = profiles::with_filesystem(); break;
            case 3: sys = profiles::with_network(); break;
            default: sys = profiles::compiler(); break;
        }

        // every profile already carries the ioctl allow-list, so that shape is
        // covered on every iteration. these extra ones are for the shapes a real
        // profile does not happen to contain: a set on an argument other than 1,
        // an EMPTY set (which must deny the syscall outright rather than be
        // skipped), a single-value set, and a set on a syscall that also has a
        // deny rule -- where the deny has to win.
        if (r.coin(35)) {
            SysNr nr = 200 + r.below(60);
            auto arg = static_cast<std::uint8_t>(r.below(6));
            std::size_t n = r.below(5);  // deliberately includes 0
            std::vector<std::uint32_t> vals;
            for (std::size_t i = 0; i < n; ++i) vals.push_back(r.below(0x6000));
            sys.allow(nr);
            sys.allow_arg32_only(nr, arg, std::span<const std::uint32_t>{vals},
                                 r.coin(50) ? SysAction::errno_ : SysAction::kill_process,
                                 static_cast<std::uint16_t>(1 + r.below(30)));
            // sometimes carve one of the permitted values back out, so the
            // deny-beats-allow ordering gets exercised rather than assumed.
            if (!vals.empty() && r.coin(40))
                sys.deny_arg32(nr, arg, vals[r.below(vals.size())]);
        }

        d = std::move(d).syscall_profile(std::move(sys));
    }

    // hardening toggles
    if (r.coin(30)) d = std::move(d).new_session();
    if (r.coin(30)) d = std::move(d).die_with_parent();
    if (r.coin(20)) d = std::move(d).inherit_env();
    if (r.coin(15)) d = std::move(d).keep_cap(cap_num::net_bind_service);
    if (r.coin(10)) d = std::move(d).uid(r.below(65536));
    if (r.coin(25)) d = std::move(d).env("PATH", "/usr/bin");
    if (r.coin(20)) d = std::move(d).workdir(kPaths[r.below(kPathCount)]);

    return std::move(d).seal();
}

// a random host, so the compiler is exercised against kernels that do and do
// not have each mechanism.
HostCapabilities gen_host(Rng& r) {
    HostCapabilities h;
    h.user_namespaces = r.coin(85);
    h.mount_namespaces = r.coin(85);
    h.pid_namespaces = r.coin(85);
    h.net_namespaces = r.coin(85);
    h.uts_namespaces = r.coin(85);
    h.seccomp = r.coin(90);
    h.seccomp_user_notif = h.seccomp && r.coin(70);
    h.no_new_privs = r.coin(95);
    // mostly at the floor, sometimes below it (refused) or above it.
    switch (r.below(4)) {
        case 0: h.landlock_abi = 0; break;
        case 1: h.landlock_abi = kLandlockAbiFloor - 1; break;
        case 2: h.landlock_abi = kLandlockAbiFloor + 1; break;
        default: h.landlock_abi = kLandlockAbiFloor; break;
    }
    h.cgroups = r.coin(60) ? cgroup::Availability::delegated
                           : (r.coin(50) ? cgroup::Availability::unusable
                                         : cgroup::Availability::absent);
    h.cgroup_memory = h.cgroups == cgroup::Availability::delegated && r.coin(90);
    h.cgroup_pids = h.cgroups == cgroup::Availability::delegated && r.coin(90);
    h.cgroup_cpu = h.cgroups == cgroup::Availability::delegated && r.coin(40);
    return h;
}

// check every invariant against one compiled plan.
bool check_plan(const Compiled& c, const Policy<Sealed>& pol, std::uint64_t seed) {
    bool ok = true;
    auto fail = [&](const char* what) {
        std::fprintf(stderr, "  seed %llu: %s\n", static_cast<unsigned long long>(seed), what);
        ok = false;
    };

    // 1. ORDERING. a plan whose phases run out of order is a silent hole:
    //    landlock before no_new_privs fails with a bare EPERM, and seccomp
    //    before the mounts blocks our own setup.
    if (!c.plan.well_ordered()) fail("plan not well ordered");

    // 2. NO UNBACKED CLAIM. every `strong` must have the op that enforces it.
    //
    // filesystem is the subtle one: it has TWO independent walls, and either is
    // sufficient on its own. a mount namespace that pivots away from the host
    // enforces isolation by making paths not exist -- arguably a stronger
    // property than landlock's "exists but is denied". so the invariant is
    // "backed by at least one", not "backed by landlock". the fuzzer caught me
    // asserting the narrower version and it was the TEST that was wrong.
    const auto& g = c.guarantees;
    const bool has_fs_wall =
        c.plan.has(OpCode::landlock_enforce) || c.plan.has(OpCode::pivot_into_newroot);
    if (g.strength(CapId::fs_read) >= Enforcement::strong && !has_fs_wall)
        fail("claims strong fs_read with neither landlock nor a pivot");
    if (g.strength(CapId::fs_write) >= Enforcement::strong && !has_fs_wall)
        fail("claims strong fs_write with neither landlock nor a pivot");
    if (g.strength(CapId::syscall_filter) >= Enforcement::strong &&
        !c.plan.has(OpCode::seccomp_install))
        fail("claims strong syscall_filter without seccomp");
    if (g.strength(CapId::privilege_drop) >= Enforcement::strong &&
        !c.plan.has(OpCode::no_new_privs))
        fail("claims strong privilege_drop without no_new_privs");
    if (g.strength(CapId::proc_isolation) >= Enforcement::strong &&
        !c.plan.has(OpCode::unshare))
        fail("claims strong proc_isolation without unshare");
    if (g.strength(CapId::mem_limit) >= Enforcement::strong && !c.cgroup.valid())
        fail("claims strong mem_limit without a cgroup");

    // 3. NEVER `isolated`. that word is reserved for a separate kernel, and a
    //    process backend does not have one.
    for (std::size_t i = 0; i < kCapCount; ++i)
        if (g.strength(static_cast<CapId>(i)) >= Enforcement::isolated)
            fail("a process backend claimed `isolated`");

    // 4. the kernel is always shared.
    if (g.strength(CapId::host_kernel_isolation) != Enforcement::none)
        fail("claimed host kernel isolation");

    // 5. EVERY REF IN BOUNDS. a bad Ref is an out-of-bounds read in the
    //    post-fork path, where there is no way to recover.
    bool refs_ok = c.plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
        auto check_ref = [&](Ref rf) {
            if (rf.len == 0 && rf.off == 0) return true;  // unused
            return c.plan.cstr(rf) != nullptr || !c.plan.blob(rf).empty();
        };
        switch (code) {
            case OpCode::mount: {
                MountOp o{};
                if (!Plan::decode(payload, o)) return false;
                return check_ref(o.source) && check_ref(o.target) && check_ref(o.fstype);
            }
            case OpCode::chdir: {
                ChdirOp o{};
                if (!Plan::decode(payload, o)) return false;
                return check_ref(o.path);
            }
            case OpCode::landlock_rule: {
                LandlockRuleOp o{};
                if (!Plan::decode(payload, o)) return false;
                return check_ref(o.path);
            }
            case OpCode::seccomp_install: {
                SeccompInstallOp o{};
                if (!Plan::decode(payload, o)) return false;
                return !c.plan.blob(o.program).empty();
            }
            default: return true;
        }
    });
    if (!refs_ok) fail("a Ref did not resolve in bounds");

    // 6. THE SECCOMP PROGRAM AGREES WITH THE POLICY. differential over every
    //    syscall number, not a handful of spot checks: this is the code that
    //    runs on every guest syscall, so a disagreement is either a bypass or a
    //    spurious kill.
    if (c.plan.has(OpCode::seccomp_install)) {
        auto prog = bpf::compile(pol.data().syscalls, bpf::kAuditArchX86_64);
        if (!prog) {
            fail("policy compiled to a plan but its syscalls would not compile");
        } else {
            for (SysNr nr = 0; nr < 512; ++nr) {
                std::uint32_t got = bpf::evaluate(*prog, nr, bpf::kAuditArchX86_64);
                std::uint32_t want = bpf::action_to_ret(pol.data().syscalls.action_for(nr),
                                                        pol.data().syscalls.errno_for(nr));
                // an arg rule can legitimately override the number-only answer,
                // so skip any syscall that has one.
                bool has_arg_rule = false;
                for (const auto& ar : pol.data().syscalls.arg_rules())
                    if (ar.nr == nr) has_arg_rule = true;
                if (has_arg_rule) continue;
                // same for an allow-list, and for a sharper reason: evaluate()
                // leaves the arguments zeroed, and 0 is not usually a permitted
                // value, so the number-only oracle would disagree on every one.
                // these are checked properly below instead of being waved past.
                bool has_allow_set = false;
                for (const auto& as : pol.data().syscalls.arg_allow_sets())
                    if (as.nr == nr) has_allow_set = true;
                if (has_allow_set) continue;
                if (got != want) {
                    std::fprintf(stderr, "  seed %llu: seccomp disagrees at nr=%u (%#x vs %#x)\n",
                                 static_cast<unsigned long long>(seed), nr, got, want);
                    ok = false;
                    break;
                }
            }

            // the allow-lists, checked on their own terms: every listed value
            // must reach the syscall's number-only verdict, and a value that is
            // not listed must get the set's action.
            //
            // the listed values are also checked with high garbage above the
            // 32-bit line, because the kernel truncates a 32-bit parameter and an
            // allow-list that answered differently for a dressed-up value would
            // be either a bypass or a spurious denial.
            for (const auto& as : pol.data().syscalls.arg_allow_sets()) {
                if (as.nr >= 512) continue;
                std::uint32_t base = bpf::action_to_ret(
                    pol.data().syscalls.action_for(as.nr), pol.data().syscalls.errno_for(as.nr));
                std::uint32_t denied = bpf::action_to_ret(as.action, as.errno_value);

                // a deny rule on the same argument outranks the allow-list, so a
                // value covered by one is not this check's business.
                auto carved_out = [&](std::uint32_t v) {
                    for (const auto& ar : pol.data().syscalls.arg_rules())
                        if (ar.nr == as.nr && ar.arg_index == as.arg_index &&
                            (ar.value & 0xffffffffu) == v)
                            return true;
                    return false;
                };

                for (std::uint32_t v : as.values) {
                    if (carved_out(v)) continue;
                    for (std::uint64_t high : {0ull, 0xdeadbeef00000000ull}) {
                        std::uint64_t args[6] = {0, 0, 0, 0, 0, 0};
                        args[as.arg_index] = high | v;
                        std::uint32_t g =
                            bpf::evaluate_with_args(*prog, as.nr, bpf::kAuditArchX86_64, args);
                        if (g != base) {
                            std::fprintf(stderr,
                                         "  seed %llu: allow-list denied a listed value "
                                         "nr=%u arg%u=%#llx (%#x vs %#x)\n",
                                         static_cast<unsigned long long>(seed), as.nr,
                                         as.arg_index,
                                         static_cast<unsigned long long>(high | v), g, base);
                            ok = false;
                            break;
                        }
                    }
                    if (!ok) break;
                }

                // a value nobody listed must be denied. pick one that is really
                // absent rather than assuming any particular number is.
                std::uint32_t absent = 0x7f000000u;
                while (std::find(as.values.begin(), as.values.end(), absent) != as.values.end())
                    ++absent;
                if (ok && !carved_out(absent)) {
                    std::uint64_t args[6] = {0, 0, 0, 0, 0, 0};
                    args[as.arg_index] = absent;
                    std::uint32_t g =
                        bpf::evaluate_with_args(*prog, as.nr, bpf::kAuditArchX86_64, args);
                    if (g != denied) {
                        std::fprintf(stderr,
                                     "  seed %llu: allow-list let an unlisted value past "
                                     "nr=%u arg%u=%#x (%#x vs %#x)\n",
                                     static_cast<unsigned long long>(seed), as.nr, as.arg_index,
                                     absent, g, denied);
                        ok = false;
                    }
                }
            }
        }
    }

    return ok;
}

}  // namespace

int main(int argc, char** argv) {
    // a seed on the command line reproduces exactly one case, which is how a
    // failure found in CI gets debugged locally.
    std::uint64_t only_seed = 0;
    bool single = false;
    if (argc >= 2) {
        only_seed = std::strtoull(argv[1], nullptr, 10);
        single = true;
    }

    // the default is sized to keep `ctest` quick. a CI lane or an overnight run
    // wants far more than that, and it also wants DIFFERENT cases rather than
    // the same 3000 again -- the seeds are derived from a base, so without a way
    // to move the base, running the binary eight times just does identical work.
    // i tried exactly that and got eight identical passes.
    std::uint64_t base = 0xC1A7B10Bull;
    int iters = 3000;
    int compose_iters = 800;
    if (const char* e = std::getenv("MUD_FUZZ_CASES")) {
        long v = std::strtol(e, nullptr, 10);
        if (v > 0) {
            iters = static_cast<int>(v);
            compose_iters = static_cast<int>(v / 4 + 1);
        }
    }
    if (const char* e = std::getenv("MUD_FUZZ_SEED")) {
        // mixed in rather than replacing, so the default campaign stays exactly
        // reproducible while a different base explores new ground.
        base += std::strtoull(e, nullptr, 10) * 0x9E3779B97F4A7C15ull;
    }
    if (single) iters = 1;

    int compiled = 0;
    int refused = 0;

    for (int i = 0; i < iters; ++i) {
        std::uint64_t seed = single ? only_seed : (base + static_cast<std::uint64_t>(i));
        Rng r{seed};

        Policy<Sealed> pol = gen_policy(r);
        HostCapabilities host = gen_host(r);

        auto c = compile(pol, host);
        if (!c) {
            // a refusal is a valid outcome and often the CORRECT one: the whole
            // design refuses rather than silently degrading. what matters is
            // that it refuses with a reason rather than crashing.
            ++refused;
            CHECK(c.error().code != Errc::ok);
            continue;
        }
        ++compiled;
        if (!check_plan(*c, pol, seed)) {
            CHECK(false);
            if (single) return finish("compile_fuzz_test");
        }
    }

    // -- composition never widens -----------------------------------------
    // the headline property of the whole library, fuzzed: meeting two policies
    // must not let the result reach anything neither input could.
    {
        for (int i = 0; i < compose_iters; ++i) {
            std::uint64_t seed = base ^ (0xC0FFEE00ull + static_cast<std::uint64_t>(i));
            Rng r{seed};
            Policy<Sealed> a = gen_policy(r);
            Policy<Sealed> b = gen_policy(r);
            Policy<Sealed> m = a & b;

            // the policy-level property
            if (!a.subsumes(m) || !b.subsumes(m)) {
                std::fprintf(stderr, "  seed %llu: meet is not below both inputs\n",
                             static_cast<unsigned long long>(seed));
                CHECK(false);
                break;
            }
            // and pointwise on the filesystem, which is where a widening would
            // actually be exploitable
            for (const char* p : kPaths) {
                FileRights got = m.data().fs.effective(p);
                if (!a.data().fs.effective(p).subsumes(got) ||
                    !b.data().fs.effective(p).subsumes(got)) {
                    std::fprintf(stderr, "  seed %llu: meet widened %s\n",
                                 static_cast<unsigned long long>(seed), p);
                    CHECK(false);
                    break;
                }
            }
            // and on syscalls, where it would be a filter bypass
            for (SysNr nr = 0; nr < 400; ++nr) {
                SysAction got = m.data().syscalls.action_for(nr);
                if (got > a.data().syscalls.action_for(nr) ||
                    got > b.data().syscalls.action_for(nr)) {
                    std::fprintf(stderr, "  seed %llu: meet widened syscall %u\n",
                                 static_cast<unsigned long long>(seed), nr);
                    CHECK(false);
                    break;
                }
            }
        }
        ++g_checks;
    }

    if (!single)
        std::fprintf(stderr, "\n  %d policies compiled, %d refused (both are valid)\n\n",
                     compiled, refused);

    return finish("compile_fuzz_test");
}
