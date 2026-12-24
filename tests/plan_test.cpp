// the plan is the pre-fork/post-fork boundary, so its invariants are the ones
// that matter most: phase ordering (a security property), arena bounds (a
// memory-safety property), and relocatability (a correctness property).

#include "harness.hpp"

#include "mudbin/plan/compile.hpp"
#include "mudbin/plan/plan.hpp"
#include "mudbin/policy/profiles.hpp"
#include "mudbin/policy/profiles_i386.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace mud;
using namespace mud::test;
using namespace mud::literals;

int main() {
#if defined(__linux__) && defined(__x86_64__)
    // An enabled, unfiltered compat ABI weakens even a filtered native policy.
    for (bool compat_filtered : {false, true}) {
        auto p = Policy<Draft>{}
                     .syscall_profile(profiles::compiler())
                     .syscall_profile_i386(compat_filtered ? profiles_i386::compiler()
                                                          : SyscallPolicy::everything())
                     .seal();
        auto c = compile(p, HostCapabilities::modern_linux());
        CHECK(c.has_value());
        if (!c) continue;
        CHECK_EQ(c->guarantees.strength(CapId::syscall_filter),
                 compat_filtered ? Enforcement::strong : Enforcement::partial);
        const std::string_view mechanism = c->guarantees.mechanism(CapId::syscall_filter);
        if (compat_filtered) {
            CHECK(mechanism.find("x86_64+i386") != std::string_view::npos);
            CHECK(mechanism.find("x32 denied") != std::string_view::npos);
        } else {
            CHECK(mechanism.find("arch guard only") != std::string_view::npos);
        }
    }
    // i386 notify rules compile (broker::Request carries the arch, so the
    // supervisor can tell the ABIs apart). Argument rules can't notify.
    for (int kind : {0, 1, 2, 3}) {
        auto compat = profiles_i386::compiler();
        if (kind == 0) compat.set_default(SysAction::notify);
        if (kind == 1) compat.set(37, SysAction::notify);
        if (kind == 2) compat.deny_arg_all(125, 2, 6, SysAction::notify);
        if (kind == 3) {
            static constexpr std::uint32_t allowed[] = {1};
            compat.allow_arg32_only(999, 1, allowed, SysAction::notify);
        }
        auto policy = Policy<Draft>{}.syscall_profile(profiles::compiler())
            .syscall_profile_i386(std::move(compat)).seal();
        auto c = compile(policy, HostCapabilities::modern_linux());
        CHECK_EQ(c.has_value(), kind <= 1);
        if (c) CHECK(c->brokers_syscalls);
    }
#endif
    // -- arena: refs resolve, strings are shared --------------------------
    {
        PlanBuilder b;
        Ref a = b.intern("/workspace");
        Ref c = b.intern("/workspace");  // identical: must be interned once
        CHECK(a == c);
        Ref d = b.intern("/usr");
        CHECK(!(a == d));

        b.op(OpCode::chdir, ChdirOp{a});
        auto plan = std::move(b).build();
        CHECK(plan.has_value());
        CHECK_EQ(std::string(plan->cstr(a)), std::string("/workspace"));
        CHECK_EQ(std::string(plan->cstr(d)), std::string("/usr"));
    }

    // -- out-of-bounds refs are refused, not read -------------------------
    {
        PlanBuilder b;
        b.op(OpCode::chdir, ChdirOp{b.intern("/tmp")});
        auto plan = std::move(b).build();
        CHECK(plan.has_value());
        CHECK(plan->cstr(Ref{999999, 4}) == nullptr);
        CHECK(plan->cstr(Ref{0, 999999}) == nullptr);
        CHECK(plan->blob(Ref{999999, 4}).empty());
    }

    // -- phase ordering is enforced ---------------------------------------
    {
        // seccomp before landlock is backwards: the filter would block the very
        // syscalls landlock setup needs.
        PlanBuilder b;
        b.op(OpCode::seccomp_install, SeccompInstallOp{Ref{0, 0}, 0, 0});
        b.op(OpCode::landlock_enforce, LandlockEnforceOp{0, 0, 1, 0, 0, 0, 0});
        auto plan = std::move(b).build();
        CHECK(!plan.has_value());
        CHECK(plan.error().code == Errc::invalid_policy);
    }
    {
        // landlock before no_new_privs is also backwards, and this one is
        // subtle: landlock_restrict_self returns a bare EPERM when nnp is
        // unset, which surfaces much later as EACCES from execve.
        PlanBuilder b;
        b.op(OpCode::landlock_enforce, LandlockEnforceOp{0, 0, 1, 0, 0, 0, 0});
        b.op(OpCode::no_new_privs, NoNewPrivsOp{0});
        auto plan = std::move(b).build();
        CHECK(!plan.has_value());
    }
    {
        // and the right order builds fine
        PlanBuilder b;
        b.op(OpCode::unshare, UnshareOp{0});
        b.op(OpCode::chdir, ChdirOp{b.intern("/")});
        b.op(OpCode::no_new_privs, NoNewPrivsOp{0});
        b.op(OpCode::landlock_enforce, LandlockEnforceOp{0, 0, 1, 0, 0, 0, 0});
        b.op(OpCode::seccomp_install, SeccompInstallOp{Ref{0, 0}, 0, 0});
        auto plan = std::move(b).build();
        CHECK(plan.has_value());
        CHECK(plan->well_ordered());
        CHECK_EQ(plan->op_count(), std::size_t{5});
    }

    // -- phase_of covers every opcode with the right wall order -----------
    CHECK(phase_of(OpCode::unshare) < phase_of(OpCode::mount));
    CHECK(phase_of(OpCode::mount) < phase_of(OpCode::no_new_privs));
    // the three that matter most, in the order the kernel demands:
    // nnp -> landlock -> seccomp.
    CHECK(phase_of(OpCode::no_new_privs) < phase_of(OpCode::landlock_enforce));
    CHECK(phase_of(OpCode::landlock_enforce) < phase_of(OpCode::seccomp_install));
    for (auto c : {OpCode::unshare, OpCode::mount, OpCode::dup2, OpCode::chdir,
                   OpCode::landlock_rule, OpCode::drop_caps})
        CHECK(phase_of(c) <= phase_of(OpCode::seccomp_install));

    // -- the plan is relocatable ------------------------------------------
    {
        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .read_write("/workspace")
                       .memory(512_MB)
                       .syscall_profile(profiles::base())
                       .seal();
        auto c = compile(pol, HostCapabilities::modern_linux());
        CHECK(c.has_value());

        // copy the raw bytes somewhere else, exactly as a fork or a pipe would.
        std::vector<std::byte> copy(c->plan.bytes().begin(), c->plan.bytes().end());
        CHECK_EQ(copy.size(), c->plan.size());
        // no absolute pointers means the copy is still walkable
        CHECK(c->plan.well_ordered());
        CHECK(c->plan.op_count() > 0);
    }

    // -- compile: the honest report ---------------------------------------
    {
        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .read_write("/workspace")
                       .memory(512_MB)
                       .processes(64)
                       .syscall_profile(profiles::base())
                       .seal();

        auto c = compile(pol, HostCapabilities::modern_linux());
        CHECK(c.has_value());
        const auto& g = c->guarantees;

        CHECK(g.strength(CapId::fs_read) == Enforcement::strong);
        CHECK(g.strength(CapId::syscall_filter) == Enforcement::strong);
        CHECK(g.strength(CapId::net_isolation) == Enforcement::strong);  // no net -> netns
        CHECK(g.strength(CapId::privilege_drop) == Enforcement::strong);
        // resource limits: `strong` only when a real cgroup was created, which
        // depends on how THIS process was launched (cgroup v2 refuses to
        // delegate out of a cgroup holding processes). so assert the invariant
        // rather than a fixed value: strong iff we got a cgroup.
        if (c->cgroup.valid()) {
            CHECK(g.strength(CapId::mem_limit) == Enforcement::strong);
            CHECK(g.strength(CapId::pid_limit) == Enforcement::strong);
        } else {
            // rlimits only: RLIMIT_AS caps address space and RLIMIT_NPROC is
            // per-UID, so neither is a real per-sandbox cap.
            CHECK(g.strength(CapId::mem_limit) == Enforcement::partial);
            CHECK(g.strength(CapId::pid_limit) == Enforcement::partial);
        }
        // the line that must never be wrong: a process backend shares the kernel
        CHECK(g.strength(CapId::host_kernel_isolation) == Enforcement::none);
        CHECK(!g.witness<cap::HostKernelIsolation>().has_value());
        CHECK(c->degraded.empty());

        // and the walls are in the plan, in order
        CHECK(c->plan.has(OpCode::unshare));
        CHECK(c->plan.has(OpCode::landlock_enforce));
        CHECK(c->plan.has(OpCode::no_new_privs));
        CHECK(c->plan.has(OpCode::seccomp_install));
        CHECK(c->plan.well_ordered());
    }

    // -- below the landlock abi floor, compile refuses ---------------------
    {
        for (std::uint32_t abi : {0u, 5u, 10u}) {
            auto old_kernel = HostCapabilities::modern_linux();
            old_kernel.landlock_abi = abi;
            auto pol = Policy<Draft>{}
                           .read("/usr")
                           .syscall_profile(profiles::base())
                           .seal();
            auto c = compile(pol, old_kernel);
            CHECK(!c.has_value());
            if (!c) CHECK(c.error().code == Errc::unsupported);
        }
    }

    // -- a host that denies unprivileged userns emits NO unshare ---------
    //
    // regression: ipc used to be OR'd in unconditionally, so unshare_flags was
    // never empty and the op shipped even when every other namespace had been
    // correctly dropped. none of these namespaces is unprivileged on its own --
    // without CAP_SYS_ADMIN the kernel only grants them alongside a user
    // namespace -- so that op failed EPERM and killed the spawn with
    // "unshare (errno 1)" on exactly the locked-down hosts (Ubuntu 24.04's
    // AppArmor profile, hardened work laptops) that mudbin exists to serve.
    {
        HostCapabilities locked_down;
        locked_down.user_namespaces = false;  // the uid_map write is denied
        locked_down.mount_namespaces = false;
        locked_down.pid_namespaces = false;
        locked_down.net_namespaces = false;
        locked_down.uts_namespaces = false;
        locked_down.ipc_namespaces = false;
        locked_down.seccomp = true;  // but these are UNPRIVILEGED
        locked_down.landlock_abi = kLandlockAbiFloor;
        locked_down.no_new_privs = true;

        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .syscall_profile(profiles::base())
                       .seal();
        auto c = compile(pol, locked_down);
        CHECK(c.has_value());

        // the whole point: no namespace op at all, rather than one that fails.
        CHECK(!c->plan.has(OpCode::unshare));

        // and the walls that DO work on such a host still went in.
        CHECK(c->plan.has(OpCode::landlock_enforce));
        CHECK(c->plan.has(OpCode::no_new_privs));
        CHECK(c->plan.has(OpCode::seccomp_install));
        CHECK(c->plan.well_ordered());
    }

    // -- every namespace flag is gated on its own capability --------------
    // a kernel that allows userns but genuinely lacks one other namespace must
    // not have that flag smuggled into the mask.
    {
        HostCapabilities no_ipc = HostCapabilities::modern_linux();
        no_ipc.ipc_namespaces = false;

        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .syscall_profile(profiles::base())
                       .seal();
        auto c = compile(pol, no_ipc);
        CHECK(c.has_value());
        // userns is still there, so an unshare op is still correct...
        CHECK(c->plan.has(OpCode::unshare));
        // ...but it must not carry CLONE_NEWIPC.
        constexpr std::uint64_t kNewIpc = 0x08000000;
        bool checked = false;
        c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
            if (code == OpCode::unshare) {
                UnshareOp op{};
                Plan::decode(payload, op);
                CHECK((op.flags & kNewIpc) == 0);
                checked = true;
            }
            return true;
        });
        CHECK(checked);
    }

    // -- procfs view: hidepid=ptraceable only when asked ------------------
    {
        auto proc_data = [&](ProcView view) -> std::string {
            auto pol = Policy<Draft>{}
                           .read("/usr")
                           .proc_fs("/proc", view)
                           .syscall_profile(profiles::base())
                           .seal();
            auto c = compile(pol, HostCapabilities::modern_linux());
            CHECK(c.has_value());
            std::string seen = "<no proc mount>";
            if (c)
                c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                    if (code != OpCode::mount) return true;
                    MountOp op{};
                    Plan::decode(payload, op);
                    const char* fs = c->plan.cstr(op.fstype);
                    if (!fs || std::string_view{fs} != "proc") return true;
                    const char* dat = op.data.len ? c->plan.cstr(op.data) : "";
                    seen = dat ? dat : "";
                    return false;
                });
            return seen;
        };
        CHECK(proc_data(ProcView::all).empty());
        CHECK(proc_data(ProcView::ptraceable) == "hidepid=ptraceable");
    }

    // -- audit fixes: shm cap, no core dumps, oom score, cgroup ns ---------
    {
        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .dev_fs("/dev")
                       .oom_score_adj(500)
                       .syscall_profile(profiles::base())
                       .seal();
        auto c = compile(pol, HostCapabilities::modern_linux());
        CHECK(c.has_value());
        bool shm_capped = false, dev_capped = false, core0 = false, oom = false,
             cgroupns = false;
        c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
            if (code == OpCode::mount) {
                MountOp op{};
                Plan::decode(payload, op);
                const char* tgt = c->plan.cstr(op.target);
                const char* dat = op.data.len ? c->plan.cstr(op.data) : "";
                const std::string_view t{tgt ? tgt : ""}, o{dat ? dat : ""};
                if (t.ends_with("/dev/shm") && o.find("size=67108864") != o.npos)
                    shm_capped = true;
                if (t.ends_with("/dev") && o.find("size=1m") != o.npos) dev_capped = true;
            } else if (code == OpCode::set_rlimit) {
                SetRlimitOp op{};
                Plan::decode(payload, op);
                if (op.resource == 4 /* RLIMIT_CORE */ && op.soft == 0 && op.hard == 0)
                    core0 = true;
            } else if (code == OpCode::write_file) {
                WriteFileOp op{};
                Plan::decode(payload, op);
                const char* p = c->plan.cstr(op.path);
                const char* v = c->plan.cstr(op.content);
                if (p && v && std::string_view{p} == "/proc/self/oom_score_adj" &&
                    std::string_view{v} == "500\n")
                    oom = true;
            } else if (code == OpCode::unshare) {
                UnshareOp op{};
                Plan::decode(payload, op);
                cgroupns = (op.flags & 0x02000000) != 0;
            }
            return true;
        });
        CHECK(shm_capped);
        CHECK(dev_capped);
        CHECK(core0);
        CHECK(oom);
        CHECK(cgroupns);

        // core dumps come back only when asked for.
        auto with_core = Policy<Draft>{}.read("/usr").core_dumps(true).seal();
        CHECK(with_core.data().resources.core_size.is_unlimited());

        // no cgroup ns on a host that can't create one.
        HostCapabilities no_cg = HostCapabilities::modern_linux();
        no_cg.cgroup_namespaces = false;
        auto c2 = compile(pol, no_cg);
        CHECK(c2.has_value());
        c2->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
            if (code == OpCode::unshare) {
                UnshareOp op{};
                Plan::decode(payload, op);
                CHECK((op.flags & 0x02000000) == 0);
            }
            return true;
        });
    }

    // -- private netns: the audit's #1 ------------------------------------
    {
        const auto hostcaps = HostCapabilities::modern_linux();
        // network authority WITHOUT the flag: shared namespace, honest report.
        auto shared = Policy<Draft>{}
                          .read("/usr")
                          .connect("", 0)
                          .syscall_profile(profiles::with_network())
                          .seal();
        auto cs = compile(shared, hostcaps);
        CHECK(cs.has_value());
        if (cs) {
            CHECK(cs->guarantees.strength(CapId::net_isolation) == Enforcement::partial);
            CHECK(!cs->plan.has(OpCode::loopback_up));
        }
        // with it: own namespace, loopback up, and the same `strong` the
        // no-network case reports.
        auto priv = Policy<Draft>{}
                        .read("/usr")
                        .connect("", 0)
                        .private_netns()
                        .syscall_profile(profiles::with_network())
                        .seal();
        auto cp = compile(priv, hostcaps);
        CHECK(cp.has_value());
        if (cp) {
            CHECK(cp->guarantees.strength(CapId::net_isolation) == Enforcement::strong);
            CHECK(cp->plan.has(OpCode::loopback_up));
            bool newnet = false;
            cp->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                if (code == OpCode::unshare) {
                    UnshareOp op{};
                    Plan::decode(payload, op);
                    newnet = (op.flags & 0x40000000) != 0;
                }
                return true;
            });
            CHECK(newnet);
        }
        // no network at all: still an empty namespace, and no loopback (there
        // is nothing to reach).
        auto none = Policy<Draft>{}
                        .read("/usr")
                        .private_netns()
                        .syscall_profile(profiles::base())
                        .seal();
        auto cn = compile(none, hostcaps);
        CHECK(cn.has_value());
        if (cn) {
            CHECK(cn->guarantees.strength(CapId::net_isolation) == Enforcement::strong);
            CHECK(!cn->plan.has(OpCode::loopback_up));
        }
        // a host with no netns is refused: the guest would share the host's.
        HostCapabilities no_netns = hostcaps;
        no_netns.net_namespaces = false;
        auto cx = compile(priv, no_netns);
        CHECK(!cx.has_value());
        if (!cx) CHECK(cx.error().code == Errc::unsupported);
    }

    // -- landlock UDP port rules (abi 10, below the floor) ----------------------
    //
    // A port allowlist that covers TCP only is not an allowlist: measured in
    // a real box, `NetMode::Ports` with 443 allowed still reached 1.1.1.1:53
    // AND the LAN over UDP. abi 10 is the first kernel that can say no.
    {
        constexpr std::uint64_t kBindUdp = 1ull << 2;
        constexpr std::uint64_t kConnectSendUdp = 1ull << 3;
        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .connect("", 443)
                       .syscall_profile(profiles::with_network())
                       .seal();
        struct Seen { std::uint64_t any = 0; bool ephemeral_bind = false; };
        auto net_rules = [&](std::uint32_t abi) -> Seen {
            HostCapabilities h = HostCapabilities::modern_linux();
            h.landlock_abi = abi;
            auto c = compile(pol, h);
            CHECK(c.has_value());
            Seen s;
            if (c)
                c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                    if (code == OpCode::landlock_net_rule) {
                        LandlockNetRuleOp op{};
                        Plan::decode(payload, op);
                        s.any |= op.allowed;
                        if (op.port == 0 && op.allowed == kBindUdp) s.ephemeral_bind = true;
                    }
                    return true;
                });
            return s;
        };
        // the allowed port carries UDP too.
        const auto ten = net_rules(kLandlockAbiFloor);
        CHECK((ten.any & kConnectSendUdp) != 0);
        // And the source-side grant, without which every send is denied --
        // sending auto-binds an ephemeral local port, so handling BIND_UDP
        // and not allowing that bind breaks DNS on a policy that allowed 53.
        CHECK(ten.ephemeral_bind);
    }

    // -- landlock pathname unix sockets (abi 9, below the floor) ----------------
    //
    // Measured on a real abi-10 host before this went in: without
    // RESOLVE_UNIX in the handled set, a landlock-confined process connects
    // to ANY pathname unix socket whatever its filesystem grants say. With
    // it, the same connect is EPERM. The host's dbus, docker and database
    // sockets are all pathname sockets, so the bit is worth asking for.
    {
        constexpr std::uint64_t kResolveUnix = 1ull << 16;
        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .syscall_profile(profiles::base())
                       .seal();
        auto allowed_bits = [&](std::uint32_t abi) -> std::uint64_t {
            HostCapabilities h = HostCapabilities::modern_linux();
            h.landlock_abi = abi;
            auto c = compile(pol, h);
            CHECK(c.has_value());
            std::uint64_t seen = 0;
            if (c)
                c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                    if (code == OpCode::landlock_rule) {
                        LandlockRuleOp op{};
                        Plan::decode(payload, op);
                        seen |= op.allowed;
                    }
                    return true;
                });
            return seen;
        };
        // a read grant carries it.
        CHECK((allowed_bits(kLandlockAbiFloor) & kResolveUnix) != 0);
    }

    // -- W^X: the arg rule is partial, MDWE is the real wall ---------------
    {
        const auto hostcaps = HostCapabilities::modern_linux();
        // off by default: MDWE breaks every JIT (node/V8 will not start), and
        // a build sandbox has to run a normal toolchain.
        auto lax = Policy<Draft>{}
                       .read("/usr")
                       .syscall_profile(profiles::base())
                       .seal();
        CHECK(!lax.data().deny_write_execute);
        auto cl = compile(lax, hostcaps);
        CHECK(cl.has_value());
        if (cl) CHECK(!cl->plan.has(OpCode::memory_deny_write_execute));

        // asked for: the op is there, and it sits in privdrop -- with
        // no_new_privs, before the guest's own code runs.
        auto strict = Policy<Draft>{}
                          .read("/usr")
                          .deny_write_execute()
                          .syscall_profile(profiles::base())
                          .seal();
        CHECK(strict.data().deny_write_execute);
        auto cs = compile(strict, hostcaps);
        CHECK(cs.has_value());
        if (cs) {
            CHECK(cs->plan.has(OpCode::memory_deny_write_execute));
            CHECK(phase_of(OpCode::memory_deny_write_execute) == Phase::privdrop);
        }
        // hardening composes upward: either side asking for it wins.
        CHECK(lax.meet(strict).data().deny_write_execute);
    }

    // -- hardened refuses to downgrade ------------------------------------
    {
        HostCapabilities weak;
        weak.user_namespaces = true;
        weak.seccomp = false;  // the one wall this host lacks
        weak.no_new_privs = true;
        weak.landlock_abi = kLandlockAbiFloor;

        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .isolation(Isolation::hardened_process)
                       .syscall_profile(profiles::base())
                       .seal();
        auto c = compile(pol, weak);
        // asking for hardened on a kernel that cannot deliver must FAIL, not
        // silently give you something weaker.
        CHECK(!c.has_value());
        CHECK(c.error().code == Errc::unsupported);
    }

    // each wall hardened names, taken away alone: refused, and by that name.
    {
        auto hard = [] {
            return Policy<Draft>{}
                .read("/usr")
                .isolation(Isolation::hardened_process)
                .syscall_profile(profiles::base())
                .seal();
        };
        auto full = HostCapabilities::modern_linux();
        full.cgroups = cgroup::Availability::unusable;
        CHECK(compile(hard(), full).has_value());
        const struct { bool HostCapabilities::*cap; const char* name; } walls[] = {
            {&HostCapabilities::seccomp, "hardened: seccomp"},
            {&HostCapabilities::user_namespaces, "hardened: user namespaces"},
            {&HostCapabilities::pid_namespaces, "hardened: pid namespaces"},
            {&HostCapabilities::net_namespaces, "hardened: network namespaces"},
            {&HostCapabilities::mount_namespaces, "hardened: mount namespaces"},
        };
        for (const auto& w : walls) {
            auto h = full;
            h.*(w.cap) = false;
            auto c = compile(hard(), h);
            CHECK(!c.has_value());
            if (!c) CHECK(std::string_view{c.error().mechanism} == w.name);
        }
        // a prebuilt tree stands in for the mount namespace: the spawner could mount.
        auto harness = full;
        harness.mount_namespaces = false;
        CHECK(compile(Policy<Draft>{}
                          .ro_bind("/usr", "/usr")
                          .enter_tree()
                          .isolation(Isolation::hardened_process)
                          .syscall_profile(profiles::base())
                          .seal(),
                      harness)
                  .has_value());
    }

    // -- an empty allow-list is a policy bug, caught at compile time ------
    {
        auto pol = Policy<Draft>{}.read("/usr").seal();  // never named a syscall
        auto c = compile(pol, HostCapabilities::modern_linux());
        CHECK(!c.has_value());
        CHECK(c.error().code == Errc::invalid_policy);
    }

    // -- microvm is not implemented, and says so --------------------------
    {
        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .isolation(Isolation::microvm)
                       .syscall_profile(profiles::base())
                       .seal();
        auto c = compile(pol, HostCapabilities::modern_linux());
        CHECK(!c.has_value());
        CHECK(c.error().code == Errc::unsupported);
    }

    // -- granting network: per-port gets landlock, blanket does not --------
    {
        // a SPECIFIC port is expressible as a landlock net rule, so granting it
        // does not cost us enforcement -- this is the one case where allowing
        // network still reports `strong`, and it is something a netns cannot do.
        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .connect("api.github.com", 443)
                       .syscall_profile(profiles::base())
                       .seal();
        auto c = compile(pol, HostCapabilities::modern_linux());
        CHECK(c.has_value());
        if (c) {
            CHECK(c->guarantees.strength(CapId::net_isolation) == Enforcement::strong);
            CHECK(c->plan.has(OpCode::landlock_net_rule));
        }
    }
    {
        // a BLANKET grant means any port, which landlock cannot express, so the
        // report must fall back to partial rather than imply per-port control.
        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .connect("", 0)  // any host, any port
                       .syscall_profile(profiles::base())
                       .seal();
        auto c = compile(pol, HostCapabilities::modern_linux());
        CHECK(c.has_value());
        if (c) CHECK(c->guarantees.strength(CapId::net_isolation) == Enforcement::partial);
    }
    // -- no claim without a corresponding op ------------------------------
    // the guarantee report is only meaningful if every `strong` is backed by a
    // mechanism actually present in the plan. this is the invariant that caught
    // a real bug: the compiler claimed "cgroup2+rlimit" for memory while
    // emitting no cgroup op at all.
    {
        for (bool net : {false, true}) {
            auto d = Policy<Draft>{}
                         .read("/usr")
                         .memory(512_MB)
                         .processes(64)
                         .syscall_profile(profiles::base());
            auto pol = net ? std::move(d).connect("example.com", 443).seal() : std::move(d).seal();
            auto c = compile(pol, HostCapabilities::modern_linux());
            CHECK(c.has_value());
            if (!c) continue;
            const auto& g = c->guarantees;

            if (g.strength(CapId::fs_read) >= Enforcement::strong)
                CHECK(c->plan.has(OpCode::landlock_enforce));
            if (g.strength(CapId::syscall_filter) >= Enforcement::strong)
                CHECK(c->plan.has(OpCode::seccomp_install));
            if (g.strength(CapId::privilege_drop) >= Enforcement::strong)
                CHECK(c->plan.has(OpCode::no_new_privs));
            if (g.strength(CapId::proc_isolation) >= Enforcement::strong)
                CHECK(c->plan.has(OpCode::unshare));

            // nothing may claim `isolated` on a process backend: that word is
            // reserved for a separate kernel.
            for (std::size_t i = 0; i < kCapCount; ++i)
                CHECK(g.strength(static_cast<CapId>(i)) < Enforcement::isolated);
        }
    }

    // -- a host with no usable cgroups must say `partial`, never `strong` ---
    {
        HostCapabilities shared = HostCapabilities::modern_linux();
        shared.cgroups = cgroup::Availability::unusable;
        shared.cgroup_memory = shared.cgroup_pids = false;

        auto pol = Policy<Draft>{}
                       .read("/usr")
                       .memory(512_MB)
                       .processes(64)
                       .syscall_profile(profiles::base())
                       .seal();
        auto c = compile(pol, shared);
        CHECK(c.has_value());
        if (c) {
            CHECK(!c->cgroup.valid());
            // rlimits still go in, but the claim is honest about what they are
            CHECK(c->guarantees.strength(CapId::mem_limit) == Enforcement::partial);
            CHECK(c->guarantees.strength(CapId::pid_limit) == Enforcement::partial);
            CHECK(c->plan.has(OpCode::set_rlimit));
        }
    }

    // -- abi 12: the guest layer keeps only the policy's capabilities ------
    {
        auto cap_allow = [](Policy<Sealed> pol) -> std::optional<std::uint64_t> {
            auto c = compile(pol, HostCapabilities::modern_linux());
            if (!c) return std::nullopt;
            std::optional<std::uint64_t> out;
            c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                if (code != OpCode::landlock_enforce) return true;
                LandlockEnforceOp op{};
                if (Plan::decode(payload, op)) out = op.cap_allow;
                return false;
            });
            return out;
        };
        const auto base = [] { return Policy<Draft>{}.read("/usr").syscall_profile(profiles::compiler()); };
        CHECK((cap_allow(base().seal()) == std::optional<std::uint64_t>{0}));
        CHECK((cap_allow(base().keep_cap(cap_num::net_bind_service).seal()) ==
               std::optional<std::uint64_t>{Caps::of(cap_num::net_bind_service).bits()}));
        // a forbidden capability is refused at the builder and masked again here.
        CHECK((cap_allow(base().keep_cap(cap_num::sys_admin).seal()) == std::optional<std::uint64_t>{0}));

        // delegate: exactly the given setup needs reach the layer, forbidden caps included.
        auto ns_allow = [](Policy<Sealed> pol) -> std::optional<std::uint64_t> {
            auto c = compile(pol, HostCapabilities::modern_linux());
            if (!c) return std::nullopt;
            std::optional<std::uint64_t> out;
            c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                if (code != OpCode::landlock_enforce) return true;
                LandlockEnforceOp op{};
                if (Plan::decode(payload, op)) out = op.ns_allow;
                return false;
            });
            return out;
        };
        const NsTypes ns{ns_type::user.bits() | ns_type::mount.bits()};
        const Caps caps{Caps::of(cap_num::sys_admin).bits() | Caps::of(cap_num::sys_chroot).bits()};
        CHECK((ns_allow(base().seal()) == std::optional<std::uint64_t>{0}));
        CHECK((ns_allow(base().delegate(ns, caps).seal()) == std::optional<std::uint64_t>{ns.bits()}));
        CHECK((cap_allow(base().delegate(ns, caps).seal()) == std::optional<std::uint64_t>{caps.bits()}));
        // bits outside the CLONE_NEW* set are not namespace types and never reach the kernel.
        CHECK((ns_allow(base().delegate(NsTypes::everything(), Caps::nothing()).seal()) ==
               std::optional<std::uint64_t>{ns_type::all.bits()}));
        // delegating is not keeping: the bounding set is still dropped.
        auto c = compile(base().delegate(ns, caps).seal(), HostCapabilities::modern_linux());
        std::optional<std::uint64_t> keep;
        if (c)
            c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                if (code != OpCode::drop_caps) return true;
                DropCapsOp op{};
                if (Plan::decode(payload, op)) keep = op.keep;
                return false;
            });
        CHECK((keep == std::optional<std::uint64_t>{0}));
        // a carried capability passes the Landlock layer; a forbidden one never does.
        const auto reads = Caps::of(cap_num::dac_read_search).bits();
        CHECK((cap_allow(base().carry_cap(cap_num::dac_read_search).carry_cap(cap_num::sys_admin).seal()) ==
               std::optional<std::uint64_t>{reads}));
    }

    // -- setup_needs: what a plan's setup asks of a Landlocked spawner -------
    {
        HostCapabilities mountless = HostCapabilities::modern_linux();
        mountless.mount_namespaces = false;   // as under jibe's harness
        const auto base = [] {
            return Policy<Draft>{}.ro_bind("/usr", "/usr").workdir("/").syscall_profile(profiles::compiler());
        };
        const NsTypes six = NsTypes{ns_type::user.unsafe_join(ns_type::pid).unsafe_join(ns_type::uts)
                                        .unsafe_join(ns_type::ipc).unsafe_join(ns_type::cgroup)
                                        .unsafe_join(ns_type::net)};
        const Caps admin_pcap = Caps{Caps::of(cap_num::sys_admin).unsafe_join(Caps::of(cap_num::setpcap))};
        auto none = compile(base().seal(), mountless);
        auto full = compile(base().connect("", 0).proxied_netns(3128)
                                .syscall_profile(profiles::compiler_with_network()).seal(), mountless);
        auto tree = compile(base().seal(), HostCapabilities::modern_linux());
        CHECK(none.has_value() && full.has_value() && tree.has_value());
        if (none && full && tree) {
            const auto n = setup_needs(none->plan), f = setup_needs(full->plan), t = setup_needs(tree->plan);
            CHECK((n == SetupNeeds{six, admin_pcap}));
            CHECK((f == SetupNeeds{six, Caps{admin_pcap.unsafe_join(Caps::of(cap_num::net_admin))}}));
            CHECK((t == SetupNeeds{NsTypes{six.unsafe_join(ns_type::mount)}, admin_pcap}));
        }
        // an explicit uid/gid is mapped, then adopted: no extra capability.
        auto ids = compile(base().uid(0).gid(0).seal(), mountless);
        CHECK(ids.has_value());
        if (ids) {
            CHECK(ids->plan.has(OpCode::set_ids));
            CHECK((setup_needs(ids->plan) == SetupNeeds{six, admin_pcap}));
        }
    }

    // -- masks: each its own empty object, times set to 0 ------------------
    {
        auto c = compile(Policy<Draft>{}.ro_bind("/usr", "/usr").bind("/w", "/w").mask("/w/.env")
                             .mask("/w/id_rsa").syscall_profile(profiles::compiler()).seal(),
                         HostCapabilities::modern_linux());
        CHECK(c.has_value());
        if (c) {
            int times = 0;
            std::vector<std::string> sources;
            c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                if (code == OpCode::set_times) ++times;
                if (code == OpCode::mount) {
                    MountOp op{};
                    Plan::decode(payload, op);
                    const char* s = c->plan.cstr(op.source);
                    const std::string_view src = s ? s : "";
                    if (src.find("/masks/") != std::string_view::npos) sources.emplace_back(src);
                }
                return true;
            });
            CHECK(times == 2 * 2 + 1);   // a dir and a file per mask, then their tmpfs root
            std::sort(sources.begin(), sources.end());
            CHECK(sources.size() == 4);
            CHECK(std::adjacent_find(sources.begin(), sources.end()) == sources.end());
        }
    }

    // -- enter_tree: a prebuilt tree replaces every mount op ----------------
    {
        HostCapabilities harness = HostCapabilities::modern_linux();
        harness.mount_namespaces = false;   // a Landlocked spawner cannot mount
        char ws[] = "/tmp/mud-plan-tree-XXXXXX";
        CHECK(::mkdtemp(ws) != nullptr);
        const std::string w{ws};
        for (const char* f : {"/.env", "/a.txt", "/new.pem"})
            if (FILE* fp = std::fopen((w + f).c_str(), "w")) std::fclose(fp);
        const auto tree = [&] {
            return Policy<Draft>{}.ro_bind("/usr", "/usr").bind(w, w).mask(w + "/.env")
                .workdir(w).syscall_profile(profiles::compiler());
        };
        // a secret in a folder nobody can list now: that folder loses read, nothing else does,
        // and the plan still compiles. a guest that unlocks the folder reads nothing in it.
        {
            const std::string locked = w + "/locked";
            CHECK(::mkdir(locked.c_str(), 0700) == 0);
            if (FILE* fp = std::fopen((locked + "/x.pem").c_str(), "w")) std::fclose(fp);
            CHECK(::chmod(locked.c_str(), 0) == 0);
            auto c = compile(tree().enter_tree().deny(locked + "/x.pem").seal(), harness);
            CHECK(c.has_value());
            std::map<std::string, std::uint64_t> rules;
            if (c)
                c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                    LandlockRuleOp op{};
                    if ((code == OpCode::landlock_rule || code == OpCode::landlock_rule_nofollow) && Plan::decode(payload, op))
                        if (const char* p = c->plan.cstr(op.path)) rules[p] |= op.allowed;
                    return true;
                });
            constexpr std::uint64_t kRead = 1ull << 2;
            CHECK((rules.contains(locked) && (rules[locked] & kRead) == 0));
            CHECK((rules[w] & kRead) == 0);
            CHECK((rules[w + "/a.txt"] & kRead) != 0);
            CHECK(::chmod(locked.c_str(), 0700) == 0);

            // a big folder is no reason to refuse every command.
            const std::string big = w + "/big";
            CHECK(::mkdir(big.c_str(), 0700) == 0);
            for (int i = 0; i < 5000; ++i)
                if (const int fd = ::open((big + "/" + std::to_string(i)).c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600); fd >= 0) ::close(fd);
            CHECK(compile(tree().enter_tree().deny(big + "/late.pem").seal(), harness).has_value());
        }

        // .env is masked by the tree; new.pem appeared later and only Landlock can cover it.
        // a caller may also declare a mask for new.pem; the denial must still be enforced.
        for (const bool also_masked : {false, true}) {
        auto draft = tree();
        if (also_masked) draft = std::move(draft).mask(w + "/new.pem");
        auto c = compile(std::move(draft).enter_tree().deny(w + "/new.pem").seal(), harness);
        CHECK(c.has_value());
        if (!c) continue;
            int enters = 0, mounts = 0;
            std::uint64_t unshared = 0;
            std::set<std::string> nofollow;
            c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                if (code == OpCode::enter_tree) ++enters;
                if (phase_of(code) == Phase::mounts && code != OpCode::enter_tree) ++mounts;
                if (code == OpCode::unshare) {
                    UnshareOp op{};
                    Plan::decode(payload, op);
                    unshared |= op.flags;
                }
                if (code == OpCode::landlock_rule_nofollow) {
                    LandlockRuleOp op{};
                    Plan::decode(payload, op);
                    if (const char* p = c->plan.cstr(op.path)) nofollow.insert(p);
                }
                // no rule on the workspace itself may still let its entries be read.
                if (code == OpCode::landlock_rule) {
                    LandlockRuleOp op{};
                    Plan::decode(payload, op);
                    if (const char* p = c->plan.cstr(op.path); p && w == p) CHECK((op.allowed & (1ull << 2)) == 0);
                }
                return true;
            });
            CHECK(enters == 1);
            CHECK(mounts == 0);
            CHECK((unshared & ns_type::mount.bits()) == 0);
            CHECK(c->fidelity == Fidelity::approximate);   // per-entry rules for the residual
            // the residual mask is expanded: its sibling gets a rule, it does not.
            CHECK(nofollow.contains(w + "/a.txt"));
            CHECK(!nofollow.contains(w + "/new.pem"));
            const auto n = setup_needs(c->plan);
            CHECK(n.namespaces.any(ns_type::mount));
            CHECK(n.caps.has(cap_num::sys_admin) && n.caps.has(cap_num::sys_chroot));
        }
        // without a residual mask, nothing is expanded: the tree does the masking.
        auto plain = compile(tree().enter_tree().seal(), harness);
        CHECK(plain.has_value());
        if (plain) {
            CHECK(!plain->plan.has(OpCode::landlock_rule_nofollow));
            CHECK(plain->fidelity == Fidelity::exact);
        }
        // no user namespace: nothing to setns from, refused rather than degraded.
        HostCapabilities no_userns = harness;
        no_userns.user_namespaces = false;
        CHECK(!compile(tree().enter_tree().seal(), no_userns).has_value());
        for (const char* f : {"/.env", "/a.txt", "/new.pem"}) ::unlink((w + f).c_str());
        ::rmdir(ws);
    }

    // -- command_tree: built in the session, detached before its pivot ------
    {
        const auto tree = Policy<Draft>{}.ro_bind("/usr", "/usr").bind("/w", "/w").mask("/w/.env")
                              .syscall_profile(profiles::compiler()).seal();
        auto c = compile(Policy<Draft>{}.dev_bind("/", "/").command_tree(tree, 3)
                             .syscall_profile(profiles::compiler()).seal(),
                         HostCapabilities::modern_linux());
        CHECK(c.has_value());
        if (c) {
            std::vector<OpCode> order;
            std::vector<std::string> sources;
            bool keeps_tree = false;
            c->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                order.push_back(code);
                if (code == OpCode::mount) {
                    MountOp op{};
                    Plan::decode(payload, op);
                    const char* t = c->plan.cstr(op.target);
                    const char* src = c->plan.cstr(op.source);
                    if (t && std::string_view{t}.starts_with("/tmp/.mud/cmd0/") && src) sources.emplace_back(src);
                }
                if (code == OpCode::close_range) {
                    CloseRangeOp op{};
                    Plan::decode(payload, op);
                    for (std::uint32_t k = 0; k < op.keep_count; ++k)
                        keeps_tree |= op.keep[k] == kTreeFdSentinelBase;
                }
                return true;
            });
            const auto at = [&](OpCode o) { return std::find(order.begin(), order.end(), o) - order.begin(); };
            CHECK(at(OpCode::detach_tree) < at(OpCode::pivot_root));
            CHECK(keeps_tree);
            // binds come from the session's new root, so they carry its pins and procfs.
            CHECK(std::find(sources.begin(), sources.end(), "/tmp/.mud/newroot/usr") != sources.end());
            CHECK(setup_needs(c->plan).namespaces.any(ns_type::mount));
        }
        // refused: no tree here to build it in; an fd below 3; a kind a copy cannot carry.
        HostCapabilities mountless = HostCapabilities::modern_linux();
        mountless.mount_namespaces = false;
        CHECK(!compile(Policy<Draft>{}.dev_bind("/", "/").command_tree(tree, 3).seal(), mountless).has_value());
        // a masker serves command trees, on a descriptor of its own, beside a shepherd.
        const HostCapabilities able = HostCapabilities::modern_linux();
        const auto with = [&] {
            return Policy<Draft>{}.dev_bind("/", "/").command_tree(tree, 3).syscall_profile(profiles::compiler());
        };
        CHECK(compile(with().masker(4).seal(), able).has_value());
        CHECK(!compile(with().masker(3).seal(), able).has_value());
        CHECK(!compile(with().masker(1).seal(), able).has_value());
        CHECK(!compile(with().masker(4).as_pid_1().seal(), able).has_value());
        CHECK(!compile(Policy<Draft>{}.dev_bind("/", "/").masker(4).syscall_profile(profiles::compiler()).seal(), able).has_value());
        // a /proc per command: only in a command tree, and only with someone to make it.
        const auto each = [] { return Policy<Draft>{}.proc_fs("/proc", ProcView::per_command).syscall_profile(profiles::compiler()); };
        const auto session = [&] {
            return Policy<Draft>{}.dev_bind("/", "/").command_tree(each().seal(), 3).syscall_profile(profiles::compiler());
        };
        CHECK(compile(session().masker(4).proc_maker(5).seal(), able).has_value());
        CHECK(!compile(session().masker(4).seal(), able).has_value());
        CHECK(!compile(session().masker(4).proc_maker(4).seal(), able).has_value());
        CHECK(!compile(session().proc_maker(3).seal(), able).has_value());
        CHECK(!compile(each().seal(), able).has_value());
        CHECK(!compile(Policy<Draft>{}.dev_bind("/", "/").command_tree(tree, 1).seal(),
                       HostCapabilities::modern_linux()).has_value());
        const auto overlaid = Policy<Draft>{}.tmp_overlay({"/usr"}, "/usr").seal();
        CHECK(!compile(Policy<Draft>{}.dev_bind("/", "/").command_tree(overlaid, 3).seal(),
                       HostCapabilities::modern_linux()).has_value());

        // the session layer reaches into the tree only through rules anchored in it:
        // a bind gets the session's rights at its source met with the tree's, a
        // fresh mount the tree's, the root a listing, a mask nothing.
        const auto scratch = Policy<Draft>{}.ro_bind("/usr", "/usr").bind("/w", "/w").mask("/w/.env")
                                 .tmpfs("/scratch").syscall_profile(profiles::compiler()).seal();
        auto s = compile(Policy<Draft>{}.dev_bind("/", "/").ro_bind("/w", "/w").command_tree(scratch, 3)
                             .syscall_profile(profiles::compiler()).seal(),
                         HostCapabilities::modern_linux());
        CHECK(s.has_value());
        if (s) {
            std::map<std::string, std::uint64_t> rules;
            bool after_detach = true, detached = false;
            s->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                detached |= code == OpCode::detach_tree;
                if (code != OpCode::landlock_tree_rule) return true;
                LandlockTreeRuleOp op{};
                if (!Plan::decode(payload, op) || op.slot != 0) return true;
                after_detach &= detached;
                if (const char* p = s->plan.cstr(op.path)) rules[p] = op.allowed;
                return true;
            });
            constexpr std::uint64_t kWriteFile = 1ull << 1, kReadDir = 1ull << 3;
            CHECK(after_detach);
            CHECK(rules.size() == 4);
            CHECK(rules["/"] == kReadDir);
            CHECK(rules["/usr"] != 0 && (rules["/usr"] & kWriteFile) == 0);
            CHECK(rules["/w"] == rules["/usr"]);   // the session's read-only /w wins over the tree's rw bind
            CHECK((rules["/scratch"] & kWriteFile) != 0);
            CHECK(!rules.contains("/w/.env"));
        }
        // the same grants for any layer: binds carry their source, fresh mounts do not.
        const auto grants = scratch.data().mounts.tree_grants();
        CHECK(grants.size() == 4);
        CHECK(std::ranges::count_if(grants, [](const auto& g) { return !g.source.empty(); }) == 2);

        // a pty needs device ioctls on the tree's private devpts, and on /dev/tty once a
        // session of its own makes that the guest's pty; a host /dev never gets them.
        const auto with_dev = [] { return Policy<Draft>{}.ro_bind("/usr", "/usr").dev_fs("/dev")
                                              .syscall_profile(profiles::compiler()); };
        const auto ioctl_dev = [](const auto& cc, std::string_view path) {
            bool out = false;
            cc->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                LandlockRuleOp op{};
                if (code == OpCode::landlock_rule && Plan::decode(payload, op))
                    if (const char* p = cc->plan.cstr(op.path); p && path == p) out = (op.allowed & (1ull << 15)) != 0;
                return true;
            });
            return out;
        };
        const auto entered = compile(with_dev().enter_tree().seal(), mountless);
        const auto own = compile(with_dev().new_session().enter_tree().seal(), mountless);
        const auto plain = compile(with_dev().new_session().seal(), mountless);
        CHECK((entered && own && plain));
        if (entered && own && plain) {
            CHECK((ioctl_dev(entered, "/dev/pts") && !ioctl_dev(entered, "/dev/tty")));
            CHECK((ioctl_dev(own, "/dev/pts") && ioctl_dev(own, "/dev/tty") && !ioctl_dev(own, "/dev")));
            CHECK((!ioctl_dev(plain, "/dev/pts") && !ioctl_dev(plain, "/dev/tty")));
        }
        const auto dev_grants = with_dev().seal().data().mounts.tree_grants();
        for (const char* path : {"/dev/pts", "/dev/tty"})
            CHECK(std::ranges::any_of(dev_grants, [&](const auto& g) {
                return g.path == path && g.rights.any(FileRights{FileRights::kIoctlDev});
            }));
    }

    // -- redirected_netns: own netns, uplink and nftables after the listener --
    {
        const auto pol = [] { return Policy<Draft>{}.ro_bind("/usr", "/usr").syscall_profile(profiles::compiler_with_network()); };
        auto c = compile(pol().connect("", 443).redirected_netns().seal(), HostCapabilities::modern_linux());
        CHECK(c.has_value());
        if (c) {
            std::vector<OpCode> order;
            c->plan.for_each([&](OpCode code, std::span<const std::byte>) { order.push_back(code); return true; });
            const auto at = [&](OpCode o) { return std::find(order.begin(), order.end(), o) - order.begin(); };
            CHECK(at(OpCode::loopback_up) < at(OpCode::redirect_up));
            CHECK(at(OpCode::redirect_up) < static_cast<long>(order.size()));
            const auto needs = setup_needs(c->plan);
            CHECK(needs.namespaces.any(ns_type::net));
            CHECK(needs.caps.any(Caps::of(cap_num::net_admin)));
            CHECK(c->guarantees.mechanism(CapId::net_isolation) == std::string_view{"netns+redirect"});
            // the port allowlist stays a Landlock wall at the guest's connect().
            CHECK(c->plan.has(OpCode::landlock_net_rule));
        }
        // never the host's network instead
        HostCapabilities no_netns = HostCapabilities::modern_linux();
        no_netns.net_namespaces = false;
        CHECK(!compile(pol().connect("", 443).redirected_netns().seal(), no_netns).has_value());
        // nothing allowed: an empty netns, no uplink
        auto empty = compile(pol().redirected_netns().seal(), HostCapabilities::modern_linux());
        CHECK((empty && !empty->plan.has(OpCode::redirect_up)));
        // IPv6 only when asked: the supervisor must be able to dial it
        auto ipv6 = [&](bool want) {
            std::uint32_t got = 2;
            if (auto cc = compile(pol().connect("", 443).redirected_netns(want).seal(), HostCapabilities::modern_linux()))
                cc->plan.for_each([&](OpCode code, std::span<const std::byte> payload) {
                    RedirectOp op{};
                    if (code == OpCode::redirect_up && Plan::decode(payload, op)) got = op.ipv6;
                    return true;
                });
            return got;
        };
        CHECK(ipv6(false) == 0);
        CHECK(ipv6(true) == 1);
    }

    // -- profiles are sane -------------------------------------------------
    {
        auto p = profiles::base();
        CHECK(p.action_for(0) == SysAction::allow);    // read
        CHECK(p.action_for(1) == SysAction::allow);    // write
        CHECK(p.action_for(231) == SysAction::allow);  // exit_group
        // the escapes are killed, not merely denied
        CHECK(p.action_for(101) == SysAction::kill_process);  // ptrace
        CHECK(p.action_for(321) == SysAction::kill_process);  // bpf
        CHECK(p.action_for(308) == SysAction::kill_process);  // setns
        // base has no fork/exec
        CHECK(p.action_for(57) == SysAction::errno_);
        CHECK(profiles::with_processes().action_for(57) == SysAction::allow);
        // composing profiles can only restrict: compiler() & base() loses fork
        auto tight = profiles::compiler() & profiles::base();
        CHECK(tight.action_for(57) == SysAction::errno_);
    }

    return finish("plan_test");
}
