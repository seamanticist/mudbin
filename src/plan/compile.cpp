#include "mudbin/plan/compile.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include <dirent.h>
#include <unistd.h>

#include "mudbin/bpf/emit.hpp"

namespace mud {
namespace {

// the names in a directory, excluding "." and "..", or nullopt when it cannot
// be listed or holds more than `cap` entries. used by mask expansion, which
// runs in compile() -- before the fork, where allocating and calling libc is
// fine -- and refuses rather than guesses when this says nullopt.
// nullopt: more than `cap`. a directory that cannot be opened gives no entries, so
// its caller grants none, which is the safe side: whoever unlocks it later reads nothing.
std::optional<std::vector<std::string>> list_dir_entries(const std::string& dir,
                                                         std::size_t cap) {
    DIR* dp = ::opendir(dir.c_str());
    if (!dp) return std::vector<std::string>{};
    std::vector<std::string> out;
    while (const dirent* e = ::readdir(dp)) {
        const std::string_view n{e->d_name};
        if (n == "." || n == "..") continue;
        if (out.size() >= cap) {
            ::closedir(dp);
            return std::nullopt;
        }
        out.emplace_back(n);
    }
    ::closedir(dp);
    std::sort(out.begin(), out.end());   // deterministic plans
    return out;
}

// The caller's uid/gid, for the uid_map/gid_map writes and the setids op.
[[nodiscard]] inline std::uint32_t caller_uid() noexcept {
    return static_cast<std::uint32_t>(::getuid());
}
[[nodiscard]] inline std::uint32_t caller_gid() noexcept {
    return static_cast<std::uint32_t>(::getgid());
}

// ---------------------------------------------------------------------------
// linux ABI constants. hardcoded rather than #included so this file compiles
// and tests anywhere; the linux-only apply() step is what actually needs the
// real headers.
// ---------------------------------------------------------------------------

constexpr std::uint64_t kCloneNewns = 0x00020000;
constexpr std::uint64_t kCloneNewuts = 0x04000000;
constexpr std::uint64_t kCloneNewipc = 0x08000000;
constexpr std::uint64_t kCloneNewuser = 0x10000000;
constexpr std::uint64_t kCloneNewpid = 0x20000000;
constexpr std::uint64_t kCloneNewnet = 0x40000000;
constexpr std::uint64_t kCloneNewcgroup = 0x02000000;

// landlock access bits (abi 1-5)
constexpr std::uint64_t kLlExecute = 1ull << 0;
constexpr std::uint64_t kLlWriteFile = 1ull << 1;
constexpr std::uint64_t kLlReadFile = 1ull << 2;
constexpr std::uint64_t kLlReadDir = 1ull << 3;
constexpr std::uint64_t kLlRemoveDir = 1ull << 4;
constexpr std::uint64_t kLlRemoveFile = 1ull << 5;
constexpr std::uint64_t kLlMakeChar = 1ull << 6;
constexpr std::uint64_t kLlMakeDir = 1ull << 7;
constexpr std::uint64_t kLlMakeReg = 1ull << 8;
constexpr std::uint64_t kLlMakeSock = 1ull << 9;
constexpr std::uint64_t kLlMakeFifo = 1ull << 10;
constexpr std::uint64_t kLlMakeBlock = 1ull << 11;
constexpr std::uint64_t kLlMakeSym = 1ull << 12;
constexpr std::uint64_t kLlRefer = 1ull << 13;     // abi 2
constexpr std::uint64_t kLlTruncate = 1ull << 14;  // abi 3
constexpr std::uint64_t kLlIoctlDev = 1ull << 15;  // abi 5
constexpr std::uint64_t kLlResolveUnix = 1ull << 16;  // abi 9

// rlimit resource numbers
constexpr std::uint32_t kRlimitCpu = 0;
constexpr std::uint32_t kRlimitCore = 4;
constexpr std::uint32_t kRlimitNofile = 7;
constexpr std::uint32_t kRlimitAs = 9;
constexpr std::uint32_t kRlimitNproc = 6;

// translate our portable rights to landlock's bits. every bit here exists at
// the abi floor (kLandlockAbiFloor).
//
// the result is also masked against handled_access() by the caller: landlock
// rejects a rule whose allowed_access is not a subset of the ruleset's handled
// set, which is a very easy way to turn a working sandbox into a blanket deny.
std::uint64_t to_landlock(FileRights r) {
    std::uint64_t out = 0;
    if (r.any(FileRights{FileRights::kExecute})) out |= kLlExecute;
    if (r.any(FileRights{FileRights::kWriteFile})) out |= kLlWriteFile;
    if (r.any(FileRights{FileRights::kReadFile})) out |= kLlReadFile;
    if (r.any(FileRights{FileRights::kReadDir})) out |= kLlReadDir;
    if (r.any(FileRights{FileRights::kRemoveDir})) out |= kLlRemoveDir;
    if (r.any(FileRights{FileRights::kRemoveFile})) out |= kLlRemoveFile;
    if (r.any(FileRights{FileRights::kCreateDir})) out |= kLlMakeDir;
    if (r.any(FileRights{FileRights::kCreateFile})) out |= kLlMakeReg;
    if (r.any(FileRights{FileRights::kMakeSym})) out |= kLlMakeSym;
    if (r.any(FileRights{FileRights::kMakeSpecial}))
        out |= kLlMakeChar | kLlMakeSock | kLlMakeFifo | kLlMakeBlock;
    if (r.any(FileRights{FileRights::kRename})) out |= kLlRefer;
    if (r.any(FileRights{FileRights::kTruncate})) out |= kLlTruncate;
    if (r.any(FileRights{FileRights::kIoctlDev})) out |= kLlIoctlDev;
    // connecting to a PATHNAME unix socket, granted wherever read is.
    //
    // "may read this path" and "may talk to a socket at this path" are the
    // same authority in practice: the socket is a filesystem object, and a
    // guest that can open files in a directory can already see what is there.
    // Granting it with read keeps the vocabulary at one concept instead of
    // adding a FileRights bit every caller would have to remember.
    if (r.any(FileRights{FileRights::kReadFile})) out |= kLlResolveUnix;
    return out;
}

// landlock network access bits. TCP bind/connect by PORT arrived in abi 4,
// UDP bind/connect-send in abi 10. per-port is a genuine second wall on top
// of the network namespace: a netns is all-or-nothing, landlock net is not.
constexpr std::uint64_t kLlBindTcp = 1ull << 0;
constexpr std::uint64_t kLlConnectTcp = 1ull << 1;
constexpr std::uint64_t kLlBindUdp = 1ull << 2;        // abi 10
constexpr std::uint64_t kLlConnectSendUdp = 1ull << 3; // abi 10

// the full set of rights a ruleset governs at the abi floor. anything not in here
// is simply not mediated by landlock, so the report must not claim it is.
//
// IMPORTANT: only ever ask for bits we actually know about. landlock keeps
// adding access rights, and asking for one the kernel does not know makes
// create_ruleset fail outright -- while under-asking is safe but silently
// unmediated, which is the failure mode worth hunting. the FileRights
// vocabulary covers the abi-5 filesystem set plus RESOLVE_UNIX (abi 9); abi
// 10's UDP rules live on the NET side, see handled_net.
std::uint64_t handled_access() {
    std::uint64_t h = kLlExecute | kLlWriteFile | kLlReadFile | kLlReadDir | kLlRemoveDir |
                      kLlRemoveFile | kLlMakeChar | kLlMakeDir | kLlMakeReg | kLlMakeSock |
                      kLlMakeFifo | kLlMakeBlock | kLlMakeSym | kLlRefer | kLlTruncate |
                      kLlIoctlDev;
    // abi 9: pathname unix sockets.
    //
    // THE GAP THIS CLOSES, measured rather than assumed. Without this bit in
    // the handled set, a landlock-confined process connects to ANY pathname
    // unix socket regardless of its filesystem grants -- the mount tree is
    // the only thing in the way, and a socket the guest can see by path it
    // can talk to. The host's dbus, docker and database sockets are all
    // pathname sockets. Abstract sockets were already covered by scoping
    // (abi 6); this is the other half.
    h |= kLlResolveUnix;
    return h;
}

constexpr std::uint64_t kMsRdonly = 1;
constexpr std::uint64_t kMsNosuid = 2;
constexpr std::uint64_t kMsNodev = 4;
constexpr std::uint64_t kMsNoexec = 8;
constexpr std::uint64_t kMsRemount = 32;
constexpr std::uint64_t kMsBind = 4096;
constexpr std::uint64_t kMsRec = 16384;
constexpr std::uint64_t kMsSlave = 1ull << 19;
constexpr std::uint64_t kMsSilent = 1ull << 15;

// our own flag, well above the kernel's range. marks a mount that may fail
// without failing the sandbox: a device node that does not exist on this host,
// or a --bind-try source. apply() strips it before the syscall.
constexpr std::uint64_t kMudMountOptional = 1ull << 56;

// where the new root is assembled before we pivot into it.
//
// bubblewrap's layout, and for its reasons: a base tmpfs with a "newroot"
// subdirectory inside it. pivoting to the SUBDIRECTORY rather than the base
// means a caller who binds something over / (or over the base path itself)
// cannot break our access to the old root mid-setup.
constexpr const char* kStageBase = "/tmp/.mud";
constexpr const char* kNewRoot = "/tmp/.mud/newroot";
constexpr const char* kOldRoot = "/tmp/.mud/oldroot";
// an empty mode-0444 file we bind over procfs entries that must not be WRITABLE.
// /dev/null will not do: a bind of it accepts writes, and remounting a device
// bind read-only is EPERM.
constexpr const char* kRoMaskFile = "/tmp/.mud/ro-mask";
// the tmpfs holding each mask's own empty dir and file (d.N, f.N).
constexpr const char* kMaskStage = "/tmp/.mud/masks";
std::string mask_object(std::size_t i, char kind) {
    return std::string{kMaskStage} + '/' + kind + '.' + std::to_string(i);
}

}  // namespace

Result<Compiled> compile(const Policy<Sealed>& policy, const HostCapabilities& host) {
    const PolicyData& d = policy.data();
    Compiled out;
    GuaranteeReport::Builder report;
    PlanBuilder b;

    // -- refuse to silently downgrade -------------------------------------
    if (d.isolation == Isolation::microvm)
        return std::unexpected(Error{Errc::unsupported, "microvm backend not implemented"});

    // every abi-gated branch below assumes the floor; an older kernel is refused
    // outright instead of degraded.
    if (host.landlock_abi < kLandlockAbiFloor)
        return std::unexpected(Error{Errc::unsupported, "landlock abi below floor", 0});

    if (d.isolation == Isolation::hardened_process) {
        // hardened means every wall, no exceptions. if the host cannot do one
        // of them, the caller asked for a guarantee we cannot give.
        if (!host.seccomp)
            return std::unexpected(Error{Errc::unsupported, "hardened: seccomp", 0});
        if (!host.user_namespaces)
            return std::unexpected(Error{Errc::unsupported, "hardened: user namespaces", 0});
    }

    auto degrade = [&](CapId c) { out.degraded.push_back(c); };

    // -- phase: namespaces -------------------------------------------------
    //
    // EVERY flag here is gated on a probed capability, including ipc. none of
    // these namespaces is unprivileged on its own: without CAP_SYS_ADMIN the
    // kernel only grants them when they are created TOGETHER with a user
    // namespace. so on a host that denies unprivileged userns, an unshare()
    // carrying any of them fails EPERM and takes the whole spawn with it.
    //
    // ipc used to be unconditional, which meant unshare_flags was never empty
    // and the op was emitted even when every other flag had been correctly
    // dropped -- turning "degrade to landlock+seccomp" into
    // "spawn failed: unshare (errno 1)" on exactly the locked-down hosts
    // mudbin exists to serve.
    std::uint64_t unshare_flags = 0;
    if (host.user_namespaces) unshare_flags |= kCloneNewuser;
    // a prebuilt tree brings its own mount namespace (enter_tree's setns).
    if (host.mount_namespaces && !d.enter_tree) unshare_flags |= kCloneNewns;
    if (host.pid_namespaces) unshare_flags |= kCloneNewpid;
    if (host.uts_namespaces) unshare_flags |= kCloneNewuts;
    if (host.ipc_namespaces) unshare_flags |= kCloneNewipc;
    // the child unshares after spawn has moved it into its cgroup (the gate
    // pipe), so the namespace root IS the box's group. same userns rule as
    // the rest: only with a user namespace or as root.
    if (host.cgroup_namespaces) unshare_flags |= kCloneNewcgroup;

    // a policy with no network authority gets an empty network namespace, which
    // is a stronger and cheaper guarantee than filtering socket syscalls.
    //
    // netns_with_loopback asks for the namespace EVEN WITH authority: the
    // guest keeps its sockets but the only peer it can reach is itself, so
    // the host's loopback services and the LAN are simply not there. a caller
    // that wants outbound traffic passes in a descriptor for it.
    const bool wants_net = !d.net.is_nothing();
    const bool private_netns = host.net_namespaces
        && (!wants_net || d.netns_with_loopback);
    if (private_netns) unshare_flags |= kCloneNewnet;

    // no netns, but the supervisor offered a proxy on the host loopback: the
    // guest keeps the host network stack and landlock narrows it to that one
    // port (see PolicyData::host_proxy_port).
    const bool host_proxy_fallback = wants_net && d.netns_with_loopback
        && !host.net_namespaces && d.host_proxy_port != 0;
    // no netns and NO network authority: landlock net can still say "no TCP,
    // no UDP" -- handle the rights and grant none. this turns "no network" on
    // a userns-less host from a refusal (or worse, the open host network) into
    // a kernel wall. ICMP ping sockets are outside landlock's net model, so
    // the seccomp phase refuses them for both of these fallbacks.
    const bool landlock_net_deny = !wants_net && !host.net_namespaces;
    const bool no_netns_net_wall = host_proxy_fallback || landlock_net_deny;

    if (unshare_flags) b.op(OpCode::unshare, UnshareOp{unshare_flags});

    if (host.user_namespaces) {
        // map only our own uid, and deny setgroups first: without that, a
        // process in a new user namespace can drop supplementary groups to
        // bypass a negative group permission.
        b.op(OpCode::write_file,
             WriteFileOp{b.intern("/proc/self/setgroups"), b.intern("deny")});

        // an empty content ref means "map my own id to itself", computed at
        // apply time because the plan may be built by another process. an
        // explicit --uid/--gid writes the mapping here instead.
        //
        // note an unprivileged user namespace can only map ONE id, and only one
        // it already owns, so `--uid 0` maps our real uid to 0 inside. that is
        // what bwrap does too, and it is not a privilege gain: uid 0 in a user
        // namespace owns nothing outside it.
        if (d.uid != kUnsetId) {
            char buf[64];
            std::snprintf(buf, sizeof buf, "%u %u 1\n", d.uid,
                          caller_uid());
            b.op(OpCode::write_file,
                 WriteFileOp{b.intern("/proc/self/uid_map"), b.intern(buf)});
        } else {
            b.op(OpCode::write_file, WriteFileOp{b.intern("/proc/self/uid_map"), b.intern("")});
        }
        if (d.gid != kUnsetId) {
            char buf[64];
            std::snprintf(buf, sizeof buf, "%u %u 1\n", d.gid,
                          caller_gid());
            b.op(OpCode::write_file,
                 WriteFileOp{b.intern("/proc/self/gid_map"), b.intern(buf)});
        } else {
            b.op(OpCode::write_file, WriteFileOp{b.intern("/proc/self/gid_map"), b.intern("")});
        }
        report.record(CapId::proc_isolation, Enforcement::strong, "userns+pidns");
    } else {
        degrade(CapId::proc_isolation);
        report.record(CapId::proc_isolation, Enforcement::none, "unavailable");
    }

    // oom_score_adj rides the same write_file op as the id maps, so it lands
    // in the namespaces phase. raising it needs no capability, and it has to
    // come before exec so the guest's first allocation is already scored.
    if (d.oom_score_adj > 0) {
        char buf[16];
        std::snprintf(buf, sizeof buf, "%d\n", d.oom_score_adj);
        b.op(OpCode::write_file,
             WriteFileOp{b.intern("/proc/self/oom_score_adj"), b.intern(buf)});
    }

    // loopback, and the proxy listener on it. this is a NAMESPACE-phase op
    // (see phase_of): it needs the new netns, which the unshare above just
    // made, and the listener must be held by this process rather than the
    // guest -- the guest's copy would close on exec.
    if (private_netns && wants_net)
        b.op(OpCode::loopback_up,
             LoopbackOp{d.proxy_listener ? 128u : 0u, d.proxy_port});
    // a transparent uplink exists only in a namespace of the guest's own: never
    // fall back to the host's network, whose loopback and LAN it would reach.
    if (d.redirect_net && wants_net) {
        if (!private_netns || !d.proxy_listener)
            return std::unexpected(Error{Errc::unsupported, "redirected network needs a network namespace", 0});
        b.op(OpCode::redirect_up, RedirectOp{d.redirect_ipv6 ? 1u : 0u, 0});
    }

    if (!wants_net) {
        if (host.net_namespaces)
            report.record(CapId::net_isolation, Enforcement::strong, "netns");
        else if (!landlock_net_deny)
            degrade(CapId::net_isolation);
        // else: recorded in the landlock phase, which enforces it.
    } else if (private_netns) {
        // the namespace is the boundary, so this is the same `strong` the
        // no-network case gets. what the guest may reach THROUGH a passed-in
        // descriptor is the caller's policy, not a weaker kernel wall.
        report.record(CapId::net_isolation, Enforcement::strong,
                      d.redirect_net ? "netns+redirect" : "netns+loopback");
    } else if (host_proxy_fallback) {
        // recorded below, in the landlock phase, which is what enforces it.
    } else {
        // brokered network is only as strong as the notify supervisor, and we
        // have not built it yet. say so.
        report.record(CapId::net_isolation, Enforcement::partial, "policy-only");
    }

    // -- phase: mounts -----------------------------------------------------
    //
    // this is the bubblewrap model: build a whole new tree out of binds and
    // pivot into it, so the host filesystem is not merely restricted but
    // absent. what is not mounted cannot be named, which is a stronger and much
    // easier-to-audit property than "is denied".
    //
    // a host with no mount namespaces (a locked-down linux, a landlocked caller)
    // cannot do this. rather than silently dropping the mounts, we ask the plan
    // how faithfully its OTHER interpretation -- pure access control -- can
    // stand in, and refuse when the answer is "it cannot".
    //
    // a third way: the tree was built earlier by someone who could mount, and
    // the guest only copies and enters it (enter_tree). the view is the same
    // exact tree, so everything below that trusts the tree trusts it too.
    const bool entering_tree = d.enter_tree;
    if (entering_tree && !host.user_namespaces)
        return std::unexpected(Error{Errc::unsupported, "enter_tree needs user namespaces", 0});
    const bool building_tree = !d.mounts.empty() && host.mount_namespaces && !entering_tree;
    const bool tree_view = building_tree || entering_tree;
    if (!d.command_trees.empty()) {
        if (!building_tree)
            return std::unexpected(Error{Errc::unsupported, "command_tree needs a mount tree here", 0});
        if (d.command_trees.size() > kMaxCommandTrees)
            return std::unexpected(Error{Errc::unsupported, "command_tree: too many trees", 0});
        for (const auto& t : d.command_trees) {
            if (t.child_fd < 3) return std::unexpected(Error{Errc::invalid_policy, "command_tree: fd below 3", 0});
            // entered later by processes that cannot mount: only what a copy carries.
            for (const auto& m : t.mounts.mounts())
                switch (m.kind) {
                    case MountKind::overlay:
                    case MountKind::tmp_overlay:
                    case MountKind::ro_overlay:
                    case MountKind::file:
                    case MountKind::bind_data:
                    case MountKind::bind_data_ro:
                        return std::unexpected(Error{Errc::unsupported, "command_tree: mount kind", 0});
                    case MountKind::bind:
                    case MountKind::bind_ro:
                    case MountKind::bind_dev:
                    case MountKind::tmpfs:
                    case MountKind::proc:
                    case MountKind::devtmpfs:
                    case MountKind::mqueue:
                    case MountKind::symlink:
                    case MountKind::dir:
                    case MountKind::mask: break;
                }
        }
    }

    if (!d.mounts.empty() && !host.mount_namespaces && !entering_tree) {
        std::vector<FidelityNote> notes;
        Fidelity f = d.mounts.fidelity(&notes);
        if (f == Fidelity::impossible) {
            // name the reason. "unsupported" with no explanation is what sends
            // people to strace.
            const char* why = notes.empty() ? "mount plan needs a mount namespace"
                                            : notes.front().reason;
            return std::unexpected(Error{Errc::unsupported, why});
        }
        // approximate: the access interpretation is sound but weaker, so the
        // guarantee report must not claim the tree's strength.
        out.fidelity = f;
    }

    if (building_tree) {
        // counts tmp_overlay scratch areas, so each gets its own tmpfs rather
        // than sharing one and leaking changes between overlays.
        std::size_t ovl_index = 0;

        // 1. mark everything SLAVE, not private.
        //
        //    slave means we still RECEIVE mounts from the host but never
        //    propagate ours back to it. private would cut both directions,
        //    which sounds tighter but is actually worse: a long-running sandbox
        //    would silently miss a later host mount under a path it has bound,
        //    and see a stale tree. this is what bubblewrap does and the reason
        //    is worth copying along with the flag.
        b.op(OpCode::mount, MountOp{b.intern("none"), b.intern("/"), b.intern("none"),
                                    Ref{}, kMsRec | kMsSlave | kMsSilent});

        // 2. a tmpfs for the staging area, then newroot/ and oldroot/ inside it.
        //    pivoting to the SUBDIRECTORY (not the tmpfs root) is deliberate: a
        //    caller who binds something over / or over the staging path cannot
        //    then break our own access to the old root.
        b.op(OpCode::mkdir_p, MkdirOp{b.intern(kStageBase), 0755, 0});
        // mode=0755 here too. the staging tmpfs holds the bind-data scratch
        // files, and a sticky 1777 would make writing them fail for the same
        // reason a shell redirect over /dev/null does.
        b.op(OpCode::mount, MountOp{b.intern("tmpfs"), b.intern(kStageBase),
                                    b.intern("tmpfs"), b.intern("mode=0755"),
                                    kMsNosuid | kMsNodev});
        b.op(OpCode::mkdir_p, MkdirOp{b.intern(kNewRoot), 0755, 0});
        // newroot must itself be a MOUNT POINT for the second pivot_root to
        // work -- pivot_root(".", ".") returns EINVAL on a plain directory. a
        // recursive bind of the directory onto itself is how bubblewrap does
        // it, and it costs nothing.
        b.op(OpCode::mount, MountOp{b.intern(kNewRoot), b.intern(kNewRoot), b.intern("none"),
                                    Ref{}, kMsBind | kMsRec | kMsSilent});
        b.op(OpCode::mkdir_p, MkdirOp{b.intern(kOldRoot), 0755, 0});
        // the read-only mask file, used to cover procfs entries a guest must not
        // be able to write. created mode 0444 so the read-only remount works.
        b.op(OpCode::touch, MkdirOp{b.intern(kRoMaskFile), 0444, 0});

        // the objects masks are made of: per mask an empty dir and an empty
        // 0444 file, each its own inode with atime and mtime 0, in one tmpfs
        // remounted read-only. stat of a masked name then says only that it
        // exists: not the secret's size or times, and not "same inode as the
        // other masks". apply binds whichever kind matches the target.
        std::size_t mask_count = 0;
        for (const auto& m : d.mounts.mounts())
            if (m.kind == MountKind::mask) ++mask_count;
        for (const auto& t : d.command_trees)
            for (const auto& m : t.mounts.mounts())
                if (m.kind == MountKind::mask) ++mask_count;
        if (mask_count) {
            b.op(OpCode::mkdir_p, MkdirOp{b.intern(kMaskStage), 0755, 0});
            b.op(OpCode::mount, MountOp{b.intern("tmpfs"), b.intern(kMaskStage), b.intern("tmpfs"),
                                        b.intern("mode=0755,size=64k"),
                                        kMsNosuid | kMsNodev | kMsNoexec});
            for (std::size_t i = 0; i < mask_count; ++i) {
                b.op(OpCode::mkdir_p, MkdirOp{b.intern(mask_object(i, 'd')), 0555, 0});
                b.op(OpCode::set_times, MkdirOp{b.intern(mask_object(i, 'd')), 0, 0});
                b.op(OpCode::touch, MkdirOp{b.intern(mask_object(i, 'f')), 0444, 0});
                b.op(OpCode::set_times, MkdirOp{b.intern(mask_object(i, 'f')), 0, 0});
            }
            b.op(OpCode::set_times, MkdirOp{b.intern(kMaskStage), 0, 0});
            b.op(OpCode::mount, MountOp{b.intern("none"), b.intern(kMaskStage), b.intern("none"), Ref{},
                                        kMsRemount | kMsRdonly | kMsNosuid | kMsNodev | kMsNoexec});
        }
        std::size_t mask_index = 0;

        // 3. every requested mount, rebased under the NEW ROOT. the source
        //    is interned too, because apply() needs to stat it to decide
        //    whether the mount point should be a file or a directory.
        // emits one tree's mounts under `root`; `src_root` prefixes the host
        // sources of binds (a command tree built inside the session's new root).
        const auto emit_mounts = [&](const std::vector<Mount>& mounts, const std::string& root,
                                     const std::string& src_root) {
            for (const auto& m : mounts) {
                std::string dst = root + path::normalize(m.dest);
                const std::string source =
                    !src_root.empty() && m.source.starts_with('/') ? src_root + m.source : m.source;
                switch (m.kind) {
                    case MountKind::bind:
                    case MountKind::bind_ro:
                    case MountKind::bind_dev: {
                        std::uint64_t flags = kMsBind | kMsRec;
                        if (m.kind != MountKind::bind_dev) flags |= kMsNodev;
                        if (m.kind == MountKind::bind_ro) flags |= kMsRdonly;
                        // nosuid always: a suid binary inside the sandbox is a
                        // privilege path we never want, and no_new_privs alone does
                        // not cover a nested userns.
                        flags |= kMsNosuid;
                        if (m.optional) flags |= kMudMountOptional;
                        // the mount point must exist AND be the same kind of thing
                        // as the source: binding a file onto a directory fails with
                        // ENOTDIR. we cannot stat at compile time (the plan may be
                        // applied on another machine), so emit both and let the
                        // apply step pick -- mkdir_p fails harmlessly if a file is
                        // already there, and touch fails harmlessly if a directory
                        // is. `bind_target` does exactly that.
                        //
                        // a bind_fd binds the PATH we resolved the descriptor to,
                        // not the descriptor. that is a real TOCTOU window and it is
                        // worth recording why it stays open, because two plausible
                        // ways of closing it do not work:
                        //
                        //   mount("/proc/self/fd/N", MS_BIND) is NOT refused by the
                        //   kernel -- mounts.hpp used to claim it was, and that is
                        //   wrong; it succeeds, and it follows the object rather than
                        //   the name. but only for a descriptor opened in the SAME
                        //   mount namespace. measured: the identical bind returns
                        //   EINVAL for an fd opened before unshare(CLONE_NEWNS) and
                        //   succeeds for one opened after. a caller's fd is always
                        //   the former, by definition, so this does not help.
                        //
                        //   open_tree(fd, OPEN_TREE_CLONE|AT_EMPTY_PATH) plus
                        //   move_mount() does bind a descriptor with no path at all,
                        //   and it works -- but it has the same namespace
                        //   restriction, and it would have to run in the PARENT
                        //   before the fork, which is a different shape of change
                        //   than this line.
                        //
                        // so the window is narrowed rather than closed: resolution
                        // happens in the parent, pre-fork, capturing the caller's own
                        // view. bubblewrap has the same window and documents it. a
                        // caller who needs it shut should bind a path they control
                        // rather than an fd into somebody else's directory.
                        b.op(OpCode::bind_target,
                             BindTargetOp{b.intern(source), b.intern(dst)});
                        b.op(OpCode::mount, MountOp{b.intern(source), b.intern(dst),
                                                    b.intern("none"), Ref{}, flags});
                        // a bind mount DOES NOT APPLY ITS FLAGS -- the kernel
                        // ignores MS_RDONLY and friends on the initial bind -- and a
                        // plain remount only affects the top mount. so every bind
                        // gets a recursive remount that walks mountinfo and ORs the
                        // flags onto each submount's existing ones.
                        //
                        // without this, `--ro-bind /home /home` on a machine where
                        // /home/x is its own mount leaves /home/x writable. that is
                        // a silent hole, and it is why this op exists rather than
                        // the single remount that was here before.
                        std::uint64_t add = kMsNosuid;
                        if (m.kind != MountKind::bind_dev) add |= kMsNodev;
                        if (m.kind == MountKind::bind_ro) add |= kMsRdonly;
                        b.op(OpCode::remount_recursive,
                             RemountRecursiveOp{b.intern(dst),
                                                add | (m.optional ? kMudMountOptional : 0)});
                        break;
                    }
                    case MountKind::tmpfs: {
                        b.op(OpCode::mkdir_p, MkdirOp{b.intern(dst), 0755, 0});
                        // mode=0755, matching bubblewrap. tmpfs defaults to 1777,
                        // and the sticky bit there is not a small difference: it
                        // makes the kernel refuse O_CREAT on any file the guest does
                        // not own, which breaks a shell redirect over a bind-mounted
                        // file. see the devtmpfs case for the full story.
                        //
                        // the size, when the caller gave one, goes in the same option
                        // string. it was previously accepted and DROPPED, which made
                        // `.tmpfs("/tmp", 64_MB)` a silent lie -- the guest got an
                        // unbounded tmpfs, so a filled /tmp was host memory pressure
                        // rather than a contained ENOSPC. a resource limit that is
                        // quietly ignored is worse than one that is refused.
                        //
                        // the mode is the caller's when they gave one (bwrap's
                        // `--perms MODE --tmpfs DST`), 0755 otherwise. always four
                        // octal digits, so "mode=NNNN" has a fixed length.
                        const std::uint32_t mode = (m.perms ? m.perms : 0755u) & 07777u;
                        char opts[64] = "mode=0000";
                        opts[5] = static_cast<char>('0' + ((mode >> 9) & 7));
                        opts[6] = static_cast<char>('0' + ((mode >> 6) & 7));
                        opts[7] = static_cast<char>('0' + ((mode >> 3) & 7));
                        opts[8] = static_cast<char>('0' + (mode & 7));
                        if (m.size != 0) {
                            std::size_t n = 9;  // strlen("mode=NNNN")
                            const char* tail = ",size=";
                            for (std::size_t i = 0; tail[i]; ++i) opts[n++] = tail[i];
                            // decimal bytes, written by hand: this runs before the
                            // fork in a path that avoids snprintf for consistency
                            // with the rest of the compiler.
                            char digits[24];
                            std::size_t nd = 0;
                            std::uint64_t v = m.size;
                            while (v) {
                                digits[nd++] = static_cast<char>('0' + (v % 10));
                                v /= 10;
                            }
                            while (nd) opts[n++] = digits[--nd];
                            opts[n] = '\0';
                        }
                        b.op(OpCode::mount, MountOp{b.intern("tmpfs"), b.intern(dst),
                                                    b.intern("tmpfs"), b.intern(opts),
                                                    kMsNosuid | kMsNodev});
                        break;
                    }
                    case MountKind::proc: {
                        // a fresh procfs shows only our own pid namespace, so the
                        // guest cannot see or signal host processes through /proc.
                        //
                        // NOTE: this requires being a MEMBER of the pid namespace,
                        // not merely its creator. unshare(CLONE_NEWPID) puts our
                        // CHILDREN in the new namespace and leaves us outside it,
                        // so mounting procfs here fails with EPERM. spawn() does a
                        // second fork after apply() for exactly this reason.
                        b.op(OpCode::mkdir_p, MkdirOp{b.intern(dst), 0755, 0});
                        const Ref proc_opts = m.proc_view == ProcView::ptraceable
                                                  ? b.intern("hidepid=ptraceable")
                                                  : Ref{};
                        b.op(OpCode::mount, MountOp{b.intern("proc"), b.intern(dst),
                                                    b.intern("proc"), proc_opts,
                                                    kMsNosuid | kMsNodev | kMsNoexec});

                        // MASK THE LEAKY ENTRIES.
                        //
                        // a fresh procfs is namespaced for PIDs but NOT for the
                        // kernel-global files, and several of those are a gift to an
                        // attacker. /proc/kallsyms hands over every kernel symbol
                        // address, which defeats KASLR and turns an unexploitable
                        // bug into an exploitable one. bubblewrap leaves these
                        // readable and expects the caller to think of it; the escape
                        // corpus caught mudbin doing the same, which is how this
                        // list exists.
                        //
                        // masking is a bind of /dev/null over the file: reads get
                        // EOF rather than EACCES, which keeps programs that
                        // opportunistically peek at them working.
                        //
                        // but /dev/null ACCEPTS WRITES, so a bind of it over
                        // sysrq-trigger still lets a guest reboot the host. the
                        // corpus caught exactly that. so the write-dangerous ones get
                        // a read-only remount on top, and the read-only ones do not
                        // need it.
                        for (const char* leak : {"kallsyms", "modules", "config.gz",
                                                 "slabinfo", "vmallocinfo",
                                                 "sched_debug", "timer_list",
                                                 "kcore", "kmsg"}) {
                            std::string target = dst + "/" + leak;
                            b.op(OpCode::mount,
                                 MountOp{b.intern("/dev/null"), b.intern(target), b.intern("none"),
                                         Ref{}, kMsBind | kMsNosuid | kMudMountOptional});
                        }
                        // the write-dangerous ones need a READ-ONLY mask, and
                        // /dev/null cannot provide one: a bind of /dev/null accepts
                        // writes, and remounting THAT read-only returns EPERM (the
                        // kernel refuses to remount a device bind). so we bind an
                        // empty mode-0444 file from our own staging tmpfs instead,
                        // which remounts read-only happily.
                        //
                        // without this a guest can write /proc/sysrq-trigger and
                        // reboot the host. the escape corpus caught it, and then
                        // caught the /dev/null version of the fix not working.
                        for (const char* danger : {"sysrq-trigger", "sys/kernel/core_pattern",
                                                   "sys/kernel/modprobe",
                                                   "sys/kernel/uevent_helper"}) {
                            std::string target = dst + "/" + danger;
                            b.op(OpCode::mount,
                                 MountOp{b.intern(kRoMaskFile), b.intern(target), b.intern("none"),
                                         Ref{}, kMsBind | kMsNosuid | kMudMountOptional});
                            b.op(OpCode::mount,
                                 MountOp{b.intern("none"), b.intern(target), b.intern("none"),
                                         Ref{}, kMsBind | kMsRemount | kMsRdonly | kMsNosuid |
                                                    kMudMountOptional});
                        }
                        // /proc/sys read-only, the way docker does it. not empty:
                        // V8 aborts at startup without /proc/sys/vm. the recursive
                        // bind keeps the masks above.
                        const std::string sys = dst + "/sys";
                        b.op(OpCode::mount,
                             MountOp{b.intern(sys), b.intern(sys), b.intern("none"), Ref{},
                                     kMsBind | kMsRec | kMsNosuid | kMudMountOptional});
                        b.op(OpCode::mount,
                             MountOp{b.intern("none"), b.intern(sys), b.intern("none"), Ref{},
                                     kMsBind | kMsRemount | kMsRdonly | kMsNosuid | kMsNodev |
                                         kMsNoexec | kMudMountOptional});

                        report.record(CapId::device_isolation, Enforcement::partial,
                                      "procfs leak masking");
                        break;
                    }
                    case MountKind::devtmpfs: {
                        // a tmpfs, then bind the handful of device nodes a program
                        // actually needs. binding individual nodes rather than
                        // mounting devtmpfs means /dev/mem and friends are simply
                        // absent rather than present-but-denied.
                        //
                        // the node list and the layout follow bubblewrap exactly,
                        // because guests depend on the details: six real devices
                        // bound in, then stdin/stdout/stderr as SYMLINKS into
                        // /proc/self/fd (they are not devices and cannot be bound),
                        // then a devpts instance with a ptmx symlink so a guest can
                        // actually allocate a pty.
                        b.op(OpCode::mkdir_p, MkdirOp{b.intern(dst), 0755, 0});
                        // mode=0755 is NOT cosmetic, and it is the one detail here
                        // that is easy to leave out.
                        //
                        // tmpfs defaults to 1777 -- world-writable plus the STICKY
                        // bit. sticky means the kernel refuses to let you touch a
                        // file you do not own, and O_CREAT counts as touching even
                        // when the file already exists. every device node below is
                        // bind-mounted from the host and owned by the outer root, so
                        // with the default mode `sh -c 'cmd > /dev/null'` fails with
                        // EACCES: the shell always passes O_CREAT on `>`.
                        //
                        // that reads exactly like a landlock denial, which is what
                        // makes it worth a comment -- it is not. it reproduces with
                        // zero landlock rules in the plan, and no grant fixes it.
                        // size=1m: only symlinks, mount points and empty bind
                        // targets live on this tmpfs. without a size it defaults
                        // to half of RAM, and /dev/shm used to be a plain dir on
                        // it, so a guest could fill host memory through it.
                        b.op(OpCode::mount, MountOp{b.intern("tmpfs"), b.intern(dst),
                                                    b.intern("tmpfs"), b.intern("mode=0755,size=1m"),
                                                    kMsNosuid | kMsNoexec});
                        for (const char* node : {"null", "zero", "full", "random", "urandom",
                                                 "tty"}) {
                            std::string host_node = std::string("/dev/") + node;
                            std::string sand_node = dst + "/" + node;
                            // a bind mount needs the target to EXIST and to be the
                            // same kind of thing, so a device node needs an empty
                            // regular file to land on, not a directory.
                            b.op(OpCode::touch, MkdirOp{b.intern(sand_node), 0444, 0});
                            // optional: /dev/tty does not exist when there is no
                            // controlling terminal, and a missing device node is not
                            // a security failure -- it just is not there.
                            b.op(OpCode::mount,
                                 MountOp{b.intern(host_node), b.intern(sand_node), b.intern("none"),
                                         Ref{}, kMsBind | kMudMountOptional});
                        }
                        // stdio are symlinks into procfs, not devices.
                        for (int fdno = 0; fdno < 3; ++fdno) {
                            static const char* names[] = {"stdin", "stdout", "stderr"};
                            std::string target = "/proc/self/fd/" + std::to_string(fdno);
                            b.op(OpCode::symlink_at,
                                 SymlinkOp{b.intern(target), b.intern(dst + "/" + names[fdno])});
                        }
                        // and so are these two: /dev/fd is the classic alias for a
                        // process's own descriptor table, /dev/core for its memory.
                        b.op(OpCode::symlink_at,
                             SymlinkOp{b.intern("/proc/self/fd"), b.intern(dst + "/fd")});
                        b.op(OpCode::symlink_at,
                             SymlinkOp{b.intern("/proc/kcore"), b.intern(dst + "/core")});
                        // a private devpts, so a guest can open a pty without
                        // reaching the host's. newinstance is what keeps it private.
                        b.op(OpCode::mkdir_p, MkdirOp{b.intern(dst + "/pts"), 0755, 0});
                        b.op(OpCode::mount,
                             MountOp{b.intern("devpts"), b.intern(dst + "/pts"), b.intern("devpts"),
                                     b.intern("newinstance,ptmxmode=0666,mode=620"),
                                     kMsNosuid | kMsNoexec | kMudMountOptional});
                        b.op(OpCode::symlink_at,
                             SymlinkOp{b.intern("pts/ptmx"), b.intern(dst + "/ptmx")});
                        // /dev/shm is its own tmpfs with a cap, the way docker
                        // does it (64 MiB unless the mount asks for more). 1777
                        // because POSIX shm_open needs any user to create there.
                        b.op(OpCode::mkdir_p, MkdirOp{b.intern(dst + "/shm"), 0755, 0});
                        {
                            const std::uint64_t shm = m.size ? m.size : (64ull << 20);
                            const std::string opts = "mode=1777,size=" + std::to_string(shm);
                            b.op(OpCode::mount,
                                 MountOp{b.intern("tmpfs"), b.intern(dst + "/shm"),
                                         b.intern("tmpfs"), b.intern(opts),
                                         kMsNosuid | kMsNodev | kMsNoexec});
                        }

                        report.record(CapId::device_isolation, Enforcement::strong, "dev allowlist");
                        break;
                    }
                    case MountKind::symlink: {
                        b.op(OpCode::symlink_at,
                             SymlinkOp{b.intern(m.source), b.intern(dst)});
                        break;
                    }
                    case MountKind::mask: {
                        // make the path be nothing: this mask's own empty dir or
                        // empty file (see the staging above). both binds are
                        // optional, so whichever does not match the target's kind
                        // fails harmlessly: a dir onto a file is ENOTDIR, a file
                        // onto a dir is EISDIR. the target itself is never written.
                        //
                        // NOT a landlock deny: landlock has no negative rule, so a
                        // deny under a grant is silently inherited. see
                        // MountKind::mask.
                        const std::size_t i = mask_index++;
                        for (const char kind : {'d', 'f'})
                            b.op(OpCode::mount,
                                 MountOp{b.intern(mask_object(i, kind)), b.intern(dst), b.intern("none"), Ref{},
                                         kMsBind | kMsNosuid | kMsNodev | kMsNoexec | kMsSilent |
                                             kMudMountOptional});
                        break;
                    }
                    case MountKind::dir: {
                        b.op(OpCode::mkdir_p, MkdirOp{b.intern(dst), m.perms ? m.perms : 0755u, 0});
                        break;
                    }
                    case MountKind::mqueue: {
                        // a posix message queue filesystem, its own instance, so the
                        // guest cannot see or write host queues.
                        //
                        // NOT optional: mounting mqueue needs privilege an
                        // unprivileged user namespace does not have, so this usually
                        // fails -- and bubblewrap fails too. making it optional would
                        // mean mudbin "succeeds" with no /dev/mqueue while the caller
                        // believes they got one, which is exactly the kind of quiet
                        // divergence this library exists to avoid.
                        b.op(OpCode::mkdir_p, MkdirOp{b.intern(dst), 0755, 0});
                        b.op(OpCode::mount,
                             MountOp{b.intern("mqueue"), b.intern(dst), b.intern("mqueue"), Ref{},
                                     kMsNosuid | kMsNodev | kMsNoexec});
                        break;
                    }

                    case MountKind::file:
                    case MountKind::bind_data:
                    case MountKind::bind_data_ro: {
                        // copy the caller's fd into the tree. the fd number travels
                        // in the op, and the copy happens post-fork where we are
                        // already inside the namespace -- so the bytes land on OUR
                        // tmpfs and never touch a host path.
                        std::uint32_t flags = 0;
                        if (m.kind != MountKind::file) flags |= 1;  // bind it in
                        if (m.kind == MountKind::bind_data_ro) flags |= 2;  // read-only
                        b.op(OpCode::write_fd_content,
                             WriteFdContentOp{b.intern(dst),
                                              static_cast<std::int32_t>(m.content_fd),
                                              m.perms ? m.perms : 0644u, flags, 0});
                        break;
                    }

                    case MountKind::overlay:
                    case MountKind::tmp_overlay:
                    case MountKind::ro_overlay: {
                        // overlayfs takes its layers as a comma-separated option
                        // string, so a layer path containing a comma or a colon has
                        // to be escaped or the kernel parses it as a separator and
                        // silently mounts the wrong thing.
                        auto esc = [](const std::string& p) {
                            std::string o;
                            for (char c : p) {
                                if (c == ',' || c == ':' || c == '\\') o.push_back('\\');
                                o.push_back(c);
                            }
                            return o;
                        };

                        std::string opts = "lowerdir=";
                        bool first = true;
                        for (const auto& l : m.lowers) {
                            if (!first) opts += ":";
                            first = false;
                            opts += esc(l);
                        }

                        if (m.kind == MountKind::overlay) {
                            opts += ",upperdir=" + esc(m.source);
                            opts += ",workdir=" + esc(m.workdir);
                        } else if (m.kind == MountKind::tmp_overlay) {
                            // the upper and work layers live on a tmpfs we mount
                            // ourselves, so every change the guest makes is
                            // discarded when the sandbox exits. the tmpfs has to be
                            // mounted BEFORE the overlay that uses it.
                            std::string scratch = std::string(kStageBase) + "/ovl" +
                                                  std::to_string(ovl_index);
                            b.op(OpCode::mkdir_p, MkdirOp{b.intern(scratch), 0755, 0});
                            b.op(OpCode::mount,
                                 MountOp{b.intern("tmpfs"), b.intern(scratch), b.intern("tmpfs"),
                                         Ref{}, kMsNosuid | kMsNodev});
                            b.op(OpCode::mkdir_p, MkdirOp{b.intern(scratch + "/upper"), 0755, 0});
                            b.op(OpCode::mkdir_p, MkdirOp{b.intern(scratch + "/work"), 0755, 0});
                            opts += ",upperdir=" + esc(scratch + "/upper");
                            opts += ",workdir=" + esc(scratch + "/work");
                            ++ovl_index;
                        }
                        // ro_overlay gets no upperdir at all, which is what makes
                        // the merged view unwritable.

                        // userxattr is REQUIRED in a user namespace: without it the
                        // kernel tries to use trusted.* xattrs, which need
                        // CAP_SYS_ADMIN in the init namespace, and the mount fails
                        // with EPERM for no visible reason.
                        opts += ",userxattr";

                        b.op(OpCode::mkdir_p, MkdirOp{b.intern(dst), 0755, 0});
                        b.op(OpCode::mount,
                             MountOp{b.intern("overlay"), b.intern(dst), b.intern("overlay"),
                                     b.intern(opts), kMsNosuid | kMsNodev});
                        break;
                    }
                }
            }
        };
        emit_mounts(d.mounts.mounts(), kNewRoot, {});

        // 3b. the command trees, each on its own staging tmpfs, binding from
        //     the new root so they see its procfs, /tmp and read-only pins.
        //     detached before the pivot: nothing of them is left in the tree.
        for (std::uint32_t k = 0; k < d.command_trees.size(); ++k) {
            const auto& t = d.command_trees[k];
            const std::string root = std::string(kStageBase) + "/cmd" + std::to_string(k);
            b.op(OpCode::mkdir_p, MkdirOp{b.intern(root), 0755, 0});
            b.op(OpCode::mount, MountOp{b.intern("tmpfs"), b.intern(root), b.intern("tmpfs"),
                                        b.intern("mode=0755"), kMsNosuid | kMsNodev});
            emit_mounts(t.mounts.mounts(), root, kNewRoot);
            b.op(OpCode::detach_tree, DetachTreeOp{b.intern(root), k, t.child_fd});
        }

        // 4. pivot into the new tree and detach the old one.
        //
        //    two pivots, following bubblewrap. the first moves us into the
        //    staging tmpfs with the real root parked at oldroot/. the second
        //    uses the pivot_root(".", ".") trick: put_old is allowed to be the
        //    same directory as new_root, which stacks the old root ON TOP of
        //    itself and lets us umount it with no leftover directory in the
        //    guest's tree. doing it the obvious way leaves a visible /oldroot
        //    that the guest can see even after the detach.
        b.op(OpCode::pivot_root, PivotRootOp{b.intern(kStageBase), b.intern("oldroot")});
        b.op(OpCode::pivot_into_newroot, PivotRootOp{b.intern("/newroot"), Ref{}});

        report.record(CapId::fs_read, Enforcement::strong, "mount-ns");
        report.record(CapId::fs_write, Enforcement::strong, "mount-ns");
    }
    if (entering_tree) {
        b.op(OpCode::enter_tree, NoNewPrivsOp{0});
        report.record(CapId::fs_read, Enforcement::strong, "mount-ns (prebuilt tree)");
        report.record(CapId::fs_write, Enforcement::strong, "mount-ns (prebuilt tree)");
    }

    // -- phase: process ----------------------------------------------------
    if (host.uts_namespaces && !d.hostname.empty())
        b.op(OpCode::set_hostname, SetHostnameOp{b.intern(d.hostname)});

    // a new session detaches the guest from the host's controlling terminal.
    // that is not cosmetic: a guest sharing a tty can inject keystrokes into it
    // with TIOCSTI, which is a genuine escape when the host side is a shell.
    if (d.new_session) b.op(OpCode::new_session, NoNewPrivsOp{0});

    // and this makes an orphaned sandbox die rather than linger unsupervised.
    if (d.die_with_parent) b.op(OpCode::die_with_parent, NoNewPrivsOp{0});

    // an explicit --uid/--gid means the guest should RUN as that id, not merely
    // have it mapped. the mapping was written in the namespace phase; this is
    // the setresuid/setresgid that actually adopts it.
    if (d.uid != kUnsetId || d.gid != kUnsetId) {
        b.op(OpCode::set_ids,
             SetIdsOp{d.uid == kUnsetId ? caller_uid() : d.uid,
                      d.gid == kUnsetId ? caller_gid() : d.gid});
    }

    b.op(OpCode::chdir, ChdirOp{b.intern(d.workdir)});

    // rlimits are a coarse backstop and nothing more. RLIMIT_AS caps address
    // space, not resident memory, so it is a floor under the cgroup, not a
    // substitute for it. we set both when we can.
    const auto& r = d.resources;
    auto rlimit = [&](std::uint32_t res, std::uint64_t v) {
        b.op(OpCode::set_rlimit, SetRlimitOp{res, 0, v, v});
    };

    // try for a real cgroup first, because whether we get one decides what the
    // report may claim.
    bool have_cgroup = false;
    if (host.cgroups == cgroup::Availability::delegated &&
        (!r.memory.is_unlimited() || !r.pids.is_unlimited())) {
        auto g = cgroup::create(cgroup::probe(), r, "box");
        if (g) {
            out.cgroup = std::move(*g);
            have_cgroup = out.cgroup.valid();
        }
        // a failure here is not fatal: rlimits still apply and the report will
        // say `partial` rather than `strong`. but we must not pretend.
    }

    if (!r.memory.is_unlimited()) {
        rlimit(kRlimitAs, r.memory.value());
        if (have_cgroup && host.cgroup_memory)
            // memory.max plus memory.swap.max=0: a cap that swap can defeat is
            // not a cap.
            report.record(CapId::mem_limit, Enforcement::strong, "cgroup2 memory.max");
        else
            report.record(CapId::mem_limit, Enforcement::partial, "rlimit-as");
    } else if (!r.memory_high.is_unlimited() && have_cgroup && host.cgroup_memory) {
        // A throttle, not a ceiling. `partial` is the honest word: the guest
        // is slowed under reclaim pressure rather than stopped, so it cannot
        // take the machine down but it is not bounded either. Saying `strong`
        // here would be the report flattering the policy.
        report.record(CapId::mem_limit, Enforcement::partial,
                      "cgroup2 memory.high (throttle, no hard cap)");
    }
    if (!r.pids.is_unlimited()) {
        rlimit(kRlimitNproc, r.pids.value());
        if (have_cgroup && host.cgroup_pids)
            report.record(CapId::pid_limit, Enforcement::strong, "cgroup2 pids.max");
        else
            // RLIMIT_NPROC is per-UID, not per-sandbox: another process running
            // as the same user counts against it. genuinely partial.
            report.record(CapId::pid_limit, Enforcement::partial, "rlimit-nproc");
    }
    if (!r.open_files.is_unlimited()) rlimit(kRlimitNofile, r.open_files.value());
    if (!r.core_size.is_unlimited()) rlimit(kRlimitCore, r.core_size.value());
    if (!r.cpu_time.is_unlimited()) {
        // RLIMIT_CPU is in seconds, and rounding down to 0 would kill instantly.
        std::uint64_t secs = r.cpu_time.value() / 1'000'000'000ull;
        rlimit(kRlimitCpu, secs ? secs : 1);
        report.record(CapId::cpu_limit, Enforcement::partial, "rlimit-cpu");
    }
    if (!r.cpu_quota_percent.is_unlimited()) {
        if (have_cgroup && host.cgroup_cpu)
            report.record(CapId::cpu_limit, Enforcement::strong, "cgroup2 cpu.max");
        else
            // the cpu controller is frequently NOT delegated to user sessions,
            // so asking for a quota and getting nothing is common. say so.
            report.record(CapId::cpu_limit, Enforcement::none, "cpu controller not delegated");
    } else if (!r.cpu_weight.is_unlimited() && have_cgroup && host.cgroup_cpu) {
        // A weight is not a ceiling: on an idle machine the guest still gets
        // every core. What it buys is that the guest LOSES under contention,
        // so a 12-way build cannot make the desktop unusable. `partial` is
        // the honest word for that, and it is the one cpu setting that is
        // safe to default -- a quota slows a build even when nothing else
        // wants the cpu.
        report.record(CapId::cpu_limit, Enforcement::partial,
                      "cgroup2 cpu.weight (priority, no quota)");
    }

    // wall-clock is not a kernel mechanism at all: it needs a supervisor with a
    // timer, which is the loop's job. record nothing rather than imply we did.

    // -- phase: privilege drop (BEFORE landlock) ---------------------------
    // landlock_restrict_self and seccomp both require no_new_privs to already
    // be set, so this phase has to come first. it fails with a bare EPERM
    // otherwise, which is almost impossible to diagnose from the symptom.
    if (host.no_new_privs) {
        // close inherited descriptors FIRST, while we still can name them.
        //
        // THIS IS A REAL HOLE BUBBLEWRAP LEAVES OPEN. an inherited fd is a
        // capability the sandbox never granted, and it bypasses every wall we
        // build: landlock mediates path RESOLUTION, and an already-open fd needs
        // none. a supervisor holding a descriptor on a private key when it spawns
        // a guest has handed that key over, and no mount or landlock policy takes
        // it back.
        //
        // bwrap closes only the fds it knows about; mudbin closes everything,
        // because "fds the caller forgot" is exactly the dangerous set.
        //
        // it goes here rather than in the fds phase because the mount phase uses
        // --file source descriptors and the landlock ruleset fd is already open:
        // closing earlier takes out the descriptors the rest of the plan needs.
        if (d.close_inherited_fds) {
            CloseRangeOp cr{3, 0xffffffffu, 0, {}};
            if (cr.keep_count < sizeof cr.keep / sizeof cr.keep[0])
                cr.keep[cr.keep_count++] = kReportFdSentinel;
            // and the broker relay, when brokering: the guest writes to it after
            // this op runs, so closing it here would silently break the handoff.
            if (cr.keep_count < sizeof cr.keep / sizeof cr.keep[0])
                cr.keep[cr.keep_count++] = kRelayFdSentinel;
            if (cr.keep_count < sizeof cr.keep / sizeof cr.keep[0])
                cr.keep[cr.keep_count++] = kRelayFd2Sentinel;
            // and the guest's proxy listener: the sweep runs in a process that
            // INHERITED it, and closing it there unbinds the socket.
            if (cr.keep_count < sizeof cr.keep / sizeof cr.keep[0])
                cr.keep[cr.keep_count++] = kProxyListenFdSentinel;
            // and the detached command trees, placed at their numbers before exec.
            for (std::uint32_t t = 0; t < d.command_trees.size(); ++t)
                if (cr.keep_count < sizeof cr.keep / sizeof cr.keep[0])
                    cr.keep[cr.keep_count++] = kTreeFdSentinelBase + t;
            // and whatever descriptors the CALLER will ask spawn() to carry in.
            //
            // the sentinels are always emitted, even though most callers use
            // none: the plan is compiled before Command exists, so the compiler
            // cannot know how many there will be. an unused slot resolves to
            // 0xffffffff and is skipped, which costs nothing. the alternative --
            // compiling the plan per-spawn once the fds are known -- would make
            // a Plan no longer reusable across launches, which is one of the
            // points of having an IR at all.
            for (std::uint32_t s = 0; s < kMaxPreservedFds; ++s) {
                if (cr.keep_count >= sizeof cr.keep / sizeof cr.keep[0]) break;
                cr.keep[cr.keep_count++] = kPreservedFdSentinelBase + s;
            }
            b.op(OpCode::close_range, cr);
        }

        b.op(OpCode::no_new_privs, NoNewPrivsOp{0});
        // and MDWE, which is the real W^X wall. the seccomp rule below denies
        // mmap/mprotect with PROT_WRITE|PROT_EXEC in ONE call; MDWE denies
        // gaining exec on writable memory at all, which is the two-call
        // sequence the arg filter cannot see. emitted whenever the policy's
        // syscall profile carries the arg rule, so the two always agree about
        // what the guest was promised.
        if (d.deny_write_execute) {
            b.op(OpCode::memory_deny_write_execute, NoNewPrivsOp{0});
            report.record(CapId::memory_wx, Enforcement::strong, "MDWE");
        } else {
            // the argument rule is still installed by the profile, and it is
            // genuinely weaker: it denies one call shape, not the transition.
            report.record(CapId::memory_wx, Enforcement::partial,
                          "seccomp arg rule (mmap W->mprotect X not covered)");
        }
        // the bounding set: everything NOT in keep_caps is dropped, so a caller
        // who says nothing gets the empty set. forbidden_caps() is masked out
        // even if a caller managed to ask, because a sandbox holding
        // CAP_SYS_ADMIN is not a sandbox.
        Caps keep = d.keep_caps.without(forbidden_caps());
        b.op(OpCode::drop_caps, DropCapsOp{keep.bits()});
        if (keep.is_nothing()) {
            report.record(CapId::privilege_drop, Enforcement::strong,
                          "no_new_privs+empty bounding set");
        } else {
            // keeping any capability is a real weakening, and the report must
            // not describe it the same way as dropping everything.
            report.record(CapId::privilege_drop, Enforcement::partial,
                          "no_new_privs, some capabilities retained");
        }
    } else {
        degrade(CapId::privilege_drop);
        // without nnp we cannot install landlock or seccomp at all, so nothing
        // below would work either. say so rather than emitting a plan that is
        // going to fail at apply() time.
        return std::unexpected(
            Error{Errc::unsupported, "no_new_privs required for landlock/seccomp"});
    }

    // -- phase: landlock ---------------------------------------------------
    {
        const std::uint64_t handled = handled_access();

        // landlock can also mediate TCP bind/connect by port, from abi 4. that is
        // a real second wall rather than a nicety: a network namespace is
        // all-or-nothing, so "this process may reach exactly port 443" has no
        // netns expression at all. combining them gives a guest with no netns
        // isolation (because it needs SOME network) a per-port restriction it
        // could not otherwise have.
        //
        // BUT only when there are per-port rules to add. landlock is
        // deny-by-default over whatever the ruleset HANDLES, so handling
        // connect_tcp and then adding no rules denies every connect the guest
        // makes -- including one to a proxy on its own loopback. a blanket
        // grant ("any port") has no landlock expression, so handling it is not
        // a weaker wall, it is a broken one.
        const bool net_by_port =
            wants_net && !d.net.blanket().any(kNetConnect)
            && !d.net.blanket().any(kNetBind)
            && std::any_of(d.net.endpoints().begin(), d.net.endpoints().end(),
                           [](const NetEndpoint& e) { return e.port != 0; });
        std::uint64_t handled_net = 0;
        const bool want_net_rules = net_by_port;
        if (want_net_rules || no_netns_net_wall) {
            handled_net = kLlBindTcp | kLlConnectTcp;
            // UDP, where the kernel knows it. WITHOUT this the port
            // allowlist covers TCP only, and a guest under it still sends a
            // datagram anywhere -- measured: `NetMode::Ports` with 443
            // allowed reached both 1.1.1.1:53 and the LAN over UDP. A port
            // allowlist that one protocol walks past is not an allowlist.
            handled_net |= kLlBindUdp | kLlConnectSendUdp;
        }

        // when a tree was built, landlock rules apply to the SANDBOX paths, not
        // the host ones, because that is what exists after the pivot. the mount
        // plan already describes exactly those, so fold its implied grants in
        // and let meet() keep whichever is tighter.
        FsAuthority effective = d.fs;
        if (!d.mounts.empty()) {
            // the mount plan's other interpretation. on linux this is a second
            // independent wall over the real tree; on a mountless host it is
            // the only wall. same fold either way.
            FsAuthority implied = d.mounts.implied_authority();
            if (tree_view) {
                // the new root itself needs to be listable, or readdir("/")
                // fails and anything that walks the tree looks broken for no
                // visible reason. it is a tmpfs containing only what we
                // mounted, so this grants nothing the caller did not ask for.
                // listing only: a read-file right here would reach a secret
                // the tree does not mask (one that appeared after it was built).
                implied.grant("/", FileRights{FileRights::kReadDir});
                for (const auto& m : d.mounts.mounts()) {
                    if (m.kind != MountKind::devtmpfs) continue;
                    const std::string dev = path::normalize(m.dest);
                    implied.grant(dev + "/pts", MountPlan::devpts_rights());
                    // /dev/tty is the caller's controlling terminal: after setsid that can
                    // only be a pty the guest opened, before it the user's own.
                    if (d.new_session) implied.grant(dev + "/tty", MountPlan::devpts_rights());
                }
            }
            // three cases, and the middle one is the interesting one.
            //
            //   caller said NOTHING          -> the mounts decide.
            //   caller said only "NOT THAT"  -> the mounts decide, minus that.
            //   caller named grants          -> intersect: a path must be both
            //                                  mounted AND granted.
            //
            // the middle case used to fall into the third, and meet() treats
            // an unmentioned path as denied -- so an authority consisting only
            // of denials erased every mount-implied grant and the compiled
            // ruleset came out empty. a policy of "everything the mounts give
            // me, except my credentials" is the single most useful thing a
            // caller can say, and it produced a sandbox that could read
            // nothing at all.
            //
            // expressed as implied-THEN-deny rather than as a meet, because
            // that is what the caller meant: the denials are a subtraction
            // from whatever the tree provides, not a whitelist of their own.
            if (d.fs.is_nothing()) {
                effective = implied;
            } else if (d.fs.grants_nothing()) {
                effective = implied;
                for (const auto& g : d.fs.grants()) effective.deny(g.path);
            } else {
                effective = d.fs.meet(implied);
            }
        }

        // ── masks under a grant (the no-mount-namespace case) ──────────────
        //
        // landlock has no negative rule (see below), so "grant D, deny D/x"
        // cannot be said directly. it CAN be said as "grant every entry of D
        // except x": a directory's own rights cover only what is beneath it,
        // so the grant moves from D down to its children, and the masked child
        // is simply not one of them. masks deeper than one level recurse down
        // the chain (D, D/a, D/a/b, ...) doing the same at each level.
        //
        // what D itself keeps: read-dir (so `ls D` still works and lists x by
        // name, which leaks a name, never content) and the create rights the
        // grant had (so new files in D still work). it loses read-file on D's
        // direct entries -- that is the point -- and an entry created in D
        // AFTER compile is not readable until the next spawn. tools write into
        // subdirectories far more than into the masked directory's top level,
        // and every spawn recompiles, so in practice this is invisible.
        //
        // siblings are granted O_NOFOLLOW (landlock_rule_nofollow): a sibling
        // that is a symlink to ~/.ssh must stay a rule on the LINK. following
        // it would grant ~/.ssh itself, which is how a mask expansion could
        // widen authority rather than narrow it.
        //
        // when a level has more entries than the plan can sensibly carry,
        // compile REFUSES with a named reason.
        // dropping the mask and still reporting fs_read strong is the one
        // outcome that is never acceptable -- it is what this code replaced.
        struct Expanded {
            std::string path;
            std::uint64_t rights;
            OpCode rule;   // landlock_rule, or _nofollow for a directory's entry
        };
        std::vector<Expanded> expanded;
        // every directory on a mask's chain. its plain rule must go even when
        // the expansion emits nothing for it -- a chain dir whose only rights
        // were read-file/execute would otherwise keep a rule that reaches the
        // mask, which is the exact leak this replaces.
        std::set<std::string> chain_dirs;
        bool mask_unexpressible = false;
        bool masks_per_entry = false;
        std::string mask_dir;   // the directory that could not be listed
        // only where the mount tree is NOT doing the masking. with a mount
        // namespace the masked path is an empty mount, so there is nothing
        // under it for an inherited landlock right to reach.
        // in a prebuilt tree a mount mask is an empty mount already: only
        // denials the tree does not carry (a secret that appeared after it was
        // built) are expanded, listed at the same path in the caller's view, so
        // such a tree binds them where they are. a tree built here gets none.
        // an explicit denial is never assumed covered: a caller that both masks and
        // denies a path says the tree does not carry that mask.
        std::set<std::string> tree_masks;
        if (entering_tree) {
            for (const auto& m : d.mounts.mounts())
                if (m.kind == MountKind::mask) tree_masks.insert(path::normalize(m.dest));
            for (const auto& g : d.fs.grants())
                if (g.rights.is_nothing()) tree_masks.erase(path::normalize(g.path));
        }
        if (!building_tree) {
            // NARROWINGS: a grant with fewer rights than some ancestor grant.
            // Only MASKS are expanded here. A mask needs just read-file taken
            // off the directories above it, which costs nothing ordinary work
            // needs. A read-only path under a writable one (.git/hooks,
            // .vscode/tasks.json) would need the WRITE rights taken off every
            // directory above it -- the workspace root and .git included --
            // and then a new file there (git's index.lock) cannot be created.
            // That trade is wrong, so those stay unexpanded: the report says
            // filesystem.write `partial` and the host's handoff detection is
            // the wall (it runs on every host for exactly this reason).
            std::map<std::string, std::uint64_t> lost;
            for (const auto& g : effective.grants()) {
                if (!g.rights.is_nothing()) continue;   // masks only (see above)
                if (tree_masks.contains(g.path)) continue;
                std::uint64_t above = 0;
                for (const auto& a : effective.grants()) {
                    if (a.path == g.path || a.rights.is_nothing()) continue;
                    if (path::covers(a.path, g.path))
                        above |= to_landlock(a.rights) & handled;
                }
                if (above) lost[g.path] = above;
            }
            std::vector<std::string> denies;   // every narrowed entry
            for (const auto& [p, _] : lost) denies.push_back(p);
            auto is_deny = [&](const std::string& p) { return lost.contains(p); };

            // landlock rights ACCUMULATE down the tree: every rule on every
            // ancestor of a file contributes. so every grant that covers a
            // mask has to be split, not just the nearest -- a read grant on
            // `/` reaches the mask exactly as well as one on the workspace.
            // walking from the OUTERMOST covering grant down puts every one of
            // them on the chain, where it is replaced.
            auto outermost_grant = [&](const std::string& p) -> const FsGrant* {
                const FsGrant* best = nullptr;
                for (const auto& g : effective.grants()) {
                    if (g.rights.is_nothing() || g.path == p) continue;
                    if (!path::covers(g.path, p)) continue;
                    // a grant that cannot read a file cannot leak one: no split.
                    if ((to_landlock(g.rights) & kLlReadFile) == 0) continue;
                    if (!best || g.path.size() < best->path.size()) best = &g;
                }
                return best;
            };
            auto rights_at = [&](const std::string& p) {
                return to_landlock(effective.effective(p)) & handled;
            };

            // pass 1: every directory on some mask's chain, and which of its
            // children are themselves on a chain. collected for ALL masks
            // before anything is granted: two masks in one directory must each
            // see the other as excluded, or the first one's siblings include
            // the second mask and re-grant it.
            std::map<std::string, std::set<std::string>> chain;   // dir -> chain children
            std::map<std::string, std::uint64_t> chain_strip;     // dir -> rights it must drop
            for (const auto& den : denies) {
                const FsGrant* top = outermost_grant(den);
                if (!top || rights_at(top->path) == 0) continue;   // unreachable anyway
                // a mask needs only read-file taken off the directories above
                // it: that is the right whose inheritance would let the guest
                // learn the content, and keeping the rest lets work continue
                // (see pass 2).
                const std::uint64_t strip = lost[den] & kLlReadFile;
                if (strip == 0) continue;
                // walk down only as far as the path EXISTS. a missing
                // component means there is nothing under it to protect today;
                // if the guest creates it, it creates it empty -- the secret
                // is not there to read. mask_paths() lists credential
                // locations for every tool, most of which a host does not have.
                std::string dir = top->path;
                while (dir != den) {
                    const std::size_t from = dir == "/" ? 1 : dir.size() + 1;
                    const std::string next = den.substr(0, den.find('/', from));
                    std::error_code exists_ec;
                    if (!std::filesystem::exists(std::filesystem::symlink_status(next, exists_ec))) {
                        // the path stops in `dir`: still record `dir` with
                        // `next` as a chain child, so a later guest-created
                        // `next` gets no inherited right either.
                        chain[dir].insert(next);
                        chain_strip[dir] |= strip;
                        break;
                    }
                    chain[dir].insert(next);
                    chain_strip[dir] |= strip;
                    dir = next;
                }
            }

            // pass 2: each chain directory keeps every right it had EXCEPT
            // read-file, the one right an entry inherits that would let the
            // guest learn the masked file's content. everything else stays:
            //   * write/create: "must not READ a credential" is the property,
            //     and writing inside the workspace is already allowed. so the
            //     guest can overwrite or delete a masked workspace file, as it
            //     could any workspace file -- it still never sees the original.
            //   * execute: running a file reveals nothing (a script's
            //     interpreter has to READ it, which is still denied), and
            //     dropping it would break `./new.sh` right after creating it.
            //   * read-dir: so `ls` works. it lists a masked entry's NAME,
            //     never its content. a mount-ns mask hides the name too; this
            //     is the one thing the per-entry form gives up.
            // every entry NOT on a chain gets its own rule with the rights it
            // had.
            //
            // why this does not let the guest MOVE the secret out from under
            // the mask: renaming into another directory is a reparent, and with
            // REFER handled (abi 2+) the kernel refuses any reparent that would
            // give the file more access at the destination than it had; with
            // abi 1 it refuses every reparent. a same-directory rename keeps
            // the inode, and rules attach to inodes, so the new name is just as
            // unreadable.
            //
            // this is a real limit of landlock (no negative rules, rights
            // inherit to new entries), not a shortcut. measured cost: in ONE
            // shell line, `echo x > ws/new && cat ws/new` fails at the cat
            // when ws directly holds a mask; the next command reads it fine,
            // because every spawn recompiles. fidelity is `approximate` and
            // the report's mechanism says "per-entry masks".
            // one rule per entry, a few microseconds each: a bound on the cost of a
            // spawn, far above any folder people work in.
            constexpr std::size_t kMaxEntriesPerLevel = 65536;
            for (const auto& [dir, on_chain] : chain) {
                auto entries = list_dir_entries(dir, kMaxEntriesPerLevel);
                if (!entries) {
                    mask_unexpressible = true;
                    mask_dir = dir;
                    break;
                }
                chain_dirs.insert(dir);
                // a chain dir drops what the narrowed entries below it must not
                // inherit -- computed in pass 1 (chain_strip), and for a mask
                // reduced to read-file (see `strip_for` there). never more: a
                // chain dir keeps everything that is safe, so ordinary work in
                // it goes on.
                const std::uint64_t own = rights_at(dir) & ~chain_strip[dir];
                if (own) expanded.push_back({dir, own, OpCode::landlock_rule});
                for (const auto& name : *entries) {
                    const std::string child = dir == "/" ? "/" + name : dir + "/" + name;
                    if (on_chain.contains(child)) continue;
                    if (is_deny(child)) continue;   // a mask: no rule at all
                    const std::uint64_t child_rights = rights_at(child);
                    if (child_rights == 0) continue;
                    expanded.push_back({child, child_rights, OpCode::landlock_rule_nofollow});
                }
            }
            if (!chain.empty() && !mask_unexpressible) {
                out.fidelity = mud::meet(out.fidelity, Fidelity::approximate);
                masks_per_entry = true;
            }
        }
        if (mask_unexpressible) {
            // Error carries a static string, so the directory goes to stderr
            // for whoever is debugging; the mechanism names the failure.
            std::fprintf(stderr, "mudbin: %s has too many entries to express a mask under it\n",
                         mask_dir.c_str());
            return std::unexpected(Error{Errc::unsupported,
                "a mask under a landlock grant needs a rule per entry of its "
                "directory, and it has too many (over 65536)"});
        }

        // the grants whose own rule the expansion replaced. a split directory
        // must NOT keep its plain rule, or that rule's read-file reaches the
        // masked child again.
        std::set<std::string> replaced_paths = chain_dirs;
        for (const auto& e : expanded) replaced_paths.insert(e.path);
        auto replaced = [&](const std::string& p) { return replaced_paths.contains(p); };

        for (const auto& g : effective.grants()) {
            if (replaced(g.path)) continue;
            // a rule may only allow what the ruleset handles. masking here
            // rather than trusting the translation keeps a future FileRights
            // bit from silently breaking every sandbox.
            std::uint64_t allowed = to_landlock(g.rights) & handled;
            // a pure deny emits NO landlock rule, and this is a kernel limit
            // rather than a choice.
            //
            // landlock has no negative rule. landlock_add_rule() with
            // allowed_access == 0 is rejected outright -- measured, ENOMSG on
            // abi 10 -- and omitting the rule means the path INHERITS its
            // ancestor's grant, because resolution takes the most specific
            // matching rule and there now isn't one.
            //
            // so "grant $HOME, deny $HOME/.aws" is not expressible here at
            // all. i tried: the rule was written into the plan, reached the
            // kernel, and the credentials stayed readable, because the only
            // thing a zero-rights rule can do is fail to be added.
            //
            // the only ways to express it are to grant each SIBLING instead of
            // the parent, or to mask the path with a mount -- which is what
            // MountKind::file over an empty file does, and is how a caller
            // should spell a credential mask. see xibe's kAlwaysMasked.
            if (allowed == 0) continue;
            b.op(OpCode::landlock_rule, LandlockRuleOp{b.intern(g.path), allowed});
        }
        for (const auto& e : expanded) b.op(e.rule, LandlockRuleOp{b.intern(e.path), e.rights});
        // a command tree: no rule above reaches a file in it, so this layer's
        // rules are anchored in the tree. a bind never gets more than this layer
        // allows at its source.
        for (std::uint32_t k = 0; k < d.command_trees.size(); ++k)
            for (const auto& g : d.command_trees[k].mounts.tree_grants()) {
                const FileRights rights = g.source.empty() ? g.rights : effective.effective(g.source).meet(g.rights);
                const std::uint64_t allowed = to_landlock(rights) & handled;
                if (allowed != 0)
                    b.op(OpCode::landlock_tree_rule, LandlockTreeRuleOp{b.intern(g.path), k, 0, allowed});
            }
        // network rules, one per allowed port. a port of 0 means "any", which
        // landlock cannot express -- so in that case we install no net rules and
        // the report says `partial` rather than pretending the ports were
        // enforced.
        bool net_fully_enforced = want_net_rules;
        if (host_proxy_fallback) {
            // exactly one route out: TCP to the supervisor's proxy port. no
            // UDP grant at all (handled on abi 10+, so every datagram is
            // refused -- DNS included, which is right: the proxy resolves
            // names for the guest). on abi 4-9 UDP is not mediated, which the
            // report says by staying `partial`.
            b.op(OpCode::landlock_net_rule,
                 LandlockNetRuleOp{kLlConnectTcp, d.host_proxy_port, {}});
            const bool udp_covered = (handled_net & kLlConnectSendUdp) != 0;
            report.record(CapId::net_isolation,
                          udp_covered ? Enforcement::strong : Enforcement::partial,
                          udp_covered ? "landlock net: proxy port only (tcp+udp)"
                                      : "landlock net: proxy port only (tcp; udp unmediated)");
            net_fully_enforced = false;   // reported here, not as per-port rules
        } else if (landlock_net_deny) {
            // handled, no grants: every TCP connect/bind (and UDP on abi 10+)
            // is refused by the kernel.
            const bool udp_covered = (handled_net & kLlConnectSendUdp) != 0;
            report.record(CapId::net_isolation,
                          udp_covered ? Enforcement::strong : Enforcement::partial,
                          udp_covered ? "landlock net: no tcp/udp (no netns)"
                                      : "landlock net: no tcp (no netns; udp unmediated)");
        } else if (want_net_rules) {
            // UDP needs one extra grant that TCP does not, and the kernel
            // documents it: sending a datagram AUTO-BINDS the socket to an
            // ephemeral local port, so handling BIND_UDP without allowing
            // that bind denies every send -- including on a port the caller
            // explicitly allowed. Granting BIND_UDP on port 0 means "any
            // ephemeral port", which is the source side, not a destination.
            // Found by a test: allowing 53 still broke DNS until this went in.
            if (handled_net & kLlBindUdp)
                b.op(OpCode::landlock_net_rule,
                     LandlockNetRuleOp{kLlBindUdp, 0, {}});
            for (const auto& e : d.net.endpoints()) {
                if (e.port == 0) {
                    net_fully_enforced = false;
                    continue;
                }
                std::uint64_t allowed = 0;
                if (e.ops.any(kNetConnect)) allowed |= kLlConnectTcp;
                if (e.ops.any(kNetBind)) allowed |= kLlBindTcp;
                // The same grant covers UDP on that port where the kernel
                // models it. A caller asking for "port 443" means the port,
                // not the protocol -- and handling the UDP bits without
                // granting them would deny every datagram, which breaks DNS
                // on a policy that allowed port 53.
                if (handled_net & kLlConnectSendUdp) {
                    if (e.ops.any(kNetConnect)) allowed |= kLlConnectSendUdp;
                    if (e.ops.any(kNetBind)) allowed |= kLlBindUdp;
                }
                if (allowed == 0) continue;
                b.op(OpCode::landlock_net_rule,
                     LandlockNetRuleOp{allowed, e.port, {}});
            }
        }

        // landlock scoping (abi 6+). this is the third kind of thing landlock
        // mediates, and it is different in shape from the other two: there is no
        // rule to add, only a handled set, because there is no object to name.
        //
        // it closes two channels that ignore the filesystem entirely, so no
        // amount of path or mount work touches them:
        //
        //   abstract unix sockets. these live in the NETWORK namespace, not the
        //   mount namespace, so a sandbox that only unshares mounts leaves the
        //   guest able to reach host services listening on abstract names -- and
        //   an abstract socket has no path, so landlock's fs rules cannot see it
        //   either. before scoping the only thing stopping this was an empty
        //   netns, which is all-or-nothing and gone the moment the guest needs
        //   real network. the escape corpus proves the gap was live: with network
        //   granted and scoping removed, net.abstract_unix_live escapes.
        //
        //   signals. without this the guest can signal any process sharing its
        //   uid, which includes the supervisor watching it.
        //
        // scoping is strictly better than a netns here because it COMPOSES: a
        // guest can have network and still be unable to reach the host's abstract
        // sockets, which the namespace approach cannot express.
        std::uint64_t scoped = 0;
        constexpr std::uint64_t kLlScopeAbstractUnix = 1ull << 0;
        constexpr std::uint64_t kLlScopeSignal = 1ull << 1;

        // both are unconditional, because scoping is about crossing the
        // sandbox BOUNDARY and no policy grants that. talking to a port is
        // not permission to talk to arbitrary host daemons, and the guest can
        // still signal its own children either way -- kProcSignalSelfTree is
        // about the guest's own tree, which scoping never touches.
        scoped |= kLlScopeAbstractUnix;
        scoped |= kLlScopeSignal;

        // abi 12: the guest may create or enter no namespace and use no
        // capability beyond what the policy keeps or delegates, whatever a userns hands it.
        const std::uint64_t cap_allow =
            d.keep_caps.without(forbidden_caps()).bits() | d.delegate_caps.bits();
        b.op(OpCode::landlock_enforce,
             LandlockEnforceOp{handled,
                               (net_fully_enforced || no_netns_net_wall) ? handled_net : 0,
                               scoped, host.landlock_abi, 0, cap_allow, d.delegate_ns.bits()});

        // the mechanism names the per-entry form when it ran: still strong
        // (the kernel denies the masked path), but a reader of the report
        // should be able to tell it from the mount tree.
        //
        // one more honesty check before claiming `strong`: a NON-mask grant
        // narrower than an ancestor's (a read-only path inside a writable
        // workspace) has no landlock expression -- rights only add up down the
        // tree -- so without a mount tree the narrower grant is simply not
        // enforced. masks are expanded above; these are not, because splitting
        // a writable directory into per-entry rules would make every file
        // created in it unwritable until the next spawn. the guarantee drops
        // to `partial` for each right that some such grant loses.
        std::uint64_t unenforced = 0;
        if (!tree_view) {
            const auto& gs = effective.grants();
            for (const auto& g : gs) {
                if (g.rights.is_nothing()) continue;   // masks: handled above
                const std::uint64_t mine = to_landlock(g.rights) & handled;
                for (const auto& a : gs) {
                    if (a.rights.is_nothing() || a.path == g.path) continue;
                    if (!path::covers(a.path, g.path)) continue;
                    unenforced |= (to_landlock(a.rights) & handled) & ~mine;
                }
            }
        }
        constexpr std::uint64_t kWriteBits = kLlWriteFile | kLlRemoveDir | kLlRemoveFile
            | kLlMakeChar | kLlMakeDir | kLlMakeReg | kLlMakeSock | kLlMakeFifo | kLlMakeBlock
            | kLlMakeSym | kLlRefer | kLlTruncate;
        const char* kNarrowWhy =
            "landlock; read-only paths under writable ones need a mount namespace";
        report.record(CapId::fs_read,
                      (unenforced & (kLlReadFile | kLlReadDir)) ? Enforcement::partial
                                                                : Enforcement::strong,
                      (unenforced & (kLlReadFile | kLlReadDir)) ? kNarrowWhy
                      : masks_per_entry ? "landlock (per-entry masks)" : "landlock");
        report.record(CapId::fs_write,
                      (unenforced & kWriteBits) ? Enforcement::partial : Enforcement::strong,
                      (unenforced & kWriteBits) ? kNarrowWhy : "landlock");
        report.record(CapId::fs_exec,
                      (unenforced & kLlExecute) ? Enforcement::partial : Enforcement::strong,
                      (unenforced & kLlExecute) ? kNarrowWhy : "landlock");
        if (net_fully_enforced) {
            // per-port TCP control, which a netns cannot give us. this is the one
            // case where granting network does NOT mean giving up enforcement.
            report.record(CapId::net_isolation, Enforcement::strong,
                          "landlock net (per-port TCP)");
        }
    }

    // -- phase: seccomp (last wall) ---------------------------------------
    if (host.seccomp) {
        SyscallPolicy sys = d.syscalls;
        // ping sockets (SOCK_DGRAM + IPPROTO_ICMP/ICMPV6) reach the network
        // without TCP or UDP, so landlock's net rules never see them. where
        // landlock net is the only network wall (no netns), refuse them: an
        // echo payload is a working exfiltration channel. inside a netns there
        // is nowhere for them to go, so nothing is lost by refusing them there
        // too, but this only adds the rule where it is load-bearing.
        if (no_netns_net_wall) {
#if defined(__x86_64__)
            constexpr SysNr kSocketNr = 41;
#elif defined(__aarch64__)
            constexpr SysNr kSocketNr = 198;
#endif
#if defined(__x86_64__) || defined(__aarch64__)
            sys.deny_arg32(kSocketNr, 2, 1 /* IPPROTO_ICMP */, SysAction::errno_, 13);
            sys.deny_arg32(kSocketNr, 2, 58 /* IPPROTO_ICMPV6 */, SysAction::errno_, 13);
#endif
        }
        if (sys.default_action() == SysAction::kill_process && sys.rules().empty()) {
            // a policy that never named a syscall would kill the child before it
            // could exec. that is a policy bug, not something to paper over.
            return std::unexpected(
                Error{Errc::invalid_policy, "seccomp: empty allow-list would kill on exec"});
        }
        // does the policy delegate anything to a supervisor? if so the kernel
        // has to hand us a listener fd, which is a different install call.
        // i386 rules count too: broker::Request carries the audit arch, so a
        // supervisor can tell the two ABIs' numbers apart.
        bool wants_notify = sys.default_action() == SysAction::notify;
        for (const auto& rule : sys.rules())
            if (rule.action == SysAction::notify) wants_notify = true;
        if (d.syscalls_i386) {
            const auto& compat = *d.syscalls_i386;
            const auto notifies = [](const auto& rule) { return rule.action == SysAction::notify; };
            if (compat.default_action() == SysAction::notify ||
                std::any_of(compat.rules().begin(), compat.rules().end(), notifies))
                wants_notify = true;
            // argument rules can't notify: the native emitter has no such path.
            if (std::any_of(compat.arg_rules().begin(), compat.arg_rules().end(), notifies) ||
                std::any_of(compat.arg_allow_sets().begin(), compat.arg_allow_sets().end(), notifies))
                return std::unexpected(Error{Errc::unsupported,
                    "i386 seccomp: argument rules cannot notify"});
        }

        if (wants_notify && !host.seccomp_user_notif)
            return std::unexpected(Error{
                Errc::unsupported,
                "policy brokers syscalls but the kernel has no SECCOMP_RET_USER_NOTIF"});

        // a brokered policy needs sendmsg, and it needs it to be permitted by
        // the very filter being installed.
        //
        // the listener fd the kernel returns has to reach the SUPERVISOR, which
        // is a different process, and SCM_RIGHTS over a socket is the only
        // channel left by that point. that means one sendmsg AFTER the filter is
        // live -- so a filter that denies sendmsg makes brokering impossible and
        // fails with EPERM from our own policy, which is a memorably confusing
        // way to find out.
        //
        // sendmsg on an AF_UNIX socket the guest cannot name is not a meaningful
        // grant: it has no descriptor to send on once the handshake fd is closed.
        if (wants_notify) sys.allow(46 /* sendmsg */);

        std::optional<SyscallPolicy> compat_sys = d.syscalls_i386;
#if defined(__x86_64__)
        // the same ping-socket rule for 32-bit programs, which get their own
        // filter selected by audit arch. socketcall is already ENOSYS there,
        // so the direct socket call (359) is the only door.
        if (no_netns_net_wall && compat_sys) {
            compat_sys->deny_arg32(359 /* socket */, 2, 1 /* IPPROTO_ICMP */,
                                   SysAction::errno_, 13);
            compat_sys->deny_arg32(359 /* socket */, 2, 58 /* IPPROTO_ICMPV6 */,
                                   SysAction::errno_, 13);
        }
#endif
        auto prog = bpf::compile(sys, compat_sys);
        if (!prog) return std::unexpected(prog.error());

        auto blob = std::span<const std::byte>{
            reinterpret_cast<const std::byte*>(prog->insns.data()),
            prog->insns.size() * sizeof(bpf::Insn)};

        b.op(OpCode::seccomp_install,
             SeccompInstallOp{b.intern_blob(blob), static_cast<std::uint32_t>(prog->insns.size()),
                              wants_notify ? 1u : 0u});
        // a filter that permits everything is INSTALLED but is not a wall, and
        // saying `strong` for it is exactly the kind of claim this report
        // exists to make impossible. the arch guard alone is worth something --
        // it kills a foreign syscall convention -- so this is `partial`, not
        // `none`.
        //
        // found by xibe's settings pane: its "syscall filter: off" row
        // compiled to SyscallPolicy::everything() and the report cheerfully
        // said `strong syscall.filter`, which would have put a green wall on
        // screen for a filter the user had just turned off.
        const auto unfiltered = [](const SyscallPolicy& p) {
            return p.default_action() == SysAction::allow && p.rules().empty() &&
                   p.arg_rules().empty() && p.arg_allow_sets().empty();
        };
        if (unfiltered(sys) || (d.syscalls_i386 && unfiltered(*d.syscalls_i386))) {
            report.record(CapId::syscall_filter, Enforcement::partial,
                          "seccomp-bpf: arch guard only for an enabled ABI, all its syscalls permitted");
        } else {
            report.record(CapId::syscall_filter, Enforcement::strong,
                          d.syscalls_i386 ? "seccomp-bpf: x86_64+i386 (x32 denied)" : "seccomp-bpf");
        }
        out.brokers_syscalls = wants_notify;
    } else {
        degrade(CapId::syscall_filter);
    }

    // the process backend shares a kernel with the host. always say so: this is
    // the single most important line in the whole report.
    //
    // the mechanism string distinguishes WHY, because "none" has two very
    // different causes and a caller deciding whether to care deserves the real
    // one:
    //
    //   process-backend, kvm available   we do not implement a microvm, but this
    //                                    host could run one. the gap is ours.
    //   process-backend, no kvm          the hardware boundary is not available
    //                                    here at all, so no backend could give
    //                                    it. the gap is the host's.
    //
    // that distinction is the whole reason HostCapabilities::kvm exists -- it
    // is otherwise unused by this backend. reporting a flat "process-backend"
    // invited the reader to assume the first case, which is wrong on most CI
    // runners and on every container without /dev/kvm passed through.
    report.record(CapId::host_kernel_isolation, Enforcement::none,
                  host.kvm ? "process-backend, kvm available"
                           : "process-backend, no kvm");

    // devices: with a tree we mount an explicit allowlist, so /dev/mem and
    // friends are ABSENT rather than denied. without one, the best we can do is
    // whatever landlock covers, which does not mediate device nodes usefully.
    if (!tree_view)
        report.record(CapId::device_isolation, Enforcement::none,
                      "needs a mount namespace for a /dev allowlist");

    auto plan = std::move(b).build();
    if (!plan) return std::unexpected(plan.error());

    out.plan = std::move(*plan);
    out.plan.set_guest_is_pid_1(d.as_pid_1);
    out.guarantees = std::move(report).build();
    return out;
}

SetupNeeds setup_needs(const Plan& plan) {
    std::uint64_t ns = 0, caps = 0;
    const auto use = [&caps](int cap) { caps |= Caps::of(cap).bits(); };
    plan.for_each([&](OpCode c, std::span<const std::byte> payload) {
        switch (c) {
            case OpCode::unshare: {
                UnshareOp op{};
                if (!Plan::decode(payload, op)) break;
                ns |= op.flags & ns_type::all.bits();
                // a userns alone needs no capability; every other type needs SYS_ADMIN in it.
                if ((op.flags & ns_type::all.bits()) & ~ns_type::user.bits()) use(cap_num::sys_admin);
                break;
            }
            case OpCode::mount:
            case OpCode::remount_recursive:
            case OpCode::pivot_root:
            case OpCode::pivot_into_newroot:
            case OpCode::umount:
            case OpCode::set_hostname: use(cap_num::sys_admin); break;
            case OpCode::loopback_up:
            case OpCode::redirect_up: use(cap_num::net_admin); break;
            // a mount namespace of its own from the prebuilt tree, and setns
            // into it needs SYS_CHROOT as well (Landlock docs, namespace use).
            case OpCode::enter_tree:
                ns |= ns_type::mount.bits();
                use(cap_num::sys_admin);
                use(cap_num::sys_chroot);
                break;
            // OPEN_TREE_CLONE makes an anonymous mount namespace (Landlock docs).
            case OpCode::detach_tree:
                ns |= ns_type::mount.bits();
                use(cap_num::sys_admin);
                break;
            case OpCode::drop_caps: use(cap_num::setpcap); break;
            // set_ids adopts the one id the userns maps, which the process already
            // holds: no CAP_SETUID/SETGID (measured by abi12_probe).
            case OpCode::set_ids:
            // plain file work in a tree the setup owns, or no privilege at all.
            case OpCode::write_file:
            case OpCode::set_times:
            case OpCode::mkdir_p:
            case OpCode::touch:
            case OpCode::bind_target:
            case OpCode::symlink_at:
            case OpCode::write_fd_content:
            case OpCode::dup2:
            case OpCode::close_range:
            case OpCode::chdir:
            case OpCode::new_session:
            case OpCode::die_with_parent:
            case OpCode::set_rlimit:
            case OpCode::landlock_rule:
            case OpCode::landlock_rule_nofollow:
            case OpCode::landlock_tree_rule:
            case OpCode::landlock_net_rule:
            case OpCode::landlock_enforce:
            case OpCode::no_new_privs:
            case OpCode::memory_deny_write_execute:
            case OpCode::seccomp_install: break;
        }
        return true;
    });
    return SetupNeeds{NsTypes{ns}, Caps{caps}};
}

}  // namespace mud
