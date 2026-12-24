#pragma once

namespace mud {

// a fresh procfs is namespaced for pids, not for these: kernel-global, and gifts to an attacker.
// /proc/kallsyms hands over every kernel symbol address, which defeats KASLR. optional: a kernel
// may lack any of them.
inline constexpr const char* kProcReadLeaks[] = {"kallsyms",    "modules",    "config.gz", "slabinfo", "vmallocinfo",
                                                 "sched_debug", "timer_list", "kcore",     "kmsg"};
// a write to one of these acts on the whole host: sysrq-trigger reboots it.
inline constexpr const char* kProcWriteDangers[] = {"sysrq-trigger", "sys/kernel/core_pattern", "sys/kernel/modprobe",
                                                    "sys/kernel/uevent_helper"};

}  // namespace mud
