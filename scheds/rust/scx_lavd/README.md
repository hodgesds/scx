# scx_lavd

This is a single user-defined scheduler used within [`sched_ext`](https://github.com/sched-ext/scx/tree/main), which is a Linux kernel feature which enables implementing kernel thread schedulers in BPF and dynamically loading them. [Read more about `sched_ext`](https://github.com/sched-ext/scx/tree/main).

## Overview

`scx_lavd` is a BPF scheduler that implements an `LAVD` (Latency-criticality Aware
Virtual Deadline) scheduling algorithm. While `LAVD` is new and still evolving,
its core ideas are 1) measuring how much a task is latency critical and 2)
leveraging the task's latency-criticality information in making various
scheduling decisions (e.g., task's deadline, time slice, etc.). As the name
implies, `LAVD` is based on the foundation of deadline scheduling. This scheduler
consists of the BPF part and the `Rust` part. The BPF part makes all the
scheduling decisions; the `Rust` part provides high-level information (e.g., CPU
topology) to the BPF code, loads the BPF code and conducts other chores (e.g.,
printing sampled scheduling decisions).

## Typical Use Case

`scx_lavd` is initially motivated by gaming workloads. It aims to improve
interactivity and reduce stuttering while playing games on Linux. Hence, this
scheduler's typical use case involves highly interactive applications, such as
gaming, which requires high throughput and low tail latencies.

## Per-CPU kernel work

`--percpu-kthread-preempt` queues permanently pinned kernel threads, such
as `ksoftirqd/N`, locally on wakeup and requests preemption of ordinary
SCX work. It is disabled by default and can be combined with
`--soft-partitioning`. After the first dispatch, subsequent enqueues use
normal deadline ordering. `--no-preemption` suppresses the preemption
request.

CPU bandwidth limits apply before local insertion. RT/DL retains its
higher class priority, and a local-queue reenqueue preserves the remaining
slice. Syscall execution follows the userspace task's normal policy.

## Production Ready?

Yes, `scx_lavd` should be performant across various CPU architectures. It creates
a separate scheduling domain per-LLC, per-core type (e.g., P or E core on
Intel, big or LITTLE on ARM), and per-NUMA domain, so the default balanced
profile or autopilot mode should be performant. It mainly targets single CCX
/ single-socket systems.

## Soft partitioning

`--soft-partitioning` enables experimental process CPU homes. At `init_task`,
LAVD first tries the task's `numa_preferred_nid` when kernel NUMA balancing is
enabled. If the hint is unset or balancing is disabled, it uses the node with
the most shared and private memory-fault samples in `numa_faults`, including
samples pending the next placement update. Both sources describe NUMA hinting
fault history and may be absent or stale. They do not scan current VMA page
residency. If the fields or samples are unavailable, or the selected node has
no online CPUs, LAVD records the NUMA node of the first CPU on which it
observes the task running.

The initial LLC home uses a stable TGID hash weighted by available CPU
capacity on the selected node, preferring steady cores allowed by task
affinity. IRQ and ksoftirqd pressure reduce the weight, and SMT siblings of
IRQ-heavy CPUs do not contribute steady capacity. Before the first statistics
update, CPUs have full-capacity weights. An empty or inconsistent eligibility
sample uses `TGID % number of eligible LLCs` in LLC ID order. Separate core
types in an LLC count as one choice. Threads with the same TGID and home node
share an LLC home. Each task selects its node during initialization or first
execution. Exec and later migrations retain the node.

The mode requires the kernel's BPF local IRQ save/restore kfuncs to synchronize
group membership between scheduler callbacks and userspace commands.

Once a second, measured runtime in each virtual LLC sizes the process's
preferred capacity. `--soft-affinity-util-pct=60` leaves headroom by default;
100 sizes capacity to measured demand. IRQ, steal, RT/DL, and ksoftirqd time
reduce available capacity. ksoftirqd counts as fixed CPU pressure rather
than process demand. Clean capacity is preferred, with interrupted cores
retained as fallback.

Sleeping and newly sampled groups retain a home hint without claiming
capacity. This avoids moving processes before their demand is measured.

Virtual LLCs retain their physical LLC identity. A process first expands
within its physical cache, while other processes prefer unclaimed caches
and capacity. Measured ownership supplements those planned claims: a
physical LLC gets an advisory owner when process runtime uses at least 25%
of available CPU capacity and one TGID accounts for at least 60% of that
runtime. All virtual domains sharing that L3 see the same owner. Other
processes prefer available capacity elsewhere before sharing its cache.

The preferred NUMA node remains a locality hint. A home can borrow another
node's capacity when local capacity is claimed or insufficient. An existing
remote home is retained while it has headroom, instead of returning on every
wakeup. Ownership and homes are preferences, so shared capacity remains
usable when alternatives are busy or excluded by CPU affinity.

Within a process home, each task selects an initial LLC using a hash of its
kernel task address. The seed is assigned once and does not depend on TID.
Each task keeps up to four LLC scores in one 64-bit word. Each 16-bit entry
contains a 7-bit LLC ID and a 9-bit saturating score. Scores combine measured
runtime and successful wake interactions and decay lazily in 32 ms epochs.
Partial runtime units carry forward, so short accounting intervals are not
counted as full runs.

Wake interactions within a process update both tasks toward a common LLC
anchor, selected from the peer with the lower stable task seed. This avoids
reciprocal wakeups exchanging the tasks' LLC preferences. Changes in wake
partners approximate fanin and fanout and weaken each individual pull, while
partners in the same LLC accumulate a common preference. History remains
confined to the process's home when choosing CPUs. An alternative must exceed
twice the current score plus a small margin before becoming the primary LLC.

Cross-process wakeups suspend home placement and history learning for both
tasks for about 256 ms after the last interaction. These tasks use ordinary
LAVD placement and can be stolen across LLCs. Separate TGID homes cannot
represent a shared IPC group and can pull its communicating tasks apart.
Home preferences resume when the cross-process activity stops.

`--soft-affinity-slots=0` (the default) selects the number of scored entries
from eligible LLCs on the task's home NUMA node, capped at four. Values 1-4
override that choice. The full history record is 64 bytes per task. It
reuses the shared topology masks and per-CPU scratch masks. No per-task CPU
masks or lists of partner pointers are allocated. Writers use a nonblocking
task lock and drop advisory wake samples under contention. Runtime pending
the next tick or stopping callback stays in a counter. Tick, stopping, and
wake updates cache a 128-bit LLC preference set. CPU selection reads the
cached set without scanning scores or hashing.

Idle selection tries the task's primary LLC, other strongly scored LLCs,
and then the process home, respecting task affinity, active and overflow
CPUs and core type. Search all steady home tiers before IRQ-heavy cores,
including SMT siblings of IRQ-heavy CPUs. The preference uses LAVD's
smoothed IRQ/steal and ksoftirqd pressure, with hysteresis around 12.5%:
leave the steady tier above 15.625%, and return below 9.375%. Warm-CPU
placement cannot bypass this preference. This is advisory; interrupted
cores remain usable when cleaner home cores are busy or excluded by affinity.
Before that fallback, try unowned or self-owned steady capacity on the
preferred node and then other nodes. Fully idle cores are tried before
idle SMT threads. Another process's owned cache remains a later fallback.
Wakeups and non-wakeup enqueues escaping an IRQ-heavy core can extend
overflow with a claimed steady CPU when compaction hides the node's remaining
clean capacity, unless `--no-ovrflw-extend` is set. IPC backoff keeps this IRQ
preference, using the previous CPU's node while ordinary LAVD handles IPC
locality.

Queue consumption, including stealing, redirects movable work from an
interrupted core or another process's owned cache to a claimed clean idle
CPU. Inspect at most eight queued tasks per consume attempt, then use
normal local consumption.
Previous-task slice refills probe for clean idle capacity without claiming it.
When a probe succeeds, return the still-runnable task through the normal
enqueue picker instead of refilling its slice. Pinned, migration-disabled,
kernel, and lock-holding tasks retain local progress. Busy or affinity-excluded
clean CPUs, saturation, and failed transfers use normal consumption or refill.
A busy home or an affinity mask that excludes it falls through to LAVD's
normal CPU selection and balancing, anchored to a home CPU when one is
eligible. Returning to a home skips domains marked overloaded by the load
balancer. CPU affinity is never changed, and migration retains the original
NUMA hint. Pinned and migration-disabled tasks keep their
normal placement. Scheduler task dumps report the home node, home and
preferred LLC masks, packed scores, and changes in wake partners.

Scheduling samples also report the source DSQ, home and preferred LLC masks,
fixed CPU pressure, ksoftirqd utilization, online SMT sibling pressure, and
whether IPC or saturation bypasses homes, and the physical LLC's owner TGID.
CPU selection and dispatch/refill
reasons distinguish home, same-node, and overflow choices from affinity,
busy-capacity, pinning, lock, and saturation fallbacks. Per-CPU counters count
successful queued-task redirects and declined slice refills. These snapshots
are advisory and can race queue transfers. A source DSQ of `u64::MAX` means a
slice refill without queue consumption. Pressure values in JSON use 1024 for
100%; the text detail line prints percentages.

When average wall-clock utilization across online CPUs reaches 95%, LAVD
bypasses home selection and its force-stealing locality restriction. Normal
LAVD placement and balancing take over, retaining IRQ avoidance,
until utilization falls below that threshold. The signal is smoothed by the
10 ms statistics updates, so filling a compacted active CPU set alone does
not disable homes. Runtime accounting and home resizing continue during
saturation.

Runtime counters and homes live in arenas. Each task reserves a group
allocation during sleepable initialization, then publishes or joins a group
on first execution. Unused reservations return to the allocator when a task
joins an existing group or exits. Tasks cache their group pointers;
userspace samples and resizes through BPF commands without dereferencing arena
pointers. The last thread removes its group from the index, and RCU defers
reclamation until outstanding readers finish. Group IDs reject resize commands
for exited groups after PID reuse. The index admits up to 16384 live groups;
tasks beyond that limit use their initial LLC home without autosizing.

The ignored runtime regressions attach LAVD only inside a disposable KVM
guest, using `python3 scheds/rust/scx_lavd/tests/run_vm.py --kernel PATH` from
the repository root. Supply a readable sched_ext kernel with BPF local IRQ
save/restore support and access to `/dev/kvm`. The guest has two NUMA nodes and
SMT, no network, and no host filesystem mounts. It checks continuously runnable
and queued work, constrained affinity, busy clean cores, CPU hotplug,
saturation, diagnostic samples, and pressure recovery. Periodic RT load
exercises the shared fixed-pressure path. Physical NIC IRQ behavior and
throughput still need live validation.

Pinned tasks bypass IRQ redirection and refill rejection. RT/DL preemption
preserves an already calculated slice across resume and local-DSQ reenqueue,
and tick-time slice shrinking cannot extend its remaining budget. A new
enqueue or in-place refill calculates a fresh slice. This lets competing
pinned tasks make progress when periodic RT execution is longer than each
available SCX execution window. The guest also pins its controller, helpers,
and competing workers to the RT-loaded CPU, and checks both ordinary and soft
placement, including moving a running worker onto that CPU.
