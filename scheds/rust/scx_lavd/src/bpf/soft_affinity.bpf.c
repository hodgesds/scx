/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <scx/common.bpf.h>
#include <scx/numa.bpf.h>
#include "intf.h"
#include "lavd.bpf.h"
#include "power.bpf.h"
#include "util.bpf.h"
#include <lib/spinlock.h>

const volatile bool enable_soft_partitioning;
const volatile u8 soft_affinity_slots;
private(LAVD_SOFT) struct bpf_cpumask __kptr *soft_affinity_cpumask;
/* Advisory physical-cache owners, mirrored onto their virtual LLCs. */
u32 soft_llc_owner[LAVD_CPDOM_MAX_NR];
/* Valid domains of each LLC, one bit per domain ID. */
static u64 soft_llc_doms[LAVD_CPDOM_MAX_NR][2];
/* Each LLC's physical L3 as userspace numbers it, for the primary search tier. */
const volatile u8 soft_llc_l3[LAVD_CPDOM_MAX_NR];
/* LLCs of each such L3, one bit per LLC ID. */
static u64 soft_l3_llcs[LAVD_CPDOM_MAX_NR][2];
u64 soft_idle_doms[SOFT_IDLE_WORDS] __attribute__((aligned(CACHELINE_SIZE)));


_Static_assert(LAVD_SOFT_LLC_WORDS == 2, "home snapshots require two LLC words");
_Static_assert(LAVD_SOFT_CPU_SCALE == LAVD_SCALE, "CPU capacity units must match");

struct soft_affinity_group {
	u64 llcs[LAVD_SOFT_LLC_WORDS];
	u64 id;
	u32 refs;
	u32 seq;
	struct soft_affinity_key key;
	u8 initial_llc;
	u64 runtime_by_llc[LAVD_CPDOM_MAX_NR] __attribute__((aligned(CACHELINE_SIZE)));
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, LAVD_SOFT_GROUP_MAX_NR);
	__type(key, struct soft_affinity_key);
	__type(value, u64);
} soft_affinity_groups SEC(".maps");

/* Only membership and userspace commands take this lock, not CPU selection. */
static arena_spinlock_t __arena_global group_lock;
static u64 next_group_id;
static struct scx_urcu group_urcu;
static struct scx_allocator group_allocator;
static void home_llcs(task_ctx *taskc, u64 *lo, u64 *hi);

static __always_inline void note_ipc(task_ctx *taskc, u32 epoch)
{
	u32 old = READ_ONCE(taskc->soft_ipc_until);
	u32 until = soft_ipc_deadline(epoch);

	/* Refresh at most once per epoch. A racing advisory update can be lost. */
	if (!soft_ipc_active(old, epoch) || (s32)(until - old) > 0)
		__sync_bool_compare_and_swap(&taskc->soft_ipc_until, old, until);
}

__hidden __noinline bool soft_affinity_allow_pick(struct pick_ctx *ctx)
{
	struct task_struct *waker;

	/* select_cpu() precedes runnable(): bypass the home on the first IPC wake. */
	if ((ctx->wake_flags & SCX_WAKE_TTWU) &&
	    !bpf_in_hardirq() && !bpf_in_serving_softirq() && !bpf_in_nmi()) {
		waker = bpf_get_current_task_btf();
		if (ctx->p->tgid != waker->tgid &&
		    !(ctx->p->flags & PF_KTHREAD) && !is_kernel_task(waker)) {
			note_ipc(ctx->taskc,
				 bpf_ktime_get_ns() / LAVD_SOFT_EPOCH_NS);
			return false;
		}
	}
	return !soft_affinity_ipc_active(ctx->taskc);
}

__hidden int soft_affinity_init(void)
{
	struct bpf_cpumask *mask;

	mask = bpf_cpumask_create();
	if (!mask)
		return -ENOMEM;
	mask = bpf_kptr_xchg(&soft_affinity_cpumask, mask);
	if (mask)
		bpf_cpumask_release(mask);
	return scx_alloc_init(&group_allocator,
			      sizeof(struct soft_affinity_group),
			      CACHELINE_SIZE);
}

/* Called under RCU after every CPU's smoothed IRQ pressure is refreshed. */
__hidden void soft_affinity_update_cpu(struct cpu_ctx *cpuc)
{
	struct bpf_cpumask *mask = soft_affinity_cpumask;
	struct cpu_ctx *sibling;
	u32 sibling_headroom = LAVD_SCALE;
	u32 sib;
	bool steady;

	if (!mask)
		return;
	if (is_smt_active && cpuc->cpu_id >= 0 &&
	    cpuc->cpu_id < LAVD_CPU_ID_MAX) {
		sib = cpu_sibling[cpuc->cpu_id];
		sibling = get_cpu_ctx_id(sib);
		if (sibling && READ_ONCE(sibling->is_online))
			sibling_headroom = LAVD_SCALE - READ_ONCE(sibling->soft_irq_pressure);
	}
	steady = READ_ONCE(cpuc->is_online) &&
		 soft_irq_steady(LAVD_SCALE - READ_ONCE(cpuc->soft_irq_pressure), sibling_headroom,
				READ_ONCE(cpuc->soft_affinity_steady));
	WRITE_ONCE(cpuc->soft_affinity_steady, steady);
	if (steady)
		bpf_cpumask_set_cpu(cpuc->cpu_id, mask);
	else
		bpf_cpumask_clear_cpu(cpuc->cpu_id, mask);
}

/* Readers already hold RCU, as they do for the active and overflow masks. */
__hidden bool soft_affinity_cpu_steady(s32 cpu)
{
	struct bpf_cpumask *mask = soft_affinity_cpumask;

	return mask && cpu >= 0 && cpu < nr_cpu_ids &&
	       bpf_cpumask_test_cpu(cpu, cast_mask(mask));
}

static struct soft_affinity_group __arena *
lookup_group(struct soft_affinity_key *key)
{
	u64 *ptr = bpf_map_lookup_elem(&soft_affinity_groups, key);

	return ptr ? (struct soft_affinity_group __arena *)*ptr : NULL;
}

static __always_inline bool history_try_lock(struct soft_llc_state __arena *state)
{
	/* Advisory samples can be dropped instead of spinning under an rq lock. */
	return !READ_ONCE(state->lock) &&
	       __sync_bool_compare_and_swap(&state->lock, 0, 1);
}

static __always_inline void history_unlock(struct soft_llc_state __arena *state)
{
	smp_store_release(&state->lock, 0);
}

static __attribute__((noinline)) void
history_refresh(struct soft_llc_state __arena *history, u64 home_lo, u64 home_hi)
{
	soft_llc_refresh(history, home_lo, home_hi);
}

/* Two bounded passes avoid an LLC-sized array on the BPF stack. */
static __noinline s32 initial_home_by_capacity(struct task_struct *p, s32 node,
					      u64 lo, u64 hi)
{
	u32 capacity = 0, steady_capacity = 0, slot = 0;
	int pass, cpu;

	bpf_for(pass, 0, 2) {
		bpf_for(cpu, 0, nr_cpu_ids) {
			struct cpu_ctx *cpuc = get_cpu_ctx_id(cpu);
			struct cpdom_ctx *cpdc;
			u32 available;
			bool steady;

			if (!cpuc || !READ_ONCE(cpuc->is_online) ||
			    !bpf_cpumask_test_cpu(cpu, p->cpus_ptr) ||
			    !soft_llc_contains(lo, hi, cpuc->llc_id))
				continue;
			cpdc = MEMBER_VPTR(cpdom_ctxs, [cpuc->cpdom_id]);
			if (!cpdc || !cpdc->is_valid || cpdc->numa_id != node)
				continue;
			available = LAVD_SCALE - min(READ_ONCE(cpuc->soft_irq_pressure),
						    (u32)LAVD_SCALE);
			available = max(available, 1U);
			steady = READ_ONCE(cpuc->soft_affinity_steady);
			if (!pass) {
				capacity += available;
				if (steady)
					steady_capacity += available;
				continue;
			}
			if (steady_capacity && !steady)
				continue;
			if (slot < available)
				return cpuc->llc_id;
			slot -= available;
		}
		if (!capacity)
			return -ENOENT;
		slot = soft_llc_hash((u32)p->tgid) % (steady_capacity ? : capacity);
	}
	/* A racing capacity or affinity change falls back to the topology hash. */
	return -ENOENT;
}

static s32 initial_home_llc(struct task_struct *p, s32 node, u8 *slots)
{
	u64 lo = 0, hi = 0, allowed_lo = 0, allowed_hi = 0;
	u32 nr, nr_lo, slot, base;
	int dom, llc, i;

	/* An LLC can have separate compute domains for different core types. */
	bpf_for(dom, 0, nr_cpdoms) {
		struct cpdom_ctx *cpdc;
		struct bpf_cpumask *mask;
		u64 bit;

		if (dom >= LAVD_CPDOM_MAX_NR)
			break;
		cpdc = MEMBER_VPTR(cpdom_ctxs, [dom]);
		mask = MEMBER_VPTR(cpdom_cpumask, [dom]);
		if (!cpdc || !mask || !cpdc->is_valid || cpdc->numa_id != node ||
		    cpdc->llc_id >= LAVD_CPDOM_MAX_NR ||
		    bpf_cpumask_empty(cast_mask(mask)))
			continue;
		llc = cpdc->llc_id;
		bit = 1ULL << (llc & 63);
		if (llc < 64)
			lo |= bit;
		else
			hi |= bit;
		if (!bpf_cpumask_intersects(cast_mask(mask), p->cpus_ptr))
			continue;
		if (llc < 64)
			allowed_lo |= bit;
		else
			allowed_hi |= bit;
	}
	if (allowed_lo | allowed_hi) {
		lo = allowed_lo;
		hi = allowed_hi;
	}
	nr_lo = soft_llc_count(lo);
	nr = nr_lo + soft_llc_count(hi);
	if (!nr || nr > LAVD_CPDOM_MAX_NR)
		return -ENOENT;
	if (!soft_affinity_slots)
		*slots = min(nr, LAVD_SOFT_TASK_SLOTS);
	llc = initial_home_by_capacity(p, node, lo, hi);
	if (llc >= 0)
		return llc;
	/* Index the eligible LLCs, whose IDs can be sparse and span NUMA nodes. */
	slot = (u32)p->tgid % nr;
	if (slot < nr_lo) {
		base = 0;
	} else {
		base = 64;
		slot -= nr_lo;
		lo = hi;
	}
	if (slot >= 64)
		return -ENOENT;
	/* Clear only the set bits preceding the selected ordinal. */
	for (i = 0; i < 64 && can_loop; i++) {
		if (!lo)
			return -ENOENT;
		if (!slot)
			return base + ctzll(lo);
		lo &= lo - 1;
		slot--;
	}
	return -ENOENT;
}

/* Called from sleepable init_task, outside RCU and IRQ/preempt-disabled sections. */
__hidden void soft_affinity_init_task(struct task_struct *p,
				      task_ctx __arg_arena *taskc)
{
	struct soft_llc_state __arena *history = &taskc->llc_history;
	struct task_struct *identity = p;
	u64 address = 0;
	u8 slots = soft_affinity_slots ? : LAVD_SOFT_TASK_SLOTS;
	s32 node;
	s32 llc;

	/*
	 * Reset inherited history and retain only a hash of this task's address.
	 * Adjacent zero stores to arena memory merge into a memset that skips
	 * the address space cast, so keep them as separate volatile stores.
	 */
	WRITE_ONCE(history->scored, 0);
	WRITE_ONCE(history->preferred_llcs[0], 0);
	WRITE_ONCE(history->preferred_llcs[1], 0);
	WRITE_ONCE(taskc->soft_pending_runtime, 0);
	WRITE_ONCE(taskc->soft_acc_runtime, 0);
	WRITE_ONCE(taskc->soft_acc_llc, LAVD_CPDOM_MAX_NR);
	/* A probe read converts the pointer to a scalar the verifier can hash. */
	history->seed = bpf_probe_read_kernel(&address, sizeof(address), &identity) ?
			bpf_get_prandom_u32() : soft_llc_hash(address);
	history->epoch = bpf_ktime_get_ns() / LAVD_SOFT_EPOCH_NS;
	WRITE_ONCE(history->lock, 0);
	WRITE_ONCE(history->runtime_remainder, 0);
	WRITE_ONCE(history->last_waker, 0);
	WRITE_ONCE(history->last_wakee, 0);
	WRITE_ONCE(history->waker_changes, 0);
	WRITE_ONCE(history->wakee_changes, 0);
	history->slots = slots;
	history->preferred = LAVD_SOFT_LLC_UNSET;
	WRITE_ONCE(history->preferred_score, 0);

	/* Allocation failure leaves the initial LLC home usable without autosizing. */
	taskc->soft_group_spare = scx_alloc(&group_allocator);

	bpf_rcu_read_lock();
	node = scx_task_numa_node(p);
	if (node < 0)
		goto unlock_out;
	llc = initial_home_llc(p, node, &slots);
	/* An unavailable hint or a CPU-less node leaves the first-run fallback. */
	if (llc >= 0) {
		taskc->home_numa_id = node;
		taskc->home_llc_id = llc;
		history->slots = slots;
	}
unlock_out:
	bpf_rcu_read_unlock();
}

__hidden void soft_affinity_running(struct task_struct *p,
				    task_ctx __arg_arena *taskc,
				    struct cpu_ctx *cpuc)
{
	struct soft_affinity_group __arena *group, *new;
	struct soft_affinity_key key;
	u64 ptr;

	/* Use @p's CPU context: ops.running() can be invoked from a remote CPU. */
	if (taskc->home_numa_id < 0) {
		struct cpdom_ctx *cpdc =
			MEMBER_VPTR(cpdom_ctxs, [cpuc->cpdom_id]);
		s32 llc;
		u8 slots = taskc->llc_history.slots;

		if (!cpdc || !cpdc->is_valid)
			return;
		taskc->home_numa_id = cpdc->numa_id;
		llc = initial_home_llc(p, cpdc->numa_id, &slots);
		taskc->home_llc_id = llc >= 0 ? llc : cpuc->llc_id;
		taskc->llc_history.slots = slots;
	}
	if (taskc->soft_group)
		return;

	key.tgid = p->tgid;
	key.numa_id = taskc->home_numa_id;
	new = taskc->soft_group_spare;
	{
		guard(scx_spin_lock_irqsave)(&group_lock);
		group = lookup_group(&key);
		if (!group && new) {
			u32 i;

			/* A memset of arena memory skips the address space cast. */
			for (i = 0; i < LAVD_CPDOM_MAX_NR; i++)
				WRITE_ONCE(new->runtime_by_llc[i], 0);
			WRITE_ONCE(new->llcs[0], 0);
			WRITE_ONCE(new->llcs[1], 0);
			WRITE_ONCE(new->refs, 0);
			WRITE_ONCE(new->seq, 0);
			new->key = key;
			new->initial_llc = taskc->home_llc_id;
			new->id = ++next_group_id;
			ptr = (u64)new;
			if (!bpf_map_update_elem(&soft_affinity_groups, &key,
						 &ptr, BPF_NOEXIST)) {
				group = new;
				new = NULL;
			}
		}
		if (group) {
			group->refs++;
			taskc->soft_group = group;
			taskc->soft_group_spare = NULL;
		}
	}
	/* A full index keeps the reservation for a later publication attempt. */
	if (!group)
		return;
	/* An unused reservation was never published and needs no grace period. */
	if (new)
		scx_free(&group_allocator, new);
}

/* Credit @taskc's batched runtime to @group, at the LLC it ran on. */
static __always_inline void soft_acc_flush(task_ctx *taskc,
					   struct soft_affinity_group __arena *group)
{
	u64 runtime = taskc->soft_acc_runtime;
	u8 llc = taskc->soft_acc_llc;

	if (group && runtime && llc < LAVD_CPDOM_MAX_NR)
		__sync_fetch_and_add(&group->runtime_by_llc[llc], runtime);
	WRITE_ONCE(taskc->soft_acc_runtime, 0);
}

/*
 * Only the task's CPU accounts and learns, under its rq lock, so the
 * per-task batches need no atomics. Group runtime is shared by every thread
 * of a process and is credited in batches, at the LLC each batch ran on.
 */
__hidden void soft_affinity_account(task_ctx __arg_arena *taskc, u64 runtime,
				   u8 llc)
{
	struct soft_affinity_group __arena *group;

	if (!runtime)
		return;
	bpf_rcu_read_lock();
	group = READ_ONCE(taskc->soft_group);
	if (llc != taskc->soft_acc_llc) {
		soft_acc_flush(taskc, group);
		WRITE_ONCE(taskc->soft_acc_llc, llc);
	}
	taskc->soft_acc_runtime += runtime;
	if (taskc->soft_acc_runtime >= LAVD_SOFT_ACC_FLUSH_NS)
		soft_acc_flush(taskc, group);
	taskc->soft_pending_runtime += runtime;
	bpf_rcu_read_unlock();
}

__hidden void soft_affinity_learn(task_ctx __arg_arena *taskc,
				 struct cpu_ctx *cpuc)
{
	struct soft_llc_state __arena *history = &taskc->llc_history;
	u64 home_lo, home_hi;
	u64 runtime;
	u32 epoch;

	runtime = taskc->soft_pending_runtime;
	if (runtime < LAVD_SOFT_LEARN_NS)
		return;
	epoch = bpf_ktime_get_ns() / LAVD_SOFT_EPOCH_NS;
	/* Runtime while the task talks to another process is not learned. */
	if (soft_ipc_active(READ_ONCE(taskc->soft_ipc_until), epoch)) {
		WRITE_ONCE(taskc->soft_pending_runtime, 0);
		return;
	}
	bpf_rcu_read_lock();
	home_llcs(taskc, &home_lo, &home_hi);
	if (history_try_lock(history)) {
		WRITE_ONCE(taskc->soft_pending_runtime, 0);
		if (history->preferred == LAVD_SOFT_LLC_UNSET)
			history_refresh(history, home_lo, home_hi);
		soft_llc_runtime(history, cpuc->llc_id, runtime, epoch);
		history_refresh(history, home_lo, home_hi);
		history_unlock(history);
	}
	bpf_rcu_read_unlock();
}

__hidden void soft_affinity_wake(struct task_struct *p,
				task_ctx __arg_arena *wakee,
				struct task_struct *waker)
{
	struct soft_llc_state __arena *from, *to;
	struct cpu_ctx *cpuc;
	task_ctx *waker_taskc;
	u32 from_llc, to_llc, from_seed, to_seed, anchor;
	u64 from_lo, from_hi, to_lo, to_hi;
	u32 epoch = bpf_ktime_get_ns() / LAVD_SOFT_EPOCH_NS;

	if (p == waker || is_kernel_task(p) || is_kernel_task(waker))
		return;
	bpf_rcu_read_lock();
	waker_taskc = find_task_ctx(waker);
	if (p->tgid != waker->tgid) {
		/* Separate process homes would pull communicating peers apart. */
		note_ipc(wakee, epoch);
		if (waker_taskc)
			note_ipc(waker_taskc, epoch);
		goto out;
	}
	if (!waker_taskc)
		goto out;
	if (soft_ipc_active(READ_ONCE(wakee->soft_ipc_until), epoch) ||
	    soft_ipc_active(READ_ONCE(waker_taskc->soft_ipc_until), epoch))
		goto out;
	from = &waker_taskc->llc_history;
	to = &wakee->llc_history;
	from_seed = READ_ONCE(from->seed);
	to_seed = READ_ONCE(to->seed);
	home_llcs(waker_taskc, &from_lo, &from_hi);
	home_llcs(wakee, &to_lo, &to_hi);
	from_llc = READ_ONCE(from->preferred);
	to_llc = READ_ONCE(to->preferred);
	if (from_llc == LAVD_SOFT_LLC_UNSET) {
		cpuc = get_cpu_ctx_task(waker);
		if (!cpuc)
			goto out;
		from_llc = cpuc->llc_id;
	}
	if (to_llc == LAVD_SOFT_LLC_UNSET) {
		cpuc = get_cpu_ctx_task(p);
		if (!cpuc)
			goto out;
		to_llc = cpuc->llc_id;
	}
	anchor = soft_llc_pair_anchor(from_seed, to_seed, from_llc, to_llc);
	/* Never nest task locks: reciprocal wakeups can arrive on different CPUs. */
	if (history_try_lock(to)) {
		soft_llc_wake(to, from_seed, anchor, true, epoch);
		history_refresh(to, to_lo, to_hi);
		history_unlock(to);
	}
	if (history_try_lock(from)) {
		soft_llc_wake(from, to_seed, anchor, false, epoch);
		history_refresh(from, from_lo, from_hi);
		history_unlock(from);
	}
out:
	bpf_rcu_read_unlock();
}

__hidden void soft_affinity_exit(task_ctx __arg_arena *taskc)
{
	struct soft_affinity_group __arena *group, *spare;
	struct soft_affinity_key key;
	bool retire = false;

	bpf_rcu_read_lock();
	soft_acc_flush(taskc, READ_ONCE(taskc->soft_group));
	{
		guard(scx_spin_lock_irqsave)(&group_lock);
		group = taskc->soft_group;
		taskc->soft_group = NULL;
		spare = taskc->soft_group_spare;
		taskc->soft_group_spare = NULL;
		if (group && !--group->refs) {
			key = group->key;
			if (bpf_map_delete_elem(&soft_affinity_groups, &key))
				scx_bpf_error(
					"Failed to remove soft-affinity group");
			else
				retire = true;
		}
	}
	/* Readers of taskc may still hold the cached group pointer. */
	if (retire)
		scx_urcu_free(&group_urcu, &group_allocator, group);
	bpf_rcu_read_unlock();
	/* The task can exit before running or while the group index is full. */
	if (spare)
		scx_free(&group_allocator, spare);
}

/* A racing resize falls back to the initial LLC, without retrying on a wakeup. */
static void home_llcs(task_ctx *taskc, u64 *lo, u64 *hi)
{
	struct soft_affinity_group __arena *group =
		READ_ONCE(taskc->soft_group);
	u32 seq;
	u8 initial = taskc->home_llc_id;

	*lo = *hi = 0;
	if (taskc->home_numa_id < 0)
		return;
	if (group) {
		initial = group->initial_llc;
		seq = smp_load_acquire(&group->seq);
		if (!(seq & 1)) {
			*lo = READ_ONCE(group->llcs[0]);
			*hi = READ_ONCE(group->llcs[1]);
			smp_rmb();
			if (seq != READ_ONCE(group->seq))
				*lo = *hi = 0;
		}
	}
	if (!(*lo | *hi)) {
		if (initial < 64)
			*lo = 1ULL << initial;
		else
			*hi = 1ULL << (initial - 64);
	}
}

static u32 task_llcs(task_ctx *taskc, u64 home_lo, u64 home_hi, u64 *lo, u64 *hi)
{
	struct soft_llc_state __arena *history = &taskc->llc_history;
	u32 preferred = READ_ONCE(history->preferred);

	/* Racing updates are advisory; affinity and active masks are checked below. */
	*lo = READ_ONCE(history->preferred_llcs[0]) & home_lo;
	*hi = READ_ONCE(history->preferred_llcs[1]) & home_hi;
	if (!(*lo | *hi)) {
		*lo = home_lo;
		*hi = home_hi;
	}
	return soft_llc_contains(*lo, *hi, preferred) ?
	       preferred : LAVD_SOFT_LLC_UNSET;
}

__hidden bool soft_affinity_cpu_home(task_ctx __arg_arena *taskc, s32 cpu)
{
	u32 dom = cpu_cpdom_of(cpu), llc = cpu_llc_of(cpu);
	struct cpdom_ctx *cpdc;
	u64 lo, hi;

	if (taskc->home_numa_id < 0)
		return false;
	cpdc = MEMBER_VPTR(cpdom_ctxs, [dom]);
	if (!cpdc || !cpdc->is_valid)
		return false;
	home_llcs(taskc, &lo, &hi);
	task_llcs(taskc, lo, hi, &lo, &hi);
	return soft_llc_contains(lo, hi, llc);
}

_Static_assert(LAVD_CPDOM_MAX_NR <= 128, "domain sets hold two words");

/* Domain sets hold one bit per compute domain ID, in two words. */
static __always_inline void doms_add(u64 *lo, u64 *hi, u32 dom)
{
	if (dom < 64)
		*lo |= 1ULL << dom;
	else if (dom < 128)
		*hi |= 1ULL << (dom - 64);
}

/* Resynchronize @dom's idle summaries with its masks. */
static void soft_idle_doms_resync(u32 dom)
{
	struct bpf_cpumask *mask = MEMBER_VPTR(cpdom_idle_cpumask, [dom]);

	if (mask)
		soft_idle_doms_sync(SOFT_IDLE_CPU, dom, mask);
	mask = MEMBER_VPTR(cpdom_idle_smtmask, [dom]);
	if (mask && is_smt_active)
		soft_idle_doms_sync(SOFT_IDLE_CORE, dom, mask);
}

__hidden void soft_affinity_init_cpdom(u32 cpdom_id, u32 llc_id)
{
	u64 *doms = MEMBER_VPTR(soft_llc_doms, [llc_id][0]);
	u32 l3;

	if (doms)
		doms_add(&doms[0], &doms[1], cpdom_id);
	if (llc_id < LAVD_CPDOM_MAX_NR) {
		l3 = soft_llc_l3[llc_id] & (LAVD_CPDOM_MAX_NR - 1);
		doms_add(&soft_l3_llcs[l3][0], &soft_l3_llcs[l3][1], llc_id);
	}
	soft_idle_doms_resync(cpdom_id);
}

static __always_inline bool doms_has(u64 lo, u64 hi, u32 dom)
{
	if (dom < 64)
		return lo & (1ULL << dom);
	return dom < 128 && (hi & (1ULL << (dom - 64)));
}

/* Remove and return the lowest domain ID, or -ENOENT once none is left. */
static __always_inline int doms_pop(u64 *lo, u64 *hi)
{
	int bit = cpumask_next_set_bit(lo);

	if (bit >= 0)
		return bit;
	bit = cpumask_next_set_bit(hi);
	return bit >= 0 ? bit + 64 : -ENOENT;
}

static __always_inline void doms_get(struct cpu_ctx *cpuc, u32 set,
				     u64 *lo, u64 *hi)
{
	/* Keep the check: the verifier cannot always bound @set itself. */
	barrier_var(set);
	if (set >= LAVD_SOFT_DOM_SETS) {
		*lo = *hi = 0;
		return;
	}
	*lo = cpuc->soft_doms[set][0];
	*hi = cpuc->soft_doms[set][1];
}

static __always_inline void doms_put(struct cpu_ctx *cpuc, u32 set, u32 dom)
{
	if (set < LAVD_SOFT_DOM_SETS)
		doms_add(&cpuc->soft_doms[set][0], &cpuc->soft_doms[set][1], dom);
}

/* Does any domain of @lo and @hi have a CPU in @mask? */
static __noinline bool doms_intersect(u64 lo, u64 hi, const struct cpumask *mask)
{
	int i, dom;

	bpf_for(i, 0, LAVD_CPDOM_MAX_NR) {
		struct bpf_cpumask *dom_mask;

		dom = doms_pop(&lo, &hi);
		if (dom < 0)
			break;
		dom_mask = MEMBER_VPTR(cpdom_cpumask, [dom]);
		if (dom_mask && bpf_cpumask_intersects(cast_mask(dom_mask), mask))
			return true;
	}
	return false;
}

/*
 * Claim @prev_cpu if it is idle in @mask and the domains @lo and @hi, with
 * the same SMT preference as LAVD, to preserve its warmth. Out of line, so
 * that the caller keeps its search state in registers.
 */
static __noinline s32 claim_warm_cpu(s32 prev_cpu, struct bpf_cpumask *mask,
				     u64 scope, u64 lo, u64 hi)
{
	u32 dom = cpu_cpdom_of(prev_cpu);

	if (!doms_has(lo, hi, dom) ||
	    !bpf_cpumask_test_cpu(prev_cpu, cast_mask(mask)))
		return -ENOENT;
	if ((scope & SCX_PICK_IDLE_CORE) && is_smt_active) {
		struct bpf_cpumask *idle =
			MEMBER_VPTR(cpdom_idle_smtmask, [dom]);

		if (!idle || !bpf_cpumask_test_cpu(prev_cpu, cast_mask(idle)))
			return -ENOENT;
	}
	return claim_idle_cpu(prev_cpu) ? prev_cpu : -ENOENT;
}

/*
 * Pick and claim an idle CPU of @mask in the domains @lo and @hi. A domain
 * holds only its own CPUs, so visiting just these domains confines the pick
 * to them without building their union.
 */
static s32 pick_home_idle_cpu(s32 prev_cpu, struct bpf_cpumask *mask,
			      u64 scope, u64 lo, u64 hi)
{
	u32 set = (scope & SCX_PICK_IDLE_CORE) && is_smt_active ?
		  SOFT_IDLE_CORE : SOFT_IDLE_CPU;
	s32 cpu;
	int i, dom;

	/* Probe only the domains whose summary shows something idle. */
	lo &= READ_ONCE(soft_idle_doms[set]);
	hi &= READ_ONCE(soft_idle_doms[set + 1]);
	if (!(lo | hi))
		return -ENOENT;
	cpu = prev_cpu >= 0 ? claim_warm_cpu(prev_cpu, mask, scope, lo, hi) : -ENOENT;
	if (cpu >= 0)
		return cpu;
	bpf_for(i, 0, LAVD_CPDOM_MAX_NR) {
		dom = doms_pop(&lo, &hi);
		if (dom < 0)
			break;
		cpu = pick_idle_cpu_in(dom, cast_mask(mask), scope);
		if (cpu >= 0)
			return cpu;
	}
	return -ENOENT;
}

static u32 cache_owner(u8 llc)
{
	u32 *owner = MEMBER_VPTR(soft_llc_owner, [llc]);

	return owner ? READ_ONCE(*owner) : 0;
}

static bool cache_owned_by_other(const struct task_struct *p, u8 llc)
{
	u32 owner = cache_owner(llc);

	return owner && owner != p->tgid;
}

/* Steady tiers, searched in index order. */
enum {
	SOFT_TIER_OTHER_TYPE = 1,	/* either core type, after the task's own */
	SOFT_TIER_REMOTE = 2,		/* another node, after the home node */
	SOFT_TIER_SHARE = 4,		/* stealee and owned caches, used last */
};

/*
 * Classify each domain into @cpuc's steady tiers, when the precomputed inputs
 * cannot be used. Out of line, to keep the topology branches out of the
 * caller's verifier state.
 */
static __noinline void soft_steady_tiers_slow(struct cpu_ctx *cpuc, s32 node,
					 u32 tgid, bool big, bool avoid_owners)
{
	struct cpdom_ctx *cpdc;
	int dom;

	__builtin_memset(cpuc->soft_doms, 0, sizeof(cpuc->soft_doms));
	bpf_for(dom, 0, nr_cpdoms) {
		u64 bit, *word;
		u32 owner, tier;
		bool own_type;

		if (dom >= LAVD_CPDOM_MAX_NR)
			break;
		cpdc = MEMBER_VPTR(cpdom_ctxs, [dom]);
		if (!cpdc || !cpdc->is_valid)
			continue;
		/* Set t holds this domain's bit at word[2 * t]. */
		word = &cpuc->soft_doms[0][dom / 64];
		bit = 1ULL << (dom % 64);
		tier = cpdc->numa_id == node ? 0 : SOFT_TIER_REMOTE;
		own_type = cpdc->is_big == big;
		owner = cache_owner(cpdc->llc_id);
		if (!READ_ONCE(cpdc->is_stealee) &&
		    !(avoid_owners && owner && owner != tgid)) {
			if (own_type)
				word[2 * tier] |= bit;
			word[2 * (tier | SOFT_TIER_OTHER_TYPE)] |= bit;
		}
		if (own_type)
			word[2 * (tier | SOFT_TIER_SHARE)] |= bit;
		word[2 * (tier | SOFT_TIER_SHARE | SOFT_TIER_OTHER_TYPE)] |= bit;
	}
}

enum {
	SOFT_TIER_OWNERS	= 8,	/* cache owners with precomputed domains */
	SOFT_TIER_NODES		= 16,	/* NUMA nodes with precomputed domains */
};

/*
 * Inputs of the steady tiers, rebuilt once per balancing interval so that a
 * steady search combines domain sets instead of classifying every domain.
 * Two copies alternate, so readers never see one half built.
 */
struct soft_tier_inputs {
	u64 valid[2];
	u64 big[2];
	u64 owned[2];				/* domains whose LLC has an owner */
	u64 node_doms[SOFT_TIER_NODES][2];
	u64 owner_doms[SOFT_TIER_OWNERS][2];
	u32 owner_tgid[SOFT_TIER_OWNERS];
	u32 nr_owners;				/* above SOFT_TIER_OWNERS on overflow */
	u32 node_overflow;			/* a domain's node is out of range */
};
static struct soft_tier_inputs soft_tier_inputs[2];
static u32 soft_tier_gen;	/* soft_tier_inputs[gen & 1] is current; 0 until built */

/*
 * Rebuild the steady tier inputs from the current domains and cache owners.
 * Owners that userspace changes show up at the next interval; stealees come
 * from their live summary instead, since a steal clears them mid-interval.
 */
__hidden void soft_affinity_refresh_tiers(void)
{
	u32 gen = READ_ONCE(soft_tier_gen) + 1;
	struct soft_tier_inputs *in;
	struct cpdom_ctx *cpdc;
	int dom, i;

	if (!gen)
		gen = 2;
	in = MEMBER_VPTR(soft_tier_inputs, [gen & 1]);
	if (!in)
		return;
	__builtin_memset(in, 0, sizeof(*in));
	bpf_for(dom, 0, nr_cpdoms) {
		u32 owner;
		u8 node;

		if (dom >= LAVD_CPDOM_MAX_NR)
			break;
		cpdc = MEMBER_VPTR(cpdom_ctxs, [dom]);
		if (!cpdc || !cpdc->is_valid)
			continue;
		soft_idle_doms_resync(dom);
		doms_add(&in->valid[0], &in->valid[1], dom);
		node = cpdc->numa_id;
		if (node < SOFT_TIER_NODES)
			doms_add(&in->node_doms[node][0], &in->node_doms[node][1], dom);
		else
			in->node_overflow = 1;
		if (cpdc->is_big)
			doms_add(&in->big[0], &in->big[1], dom);
		/* Repair a mirror bit that racing stealee writers left stale. */
		soft_stealee_mark(dom, READ_ONCE(cpdc->is_stealee));
		owner = cache_owner(cpdc->llc_id);
		if (!owner)
			continue;
		doms_add(&in->owned[0], &in->owned[1], dom);
		for (i = 0; i < SOFT_TIER_OWNERS; i++) {
			if (i == in->nr_owners) {
				in->owner_tgid[i] = owner;
				in->nr_owners++;
			}
			if (in->owner_tgid[i] == owner) {
				doms_add(&in->owner_doms[i][0], &in->owner_doms[i][1], dom);
				break;
			}
		}
		if (i == SOFT_TIER_OWNERS)
			in->nr_owners = SOFT_TIER_OWNERS + 1;
	}
	WRITE_ONCE(soft_tier_gen, gen);
}

/*
 * Fill @cpuc's steady tiers from the precomputed inputs, with the same rules
 * as soft_steady_tiers_slow(). Returns false if the inputs cannot be used.
 */
static __noinline bool soft_steady_tiers_fast(struct cpu_ctx *cpuc, s32 node,
					      u32 tgid, bool big, bool avoid_owners)
{
	u32 gen = READ_ONCE(soft_tier_gen);
	struct soft_tier_inputs *in;
	s32 slot = -1;
	int i;

	if (!gen || node < 0 || node >= SOFT_TIER_NODES)
		return false;
	in = MEMBER_VPTR(soft_tier_inputs, [gen & 1]);
	if (!in || in->node_overflow ||
	    (avoid_owners && in->nr_owners > SOFT_TIER_OWNERS))
		return false;
	if (avoid_owners) {
		for (i = 0; i < SOFT_TIER_OWNERS; i++) {
			if (i < in->nr_owners && in->owner_tgid[i] == tgid) {
				slot = i;
				break;
			}
		}
	}
	for (i = 0; i < 2; i++) {
		u64 valid = in->valid[i], local = in->node_doms[node][i];
		u64 remote = valid & ~local;
		u64 type = big ? in->big[i] : valid & ~in->big[i];
		u64 other = 0, clean;

		if (avoid_owners)
			other = in->owned[i] &
				~(slot >= 0 && slot < SOFT_TIER_OWNERS ?
				  in->owner_doms[slot][i] : 0);
		clean = ~(READ_ONCE(soft_idle_doms[SOFT_STEALEE + i]) | other);
		cpuc->soft_doms[0][i] = local & type & clean;
		cpuc->soft_doms[SOFT_TIER_OTHER_TYPE][i] = local & clean;
		cpuc->soft_doms[SOFT_TIER_REMOTE][i] = remote & type & clean;
		cpuc->soft_doms[SOFT_TIER_REMOTE | SOFT_TIER_OTHER_TYPE][i] =
			remote & clean;
		cpuc->soft_doms[SOFT_TIER_SHARE][i] = local & type;
		cpuc->soft_doms[SOFT_TIER_SHARE | SOFT_TIER_OTHER_TYPE][i] = local;
		cpuc->soft_doms[SOFT_TIER_SHARE | SOFT_TIER_REMOTE][i] = remote & type;
		cpuc->soft_doms[SOFT_TIER_SHARE | SOFT_TIER_REMOTE |
				SOFT_TIER_OTHER_TYPE][i] = remote;
	}
	return true;
}

/* Dispatch needs only these fields, rather than the full picker context. */
struct soft_capacity_ctx {
	const struct task_struct *p;
	task_ctx *taskc;
	struct cpu_ctx *cpuc_cur;
	struct bpf_cpumask *active;
	struct bpf_cpumask *ovrflw;
	s32 prev_cpu;
	bool soft_node_overflow;
};

/* Search unclaimed clean capacity before sharing another process's cache. */
static __noinline s32 pick_steady_capacity(struct soft_capacity_ctx *ctx, s32 node,
				      bool extend_ovrflw)
{
	struct cpu_ctx *cpuc = ctx->cpuc_cur;
	struct bpf_cpumask *mask = cpuc->temp_mask;
	struct bpf_cpumask *eligible = cpuc->o_mask;
	struct bpf_cpumask *steady = soft_affinity_cpumask;
	bool avoid_owners = soft_affinity_active() &&
		!soft_affinity_ipc_active(ctx->taskc) && !(ctx->p->flags & PF_KTHREAD);
	bool allowed = false, big;
	s32 cpu;
	int pass, tier;

	if (node < 0 || !mask || !eligible || !steady ||
	    bpf_cpumask_empty(cast_mask(steady)))
		return -ENOENT;
	ctx->soft_node_overflow = false;
	big = is_perf_cri(ctx->taskc);
	if (!soft_steady_tiers_fast(cpuc, node, ctx->p->tgid, big, avoid_owners))
		soft_steady_tiers_slow(cpuc, node, ctx->p->tgid, big, avoid_owners);
	bpf_for(pass, 0, 2) {
		bool outside = pass != 0;
		u64 *seen = cpuc->soft_seen;

		if (outside && (!extend_ovrflw || no_ovrflw_extend))
			break;
		seen[0] = seen[1] = 0;
		bpf_cpumask_or(eligible, cast_mask(ctx->active), cast_mask(ctx->ovrflw));
		bpf_cpumask_and(eligible, cast_mask(eligible), cast_mask(steady));
		if (outside)
			bpf_cpumask_xor(eligible, cast_mask(steady), cast_mask(eligible));
		bpf_cpumask_and(mask, cast_mask(eligible), ctx->p->cpus_ptr);
		bpf_for(tier, 0, LAVD_SOFT_DOM_SETS) {
			u64 lo, hi;

			if (!avoid_owners && (tier & SOFT_TIER_SHARE))
				break;
			/* Earlier tiers searched their domains with this mask already. */
			doms_get(cpuc, tier, &lo, &hi);
			lo &= ~seen[0];
			hi &= ~seen[1];
			if (!(lo | hi))
				continue;
			seen[0] |= lo;
			seen[1] |= hi;
			cpu = pick_home_idle_cpu(ctx->prev_cpu, mask, SCX_PICK_IDLE_CORE,
						 lo, hi);
			if (cpu < 0)
				cpu = pick_home_idle_cpu(ctx->prev_cpu, mask, 0, lo, hi);
			if (cpu >= 0) {
				ctx->soft_node_overflow = outside;
				if (outside)
					ovrflw_test_and_set(ctx->ovrflw, cpu);
				return cpu;
			}
		}
		allowed = allowed || doms_intersect(seen[0], seen[1], cast_mask(mask));
	}
	return allowed ? -EBUSY : -EACCES;
}

__hidden s32 soft_affinity_pick_steady(struct pick_ctx *ctx, s32 node,
				      bool extend_ovrflw)
{
	struct soft_capacity_ctx capacity = {
		.p = ctx->p, .taskc = ctx->taskc, .cpuc_cur = ctx->cpuc_cur,
		.active = ctx->active, .ovrflw = ctx->ovrflw,
		.prev_cpu = ctx->prev_cpu,
	};
	s32 cpu = pick_steady_capacity(&capacity, node, extend_ovrflw);

	ctx->soft_node_overflow = capacity.soft_node_overflow;
	return cpu;
}

/* A guarded task must retain its normal forward-progress path. */
__hidden u8 soft_affinity_dispatch_guard(struct task_struct *p,
					task_ctx __arg_arena *taskc,
					struct cpu_ctx *cpuc)
{
	if (!enable_soft_partitioning)
		return LAVD_SOFT_DSQ_LOCAL;
	if (READ_ONCE(cpuc->soft_affinity_steady) &&
	    (is_kernel_task(p) || soft_affinity_ipc_active(taskc) ||
	     !cache_owned_by_other(p, cpuc->llc_id)))
		return LAVD_SOFT_DSQ_LOCAL;
	if (is_kernel_task(p))
		return LAVD_SOFT_KERNEL;
	if (is_effectively_pinned(taskc) || is_permanently_pinned(p) ||
	    is_migration_disabled(p))
		return LAVD_SOFT_PINNED;
	if (is_lock_holder(taskc))
		return LAVD_SOFT_LOCK;
	if (!soft_affinity_active())
		return LAVD_SOFT_SATURATED;
	return LAVD_SOFT_NONE;
}

/* A refill probe never claims an idle bit; the subsequent enqueue owns it. */
__hidden __noinline s32 soft_affinity_probe_steady(struct task_struct *p,
						 task_ctx __arg_arena *taskc,
						 struct cpu_ctx *cpuc)
{
	struct cpdom_ctx *cpdc = MEMBER_VPTR(cpdom_ctxs, [cpuc->cpdom_id]);
	struct bpf_cpumask *mask = cpuc->temp_mask, *eligible = cpuc->o_mask;
	struct bpf_cpumask *steady, *active, *overflow;
	u64 idle_lo, idle_hi;
	s32 node, cpu = -EACCES;
	int pass, dom;

	if (!cpdc || !mask || !eligible)
		return -ENOENT;
	node = !soft_affinity_ipc_active(taskc) && taskc->home_numa_id >= 0 ?
		taskc->home_numa_id : cpdc->numa_id;
	bpf_rcu_read_lock();
	steady = soft_affinity_cpumask;
	active = active_cpumask;
	overflow = ovrflw_cpumask;
	if (!steady || !active || !overflow) {
		cpu = -ENOENT;
		goto out;
	}
	bpf_cpumask_and(mask, cast_mask(steady), p->cpus_ptr);
	if (no_ovrflw_extend) {
		bpf_cpumask_or(eligible, cast_mask(active), cast_mask(overflow));
		bpf_cpumask_and(mask, cast_mask(mask), cast_mask(eligible));
	}
	idle_lo = READ_ONCE(soft_idle_doms[SOFT_IDLE_CPU]);
	idle_hi = READ_ONCE(soft_idle_doms[SOFT_IDLE_CPU + 1]);
	bpf_for(pass, 0, 2) {
		bpf_for(dom, 0, nr_cpdoms) {
			struct bpf_cpumask *dom_mask, *idle;
			s32 pick;

			if (dom >= LAVD_CPDOM_MAX_NR)
				break;
			cpdc = MEMBER_VPTR(cpdom_ctxs, [dom]);
			dom_mask = MEMBER_VPTR(cpdom_cpumask, [dom]);
			idle = MEMBER_VPTR(cpdom_idle_cpumask, [dom]);
			if (!cpdc || !cpdc->is_valid ||
			    ((cpdc->numa_id != node) != (pass != 0)) || !dom_mask || !idle ||
			    READ_ONCE(cpdc->is_stealee) ||
			    (!soft_affinity_ipc_active(taskc) && cache_owned_by_other(p, cpdc->llc_id)))
				continue;
			if (!bpf_cpumask_intersects(cast_mask(dom_mask), cast_mask(mask)))
				continue;
			cpu = -EBUSY;
			if (!doms_has(idle_lo, idle_hi, dom))
				continue;
			pick = bpf_cpumask_any_and_distribute(cast_mask(idle), cast_mask(mask));
			if (pick >= 0 && pick < nr_cpu_ids) {
				cpu = pick;
				goto out;
			}
		}
	}
out:
	bpf_rcu_read_unlock();
	return cpu;
}

/*
 * Redirect one task per consume attempt, then retain normal local fallback.
 * Verify this scalar-only entry separately from the caller's stealing loops.
 */
__noinline bool soft_affinity_consume(u64 dsq_id)
{
	struct cpu_ctx *cpuc = get_cpu_ctx();
	struct task_struct *iter_p, *p;
	u32 scanned = 0;
	bool moved = false;

	if (!cpuc || !enable_soft_partitioning ||
	    (READ_ONCE(cpuc->soft_affinity_steady) && !cache_owner(cpuc->llc_id)))
		return scx_bpf_dsq_move_to_local(dsq_id, 0);
	bpf_rcu_read_lock();
	bpf_for_each(scx_dsq, iter_p, dsq_id, 0) {
		task_ctx *taskc;
		struct cpdom_ctx *cpdc;
		s32 cpu = cpuc->cpu_id, node;
		u8 reason;

		if (++scanned > LAVD_SOFT_DISPATCH_SCAN)
			break;
		if (!bpf_cpumask_test_cpu(cpuc->cpu_id, iter_p->cpus_ptr))
			continue;
		/* Most heads in an owned cache belong to its owner. */
		if (READ_ONCE(cpuc->soft_affinity_steady) &&
		    (!cache_owned_by_other(iter_p, cpuc->llc_id) ||
		     is_kernel_task(iter_p) || is_permanently_pinned(iter_p)))
			break;
		p = bpf_task_from_pid(iter_p->pid);
		if (!p)
			continue;
		taskc = find_task_ctx(p);
		if (!taskc) {
			bpf_task_release(p);
			break;
		}
		reason = soft_affinity_dispatch_guard(p, taskc, cpuc);
		if (reason == LAVD_SOFT_NONE) {
			struct soft_capacity_ctx ctx = {
				.p = p, .taskc = taskc, .prev_cpu = cpuc->cpu_id,
				.cpuc_cur = cpuc, .active = active_cpumask,
				.ovrflw = ovrflw_cpumask,
			};

			cpdc = MEMBER_VPTR(cpdom_ctxs, [cpuc->cpdom_id]);
			node = !soft_affinity_ipc_active(taskc) && taskc->home_numa_id >= 0 ?
				taskc->home_numa_id : cpdc ? cpdc->numa_id : -1;
			if (ctx.active && ctx.ovrflw)
				cpu = pick_steady_capacity(&ctx, node, true);
			else
				cpu = -ENOENT;
			if (cpu < 0) {
				reason = cpu == -EACCES ? LAVD_SOFT_NO_CLEAN_ALLOWED :
					 LAVD_SOFT_NO_CLEAN_IDLE;
				cpu = cpuc->cpu_id;
			} else {
				reason = LAVD_SOFT_DSQ_REDIRECT;
			}
		}
		/* Advisory diagnostics precede the transfer, which can run immediately. */
		taskc->soft_source_dsq = dsq_id;
		taskc->soft_dispatch_reason = reason;
		if (cpu == cpuc->cpu_id) {
			/* Preserve the kernel's ordinary local-consumption path. */
			bpf_task_release(p);
			break;
		}
		moved = scx_bpf_dsq_move(BPF_FOR_EACH_ITER, iter_p,
					SCX_DSQ_LOCAL_ON | (u32)cpu, 0);
		if (moved)
			cpuc->soft_dsq_redirects++;
		/* Also repair the claimed idle bit after an unsuccessful transfer. */
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
		if (!moved)
			taskc->soft_dispatch_reason = LAVD_SOFT_MOVE_FAILED;
		bpf_task_release(p);
		/* Destroy the iterator before leaving its RCU critical section. */
		break;
	}
	bpf_rcu_read_unlock();
	return !moved && scx_bpf_dsq_move_to_local(dsq_id, 0);
}

__hidden void soft_affinity_sample(task_ctx __arg_arena *taskc,
				  struct task_ctx_x *sample)
{
	u64 lo = 0, hi = 0, preferred_lo = 0, preferred_hi = 0;

	sample->home_numa_id = taskc->home_numa_id;
	sample->pick_reason = taskc->soft_pick_reason;
	sample->dispatch_reason = taskc->soft_dispatch_reason;
	sample->soft_ipc = soft_affinity_ipc_active(taskc);
	sample->soft_home_active = soft_affinity_active() && !sample->soft_ipc;
	if (taskc->home_numa_id >= 0) {
		bpf_rcu_read_lock();
		home_llcs(taskc, &lo, &hi);
		task_llcs(taskc, lo, hi, &preferred_lo, &preferred_hi);
		bpf_rcu_read_unlock();
	}
	sample->home_llcs[0] = lo;
	sample->home_llcs[1] = hi;
	sample->preferred_llcs[0] = preferred_lo;
	sample->preferred_llcs[1] = preferred_hi;
}

/* Sets of soft_affinity_pick()'s domain scratch; the LLC sets nest. */
enum {
	SOFT_HOME_PRIMARY,	/* the primary LLC, or its whole L3 */
	SOFT_HOME_PREFERRED,	/* the preferred LLCs */
	SOFT_HOME_ALL,		/* every home LLC */
	SOFT_HOME_OWN_TYPE,	/* domains of the task's core type */
};

/*
 * If no home CPU is idle, anchor the regular picker to the first nonempty
 * tier of the home search, preferring its steady CPUs.
 */
static s32 soft_home_anchor(struct cpu_ctx *cpuc, s32 prev_cpu,
			    struct bpf_cpumask *home,
			    struct bpf_cpumask *eligible,
			    struct bpf_cpumask *steady)
{
	u64 lo, hi, type_lo, type_hi;
	int tier, i, dom;
	s32 cpu;

	doms_get(cpuc, SOFT_HOME_OWN_TYPE, &type_lo, &type_hi);
	bpf_for(tier, 0, 2 * (SOFT_HOME_ALL + 1)) {
		bool other_type = tier > SOFT_HOME_ALL;

		doms_get(cpuc, other_type ? tier - SOFT_HOME_ALL - 1 : tier, &lo, &hi);
		if (!other_type) {
			lo &= type_lo;
			hi &= type_hi;
		}
		if (!(lo | hi))
			continue;
		bpf_cpumask_clear(home);
		bpf_for(i, 0, LAVD_CPDOM_MAX_NR) {
			struct bpf_cpumask *dom_mask;

			dom = doms_pop(&lo, &hi);
			if (dom < 0)
				break;
			dom_mask = MEMBER_VPTR(cpdom_cpumask, [dom]);
			if (dom_mask)
				bpf_cpumask_or(home, cast_mask(home), cast_mask(dom_mask));
		}
		bpf_cpumask_and(home, cast_mask(home),
				bpf_cpumask_intersects(cast_mask(home), cast_mask(steady)) ?
				cast_mask(steady) : cast_mask(eligible));
		if (prev_cpu >= 0 && bpf_cpumask_test_cpu(prev_cpu, cast_mask(home)))
			return prev_cpu;
		cpu = bpf_cpumask_any_distribute(cast_mask(home));
		if (cpu >= 0 && cpu < nr_cpu_ids)
			return cpu;
	}
	return -ENOENT;
}

__hidden s32 soft_affinity_pick(struct pick_ctx *ctx, s64 *home_cpu)
{
	struct bpf_cpumask *home, *eligible, *scratch, *steady;
	struct cpu_ctx *cpuc = ctx->cpuc_cur;
	struct soft_tier_inputs *in;
	u64 lo, hi, preferred_lo, preferred_hi, l3_lo = 0, l3_hi = 0;
	u32 primary, gen, prev_dom;
	bool big, prev_tried = ctx->prev_cpu < 0;
	s32 cpu;
	int attempt, i;

	if (ctx->taskc->home_numa_id < 0 || !cpuc)
		return -ENOENT;
	/* The regular picker initializes these masks after the home search. */
	home = cpuc->a_mask;
	eligible = cpuc->o_mask;
	scratch = cpuc->temp_mask;
	steady = soft_affinity_cpumask;
	if (!home || !eligible || !scratch || !steady)
		return -ENOENT;
	/* Domain validity and type come from the balancer's interval. */
	gen = READ_ONCE(soft_tier_gen);
	in = gen ? MEMBER_VPTR(soft_tier_inputs, [gen & 1]) : NULL;
	if (!in)
		return -ENOENT;
	prev_dom = cpu_cpdom_of(ctx->prev_cpu);
	home_llcs(ctx->taskc, &lo, &hi);
	primary = task_llcs(ctx->taskc, lo, hi, &preferred_lo, &preferred_hi);
	if (primary < LAVD_CPDOM_MAX_NR) {
		u32 l3 = soft_llc_l3[primary] & (LAVD_CPDOM_MAX_NR - 1);

		l3_lo = soft_l3_llcs[l3][0];
		l3_hi = soft_l3_llcs[l3][1];
	}
	big = is_perf_cri(ctx->taskc);

	/*
	 * Classify the usable domains of the home LLCs once, rather than every
	 * domain once per attempt, from domain sets rather than each domain's
	 * context. LLC sets use the domain-set layout.
	 */
	__builtin_memset(cpuc->soft_doms, 0, sizeof(cpuc->soft_doms));
	bpf_for(i, 0, LAVD_CPDOM_MAX_NR) {
		int llc = doms_pop(&lo, &hi);
		u64 *llc_doms, *set, valid_lo, valid_hi, dom_lo, dom_hi;

		if (llc < 0)
			break;
		llc_doms = MEMBER_VPTR(soft_llc_doms, [llc][0]);
		if (!llc_doms ||
		    (!(ctx->p->flags & PF_KTHREAD) && cache_owned_by_other(ctx->p, llc)))
			continue;
		valid_lo = llc_doms[0] & in->valid[0];
		valid_hi = llc_doms[1] & in->valid[1];
		/* A stealee domain stays usable only as prev_cpu's own. */
		dom_lo = valid_lo & ~READ_ONCE(soft_idle_doms[SOFT_STEALEE]);
		dom_hi = valid_hi & ~READ_ONCE(soft_idle_doms[SOFT_STEALEE + 1]);
		if (doms_has(valid_lo, valid_hi, prev_dom))
			doms_add(&dom_lo, &dom_hi, prev_dom);
		set = cpuc->soft_doms[SOFT_HOME_ALL];
		set[0] |= dom_lo;
		set[1] |= dom_hi;
		/* The primary tier is the primary LLC's L3, within the preferred tier. */
		if (soft_llc_contains(l3_lo, l3_hi, llc)) {
			set = cpuc->soft_doms[SOFT_HOME_PRIMARY];
			set[0] |= dom_lo;
			set[1] |= dom_hi;
		}
		if (soft_llc_contains(l3_lo, l3_hi, llc) ||
		    soft_llc_contains(preferred_lo, preferred_hi, llc)) {
			set = cpuc->soft_doms[SOFT_HOME_PREFERRED];
			set[0] |= dom_lo;
			set[1] |= dom_hi;
		}
	}
	for (i = 0; i < 2; i++)
		cpuc->soft_doms[SOFT_HOME_OWN_TYPE][i] = cpuc->soft_doms[SOFT_HOME_ALL][i] &
			(big ? in->big[i] : ~in->big[i]);

	/* IRQ-heavy cores are left to the ordinary fallback after the node search. */
	bpf_cpumask_or(eligible, cast_mask(ctx->active), cast_mask(ctx->ovrflw));
	bpf_cpumask_and(eligible, cast_mask(eligible), ctx->p->cpus_ptr);
	bpf_cpumask_and(scratch, cast_mask(eligible), cast_mask(steady));

	/*
	 * Search the primary, preferred and home LLCs in turn for an idle core,
	 * then for any idle CPU, first on the task's core type and then on the
	 * other. Each attempt searches only the domains that the attempts
	 * before it with the same scope have not. A whole idle core anywhere in
	 * the home comes before sharing a core with a busy sibling.
	 */
	bpf_for(attempt, 0, 12) {
		bool other_type = attempt >= 6;
		u64 scope = attempt % 6 < 3 ? SCX_PICK_IDLE_CORE : 0;
		u32 preference = attempt % 3;
		u64 inner_lo = 0, inner_hi = 0, type_lo, type_hi;

		doms_get(cpuc, preference, &lo, &hi);
		if (preference)
			doms_get(cpuc, preference - 1, &inner_lo, &inner_hi);
		doms_get(cpuc, SOFT_HOME_OWN_TYPE, &type_lo, &type_hi);
		lo &= ~inner_lo & (other_type ? ~type_lo : type_lo);
		hi &= ~inner_hi & (other_type ? ~type_hi : type_hi);
		if (!(lo | hi))
			continue;
		/*
		 * With no whole core idle, keep an idle prev_cpu in the home
		 * before another CPU with a busy sibling: its L1, L2 and TLB
		 * are warm, and moving within the home gains no locality.
		 */
		if (!scope && !prev_tried) {
			prev_tried = true;
			doms_get(cpuc, SOFT_HOME_ALL, &type_lo, &type_hi);
			cpu = claim_warm_cpu(ctx->prev_cpu, scratch, 0, type_lo, type_hi);
			if (cpu >= 0)
				return cpu;
		}
		cpu = pick_home_idle_cpu(ctx->prev_cpu, scratch, scope, lo, hi);
		if (cpu >= 0)
			return cpu;
	}
	if (*home_cpu < 0)
		*home_cpu = soft_home_anchor(cpuc, ctx->prev_cpu, home, eligible,
					     scratch);
	return -ENOENT;
}

SEC("syscall")
int lavd_soft_affinity_cmd(struct soft_affinity_cmd *args)
{
	struct soft_affinity_key key = args->key;
	struct soft_affinity_group __arena *group;
	u64 lo = args->llcs[0], hi = args->llcs[1], valid_lo = 0, valid_hi = 0;
	u32 seq;
	int dom, i;

	if (!enable_soft_partitioning || args->op > LAVD_SOFT_APPLY)
		return -EINVAL;
	guard(scx_spin_lock_irqsave)(&group_lock);
	group = lookup_group(&key);
	if (!group)
		return -ENOENT;
	if (args->op == LAVD_SOFT_SAMPLE) {
		args->id = group->id;
		args->runtime = 0;
		/* Syscall contexts require constant-offset writes. */
		#pragma unroll
		for (i = 0; i < LAVD_CPDOM_MAX_NR; i++) {
			u64 runtime = READ_ONCE(group->runtime_by_llc[i]);

			args->runtime_by_llc[i] = runtime;
			args->runtime += runtime;
		}
		args->llcs[0] = READ_ONCE(group->llcs[0]);
		args->llcs[1] = READ_ONCE(group->llcs[1]);
		if (!(args->llcs[0] | args->llcs[1])) {
			if (group->initial_llc < 64)
				args->llcs[0] = 1ULL << group->initial_llc;
			else
				args->llcs[1] = 1ULL
						<< (group->initial_llc - 64);
		}
		return 0;
	}
	/* A process can exit and its PID be reused between sampling and applying. */
	if (args->id != group->id)
		return -ESTALE;
	bpf_for(dom, 0, nr_cpdoms)
	{
		struct cpdom_ctx *cpdc;

		if (dom >= LAVD_CPDOM_MAX_NR)
			break;
		cpdc = MEMBER_VPTR(cpdom_ctxs, [dom]);
		if (!cpdc || !cpdc->is_valid)
			continue;
		if (cpdc->llc_id < 64)
			valid_lo |= 1ULL << cpdc->llc_id;
		else
			valid_hi |= 1ULL << (cpdc->llc_id - 64);
	}
	seq = group->seq;
	WRITE_ONCE(group->seq, seq + 1);
	smp_wmb();
	WRITE_ONCE(group->llcs[0], lo & valid_lo);
	WRITE_ONCE(group->llcs[1], hi & valid_hi);
	smp_store_release(&group->seq, seq + 2);
	return 0;
}

__hidden void soft_affinity_dump(task_ctx __arg_arena *taskc)
{
	struct soft_llc_state __arena *history = &taskc->llc_history;
	u64 lo, hi, preferred_lo, preferred_hi, scored;
	u32 preferred;

	if (taskc->home_numa_id < 0) {
		scx_bpf_dump("  \\_ home_numa: not observed\n");
		return;
	}
	bpf_rcu_read_lock();
	home_llcs(taskc, &lo, &hi);
	scx_bpf_dump("  \\_ home_numa: %d   home_llcs: %llx:%016llx\n",
		     taskc->home_numa_id, hi, lo);
	scored = READ_ONCE(history->scored);
	preferred = soft_llc_choose(scored, READ_ONCE(history->slots),
				    READ_ONCE(history->seed), READ_ONCE(history->preferred),
				    lo, hi);
	soft_llc_mask(scored, READ_ONCE(history->slots), preferred, lo, hi,
		      &preferred_lo, &preferred_hi);
	scx_bpf_dump("  \\_ preferred_llc: %u   preferred_llcs: %llx:%016llx\n",
		     preferred, preferred_hi, preferred_lo);
	scx_bpf_dump("  \\_ llc_scores: %016llx   slots: %u   waker_changes: %u   wakee_changes: %u\n",
		     scored, READ_ONCE(history->slots),
		     READ_ONCE(history->waker_changes), READ_ONCE(history->wakee_changes));
	bpf_rcu_read_unlock();
}

SEC("syscall")
int scx_urcu_soft_pending(void *ctx)
{
	return scx_urcu_pending(&group_urcu);
}

SEC("syscall")
int scx_urcu_soft_reclaim(void *ctx)
{
	return scx_urcu_reclaim(&group_urcu, &group_allocator);
}
