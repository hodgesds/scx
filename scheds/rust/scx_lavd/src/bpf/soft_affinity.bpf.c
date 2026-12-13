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
	WRITE_ONCE(history->pending_runtime, 0);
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

__hidden void soft_affinity_account(task_ctx __arg_arena *taskc, u64 runtime,
				   u8 llc)
{
	struct soft_affinity_group __arena *group;

	bpf_rcu_read_lock();
	group = READ_ONCE(taskc->soft_group);
	if (runtime) {
		if (group && llc < LAVD_CPDOM_MAX_NR)
			__sync_fetch_and_add(&group->runtime_by_llc[llc], runtime);
		if (!soft_affinity_ipc_active(taskc))
			__sync_fetch_and_add(&taskc->llc_history.pending_runtime, runtime);
	}
	bpf_rcu_read_unlock();
}

__hidden void soft_affinity_learn(task_ctx __arg_arena *taskc,
				 struct cpu_ctx *cpuc)
{
	struct soft_llc_state __arena *history = &taskc->llc_history;
	u64 home_lo, home_hi;
	u64 runtime;
	u32 epoch = bpf_ktime_get_ns() / LAVD_SOFT_EPOCH_NS;

	if (soft_ipc_active(READ_ONCE(taskc->soft_ipc_until), epoch))
		return;
	bpf_rcu_read_lock();
	home_llcs(taskc, &home_lo, &home_hi);
	if (history_try_lock(history)) {
		runtime = __sync_lock_test_and_set(&history->pending_runtime, 0);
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
	struct cpu_ctx *cpuc = get_cpu_ctx_id(cpu);
	struct cpdom_ctx *cpdc;
	u64 lo, hi;

	if (taskc->home_numa_id < 0 || !cpuc)
		return false;
	cpdc = MEMBER_VPTR(cpdom_ctxs, [cpuc->cpdom_id]);
	if (!cpdc || !cpdc->is_valid)
		return false;
	home_llcs(taskc, &lo, &hi);
	task_llcs(taskc, lo, hi, &lo, &hi);
	return cpuc->llc_id < 64 ? lo & (1ULL << cpuc->llc_id) :
				   hi & (1ULL << (cpuc->llc_id - 64));
}

static s32 pick_home_idle_cpu(s32 prev_cpu, struct bpf_cpumask *mask,
			      u64 scope)
{
	s32 cpu;
	int dom;

	/* Preserve CPU warmth within a home, with the same SMT preference as LAVD. */
	if (prev_cpu >= 0 &&
	    bpf_cpumask_test_cpu(prev_cpu, cast_mask(mask))) {
		bool usable = true;

		if ((scope & SCX_PICK_IDLE_CORE) && is_smt_active) {
			struct cpu_ctx *prevc = get_cpu_ctx_id(prev_cpu);
			struct bpf_cpumask *idle = prevc ?
				MEMBER_VPTR(cpdom_idle_smtmask, [prevc->cpdom_id]) : NULL;

			usable = idle && bpf_cpumask_test_cpu(prev_cpu, cast_mask(idle));
		}
		if (usable && claim_idle_cpu(prev_cpu))
			return prev_cpu;
	}
	bpf_for(dom, 0, nr_cpdoms) {
		if (dom >= LAVD_CPDOM_MAX_NR)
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

enum {
	SOFT_DOMAIN_REMOTE = 1,
	SOFT_DOMAIN_OTHER_TYPE = 2,
	SOFT_DOMAIN_BIG = 4,
	SOFT_DOMAIN_SHARE = 8,
	SOFT_DOMAIN_AVOID_OWNER = 16,
};

/* Keep topology branches out of the mask-building loop's verifier state. */
__noinline bool soft_domain_matches(u32 id, s32 node, u32 tgid, u32 flags)
{
	struct cpdom_ctx *cpdc = MEMBER_VPTR(cpdom_ctxs, [id]);
	u32 owner;

	if (!cpdc || !cpdc->is_valid ||
	    ((cpdc->numa_id != node) != !!(flags & SOFT_DOMAIN_REMOTE)))
		return false;
	if (!(flags & SOFT_DOMAIN_OTHER_TYPE) &&
	    cpdc->is_big != !!(flags & SOFT_DOMAIN_BIG))
		return false;
	if (!(flags & SOFT_DOMAIN_SHARE) && READ_ONCE(cpdc->is_stealee))
		return false;
	owner = cache_owner(cpdc->llc_id);
	if ((flags & SOFT_DOMAIN_AVOID_OWNER) && !(flags & SOFT_DOMAIN_SHARE) &&
	    owner && owner != tgid)
		return false;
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
	struct bpf_cpumask *mask = ctx->cpuc_cur->temp_mask;
	struct bpf_cpumask *eligible = ctx->cpuc_cur->o_mask;
	struct bpf_cpumask *steady = soft_affinity_cpumask;
	bool big = is_perf_cri(ctx->taskc);
	bool avoid_owners = soft_affinity_active() &&
		!soft_affinity_ipc_active(ctx->taskc) && !(ctx->p->flags & PF_KTHREAD);
	bool allowed = false;
	s32 cpu;
	int pass, tier, dom;

	if (node < 0 || !mask || !eligible || !steady ||
	    bpf_cpumask_empty(cast_mask(steady)))
		return -ENOENT;
	ctx->soft_node_overflow = false;
	bpf_for(pass, 0, 2) {
		bool outside = pass != 0;

		if (outside && (!extend_ovrflw || no_ovrflw_extend))
			break;
		bpf_cpumask_or(eligible, cast_mask(ctx->active), cast_mask(ctx->ovrflw));
		bpf_cpumask_and(eligible, cast_mask(eligible), cast_mask(steady));
		if (outside)
			bpf_cpumask_xor(eligible, cast_mask(steady), cast_mask(eligible));
		bpf_for(tier, 0, 8) {
			bool remote = (tier % 4) >= 2;
			bool other_type = tier % 2;
			bool share_owned = tier >= 4;
			u32 flags = (remote ? SOFT_DOMAIN_REMOTE : 0) |
				(other_type ? SOFT_DOMAIN_OTHER_TYPE : 0) |
				(big ? SOFT_DOMAIN_BIG : 0) |
				(share_owned ? SOFT_DOMAIN_SHARE : 0) |
				(avoid_owners ? SOFT_DOMAIN_AVOID_OWNER : 0);

			if (!avoid_owners && share_owned)
				break;
			bpf_cpumask_clear(mask);
			bpf_for(dom, 0, nr_cpdoms) {
				struct bpf_cpumask *dom_mask;

				if (dom >= LAVD_CPDOM_MAX_NR)
					break;
				if (!soft_domain_matches(dom, node, ctx->p->tgid, flags))
					continue;
				dom_mask = MEMBER_VPTR(cpdom_cpumask, [dom]);
				if (dom_mask)
					bpf_cpumask_or(mask, cast_mask(mask), cast_mask(dom_mask));
			}
			bpf_cpumask_and(mask, cast_mask(mask), cast_mask(eligible));
			bpf_cpumask_and(mask, cast_mask(mask), ctx->p->cpus_ptr);
			if (bpf_cpumask_empty(cast_mask(mask)))
				continue;
			allowed = true;
			cpu = pick_home_idle_cpu(ctx->prev_cpu, mask, SCX_PICK_IDLE_CORE);
			if (cpu < 0)
				cpu = pick_home_idle_cpu(ctx->prev_cpu, mask, 0);
			if (cpu >= 0) {
				ctx->soft_node_overflow = outside;
				if (outside)
					ovrflw_test_and_set(ctx->ovrflw, cpu);
				return cpu;
			}
		}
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

__hidden s32 soft_affinity_pick(struct pick_ctx *ctx, s64 *home_cpu)
{
	struct bpf_cpumask *home, *eligible, *scratch, *steady;
	struct cpdom_ctx *cpdc;
	struct cpu_ctx *prevc = get_cpu_ctx_id(ctx->prev_cpu);
	u64 lo, hi, preferred_lo, preferred_hi, primary_lo, primary_hi;
	u32 primary;
	bool big;
	s32 cpu;
	int attempt, dom;

	if (ctx->taskc->home_numa_id < 0 || !ctx->cpuc_cur)
		return -ENOENT;
	/* The regular picker initializes these masks after the home search. */
	home = ctx->cpuc_cur->a_mask;
	eligible = ctx->cpuc_cur->o_mask;
	scratch = ctx->cpuc_cur->temp_mask;
	steady = soft_affinity_cpumask;
	if (!home || !eligible || !scratch || !steady)
		return -ENOENT;
	home_llcs(ctx->taskc, &lo, &hi);
	primary = task_llcs(ctx->taskc, lo, hi, &preferred_lo, &preferred_hi);
	primary_lo = primary < 64 ? 1ULL << primary : 0;
	primary_hi = primary >= 64 && primary < 128 ? 1ULL << (primary - 64) : 0;
	big = is_perf_cri(ctx->taskc);
	/* IRQ-heavy cores are left to the ordinary fallback after the node search. */
	bpf_for(attempt, 0, 12)
	{
		bool other_type = attempt >= 6;
		u64 scope = attempt % 6 < 3 ? SCX_PICK_IDLE_CORE : 0;
		u32 preference = attempt % 3;
		u64 search_lo = lo, search_hi = hi;

		if (!preference) {
			search_lo = primary_lo;
			search_hi = primary_hi;
		} else if (preference == 1) {
			if (preferred_lo == primary_lo && preferred_hi == primary_hi)
				continue;
			search_lo = preferred_lo;
			search_hi = preferred_hi;
		} else if (lo == preferred_lo && hi == preferred_hi) {
			continue;
		}

		bpf_cpumask_clear(home);
		bpf_for(dom, 0, nr_cpdoms)
		{
			struct bpf_cpumask *mask;
			u8 llc;

			if (dom >= LAVD_CPDOM_MAX_NR)
				break;
			cpdc = MEMBER_VPTR(cpdom_ctxs, [dom]);
			mask = MEMBER_VPTR(cpdom_cpumask, [dom]);
			if (!cpdc || !mask || !cpdc->is_valid ||
			    (READ_ONCE(cpdc->is_stealee) &&
			     (!prevc || prevc->cpdom_id != dom)) ||
			    (!(ctx->p->flags & PF_KTHREAD) &&
			     cache_owned_by_other(ctx->p, cpdc->llc_id)) ||
			    (!other_type && cpdc->is_big != big))
				continue;
			llc = cpdc->llc_id;
			if (llc < 64 ? !(search_lo & (1ULL << llc)) :
				       !(search_hi & (1ULL << (llc - 64))))
				continue;
			bpf_cpumask_or(home, cast_mask(home), cast_mask(mask));
		}
		bpf_cpumask_and(home, cast_mask(home), ctx->p->cpus_ptr);
		bpf_cpumask_or(eligible, cast_mask(ctx->active),
			       cast_mask(ctx->ovrflw));
		bpf_cpumask_and(eligible, cast_mask(eligible), cast_mask(home));

		bpf_cpumask_and(scratch, cast_mask(eligible), cast_mask(steady));

		/* Keep the first nonempty tier as the anchor if every idle search fails. */
		if (*home_cpu < 0) {
			const struct cpumask *anchor = bpf_cpumask_empty(cast_mask(scratch)) ?
						      cast_mask(eligible) : cast_mask(scratch);

			if (ctx->prev_cpu >= 0 && bpf_cpumask_test_cpu(ctx->prev_cpu, anchor))
				*home_cpu = ctx->prev_cpu;
			else {
				cpu = bpf_cpumask_any_distribute(anchor);
				if (cpu >= 0 && cpu < nr_cpu_ids)
					*home_cpu = cpu;
			}
		}

		/* Search the whole home for idle cores before sharing an SMT core. */
		cpu = pick_home_idle_cpu(ctx->prev_cpu, scratch, scope);
		if (cpu >= 0)
			return cpu;
	}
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
