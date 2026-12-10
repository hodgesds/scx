// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2026 Meta Platforms, Inc. and affiliates.

use std::collections::{BTreeMap, HashMap};
use std::mem::{offset_of, size_of};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use libbpf_rs::{MapCore, MapFlags, ProgramInput};

use crate::BpfSkel;
use crate::bpf_intf::{
    LAVD_CPDOM_MAX_NR, LAVD_SOFT_APPLY, LAVD_SOFT_CPU_SCALE, LAVD_SOFT_GROUP_MAX_NR,
    LAVD_SOFT_LLC_WORDS, LAVD_SOFT_SAMPLE, soft_affinity_cmd, soft_affinity_key,
};
use crate::bpf_skel::types::cpu_ctx;
use crate::cpu_order::CpuOrder;

type LlcMask = [u64; LAVD_SOFT_LLC_WORDS as usize];
type LlcRuntime = [u64; LAVD_CPDOM_MAX_NR as usize];
type PhysicalLlc = (u32, usize);
const CPU_SCALE: u64 = LAVD_SOFT_CPU_SCALE as u64;

#[derive(Clone, Debug)]
struct Llc {
    id: usize,
    node: u32,
    physical: usize,
    cpus: u64,
    capacity: u64,
    steady_capacity: u64,
}

impl Llc {
    fn preferred_capacity(&self) -> u64 {
        if self.steady_capacity > 0 {
            self.steady_capacity
        } else {
            self.capacity
        }
    }
}

#[derive(Clone, Debug)]
struct Group {
    tgid: u32,
    node: u32,
    id: u64,
    delta: u64,
    home: LlcMask,
    runtime_by_llc: LlcRuntime,
}

/// A cache owner needs both substantial activity and a majority of its runtime.
fn physical_owners(groups: &[Group], llcs: &[Llc], interval_ns: u64) -> BTreeMap<PhysicalLlc, u32> {
    let mut capacity = BTreeMap::<PhysicalLlc, u128>::new();
    let mut runtime = BTreeMap::<PhysicalLlc, BTreeMap<u32, u128>>::new();
    for llc in llcs {
        let key = (llc.node, llc.physical);
        *capacity.entry(key).or_default() += u128::from(llc.preferred_capacity());
        for group in groups {
            if group.runtime_by_llc[llc.id] == 0 {
                continue;
            }
            *runtime
                .entry(key)
                .or_default()
                .entry(group.tgid)
                .or_default() += u128::from(group.runtime_by_llc[llc.id]);
        }
    }
    let mut owners = BTreeMap::new();
    for (key, processes) in runtime {
        let total: u128 = processes.values().sum();
        let Some((&tgid, &largest)) = processes
            .iter()
            .max_by_key(|&(pid, time)| (*time, std::cmp::Reverse(*pid)))
        else {
            continue;
        };
        // At least 25% of available capacity and 60% of observed process time.
        if total > 0
            && capacity[&key] > 0
            && total * u128::from(CPU_SCALE) * 100
                >= capacity[&key] * u128::from(interval_ns.max(1)) * 25
            && largest * 100 >= total * 60
        {
            owners.insert(key, tgid);
        }
    }
    owners
}

fn contains(mask: &LlcMask, llc: usize) -> bool {
    mask[llc / 64] & (1 << (llc % 64)) != 0
}

/// Keep topology IDs stable while sizing homes from available online capacity.
fn online_llcs(llcs: &[Llc], cpu_ctxs: &[Vec<u8>]) -> Result<Vec<Llc>> {
    let mut llcs = llcs.to_vec();
    for llc in &mut llcs {
        llc.cpus = 0;
        llc.capacity = 0;
        llc.steady_capacity = 0;
    }
    for cpu in cpu_ctxs {
        let online = *cpu
            .get(offset_of!(cpu_ctx, is_online))
            .context("Missing CPU online state")?;
        if online == 0 {
            continue;
        }
        let id = usize::from(
            *cpu.get(offset_of!(cpu_ctx, llc_id))
                .context("Missing CPU LLC ID")?,
        );
        let llc = llcs
            .iter_mut()
            .find(|llc| llc.id == id)
            .context("Online CPU has an unknown LLC")?;
        let offset = offset_of!(cpu_ctx, soft_irq_pressure);
        let steal = u32::from_ne_bytes(
            cpu.get(offset..offset + size_of::<u32>())
                .context("Missing CPU interrupt utilization")?
                .try_into()?,
        );
        // A fully interrupted CPU remains a fallback, not a CPU-less node.
        let available = CPU_SCALE.saturating_sub(u64::from(steal)).max(1);
        llc.cpus += 1;
        llc.capacity += available;
        if *cpu
            .get(offset_of!(cpu_ctx, soft_affinity_steady))
            .context("Missing CPU interrupt preference")?
            != 0
        {
            llc.steady_capacity += available;
        }
    }
    Ok(llcs)
}

/// Allocate virtual domains with headroom, accounting for their shared L3.
fn plan_homes(
    groups: &[Group],
    llcs: &[Llc],
    interval_ns: u64,
    target_util: u64,
) -> Vec<(u64, LlcMask)> {
    let interval_ns = interval_ns.max(1);
    let owners = physical_owners(groups, llcs, interval_ns);
    let mut groups: Vec<_> = groups.iter().collect();
    groups.sort_by_key(|group| (std::cmp::Reverse(group.delta), group.tgid, group.node));
    let mut load = vec![0u128; llcs.len()];
    let mut claimed = BTreeMap::<PhysicalLlc, u32>::new();
    let mut homes = Vec::with_capacity(groups.len());

    for group in groups {
        // Sleeping and newly sampled groups retain a hint without claiming capacity.
        if group.delta == 0
            && let Some(llc) = llcs
                .iter()
                .find(|llc| llc.cpus > 0 && contains(&group.home, llc.id))
        {
            let mut home = [0; LAVD_SOFT_LLC_WORDS as usize];
            home[llc.id / 64] |= 1 << (llc.id % 64);
            homes.push((group.id, home));
            continue;
        }
        let mut candidates: Vec<_> = llcs
            .iter()
            .enumerate()
            .filter(|(_, llc)| llc.cpus > 0)
            .map(|(i, _)| i)
            .collect();
        let capacity: u64 = candidates
            .iter()
            .map(|&i| llcs[i].preferred_capacity())
            .sum();
        if capacity == 0 {
            continue;
        }
        let reservation = (u128::from(group.delta) * u128::from(CPU_SCALE) * 100
            / (u128::from(interval_ns) * u128::from(target_util.clamp(1, 100))))
        .max(1);
        let want = reservation
            .div_ceil(u128::from(CPU_SCALE))
            .saturating_mul(u128::from(CPU_SCALE))
            .clamp(u128::from(CPU_SCALE.min(capacity)), u128::from(capacity));

        let mut home = [0; LAVD_SOFT_LLC_WORDS as usize];
        let mut home_capacity = 0u128;
        let mut chosen = Vec::new();
        while !candidates.is_empty() && home_capacity < want {
            let rank = |i: usize| {
                let llc = &llcs[i];
                let key = (llc.node, llc.physical);
                let local = llc.node == group.node;
                let foreign_owner = owners.get(&key).is_some_and(|owner| *owner != group.tgid);
                let foreign_claim = claimed.get(&key).is_some_and(|owner| *owner != group.tgid);
                let remaining = (want - home_capacity).min(u128::from(llc.preferred_capacity()));
                let fits = load[i] + remaining <= u128::from(llc.preferred_capacity());
                let warm = contains(&group.home, llc.id)
                    || chosen.iter().any(|&j: &usize| {
                        llcs[j].node == llc.node && llcs[j].physical == llc.physical
                    });
                let tier = if !fits {
                    7 + u8::from(!local)
                } else if !foreign_owner && !foreign_claim {
                    if warm {
                        0
                    } else if local {
                        1
                    } else {
                        2
                    }
                } else if !foreign_owner {
                    3 + u8::from(!local)
                } else {
                    5 + u8::from(!local)
                };
                (llc.steady_capacity == 0, tier)
            };
            candidates.sort_by(|&i, &j| {
                rank(i)
                    .cmp(&rank(j))
                    .then_with(|| {
                        (load[i] * u128::from(llcs[j].preferred_capacity()))
                            .cmp(&(load[j] * u128::from(llcs[i].preferred_capacity())))
                    })
                    .then_with(|| {
                        contains(&group.home, llcs[j].id).cmp(&contains(&group.home, llcs[i].id))
                    })
                    .then(llcs[i].id.cmp(&llcs[j].id))
            });
            let i = candidates.remove(0);
            home[llcs[i].id / 64] |= 1 << (llcs[i].id % 64);
            home_capacity += u128::from(llcs[i].preferred_capacity());
            chosen.push(i);
        }
        for i in chosen {
            load[i] += reservation * u128::from(llcs[i].preferred_capacity()) / home_capacity;
            let key = (llcs[i].node, llcs[i].physical);
            claimed
                .entry(key)
                .and_modify(|owner| {
                    if *owner != group.tgid {
                        *owner = 0;
                    }
                })
                .or_insert(group.tgid);
        }
        homes.push((group.id, home));
    }
    homes
}

pub struct SoftAffinity {
    llcs: Vec<Llc>,
    previous: HashMap<u64, u64>,
    previous_llcs: HashMap<u64, LlcRuntime>,
    target_util: u64,
    last_resize: Instant,
}

impl SoftAffinity {
    pub fn new(order: &CpuOrder, target_util: u64) -> Result<Self> {
        anyhow::ensure!(
            order.nr_llcs <= LAVD_CPDOM_MAX_NR as usize
                && order.nr_cpdoms <= LAVD_CPDOM_MAX_NR as usize,
            "Too many LLCs or compute domains for soft partitioning"
        );
        anyhow::ensure!(
            order
                .cpuids
                .iter()
                .all(|cpu| cpu.numa_adx <= u8::MAX as usize),
            "NUMA node IDs exceed the BPF topology range for soft partitioning"
        );
        let mut llcs = BTreeMap::new();
        for cpu in &order.cpuids {
            let llc = llcs.entry(cpu.llc_adx).or_insert(Llc {
                id: cpu.llc_adx,
                node: cpu.numa_adx as u32,
                physical: cpu.llc_kernel_id,
                cpus: 0,
                capacity: 0,
                steady_capacity: 0,
            });
            anyhow::ensure!(
                llc.id < LAVD_CPDOM_MAX_NR as usize
                    && llc.node == cpu.numa_adx as u32
                    && llc.physical == cpu.llc_kernel_id,
                "Invalid LLC topology for soft partitioning"
            );
            llc.cpus += 1;
            llc.capacity += CPU_SCALE;
            llc.steady_capacity += CPU_SCALE;
        }
        Ok(Self {
            llcs: llcs.into_values().collect(),
            previous: HashMap::new(),
            previous_llcs: HashMap::new(),
            target_util,
            last_resize: Instant::now(),
        })
    }

    fn command(skel: &mut BpfSkel<'_>, cmd: &mut soft_affinity_cmd) -> Result<bool> {
        let input = ProgramInput {
            context_in: Some(unsafe {
                std::slice::from_raw_parts_mut(
                    cmd as *mut _ as *mut u8,
                    size_of::<soft_affinity_cmd>(),
                )
            }),
            ..Default::default()
        };
        let result = skel.progs.lavd_soft_affinity_cmd.test_run(input)?;
        match result.return_value as i32 {
            0 => Ok(true),
            // The last thread can exit, or its PID be reused, during a resize.
            rc if rc == -libc::ENOENT || rc == -libc::ESTALE => Ok(false),
            rc => Err(std::io::Error::from_raw_os_error(-rc)).context("Soft-affinity command"),
        }
    }

    pub fn resize(&mut self, skel: &mut BpfSkel<'_>) -> Result<()> {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_resize);
        if elapsed < Duration::from_secs(1) {
            return Ok(());
        }

        // Hotplug and IRQ pressure change capacity without changing LLC IDs.
        let cpu_ctxs = skel
            .maps
            .cpu_ctx_stor
            .lookup_percpu(&0u32.to_ne_bytes(), MapFlags::ANY)?
            .context("Missing CPU contexts for soft partitioning")?;
        let llcs = online_llcs(&self.llcs, &cpu_ctxs)?;

        // Bound iteration because deleting a hash key can restart GET_NEXT_KEY.
        let keys: Vec<_> = skel
            .maps
            .soft_affinity_groups
            .keys()
            .take(LAVD_SOFT_GROUP_MAX_NR as usize)
            .collect();
        let mut samples = HashMap::new();
        let mut previous = HashMap::new();
        let mut previous_llcs = HashMap::new();
        for key in keys {
            let mut cmd = soft_affinity_cmd {
                key: soft_affinity_key {
                    tgid: u32::from_ne_bytes(key[..4].try_into()?),
                    numa_id: u32::from_ne_bytes(key[4..8].try_into()?),
                },
                op: LAVD_SOFT_SAMPLE,
                __pad: 0,
                id: 0,
                runtime: 0,
                llcs: [0; LAVD_SOFT_LLC_WORDS as usize],
                runtime_by_llc: [0; LAVD_CPDOM_MAX_NR as usize],
            };
            if !Self::command(skel, &mut cmd)? {
                continue;
            }
            let delta = self
                .previous
                .get(&cmd.id)
                .map_or(0, |prev| cmd.runtime.wrapping_sub(*prev));
            previous.insert(cmd.id, cmd.runtime);
            let runtime_by_llc = self
                .previous_llcs
                .get(&cmd.id)
                .map_or([0; LAVD_CPDOM_MAX_NR as usize], |old| {
                    std::array::from_fn(|i| cmd.runtime_by_llc[i].wrapping_sub(old[i]))
                });
            previous_llcs.insert(cmd.id, cmd.runtime_by_llc);
            samples.insert(
                cmd.id,
                Group {
                    tgid: cmd.key.tgid,
                    node: cmd.key.numa_id,
                    id: cmd.id,
                    delta,
                    home: cmd.llcs,
                    runtime_by_llc,
                },
            );
        }
        let groups: Vec<_> = samples.values().cloned().collect();
        let interval_ns = elapsed.as_nanos() as u64;
        let owners = physical_owners(&groups, &llcs, interval_ns);
        for llc in &llcs {
            skel.maps.bss_data.as_mut().unwrap().soft_llc_owner[llc.id] =
                owners.get(&(llc.node, llc.physical)).copied().unwrap_or(0);
        }
        for (id, home) in plan_homes(&groups, &llcs, interval_ns, self.target_util) {
            let group = &samples[&id];
            if home == group.home {
                continue;
            }
            let mut cmd = soft_affinity_cmd {
                key: soft_affinity_key {
                    tgid: group.tgid,
                    numa_id: group.node,
                },
                op: LAVD_SOFT_APPLY,
                __pad: 0,
                id,
                runtime: 0,
                llcs: home,
                runtime_by_llc: [0; LAVD_CPDOM_MAX_NR as usize],
            };
            Self::command(skel, &mut cmd)?;
        }
        self.previous = previous;
        self.previous_llcs = previous_llcs;
        self.last_resize = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000_000;

    fn plan_homes(groups: &[Group], llcs: &[Llc], interval_ns: u64) -> Vec<(u64, LlcMask)> {
        super::plan_homes(groups, llcs, interval_ns, 100)
    }

    fn group(id: u64, node: u32, cpus: u64, home: LlcMask) -> Group {
        Group {
            tgid: id as u32,
            node,
            id,
            delta: cpus * SECOND,
            home,
            runtime_by_llc: [0; LAVD_CPDOM_MAX_NR as usize],
        }
    }

    fn llc(id: usize, node: u32, cpus: u64) -> Llc {
        Llc {
            id,
            node,
            physical: id,
            cpus,
            capacity: cpus * CPU_SCALE,
            steady_capacity: cpus * CPU_SCALE,
        }
    }

    fn cpu(id: u8, online: bool, steal: u32, steady: bool) -> Vec<u8> {
        let mut value = vec![0; size_of::<cpu_ctx>()];
        value[offset_of!(cpu_ctx, llc_id)] = id;
        value[offset_of!(cpu_ctx, is_online)] = u8::from(online);
        value[offset_of!(cpu_ctx, soft_affinity_steady)] = u8::from(steady);
        let offset = offset_of!(cpu_ctx, soft_irq_pressure);
        value[offset..offset + size_of::<u32>()].copy_from_slice(&steal.to_ne_bytes());
        value
    }

    #[test]
    fn virtual_domains_sharing_l3_do_not_count_as_separate_free_caches() {
        let mut llcs = [llc(0, 0, 4), llc(1, 0, 4), llc(2, 0, 4)];
        llcs[0].physical = 7;
        llcs[1].physical = 7;
        llcs[2].physical = 9;
        let groups = [group(1, 0, 2, [1, 0]), group(2, 0, 1, [1, 0])];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 0]), (2, [4, 0])]
        );
    }

    #[test]
    fn a_process_expands_within_its_physical_cache_before_claiming_another() {
        let mut llcs = [llc(0, 0, 4), llc(1, 0, 4), llc(2, 0, 4)];
        llcs[0].physical = 7;
        llcs[1].physical = 7;
        llcs[2].physical = 9;
        let groups = [group(1, 0, 5, [1, 0]), group(2, 0, 1, [1, 0])];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [3, 0]), (2, [4, 0])]
        );
    }

    #[test]
    fn headroom_grows_a_home_before_its_current_capacity_is_full() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        let groups = [group(1, 0, 3, [1, 0])];
        assert_eq!(
            super::plan_homes(&groups, &llcs, SECOND, 60),
            vec![(1, [3, 0])]
        );
        assert_eq!(
            super::plan_homes(&groups, &llcs, SECOND, 100),
            vec![(1, [1, 0])]
        );
    }

    #[test]
    fn physical_ownership_uses_measured_runtime_across_virtual_domains() {
        let mut llcs = [llc(0, 0, 4), llc(1, 0, 4), llc(2, 1, 4)];
        for llc in &mut llcs {
            llc.physical = 7;
        }
        let mut groups = [group(1, 0, 3, [1, 0]), group(2, 1, 4, [4, 0])];
        groups[0].runtime_by_llc[0] = SECOND;
        groups[0].runtime_by_llc[1] = SECOND * 2;
        groups[1].runtime_by_llc[1] = SECOND;
        groups[1].runtime_by_llc[2] = SECOND * 4;
        assert_eq!(
            physical_owners(&groups, &llcs, SECOND),
            BTreeMap::from([((0, 7), 1), ((1, 7), 2)])
        );
    }

    #[test]
    fn quiet_and_shared_caches_have_no_dominant_owner() {
        let llcs = [llc(0, 0, 4)];
        let mut groups = [group(1, 0, 1, [1, 0]), group(2, 0, 1, [1, 0])];
        groups[0].runtime_by_llc[0] = SECOND / 10;
        assert!(physical_owners(&groups, &llcs, SECOND).is_empty());
        groups[0].runtime_by_llc[0] = SECOND * 2;
        groups[1].runtime_by_llc[0] = SECOND * 2;
        assert!(physical_owners(&groups, &llcs, SECOND).is_empty());
    }

    #[test]
    fn a_foreign_cache_owner_is_avoided_when_other_capacity_is_free() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        let mut groups = [group(1, 0, 1, [1, 0]), group(2, 0, 0, [1, 0])];
        groups[0].runtime_by_llc[0] = SECOND * 3;
        groups[1].delta = SECOND / 10;
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 0]), (2, [2, 0])]
        );
    }

    #[test]
    fn remote_free_capacity_is_preferred_to_sharing_a_claimed_local_cache() {
        let llcs = [llc(0, 0, 4), llc(1, 1, 4)];
        let groups = [group(1, 0, 2, [1, 0]), group(2, 0, 1, [1, 0])];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 0]), (2, [2, 0])]
        );
    }

    #[test]
    fn an_existing_remote_home_is_retained_while_it_has_headroom() {
        let llcs = [llc(0, 0, 4), llc(1, 1, 4)];
        assert_eq!(
            plan_homes(&[group(1, 0, 1, [2, 0])], &llcs, SECOND),
            vec![(1, [2, 0])]
        );
    }

    #[test]
    fn inactive_groups_do_not_claim_caches_or_move_during_the_first_sample() {
        let llcs = [llc(0, 0, 4), llc(1, 1, 4)];
        let groups = [group(1, 0, 0, [1, 0]), group(2, 0, 0, [1, 0])];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 0]), (2, [1, 0])]
        );
    }

    #[test]
    fn irq_heavy_homes_prefer_clean_capacity_and_can_borrow_remotely() {
        let llcs = [llc(0, 0, 4), llc(65, 0, 4), llc(3, 1, 32)];
        let mut cpus = vec![cpu(0, true, 600, false); 4];
        cpus.extend(vec![cpu(65, true, 0, true); 4]);
        cpus.extend(vec![cpu(3, true, 0, true); 32]);
        let groups = [group(1, 0, 1, [1, 0])];
        let available = online_llcs(&llcs, &cpus).unwrap();
        assert_eq!(available[0].capacity, 4 * (CPU_SCALE - 600));
        assert_eq!(plan_homes(&groups, &available, SECOND), vec![(1, [0, 2])]);

        // Recovery does not move a home that already has spare clean capacity.
        for value in &mut cpus[..4] {
            *value = cpu(0, true, 0, true);
        }
        let groups = [group(1, 0, 1, [0, 2])];
        assert_eq!(
            plan_homes(&groups, &online_llcs(&llcs, &cpus).unwrap(), SECOND),
            vec![(1, [0, 2])]
        );

        // If local clean capacity goes offline, borrow another node's clean LLC.
        for value in &mut cpus[4..8] {
            *value = cpu(65, false, 0, true);
        }
        for value in &mut cpus[..4] {
            *value = cpu(0, true, 600, false);
        }
        assert_eq!(
            plan_homes(&groups, &online_llcs(&llcs, &cpus).unwrap(), SECOND),
            vec![(1, [8, 0])]
        );
    }

    #[test]
    fn homes_grow_using_capacity_left_after_interrupts() {
        let mut llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        llcs[0].capacity = CPU_SCALE * 5 / 2;
        llcs[0].steady_capacity = llcs[0].capacity;
        assert_eq!(
            plan_homes(&[group(1, 0, 3, [1, 0])], &llcs, SECOND),
            vec![(1, [3, 0])]
        );
        assert_eq!(
            plan_homes(&[group(1, 0, 1, [3, 0])], &llcs, SECOND),
            vec![(1, [1, 0])]
        );
    }

    #[test]
    fn fully_interrupted_nodes_keep_a_bounded_online_fallback() {
        let llcs = [llc(0, 0, 2), llc(65, 0, 2), llc(3, 1, 4)];
        let mut cpus = vec![cpu(0, true, u32::MAX, false); 2];
        cpus.extend(vec![cpu(65, true, CPU_SCALE as u32, false); 2]);
        cpus.extend(vec![cpu(3, true, 0, true); 4]);
        let groups = [group(1, 0, 100, [1, 0])];
        assert_eq!(
            plan_homes(&groups, &online_llcs(&llcs, &cpus).unwrap(), SECOND),
            vec![(1, [9, 2])]
        );
    }

    #[test]
    fn overloaded_homes_can_use_another_nodes_capacity() {
        let llcs = [llc(1, 2, 4), llc(65, 2, 4), llc(3, 7, 32)];
        let groups = [group(1, 2, 100, [0, 0]), group(2, 7, 1, [0, 0])];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [10, 2]), (2, [8, 0])]
        );
    }

    #[test]
    fn one_process_resizes_its_numa_homes_independently() {
        let llcs = [llc(0, 0, 4), llc(65, 0, 4), llc(3, 7, 4), llc(7, 7, 4)];
        let mut groups = [group(1, 0, 5, [1, 0]), group(2, 7, 1, [128, 0])];
        for group in &mut groups {
            group.tgid = 42;
        }
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 2]), (2, [128, 0])]
        );

        // Shrinking one node's workers does not move the other node's home.
        groups[0].delta = 0;
        groups[0].home = [1, 2];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(2, [128, 0]), (1, [1, 0])]
        );

        // An overloaded home may borrow from this process's other node.
        groups[0].delta = 100 * SECOND;
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [137, 2]), (2, [128, 0])]
        );
    }

    #[test]
    fn homes_grow_and_shrink_with_demand() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4), llc(2, 0, 4)];
        assert_eq!(
            plan_homes(&[group(1, 0, 5, [1, 0])], &llcs, SECOND),
            vec![(1, [3, 0])]
        );
        assert_eq!(
            plan_homes(&[group(1, 0, 0, [4, 0])], &llcs, SECOND),
            vec![(1, [4, 0])]
        );
        assert_eq!(
            plan_homes(&[group(1, 0, 0, [3, 0])], &llcs, SECOND),
            vec![(1, [1, 0])]
        );
    }

    #[test]
    fn unclaimed_capacity_is_preferred_to_sharing_an_existing_home() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        let groups = [group(1, 0, 2, [2, 0]), group(2, 0, 1, [2, 0])];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [2, 0]), (2, [1, 0])]
        );
    }

    #[test]
    fn a_home_moves_when_the_current_llc_cannot_serve_its_demand() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        let groups = [group(1, 0, 3, [1, 0]), group(2, 0, 2, [1, 0])];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 0]), (2, [2, 0])]
        );
    }

    #[test]
    fn fractional_demand_does_not_claim_a_full_cpu_but_prefers_free_capacity() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        let mut groups = [group(1, 0, 0, [1, 0]), group(2, 0, 0, [1, 0])];
        groups[0].delta = SECOND * 38 / 10;
        groups[1].delta = SECOND / 10;
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 0]), (2, [2, 0])]
        );
    }

    #[test]
    fn unequal_llcs_are_sized_by_cpu_capacity() {
        let llcs = [llc(0, 0, 2), llc(1, 0, 8), llc(2, 0, 2)];
        assert_eq!(
            plan_homes(&[group(1, 0, 6, [2, 0])], &llcs, SECOND),
            vec![(1, [2, 0])]
        );
        assert_eq!(
            plan_homes(&[group(1, 0, 9, [2, 0])], &llcs, SECOND),
            vec![(1, [3, 0])]
        );
    }

    #[test]
    fn groups_spread_and_overlap_under_saturation() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        let groups = [
            group(1, 0, 3, [0, 0]),
            group(2, 0, 3, [0, 0]),
            group(3, 0, 3, [0, 0]),
        ];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 0]), (2, [2, 0]), (3, [1, 0])]
        );
    }

    #[test]
    fn equal_load_keeps_existing_home_and_input_order_does_not_matter() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        let mut groups = [group(1, 0, 1, [2, 0]), group(2, 0, 1, [1, 0])];
        let homes = plan_homes(&groups, &llcs, SECOND);
        groups.reverse();
        assert_eq!(homes, plan_homes(&groups, &llcs, SECOND));
        assert_eq!(homes, vec![(1, [2, 0]), (2, [1, 0])]);
    }

    #[test]
    fn cpu_less_home_nodes_can_borrow_other_online_capacity() {
        assert_eq!(
            plan_homes(&[group(1, 7, 1, [0, 0])], &[llc(1, 2, 4)], SECOND),
            vec![(1, [2, 0])]
        );
        assert!(plan_homes(&[group(1, 7, 1, [0, 0])], &[], SECOND).is_empty());
    }

    #[test]
    fn homes_follow_online_capacity_and_borrow_when_the_home_node_is_offline() {
        let llcs = [llc(1, 2, 4), llc(3, 7, 4), llc(65, 2, 4)];
        let mut cpus = vec![cpu(1, true, 0, true); 4];
        cpus.extend(vec![cpu(65, true, 0, true); 4]);
        cpus.extend(vec![cpu(3, true, 0, true); 4]);
        let groups = [group(1, 2, 3, [2, 0])];
        assert_eq!(
            plan_homes(&groups, &online_llcs(&llcs, &cpus).unwrap(), SECOND),
            vec![(1, [2, 0])]
        );

        // A partially offline home needs another LLC to serve this demand.
        for value in &mut cpus[..3] {
            value[offset_of!(cpu_ctx, is_online)] = 0;
        }
        assert_eq!(
            plan_homes(&groups, &online_llcs(&llcs, &cpus).unwrap(), SECOND),
            vec![(1, [2, 2])]
        );

        // A CPU-less home node borrows another node's capacity.
        for value in &mut cpus[..8] {
            value[offset_of!(cpu_ctx, is_online)] = 0;
        }
        assert_eq!(
            plan_homes(&groups, &online_llcs(&llcs, &cpus).unwrap(), SECOND),
            vec![(1, [8, 0])]
        );

        // CPUs returning to the known topology can grow the home again.
        for value in &mut cpus[..8] {
            value[offset_of!(cpu_ctx, is_online)] = 1;
        }
        let groups = [group(1, 2, 5, [0, 2])];
        assert_eq!(
            plan_homes(&groups, &online_llcs(&llcs, &cpus).unwrap(), SECOND),
            vec![(1, [2, 2])]
        );
    }

    #[test]
    fn packed_task_history_policy() {
        // The C model lives beside Cargo.toml; builds without Cargo skip it.
        let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") else {
            return;
        };
        struct TestDir(std::path::PathBuf);
        impl Drop for TestDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = TestDir(std::env::temp_dir().join(format!(
            "lavd-soft-history-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        std::fs::create_dir(&dir.0).unwrap();
        let binary = dir.0.join("soft_affinity_test");
        let compiler = std::env::var("BPF_CLANG").unwrap_or_else(|_| "clang".into());
        let result = std::process::Command::new(compiler)
            .args(["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror"])
            .arg(format!("{manifest_dir}/tests/soft_affinity.c"))
            .arg("-o")
            .arg(&binary)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let result = std::process::Command::new(binary).output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
