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
const CPU_SCALE: u64 = LAVD_SOFT_CPU_SCALE as u64;

#[derive(Clone, Debug)]
struct Llc {
    id: usize,
    node: u32,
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

/// Keep a home that can serve the group's demand, and allocate whole LLCs on
/// the fixed NUMA node when it cannot. Account for unequal LLC sizes.
fn plan_homes(groups: &[Group], llcs: &[Llc], interval_ns: u64) -> Vec<(u64, LlcMask)> {
    let interval_ns = interval_ns.max(1);
    let mut groups: Vec<_> = groups.iter().collect();
    groups.sort_by_key(|group| (std::cmp::Reverse(group.delta), group.tgid, group.node));
    let mut load = vec![0u128; llcs.len()];
    let mut homes = Vec::with_capacity(groups.len());

    for group in groups {
        let mut candidates: Vec<_> = llcs
            .iter()
            .enumerate()
            .filter(|(_, llc)| llc.node == group.node && llc.cpus > 0)
            .map(|(i, _)| i)
            .collect();
        let capacity: u64 = candidates
            .iter()
            .map(|&i| llcs[i].preferred_capacity())
            .sum();
        if capacity == 0 {
            continue;
        }
        let want = group
            .delta
            .div_ceil(interval_ns)
            .saturating_mul(CPU_SCALE)
            .clamp(CPU_SCALE.min(capacity), capacity);
        // Use fractional CPU demand for placement, including sleeping groups.
        let demand =
            (u128::from(group.delta) * u128::from(CPU_SCALE) / u128::from(interval_ns)).max(1);
        let fits_home = |i: usize| {
            contains(&group.home, llcs[i].id)
                && load[i] + demand <= u128::from(llcs[i].preferred_capacity())
        };
        candidates.sort_by(|&i, &j| {
            (llcs[j].steady_capacity > 0)
                .cmp(&(llcs[i].steady_capacity > 0))
                .then_with(|| fits_home(j).cmp(&fits_home(i)))
                .then_with(|| {
                    (load[i] * u128::from(llcs[j].preferred_capacity()))
                        .cmp(&(load[j] * u128::from(llcs[i].preferred_capacity())))
                })
                .then_with(|| {
                    contains(&group.home, llcs[j].id).cmp(&contains(&group.home, llcs[i].id))
                })
                .then(llcs[i].id.cmp(&llcs[j].id))
        });

        let mut home = [0; LAVD_SOFT_LLC_WORDS as usize];
        let mut home_capacity = 0;
        let mut chosen = Vec::new();
        for i in candidates {
            home[llcs[i].id / 64] |= 1 << (llcs[i].id % 64);
            home_capacity += llcs[i].preferred_capacity();
            chosen.push(i);
            if home_capacity >= want {
                break;
            }
        }
        for i in chosen {
            load[i] +=
                demand * u128::from(llcs[i].preferred_capacity()) / u128::from(home_capacity);
        }
        homes.push((group.id, home));
    }
    homes
}

pub struct SoftAffinity {
    llcs: Vec<Llc>,
    previous: HashMap<u64, u64>,
    last_resize: Instant,
}

impl SoftAffinity {
    pub fn new(order: &CpuOrder) -> Result<Self> {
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
                cpus: 0,
                capacity: 0,
                steady_capacity: 0,
            });
            anyhow::ensure!(
                llc.id < LAVD_CPDOM_MAX_NR as usize && llc.node == cpu.numa_adx as u32,
                "Invalid LLC topology for soft partitioning"
            );
            llc.cpus += 1;
            llc.capacity += CPU_SCALE;
            llc.steady_capacity += CPU_SCALE;
        }
        Ok(Self {
            llcs: llcs.into_values().collect(),
            previous: HashMap::new(),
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
            };
            if !Self::command(skel, &mut cmd)? {
                continue;
            }
            let delta = self
                .previous
                .get(&cmd.id)
                .map_or(0, |prev| cmd.runtime.wrapping_sub(*prev));
            previous.insert(cmd.id, cmd.runtime);
            samples.insert(
                cmd.id,
                Group {
                    tgid: cmd.key.tgid,
                    node: cmd.key.numa_id,
                    id: cmd.id,
                    delta,
                    home: cmd.llcs,
                },
            );
        }
        let groups: Vec<_> = samples.values().cloned().collect();
        for (id, home) in plan_homes(&groups, &llcs, elapsed.as_nanos() as u64) {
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
            };
            Self::command(skel, &mut cmd)?;
        }
        self.previous = previous;
        self.last_resize = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000_000;

    fn group(id: u64, node: u32, cpus: u64, home: LlcMask) -> Group {
        Group {
            tgid: id as u32,
            node,
            id,
            delta: cpus * SECOND,
            home,
        }
    }

    fn llc(id: usize, node: u32, cpus: u64) -> Llc {
        Llc {
            id,
            node,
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
    fn irq_heavy_homes_move_to_clean_llcs_without_crossing_nodes() {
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

        // If the clean LLC goes offline, the remaining online LLC is usable.
        for value in &mut cpus[4..8] {
            *value = cpu(65, false, 0, true);
        }
        for value in &mut cpus[..4] {
            *value = cpu(0, true, 600, false);
        }
        assert_eq!(
            plan_homes(&groups, &online_llcs(&llcs, &cpus).unwrap(), SECOND),
            vec![(1, [1, 0])]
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
            vec![(1, [1, 2])]
        );
    }

    #[test]
    fn homes_stay_on_origin_node_even_when_it_is_overloaded() {
        let llcs = [llc(1, 2, 4), llc(65, 2, 4), llc(3, 7, 32)];
        let groups = [group(1, 2, 100, [0, 0]), group(2, 7, 1, [0, 0])];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [2, 2]), (2, [8, 0])]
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

        // An overloaded node cannot grow into this process's other home.
        groups[0].delta = 100 * SECOND;
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 2]), (2, [128, 0])]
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
    fn an_idle_neighbor_does_not_move_a_home_with_spare_capacity() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        let groups = [group(1, 0, 2, [2, 0]), group(2, 0, 1, [2, 0])];
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [2, 0]), (2, [2, 0])]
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
    fn fractional_demand_keeps_a_home_despite_rounded_cpu_requests() {
        let llcs = [llc(0, 0, 4), llc(1, 0, 4)];
        let mut groups = [group(1, 0, 0, [1, 0]), group(2, 0, 0, [1, 0])];
        groups[0].delta = SECOND * 38 / 10;
        groups[1].delta = SECOND / 10;
        assert_eq!(
            plan_homes(&groups, &llcs, SECOND),
            vec![(1, [1, 0]), (2, [1, 0])]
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
    fn cpu_less_nodes_have_no_home() {
        assert!(plan_homes(&[group(1, 7, 1, [0, 0])], &[llc(1, 2, 4)], 0).is_empty());
    }

    #[test]
    fn homes_follow_online_capacity_without_crossing_nodes() {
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

        // A CPU-less home node cannot borrow another node's capacity.
        for value in &mut cpus[..8] {
            value[offset_of!(cpu_ctx, is_online)] = 0;
        }
        assert!(plan_homes(&groups, &online_llcs(&llcs, &cpus).unwrap(), SECOND).is_empty());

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
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/soft_affinity.c"
            ))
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
