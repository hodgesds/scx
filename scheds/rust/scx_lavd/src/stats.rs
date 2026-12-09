use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread::ThreadId;
use std::time::Duration;

use anyhow::bail;
use anyhow::{Context, Result};
use gpoint::GPoint;
use scx_stats::prelude::*;
use scx_stats_derive::Stats;
use scx_stats_derive::stat_doc;
use serde::Deserialize;
use serde::Serialize;

fn unknown_node() -> i16 {
    -1
}

pub fn placement_reason(reason: u8) -> &'static str {
    use crate::bpf_intf::*;
    match u32::from(reason) {
        LAVD_SOFT_NONE => "none",
        LAVD_SOFT_HOME => "home",
        LAVD_SOFT_NODE => "node",
        LAVD_SOFT_OVERFLOW => "overflow",
        LAVD_SOFT_WARM => "warm",
        LAVD_SOFT_NORMAL => "normal",
        LAVD_SOFT_PINNED => "pinned",
        LAVD_SOFT_KERNEL => "kernel",
        LAVD_SOFT_LOCK => "lock",
        LAVD_SOFT_SATURATED => "saturated",
        LAVD_SOFT_NO_CLEAN_ALLOWED => "affinity",
        LAVD_SOFT_NO_CLEAN_IDLE => "busy",
        LAVD_SOFT_DSQ_LOCAL => "dsq_local",
        LAVD_SOFT_DSQ_REDIRECT => "dsq_redirect",
        LAVD_SOFT_REFILL => "refill",
        LAVD_SOFT_REFILL_REQUEUE => "refill_requeue",
        LAVD_SOFT_MOVE_FAILED => "move_failed",
        _ => "unknown",
    }
}

#[stat_doc]
#[derive(Clone, Debug, Default, Serialize, Deserialize, Stats)]
#[stat(top)]
pub struct SysStats {
    #[stat(desc = "Sequence ID of this message")]
    pub mseq: u64,

    #[stat(desc = "Number of runnable tasks in runqueues")]
    pub nr_queued_task: u64,

    #[stat(desc = "Number of active CPUs when core compaction is enabled")]
    pub nr_active: u32,

    #[stat(desc = "Number of context switches")]
    pub nr_sched: u64,

    #[stat(desc = "Number of task preemption triggered")]
    pub nr_preempt: u64,

    #[stat(desc = "% of performance-critical tasks")]
    pub pc_pc: f64,

    #[stat(desc = "% of latency-critical tasks")]
    pub pc_lc: f64,

    #[stat(desc = "% of cross domain task migration")]
    pub pc_x_migration: f64,

    #[stat(desc = "Number of stealee domains")]
    pub nr_stealee: u32,

    #[stat(desc = "% of tasks scheduled on big cores")]
    pub pc_big: f64,

    #[stat(desc = "% of performance-critical tasks scheduled on big cores")]
    pub pc_pc_on_big: f64,

    #[stat(desc = "% of latency-critical tasks scheduled on big cores")]
    pub pc_lc_on_big: f64,

    #[stat(desc = "Current power mode")]
    pub power_mode: String,

    #[stat(desc = "% of performance mode")]
    pub pc_performance: f64,

    #[stat(desc = "% of balanced mode")]
    pub pc_balanced: f64,

    #[stat(desc = "% of powersave mode")]
    pub pc_powersave: f64,
}

impl SysStats {
    pub fn format_header<W: Write>(w: &mut W) -> Result<()> {
        writeln!(
            w,
            "\x1b[93m| {:8} | {:9} | {:9} | {:8} | {:9} | {:8} | {:8} | {:8} | {:8} | {:8} | {:8} | {:8} | {:11} | {:12} | {:12} | {:12} |\x1b[0m",
            "MSEQ",
            "# Q TASK",
            "# ACT CPU",
            "# SCHED",
            "# PREEMPT",
            "PERF-CR%",
            "LAT-CR%",
            "X-MIG%",
            "# STLEE",
            "BIG%",
            "PC/BIG%",
            "LC/BIG%",
            "POWER MODE",
            "PERFORMANCE%",
            "BALANCED%",
            "POWERSAVE%",
        )?;
        Ok(())
    }

    fn format<W: Write>(&self, w: &mut W) -> Result<()> {
        if self.mseq % 10 == 1 {
            Self::format_header(w)?;
        }

        let color = if self.mseq.is_multiple_of(2) {
            "\x1b[90m" // Dark gray for even mseq
        } else {
            "\x1b[37m" // white for odd mseq
        };

        writeln!(
            w,
            "{color}| {:8} | {:9} | {:9} | {:8} | {:9} | {:8} | {:8} | {:8} | {:8} | {:8} | {:8} | {:8} | {:11} | {:12} | {:12} | {:12} |\x1b[0m",
            self.mseq,
            self.nr_queued_task,
            self.nr_active,
            self.nr_sched,
            self.nr_preempt,
            GPoint(self.pc_pc),
            GPoint(self.pc_lc),
            GPoint(self.pc_x_migration),
            self.nr_stealee,
            GPoint(self.pc_big),
            GPoint(self.pc_pc_on_big),
            GPoint(self.pc_lc_on_big),
            self.power_mode,
            GPoint(self.pc_performance),
            GPoint(self.pc_balanced),
            GPoint(self.pc_powersave),
        )?;
        Ok(())
    }
}

#[stat_doc]
#[derive(Clone, Debug, Default, Serialize, Deserialize, Stats)]
#[stat(top, _om_prefix = "s_", _om_label = "sched_sample")]
pub struct SchedSample {
    #[stat(desc = "Sequence ID of this message")]
    pub mseq: u64,
    #[stat(desc = "Process ID")]
    pub pid: i32,
    #[stat(desc = "Task name")]
    pub comm: String,
    #[stat(
        desc = "LR: 'L'atency-critical or 'R'egular, HI: performance-'H'ungry or performance-'I'nsensitive, BT: 'B'ig or li'T'tle, EG: 'E'ligible or 'G'reedy, PN: 'P'reempting or 'N'ot"
    )]
    pub stat: String,
    #[stat(desc = "CPU ID where this task is scheduled on")]
    pub cpu_id: u32,
    #[stat(desc = "CPU ID where a task ran last time.")]
    pub prev_cpu_id: u32,
    #[stat(desc = "CPU ID suggested when a task is enqueued.")]
    pub suggested_cpu_id: u32,
    #[stat(desc = "Waker's process ID")]
    pub waker_pid: i32,
    #[stat(desc = "Waker's task name")]
    pub waker_comm: String,
    #[stat(desc = "Assigned time slice")]
    pub slice_wall: u64,
    #[stat(desc = "Amount of time actually used by task in a slice")]
    pub slice_used_wall: u64,
    #[stat(desc = "Latency criticality of this task")]
    pub lat_cri: u32,
    #[stat(desc = "Average latency criticality in a system")]
    pub avg_lat_cri: u32,
    #[stat(desc = "Static priority (20 == nice 0)")]
    pub static_prio: u16,
    #[stat(desc = "Time interval from the last quiescent time to this runnable time.")]
    pub rerunnable_interval_wall: u64,
    #[stat(desc = "Time interval from the last stopped time.")]
    pub resched_interval_wall: u64,
    #[stat(desc = "How often this task is scheduled per second")]
    pub run_freq: u64,
    #[stat(desc = "Average runtime per schedule")]
    pub avg_runtime_wall: u64,
    #[stat(desc = "How frequently this task waits for other tasks")]
    pub wait_freq: u64,
    #[stat(desc = "How frequently this task wakes other tasks")]
    pub wake_freq: u64,
    #[stat(desc = "Performance criticality of this task")]
    pub perf_cri: u32,
    #[stat(desc = "Performance criticality threshold")]
    pub thr_perf_cri: u32,
    #[stat(desc = "Target performance level of this CPU")]
    pub cpuperf_cur: u32,
    #[stat(desc = "CPU utilization of this CPU")]
    pub cpu_util_wall: u64,
    #[stat(desc = "Invariant CPU utilization of this CPU scaled by CPU capacity and frequency")]
    pub cpu_util_invr: u64,
    #[stat(desc = "Steal utilization of this CPU (IRQ + hypervisor steal + RT/DL)")]
    pub steal_util_wall: u64,
    #[stat(desc = "Invariant steal utilization of this CPU scaled by CPU capacity and frequency")]
    pub steal_util_invr: u64,
    #[stat(desc = "Utilization of this CPU by domain-pinned tasks")]
    pub dom_pinned_util_wall: u64,
    #[stat(
        desc = "Invariant utilization of this CPU by domain-pinned tasks scaled by CPU capacity and frequency"
    )]
    pub dom_pinned_util_invr: u64,
    #[stat(desc = "Number of active CPUs when core compaction is enabled")]
    pub nr_active: u32,
    #[stat(desc = "Source DSQ in soft mode (u64::MAX for refill), otherwise compute domain")]
    pub dsq_id: u64,
    #[stat(desc = "Consume latency of this DSQ (shows how contended the DSQ is)")]
    pub dsq_consume_lat: u64,
    #[stat(desc = "CPU's latency headroom (1024 - ravg(irq_steal_util))")]
    pub lat_headroom: u32,
    #[stat(desc = "Preemption vulnerability threshold step")]
    pub vuln_thresh: u32,
    #[stat(desc = "Task's estimated utilization from ravg")]
    pub task_util_est: u32,
    #[stat(desc = "Task's normalized latency criticality [0, 1024]")]
    pub norm_lat_cri: u16,
    #[stat(desc = "Per-CPU warmth (cache/TLB) [0, 1024]")]
    pub cpu_heat: u16,
    #[stat(desc = "CPU the per-CPU warmth belongs to")]
    pub warm_cpu_id: u16,
    #[serde(default)]
    #[stat(desc = "Smoothed IRQ/steal/RT/DL plus ksoftirqd pressure [0, 1024]")]
    pub irq_pressure: u32,
    #[serde(default)]
    #[stat(desc = "Smoothed ksoftirqd utilization [0, 1024]")]
    pub ksoftirqd_util: u32,
    #[serde(default)]
    #[stat(desc = "Online SMT sibling's fixed CPU pressure [0, 1024]")]
    pub sibling_irq_pressure: u32,
    #[serde(default = "unknown_node")]
    #[stat(desc = "Fixed home NUMA node, -1 when not observed")]
    pub home_numa_id: i16,
    #[serde(default)]
    #[stat(desc = "Home LLC bitmask, low word then high word")]
    pub home_llcs: Vec<u64>,
    #[serde(default)]
    #[stat(desc = "Preferred LLC bitmask filtered against the current home")]
    pub preferred_llcs: Vec<u64>,
    #[serde(default)]
    #[stat(desc = "Last CPU selection reason")]
    pub pick_reason: String,
    #[serde(default)]
    #[stat(desc = "Last dispatch or slice refill reason")]
    pub dispatch_reason: String,
    #[serde(default)]
    #[stat(desc = "This CPU and its online SMT sibling have low fixed pressure")]
    pub soft_steady: u8,
    #[serde(default)]
    #[stat(desc = "Dominant process TGID on this physical LLC, or zero")]
    pub soft_owner_tgid: u32,
    #[serde(default)]
    #[stat(desc = "Cross-process IPC backoff is active")]
    pub soft_ipc: u8,
    #[serde(default)]
    #[stat(desc = "Home placement is enabled outside IPC and saturation bypass")]
    pub soft_home_active: u8,
    #[serde(default)]
    #[stat(desc = "Queued tasks redirected from this CPU to a clean idle CPU")]
    pub irq_dsq_redirects: u64,
    #[serde(default)]
    #[stat(desc = "Slice refills declined on this CPU to repick a clean idle CPU")]
    pub irq_refill_requeues: u64,
}

impl SchedSample {
    pub fn format_header<W: Write>(w: &mut W) -> Result<()> {
        writeln!(
            w,
            "\x1b[93m| {:6} | {:7} | {:17} | {:5} | {:4} | {:8} | {:8} | {:8} | {:17} | {:8} | {:11} | {:8} | {:7} | {:8} | {:12} | {:12} | {:9} | {:9} | {:9} | {:9} | {:8} | {:8} | {:8} | {:8} | {:9} | {:10} | {:11} | {:9} | {:10} | {:6} | {:6} | {:10} | {:7} | {:6} | {:8} | {:7} | {:6} | {:8} |\x1b[0m",
            "MSEQ",
            "PID",
            "COMM",
            "STAT",
            "CPU",
            "PRV_CPU",
            "SUG_CPU",
            "WKER_PID",
            "WKER_COMM",
            "SLC_NS",
            "SLC_USED_NS",
            "LAT_CRI",
            "AVG_LC",
            "ST_PRIO",
            "RERNBL_NS",
            "RESCHD_NS",
            "RUN_FREQ",
            "RUN_TM_NS",
            "WAIT_FREQ",
            "WAKE_FREQ",
            "PERF_CRI",
            "THR_PC",
            "CPUFREQ",
            "CPU_UTIL",
            "CPU_IUTIL",
            "STEAL_UTIL",
            "STEAL_IUTIL",
            "DPIN_UTIL",
            "DPIN_IUTIL",
            "NR_ACT",
            "DSQ_ID",
            "DSQ_LAT_NS",
            "LAT_HDR",
            "VLN_TH",
            "TSK_UTIL",
            "NRM_LC",
            "HEAT",
            "WARM_CPU",
        )?;
        Ok(())
    }

    pub fn format<W: Write>(&self, w: &mut W) -> Result<()> {
        if self.mseq % 10 == 1 {
            Self::format_header(w)?;
        }

        writeln!(
            w,
            "| {:6} | {:7} | {:17} | {:5} | {:4} | {:8} | {:8} | {:8} | {:17} | {:8} | {:11} | {:8} | {:7} | {:8} | {:12} | {:12} | {:9} | {:9} | {:9} | {:9} | {:8} | {:8} | {:8} | {:8} | {:9} | {:10} | {:11} | {:9} | {:10} | {:6} | {:6} | {:10} | {:7} | {:6} | {:8} | {:7} | {:6} | {:8} |",
            self.mseq,
            self.pid,
            self.comm,
            self.stat,
            self.cpu_id,
            self.prev_cpu_id,
            self.suggested_cpu_id,
            self.waker_pid,
            self.waker_comm,
            self.slice_wall,
            self.slice_used_wall,
            self.lat_cri,
            self.avg_lat_cri,
            self.static_prio,
            self.rerunnable_interval_wall,
            self.resched_interval_wall,
            self.run_freq,
            self.avg_runtime_wall,
            self.wait_freq,
            self.wake_freq,
            self.perf_cri,
            self.thr_perf_cri,
            self.cpuperf_cur,
            self.cpu_util_wall,
            self.cpu_util_invr,
            self.steal_util_wall,
            self.steal_util_invr,
            self.dom_pinned_util_wall,
            self.dom_pinned_util_invr,
            self.nr_active,
            self.dsq_id,
            self.dsq_consume_lat,
            self.lat_headroom,
            self.vuln_thresh,
            self.task_util_est,
            self.norm_lat_cri,
            self.cpu_heat,
            self.warm_cpu_id,
        )?;
        if self.home_numa_id >= 0 && !self.pick_reason.is_empty() {
            let word = |mask: &[u64], index: usize| mask.get(index).copied().unwrap_or(0);
            writeln!(
                w,
                "  soft: node={} home={:x}:{:016x} pref={:x}:{:016x} irq={}% ksoft={}% sibirq={}% steady={} owner={} ipc={} active={} pick={} dispatch={} redirects={} requeues={}",
                self.home_numa_id,
                word(&self.home_llcs, 1),
                word(&self.home_llcs, 0),
                word(&self.preferred_llcs, 1),
                word(&self.preferred_llcs, 0),
                self.irq_pressure * 100 / 1024,
                self.ksoftirqd_util * 100 / 1024,
                self.sibling_irq_pressure * 100 / 1024,
                self.soft_steady != 0,
                self.soft_owner_tgid,
                self.soft_ipc != 0,
                self.soft_home_active != 0,
                self.pick_reason,
                self.dispatch_reason,
                self.irq_dsq_redirects,
                self.irq_refill_requeues,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scx_stats::serde_json;

    #[test]
    fn older_samples_remain_readable() {
        let mut sample = serde_json::to_value(SchedSample::default()).unwrap();
        for field in [
            "irq_pressure",
            "ksoftirqd_util",
            "sibling_irq_pressure",
            "home_numa_id",
            "home_llcs",
            "preferred_llcs",
            "pick_reason",
            "dispatch_reason",
            "soft_steady",
            "soft_owner_tgid",
            "soft_ipc",
            "soft_home_active",
            "irq_dsq_redirects",
            "irq_refill_requeues",
        ] {
            sample.as_object_mut().unwrap().remove(field);
        }
        let sample: SchedSample = serde_json::from_value(sample).unwrap();
        assert_eq!(sample.home_numa_id, -1);
        let mut output = Vec::new();
        sample.format(&mut output).unwrap();
        assert!(!String::from_utf8(output).unwrap().contains("soft:"));
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, Stats)]
pub struct SchedSamples {
    pub samples: Vec<SchedSample>,
}

#[derive(Debug)]
// Renaming the *Req variants is an API decision for the scheduler author.
#[allow(clippy::enum_variant_names)]
pub enum StatsReq {
    NewSampler(ThreadId),
    SysStatsReq {
        tid: ThreadId,
    },
    SchedSamplesNr {
        tid: ThreadId,
        nr_samples: u64,
        interval_ms: u64,
    },
}

impl StatsReq {
    fn from_args_stats(tid: ThreadId) -> Result<Self> {
        Ok(Self::SysStatsReq { tid })
    }

    fn from_args_samples(
        tid: ThreadId,
        nr_cpus_onln: u64,
        args: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let mut nr_samples = 1;

        if let Some(arg) = args.get("nr_samples") {
            nr_samples = arg.trim().parse()?;
        }

        let mut interval_ms = 1000;
        if nr_samples > nr_cpus_onln {
            // More samples, shorter sampling interval.
            let f = nr_samples / nr_cpus_onln * 2;
            interval_ms /= f;
        }

        Ok(Self::SchedSamplesNr {
            tid,
            nr_samples,
            interval_ms,
        })
    }
}

#[derive(Debug)]
pub enum StatsRes {
    Ack,
    Bye,
    SysStats(SysStats),
    SchedSamples(SchedSamples),
}

pub fn server_data(nr_cpus_onln: u64) -> StatsServerData<StatsReq, StatsRes> {
    let open: Box<dyn StatsOpener<StatsReq, StatsRes>> = Box::new(move |(req_ch, res_ch)| {
        let tid = std::thread::current().id();
        req_ch.send(StatsReq::NewSampler(tid))?;
        match res_ch.recv()? {
            StatsRes::Ack => {}
            res => bail!("invalid response: {:?}", res),
        }

        let read: Box<dyn StatsReader<StatsReq, StatsRes>> =
            Box::new(move |_args, (req_ch, res_ch)| {
                let req = StatsReq::from_args_stats(tid)?;
                req_ch.send(req)?;

                let stats = match res_ch.recv()? {
                    StatsRes::SysStats(v) => v,
                    StatsRes::Bye => bail!("preempted by another sampler"),
                    res => bail!("invalid response: {:?}", res),
                };

                stats.to_json()
            });
        Ok(read)
    });

    let samples_open: Box<dyn StatsOpener<StatsReq, StatsRes>> =
        Box::new(move |(req_ch, res_ch)| {
            let tid = std::thread::current().id();
            req_ch.send(StatsReq::NewSampler(tid))?;
            match res_ch.recv()? {
                StatsRes::Ack => {}
                res => bail!("invalid response: {:?}", res),
            }

            let read: Box<dyn StatsReader<StatsReq, StatsRes>> =
                Box::new(move |args, (req_ch, res_ch)| {
                    let req = StatsReq::from_args_samples(tid, nr_cpus_onln, args)?;
                    req_ch.send(req)?;

                    let samples = match res_ch.recv()? {
                        StatsRes::SchedSamples(v) => v,
                        StatsRes::Bye => bail!("preempted by another sampler"),
                        res => bail!("invalid response: {:?}", res),
                    };

                    samples.to_json()
                });
            Ok(read)
        });

    StatsServerData::new()
        .add_meta(SysStats::meta())
        .add_ops("top", StatsOps { open, close: None })
        .add_meta(SchedSample::meta())
        .add_ops(
            "sched_samples",
            StatsOps {
                open: samples_open,
                close: None,
            },
        )
}

pub fn monitor_sched_samples(nr_samples: u64, shutdown: Arc<AtomicBool>) -> Result<()> {
    scx_utils::monitor_stats::<SchedSamples>(
        &[
            ("target".into(), "sched_samples".into()),
            ("nr_samples".into(), nr_samples.to_string()),
        ],
        Duration::from_secs(0),
        || shutdown.load(Ordering::Relaxed),
        |ts| {
            let mut stdout = std::io::stdout();
            for sample in ts.samples.iter() {
                sample.format(&mut stdout)?;
            }
            Ok(())
        },
    )
}

pub fn monitor(intv: Duration, shutdown: Arc<AtomicBool>) -> Result<()> {
    scx_utils::monitor_stats::<SysStats>(
        &[],
        intv,
        || shutdown.load(Ordering::Relaxed),
        |sysstats| {
            sysstats
                .format(&mut std::io::stdout())
                .context("failed to format sysstats")?;
            Ok(())
        },
    )
}
