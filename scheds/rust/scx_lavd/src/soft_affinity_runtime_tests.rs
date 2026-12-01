// SPDX-License-Identifier: GPL-2.0
// Runtime regressions attach only inside the disposable guest in tests/run_vm.py.

use super::*;
use std::mem::offset_of;
use std::sync::atomic::{AtomicI32, AtomicU64};
use std::time::Instant;

use libbpf_rs::{MapCore, MapFlags};

struct GuestLog;

impl std::io::Write for GuestLog {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        // A full verifier trace can take minutes over the guest serial port.
        // Retain the error and final verifier states for failed loads.
        let tail = &data[data.len().saturating_sub(16 * 1024)..];
        std::io::stderr().write_all(tail)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

pub(super) fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(|| GuestLog)
        .try_init();
}

fn affinity(tid: i32, cpus: &[usize]) -> Result<()> {
    let mut mask = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
    for &cpu in cpus {
        anyhow::ensure!(
            cpu < libc::CPU_SETSIZE as usize,
            "CPU {cpu} exceeds affinity mask"
        );
        unsafe { libc::CPU_SET(cpu, &mut mask) };
    }
    anyhow::ensure!(
        unsafe { libc::sched_setaffinity(tid, std::mem::size_of_val(&mask), &mask) } == 0,
        "set affinity: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

struct RestoreAffinity(libc::cpu_set_t);

impl RestoreAffinity {
    fn save() -> Result<Self> {
        let mut mask = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
        anyhow::ensure!(
            unsafe { libc::sched_getaffinity(0, std::mem::size_of_val(&mask), &mut mask) } == 0,
            "get affinity failed"
        );
        Ok(Self(mask))
    }
}

impl Drop for RestoreAffinity {
    fn drop(&mut self) {
        unsafe { libc::sched_setaffinity(0, std::mem::size_of_val(&self.0), &self.0) };
    }
}

struct Worker {
    tid: Arc<AtomicI32>,
    cpu: Arc<AtomicI32>,
    counts: Arc<Vec<AtomicU64>>,
    active: Arc<AtomicBool>,
    rt_duration_ms: Arc<AtomicU64>,
    sampling: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Result<()>>>,
}

impl Worker {
    fn new(cpu: usize, rt: bool) -> Result<Self> {
        let tid = Arc::new(AtomicI32::new(0));
        let current_cpu = Arc::new(AtomicI32::new(-1));
        let counts = Arc::new(
            (0..*NR_CPU_IDS)
                .map(|_| AtomicU64::new(0))
                .collect::<Vec<_>>(),
        );
        let stop = Arc::new(AtomicBool::new(false));
        // Start the RT load only after the continuously runnable worker is ready.
        let active = Arc::new(AtomicBool::new(!rt));
        let rt_duration_ms = Arc::new(AtomicU64::new(0));
        let sampling = Arc::new(AtomicBool::new(false));
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (thread_tid, thread_counts, thread_stop) = (tid.clone(), counts.clone(), stop.clone());
        let thread_sampling = sampling.clone();
        let thread_active = active.clone();
        let thread_cpu = current_cpu.clone();
        let thread_rt_duration_ms = rt_duration_ms.clone();
        let thread = std::thread::spawn(move || {
            let setup = (|| -> Result<()> {
                affinity(0, &[cpu])?;
                if rt {
                    let param = libc::sched_param { sched_priority: 10 };
                    anyhow::ensure!(
                        unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) } == 0,
                        "set FIFO policy failed"
                    );
                }
                Ok(())
            })();
            thread_tid.store(
                unsafe { libc::syscall(libc::SYS_gettid) } as i32,
                Ordering::Release,
            );
            started_tx.send(setup)?;
            let mut period = Instant::now();
            let mut load_start = None;
            let mut value = 1u64;
            while !thread_stop.load(Ordering::Relaxed) {
                if !thread_active.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(1));
                    period = Instant::now();
                    continue;
                }
                if rt {
                    let start = load_start.get_or_insert_with(Instant::now);
                    let duration = thread_rt_duration_ms.load(Ordering::Relaxed);
                    if duration != 0 && start.elapsed() >= Duration::from_millis(duration) {
                        break;
                    }
                }
                for _ in 0..4096 {
                    value = std::hint::black_box(
                        value.wrapping_mul(6364136223846793005).wrapping_add(1),
                    );
                }
                let cpu = unsafe { libc::sched_getcpu() };
                if cpu >= 0 {
                    thread_cpu.store(cpu, Ordering::Release);
                    thread_counts[cpu as usize].fetch_add(1, Ordering::Relaxed);
                }
                // Introspection samples ops.running(), not in-place refills.
                if thread_sampling.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                // RT/DL time feeds the same fixed-pressure metric as IRQ time.
                if rt && period.elapsed() >= Duration::from_millis(6) {
                    std::thread::sleep(Duration::from_millis(4));
                    period = Instant::now();
                }
            }
            Ok(())
        });
        let worker = Self {
            tid,
            cpu: current_cpu,
            counts,
            active,
            rt_duration_ms,
            sampling,
            stop,
            thread: Some(thread),
        };
        started_rx.recv_timeout(Duration::from_secs(5))??;
        Ok(worker)
    }

    fn allow(&self, cpus: &[usize]) -> Result<()> {
        affinity(self.tid.load(Ordering::Acquire), cpus)
    }

    fn snapshot(&self) -> Vec<u64> {
        self.counts
            .iter()
            .map(|x| x.load(Ordering::Relaxed))
            .collect()
    }

    fn measure(&self) -> Vec<u64> {
        let before = self.snapshot();
        std::thread::sleep(Duration::from_millis(350));
        self.snapshot()
            .iter()
            .zip(before)
            .map(|(a, b)| a - b)
            .collect()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn cpu_contexts(sched: &Scheduler<'_>) -> Result<Vec<Vec<u8>>> {
    sched
        .skel
        .maps
        .cpu_ctx_stor
        .lookup_percpu(&0u32.to_ne_bytes(), MapFlags::ANY)?
        .context("Missing CPU contexts")
}

fn counter(sched: &Scheduler<'_>, offset: usize) -> Result<u64> {
    Ok(cpu_contexts(sched)?
        .iter()
        .map(|cpu| u64::from_ne_bytes(cpu[offset..offset + 8].try_into().unwrap()))
        .sum())
}

fn wait_until(mut condition: impl FnMut() -> Result<bool>) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if condition()? {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "runtime condition did not become true"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn home_on(sched: &mut Scheduler<'_>, node: usize, llc: usize) -> Result<()> {
    let mut cmd = types::soft_affinity_cmd {
        key: types::soft_affinity_key {
            tgid: std::process::id(),
            numa_id: node as u32,
        },
        op: LAVD_SOFT_SAMPLE,
        ..Default::default()
    };
    let command = |cmd: &mut types::soft_affinity_cmd| -> Result<i32> {
        let input = ProgramInput {
            context_in: Some(unsafe {
                std::slice::from_raw_parts_mut(
                    cmd as *mut _ as *mut u8,
                    size_of::<types::soft_affinity_cmd>(),
                )
            }),
            ..Default::default()
        };
        Ok(sched
            .skel
            .progs
            .lavd_soft_affinity_cmd
            .test_run(input)?
            .return_value as i32)
    };
    wait_until(|| Ok(command(&mut cmd)? == 0))?;
    cmd.op = LAVD_SOFT_APPLY;
    cmd.llcs = [0; LAVD_SOFT_LLC_WORDS as usize];
    cmd.llcs[llc / 64] = 1 << (llc % 64);
    anyhow::ensure!(command(&mut cmd)? == 0, "Cannot place the test group home");
    Ok(())
}

fn progress(counts: &[u64], allowed: &[usize]) {
    assert!(
        counts.iter().sum::<u64>() > 0,
        "worker made no progress: {counts:?}"
    );
    assert!(
        counts
            .iter()
            .enumerate()
            .all(|(cpu, &n)| n == 0 || allowed.contains(&cpu)),
        "worker escaped affinity: {counts:?}, allowed {allowed:?}"
    );
}

fn sample_worker(sched: &mut Scheduler<'_>, worker: &Worker) -> Result<SchedSample> {
    // Discard records from the preceding affinity or pressure phase.
    sched.cleanup_introspec();
    let _ = sched.drain_sched_samples(None)?;
    worker.sampling.store(true, Ordering::Relaxed);
    let result = (|| {
        for _ in 0..5 {
            sched.intrspc.cmd = LAVD_CMD_SCHED_N;
            sched.intrspc.arg = 128;
            sched.prep_introspec();
            std::thread::sleep(Duration::from_millis(100));
            let samples = sched.drain_sched_samples(Some(Duration::from_millis(100)))?;
            sched.cleanup_introspec();
            if let Some(sample) = samples
                .into_iter()
                .find(|sample| sample.pid == worker.tid.load(Ordering::Acquire))
            {
                return Ok(sample);
            }
        }
        anyhow::bail!("No scheduling sample for the runtime worker")
    })();
    worker.sampling.store(false, Ordering::Relaxed);
    result
}

struct OfflineCpus(Vec<usize>);

impl Drop for OfflineCpus {
    fn drop(&mut self) {
        for cpu in self.0.iter().rev() {
            let _ = std::fs::write(format!("/sys/devices/system/cpu/cpu{cpu}/online"), "1");
        }
    }
}

#[test]
#[ignore = "attaches LAVD in the disposable regression guest"]
fn soft_affinity_pinned_rt() -> Result<()> {
    init_logging();
    anyhow::ensure!(
        std::env::var("SCX_LAVD_TEST_VM").as_deref() == Ok("1")
            && std::fs::read_to_string("/proc/cmdline")?
                .split_whitespace()
                .any(|arg| arg == "scx_lavd_test_vm=1"),
        "Runtime attachment is restricted to the disposable regression guest"
    );
    let _restore_affinity = RestoreAffinity::save()?;
    for soft in [false, true] {
        pinned_rt_case(soft)?;
    }
    Ok(())
}

fn pinned_rt_case(soft: bool) -> Result<()> {
    let mut opts = Opts::try_parse_from([
        "scx_lavd",
        "--performance",
        "--no-futex-boost",
        "--no-freq-scaling",
        "--no-use-em",
        "--per-cpu-dsq",
    ])?;
    opts.soft_partitioning = soft;
    anyhow::ensure!(opts.proc().is_some(), "Invalid runtime test options");
    // Every userspace scheduler helper inherits the controller's pinned mask.
    affinity(0, &[0])?;
    let mut storage = MaybeUninit::uninit();
    let mut sched = Scheduler::init(&opts, &mut storage)?;
    let first = Worker::new(1, false)?;
    let second = Worker::new(0, false)?;
    let rt = Worker::new(0, true)?;
    // Bound a failed run independently of the SCX controller's progress.
    rt.rt_duration_ms.store(5000, Ordering::Relaxed);
    rt.active.store(true, Ordering::Release);
    let move_start = Instant::now();
    first.allow(&[0])?;
    anyhow::ensure!(
        move_start.elapsed() < Duration::from_secs(1),
        "Moving a worker onto the RT CPU stalled"
    );
    for _ in 0..6 {
        let start = Instant::now();
        let first_before = first.snapshot()[0];
        let second_before = second.snapshot()[0];
        std::thread::sleep(Duration::from_millis(200));
        anyhow::ensure!(
            start.elapsed() < Duration::from_secs(1),
            "Pinned controller stalled under RT load"
        );
        anyhow::ensure!(
            first.snapshot()[0] > first_before,
            "First pinned worker stalled under RT load"
        );
        anyhow::ensure!(
            second.snapshot()[0] > second_before,
            "Second pinned worker stalled under RT load"
        );
        anyhow::ensure!(!sched.exited(), "LAVD exited during pinned RT contention");
    }
    if soft {
        let sample = sample_worker(&mut sched, &first)?;
        assert_eq!(sample.cpu_id, 0);
        assert_eq!(sample.soft_steady, 0);
        assert_eq!(sample.pick_reason, "pinned");
    }
    drop(rt);
    drop(second);
    drop(first);
    println!(
        "pinned controller, helpers and competing workers retained progress under RT load (soft={soft})"
    );
    Ok(())
}

#[test]
#[ignore = "attaches LAVD and hotplugs guest CPUs; run with tests/run_vm.py"]
fn soft_affinity_runtime() -> Result<()> {
    init_logging();
    anyhow::ensure!(
        std::env::var("SCX_LAVD_TEST_VM").as_deref() == Ok("1")
            && std::fs::read_to_string("/proc/cmdline")?
                .split_whitespace()
                .any(|arg| arg == "scx_lavd_test_vm=1"),
        "Runtime attachment is restricted to the disposable regression guest"
    );
    let _restore_affinity = RestoreAffinity::save()?;
    let mut opts = Opts::try_parse_from([
        "scx_lavd",
        "--soft-partitioning",
        "--soft-affinity-slots=4",
        "--performance",
        "--no-futex-boost",
        "--no-freq-scaling",
        "--no-use-em",
        "--per-cpu-dsq",
        "--virt-llc=1-1",
    ])?;
    anyhow::ensure!(opts.proc().is_some(), "Invalid runtime test options");
    let order = CpuOrder::new(opts.topology.as_ref(), true)?;
    let irq_cpu = 0;
    let irq = order
        .cpuids
        .iter()
        .find(|cpu| cpu.cpu_adx == irq_cpu)
        .context("Missing CPU 0")?;
    let sibling = irq.cpu_sibling;
    let node: Vec<_> = order
        .cpuids
        .iter()
        .filter(|cpu| cpu.numa_adx == irq.numa_adx)
        .map(|cpu| cpu.cpu_adx)
        .collect();
    let clean: Vec<_> = node
        .iter()
        .copied()
        .filter(|&cpu| cpu != irq_cpu && cpu != sibling)
        .collect();
    anyhow::ensure!(
        order.smt_enabled
            && node.contains(&sibling)
            && sibling != irq_cpu
            && clean.len() >= 2
            && order.nr_numa >= 2,
        "Guest must have two NUMA nodes and two SMT cores per node"
    );
    // Keep the controller and scheduler helper threads movable on this node.
    // Only the workload is pinned to the CPU whose progress is being checked.
    affinity(0, &node)?;
    let mut storage = MaybeUninit::uninit();
    let mut sched = Scheduler::init(&opts, &mut storage)?;
    // Run on the interrupted core's sibling, where FIFO never preempts it.
    // Its escape must work through dispatch/refill without a new wakeup.
    let worker = Worker::new(sibling, false)?;
    let rt = Worker::new(irq_cpu, true)?;
    // Keep the worker on this core before IRQ pressure exists. Otherwise home
    // selection or an affinity change can move it before the refill path runs.
    home_on(&mut sched, irq.numa_adx, irq.llc_adx)?;
    let blocker = Worker::new(irq_cpu, false)?;
    let refills = counter(&sched, offset_of!(types::cpu_ctx, soft_refill_requeues))?;
    worker.allow(&node)?;
    wait_until(|| Ok(worker.cpu.load(Ordering::Acquire) == sibling as i32))?;
    rt.active.store(true, Ordering::Release);
    drop(blocker);
    wait_until(|| {
        let cpus = cpu_contexts(&sched)?;
        Ok(
            cpus[irq_cpu][offset_of!(types::cpu_ctx, soft_affinity_steady)] == 0
                && cpus[sibling][offset_of!(types::cpu_ctx, soft_affinity_steady)] == 0,
        )
    })
    .context("Interrupted SMT core was not classified")?;
    wait_until(|| Ok(counter(&sched, offset_of!(types::cpu_ctx, soft_refill_requeues))? > refills))
        .context("Continuously runnable worker did not repick")?;
    std::thread::sleep(Duration::from_millis(200));
    let counts = worker.measure();
    progress(&counts, &node);
    assert!(
        clean.iter().map(|&cpu| counts[cpu]).sum::<u64>() * 10 >= counts.iter().sum::<u64>() * 9,
        "movable work did not escape the interrupted core: {counts:?}"
    );
    println!("continuous work escaped through slice refill: {counts:?}");
    let sample = sample_worker(&mut sched, &worker)?;
    assert_eq!(sample.home_numa_id, irq.numa_adx as i16);
    assert_eq!(sample.soft_steady, 1);
    assert_eq!(sample.soft_home_active, 1);
    assert_eq!(sample.home_llcs.len(), 2);
    assert_eq!(sample.preferred_llcs.len(), 2);
    assert!(sample.home_llcs.iter().any(|&word| word != 0));
    assert!(
        sample
            .home_llcs
            .iter()
            .zip(&sample.preferred_llcs)
            .all(|(&home, &preferred)| preferred & !home == 0)
    );
    assert_ne!(sample.pick_reason, "unknown");
    assert_ne!(sample.dispatch_reason, "unknown");

    println!("narrowing affinity to interrupted CPU {irq_cpu}");
    worker.allow(&[irq_cpu])?;
    println!("affinity narrowed");
    std::thread::sleep(Duration::from_millis(100));
    progress(&worker.measure(), &[irq_cpu]);
    let sample = sample_worker(&mut sched, &worker)?;
    assert_eq!(sample.cpu_id as usize, irq_cpu);
    assert_eq!(sample.soft_steady, 0);
    assert!(sample.irq_pressure > 160);
    assert!(sample.ksoftirqd_util <= sample.irq_pressure);
    worker.allow(&[irq_cpu, sibling])?;
    std::thread::sleep(Duration::from_millis(100));
    progress(&worker.measure(), &[irq_cpu, sibling]);
    println!("pinned and IRQ-only affinity retained progress");

    // Occupy the interrupted sibling while other queued tasks expand affinity.
    // The clean core remains idle for a DSQ consumer to redirect them to it.
    let blocker = Worker::new(sibling, false)?;
    let redirects = counter(&sched, offset_of!(types::cpu_ctx, soft_dsq_redirects))?;
    let queued = Worker::new(sibling, false)?;
    std::thread::sleep(Duration::from_millis(150));
    queued.allow(&node)?;
    wait_until(|| {
        Ok(counter(&sched, offset_of!(types::cpu_ctx, soft_dsq_redirects))? > redirects)
    })?;
    progress(&queued.measure(), &node);
    drop(queued);
    drop(blocker);
    println!("queued work redirected to clean capacity");

    let busy: Vec<_> = clean
        .iter()
        .map(|&cpu| Worker::new(cpu, false))
        .collect::<Result<_>>()?;
    worker.allow(&node)?;
    std::thread::sleep(Duration::from_millis(100));
    progress(&worker.measure(), &node);
    drop(busy);
    println!("busy clean cores retained fallback progress");

    // Remove every clean CPU on the home node. The IRQ-only node must drain.
    let mut offline = OfflineCpus(Vec::new());
    for &cpu in &clean {
        std::fs::write(format!("/sys/devices/system/cpu/cpu{cpu}/online"), "0")?;
        offline.0.push(cpu);
    }
    if let Some(soft) = &mut sched.soft_affinity {
        soft.resize(&mut sched.skel)?;
    }
    std::thread::sleep(Duration::from_millis(150));
    progress(&worker.measure(), &[irq_cpu, sibling]);
    drop(offline);
    wait_until(|| {
        let cpus = cpu_contexts(&sched)?;
        Ok(clean.iter().all(|&cpu| {
            cpus[cpu][offset_of!(types::cpu_ctx, is_online)] != 0
                && cpus[cpu][offset_of!(types::cpu_ctx, soft_affinity_steady)] != 0
        }))
    })?;
    worker.allow(&[sibling])?;
    worker.allow(&node)?;
    std::thread::sleep(Duration::from_millis(200));
    let counts = worker.measure();
    progress(&counts, &node);
    assert!(
        clean.iter().map(|&cpu| counts[cpu]).sum::<u64>() > 0,
        "work did not return to restored clean capacity: {counts:?}"
    );
    println!("hotplug retained progress and restored clean placement");
    // Saturation must bypass homes while every CPU still makes progress.
    let saturated: Vec<_> = order
        .cpuids
        .iter()
        .map(|cpu| Worker::new(cpu.cpu_adx, false))
        .collect::<Result<_>>()?;
    wait_until(|| {
        Ok(sched
            .skel
            .maps
            .bss_data
            .as_ref()
            .unwrap()
            .sys_stat
            .avg_util_wall
            >= u64::from(LAVD_SOFT_CPU_SCALE) * 95 / 100)
    })?;
    progress(&worker.measure(), &node);
    let sample = sample_worker(&mut sched, &worker)?;
    assert_eq!(sample.soft_home_active, 0);
    for busy in &saturated {
        assert!(busy.snapshot().iter().sum::<u64>() > 0);
    }
    drop(saturated);
    println!("saturation bypass retained progress; diagnostics matched placement");
    drop(rt);
    wait_until(|| {
        let cpus = cpu_contexts(&sched)?;
        Ok(
            cpus[irq_cpu][offset_of!(types::cpu_ctx, soft_affinity_steady)] != 0
                && cpus[sibling][offset_of!(types::cpu_ctx, soft_affinity_steady)] != 0,
        )
    })?;
    drop(worker);
    anyhow::ensure!(
        !sched.exited(),
        "Scheduler exited during runtime regression"
    );
    Ok(())
}
