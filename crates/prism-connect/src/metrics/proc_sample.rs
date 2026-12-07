//! Cross-platform process memory/CPU sampling and process-tree descendant discovery.
use std::{collections::HashMap, sync::Mutex, time::Instant};

use super::{name, Metrics};

/// Memory and processor time of one process, as the system reports them.
pub struct ProcSample {
    pub working_set_mb: f64,
    pub cpu_secs: f64,
}

#[cfg(windows)]
pub fn sample_process(pid: u32) -> Option<ProcSample> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME},
        System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut mem: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        let cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        mem.cb = cb;
        let got_mem = K32GetProcessMemoryInfo(h, &mut mem, cb) != 0;
        let (mut created, mut exited, mut kernel, mut user): (FILETIME, FILETIME, FILETIME, FILETIME) =
            (std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed());
        let got_times = GetProcessTimes(h, &mut created, &mut exited, &mut kernel, &mut user) != 0;
        CloseHandle(h);
        if !got_mem || !got_times {
            return None;
        }
        // FILETIME counts 100 ns steps
        let secs = |f: FILETIME| (((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64) as f64 / 1e7;
        Some(ProcSample { working_set_mb: mem.WorkingSetSize as f64 / 1_048_576.0, cpu_secs: secs(kernel) + secs(user) })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn sample_process(pid: u32) -> Option<ProcSample> {
    let pages: f64 = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?.split_whitespace().nth(1)?.parse().ok()?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // the command name sits in parentheses and may hold spaces: count the fields after the last ')'
    let rest: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    let ticks = rest.get(11)?.parse::<f64>().ok()? + rest.get(12)?.parse::<f64>().ok()?;
    let (hz, page) = unsafe { (libc::sysconf(libc::_SC_CLK_TCK) as f64, libc::sysconf(libc::_SC_PAGESIZE) as f64) };
    if hz <= 0.0 || page <= 0.0 {
        return None;
    }
    Some(ProcSample { working_set_mb: pages * page / 1_048_576.0, cpu_secs: ticks / hz })
}

#[cfg(target_os = "macos")]
#[allow(deprecated)] // mach_timebase_info: libc points to the mach2 crate, the call itself is fine
pub fn sample_process(pid: u32) -> Option<ProcSample> {
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    let got = unsafe { libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDTASKINFO, 0, &mut info as *mut _ as *mut libc::c_void, size) };
    if got != size {
        return None;
    }
    // processor time comes in Mach ticks, which are not nanoseconds on Apple Silicon
    let mut tb = libc::mach_timebase_info { numer: 0, denom: 0 };
    unsafe { libc::mach_timebase_info(&mut tb) };
    let ns = |t: u64| if tb.denom == 0 { t as f64 } else { t as f64 * tb.numer as f64 / tb.denom as f64 };
    Some(ProcSample { working_set_mb: info.pti_resident_size as f64 / 1_048_576.0, cpu_secs: (ns(info.pti_total_user) + ns(info.pti_total_system)) / 1e9 })
}

#[cfg(not(any(windows, target_os = "linux", target_os = "android", target_os = "macos")))]
pub fn sample_process(_pid: u32) -> Option<ProcSample> {
    None
}

/// The processes started by `pid`, their children and so on (on Windows the WebView2 browser, renderer and GPU
/// processes of the app's window, which do most of its drawing).
#[cfg(windows)]
pub fn descendants(pid: u32) -> Vec<u32> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS},
    };
    let mut pairs = Vec::new();
    // SAFETY: a snapshot handle read with its own entry type and closed once
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Vec::new();
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut e) != 0 {
            loop {
                pairs.push((e.th32ProcessID, e.th32ParentProcessID));
                if Process32NextW(snap, &mut e) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    children_of(pid, &pairs)
}

/// Every process under `root` in a list of (pid, parent) pairs.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn children_of(root: u32, pairs: &[(u32, u32)]) -> Vec<u32> {
    let mut out = Vec::new();
    let mut todo = vec![root];
    while let Some(p) = todo.pop() {
        for &(child, parent) in pairs {
            if parent == p && child != root && !out.contains(&child) {
                out.push(child);
                todo.push(child);
            }
        }
    }
    out
}

/// Turns the processor time of processes into a load between two readings (one core fully busy is 100).
#[derive(Default)]
pub struct Sampler {
    last: Mutex<HashMap<u32, (Instant, f64)>>,
}

impl Sampler {
    /// Record memory and processor load of the processes `pids` together under `label` (`app`, `core`,
    /// `xray`). A process seen for the first time adds its memory but none of its past processor time.
    pub fn take(&self, metrics: &Metrics, label: &str, pids: &[u32]) {
        let now = Instant::now();
        let (mut mem, mut cpu, mut wall, mut seen) = (0.0, 0.0, 0.0f64, false);
        let mut last = self.last.lock().unwrap();
        if last.len() > 64 {
            last.clear();
        }
        for &pid in pids {
            let Some(s) = sample_process(pid) else { continue };
            seen = true;
            mem += s.working_set_mb;
            if let Some((then, before)) = last.insert(pid, (now, s.cpu_secs)) {
                cpu += (s.cpu_secs - before).max(0.0);
                wall = wall.max(now.duration_since(then).as_secs_f64());
            }
        }
        drop(last);
        if !seen {
            return;
        }
        metrics.observe(&format!("{}.{label}", name::MEMORY_MB), mem);
        if wall >= 1.0 {
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
            metrics.observe(&format!("{}.{label}", name::CPU_PCT), (cpu / wall * 100.0).min(cores * 100.0));
        }
    }
}
