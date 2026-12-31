use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const SIGSTOP_NUM: i32 = 19;
pub const SIGCONT_NUM: i32 = 18;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    /// Base URL of cordon-host (e.g. `http://169.254.169.250`).
    pub host_url: String,
    /// Path to `/etc/machine-id` (overridable for unit tests).
    pub machine_id_path: PathBuf,
    /// Whether to freeze workloads on `BEFORE_CAPTURE`.
    pub freeze_on_capture: bool,
    /// Signal number to send workload PIDs on post-fork reseed (default 1 = SIGHUP).
    pub reseed_signal: i32,
    /// Initial delay (ms) before parent-only thaw watchdog starts polling `/v1/whoami` (D10: 300ms).
    pub parent_watchdog_delay_ms: u64,
    /// Poll interval (ms) for parent watchdog and post-fork attestation retry.
    pub poll_interval_ms: u64,
    /// Maximum time (ms) the gRPC `Hook` waits on the detached attestation task before returning `done: false`
    /// while keeping the detached task running (must be < Virtax's 5000ms HOOK_WAIT).
    pub hook_wait_budget_ms: u64,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            host_url: "http://169.254.169.250".to_owned(),
            machine_id_path: PathBuf::from("/etc/machine-id"),
            freeze_on_capture: true,
            reseed_signal: 1, // SIGHUP
            parent_watchdog_delay_ms: 300,
            poll_interval_ms: 50,
            hook_wait_budget_ms: 4500,
        }
    }
}

impl AgentConfig {
    /// Parse `ConfigureRequest.config` JSON, gracefully handling Virtax's `"null"` or empty string.
    pub fn parse_json(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(Self::default());
        }
        serde_json::from_str(trimmed).context("parsing agent config JSON")
    }
}

/// Atomically regenerate `/etc/machine-id` with 128 bits of fresh OS CSPRNG entropy (32 hex chars + `\n`).
pub fn regenerate_machine_id(path: &Path) -> Result<String> {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let hex_id = hex::encode(bytes);
    let content = format!("{hex_id}\n");

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("cordon.tmp");
    std::fs::write(&tmp, content.as_bytes())
        .with_context(|| format!("writing temp machine-id {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming temp machine-id to {}", path.display()))?;
    Ok(hex_id)
}

/// Atomically publish the latest post-fork generation marker (machine-id hash + run count)
/// to `/run/cordon/generation` (best-effort on non-Linux or read-only `/run`).
pub fn write_generation_marker(machine_id_hash: &str, generation: u64) {
    let dir = Path::new("/run/cordon");
    if std::fs::create_dir_all(dir).is_ok() {
        let tmp = dir.join("generation.tmp");
        let dst = dir.join("generation");
        let payload = format!("{generation}:{machine_id_hash}\n");
        if std::fs::write(&tmp, payload.as_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, &dst);
        }
    }
}

#[derive(Debug, Clone)]
pub struct HygieneReport {
    pub new_machine_id_hash: String,
    pub sockets_destroyed: u64,
    pub signaled_pids: Vec<i32>,
    pub freeze_mode: String,
}

/// Injectable cgroup v2 + signal backend so the exact freeze/thaw/cleanup decision logic
/// is exercised both on real Linux kernels and in deterministic unit tests.
pub trait FreezeBackend {
    fn discover_pids(&self) -> Vec<i32>;
    fn ensure_cgroup(&self) -> bool;
    fn write_cgroup_proc(&self, pid: i32) -> std::io::Result<()>;
    fn read_cgroup_procs(&self) -> std::io::Result<HashSet<i32>>;
    fn write_cgroup_freeze(&self, freeze: bool) -> std::io::Result<()>;
    /// Reads `cgroup.events` and returns `Ok(true)` for `frozen 1`, `Ok(false)` for `frozen 0`.
    fn read_cgroup_frozen(&self) -> std::io::Result<bool>;
    fn send_signal(&self, pid: i32, sig: i32) -> std::io::Result<()>;
    fn is_pid_stopped(&self, pid: i32) -> std::io::Result<bool>;
}

/// Platform-independent helper: verify every discovered PID appears in `cgroup.procs` (rejects partial migration).
pub fn verify_cgroup_membership_set(
    discovered: &[i32],
    members: &HashSet<i32>,
) -> Result<(), Vec<i32>> {
    let missing: Vec<i32> = discovered
        .iter()
        .copied()
        .filter(|pid| !members.contains(pid))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

/// Write `0` to `cgroup.freeze` and verify `cgroup.events` reports `frozen 0`.
/// Never ignores write errors or returns `Ok(())` without observing `frozen 0`.
pub fn unfreeze_cgroup_verified<B: FreezeBackend>(
    backend: &B,
    poll_iters: usize,
    poll_sleep: Duration,
) -> Result<(), String> {
    backend
        .write_cgroup_freeze(false)
        .map_err(|e| format!("failed writing 0 to cgroup.freeze: {e}"))?;

    let mut last_read_err: Option<String> = None;
    for _ in 0..poll_iters.max(1) {
        match backend.read_cgroup_frozen() {
            Ok(false) => return Ok(()),
            Ok(true) => {}
            Err(e) => last_read_err = Some(e.to_string()),
        }
        if !poll_sleep.is_zero() {
            std::thread::sleep(poll_sleep);
        }
    }
    match last_read_err {
        Some(err) => Err(format!(
            "cgroup.events did not report frozen 0 after unfreeze (last read error: {err})"
        )),
        None => Err("cgroup.events remained frozen 1 after writing 0 to cgroup.freeze".to_owned()),
    }
}

/// Freeze workloads with fail-closed cgroup v2 verification, failure-safe unfreeze cleanup
/// before any SIGSTOP fallback, and verified SIGSTOP fallback.
pub fn freeze_with_backend<B: FreezeBackend>(
    backend: &B,
    poll_iters: usize,
    poll_sleep: Duration,
) -> Result<String, String> {
    let mut cgroup_failure_diag: Option<String> = None;

    if backend.ensure_cgroup() {
        let initial_pids = backend.discover_pids();
        let mut migration_err: Option<String> = None;
        for pid in &initial_pids {
            if let Err(e) = backend.write_cgroup_proc(*pid) {
                if !is_missing_process_err(&e) {
                    migration_err =
                        Some(format!("migrating pid {pid} to cgroup.procs failed: {e}"));
                    break;
                }
            }
        }

        if let Some(merr) = migration_err {
            cgroup_failure_diag = Some(merr);
        } else {
            match backend.write_cgroup_freeze(true) {
                Ok(()) => {
                    let mut last_reason =
                        "cgroup.events did not reach frozen 1 with full membership".to_owned();
                    for _ in 0..poll_iters.max(1) {
                        let current = backend.discover_pids();
                        let mut mid_err: Option<String> = None;
                        for pid in &current {
                            if let Err(e) = backend.write_cgroup_proc(*pid) {
                                if !is_missing_process_err(&e) {
                                    mid_err = Some(format!(
                                        "mid-freeze migration failed for pid {pid}: {e}"
                                    ));
                                }
                            }
                        }
                        match backend.read_cgroup_frozen() {
                            Ok(true) => match backend.read_cgroup_procs() {
                                Ok(members) => {
                                    match verify_cgroup_membership_set(&current, &members) {
                                        Ok(()) => return Ok("cgroup2".to_owned()),
                                        Err(missing) => {
                                            last_reason = format!(
                                                "cgroup frozen 1 but missing PIDs from cgroup.procs: {missing:?}{}",
                                                mid_err
                                                    .as_deref()
                                                    .map(|m| format!(" ({m})"))
                                                    .unwrap_or_default()
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    last_reason = format!("reading cgroup.procs failed: {e}");
                                }
                            },
                            Ok(false) => {
                                last_reason =
                                    "cgroup.events remained frozen 0 after freeze request"
                                        .to_owned();
                            }
                            Err(e) => {
                                last_reason = format!("reading cgroup.events failed: {e}");
                            }
                        }
                        if !poll_sleep.is_zero() {
                            std::thread::sleep(poll_sleep);
                        }
                    }

                    // Cgroup freeze failed verification: MUST verify `frozen 0` cleanup BEFORE
                    // entering SIGSTOP fallback, preserving BOTH original & cleanup diagnostics!
                    if let Err(cleanup_err) =
                        unfreeze_cgroup_verified(backend, poll_iters, poll_sleep)
                    {
                        return Err(format!(
                            "cgroup2 freeze failed ({last_reason}); cgroup cleanup also failed ({cleanup_err}); aborting without SIGSTOP fallback"
                        ));
                    }
                    cgroup_failure_diag = Some(last_reason);
                }
                Err(e) => {
                    cgroup_failure_diag = Some(format!("writing 1 to cgroup.freeze failed: {e}"));
                }
            }
        }
    }

    // Convergent multi-pass SIGSTOP fallback with explicit stopped-state verification.
    let mut stopped = HashSet::new();
    for _ in 0..3 {
        let current = backend.discover_pids();
        let mut new_found = false;
        for pid in current {
            if stopped.insert(pid) {
                new_found = true;
            }
            if let Err(e) = backend.send_signal(pid, SIGSTOP_NUM) {
                if !is_missing_process_err(&e) {
                    return Err(format!(
                        "SIGSTOP fallback failed for pid {pid}: {e}{}",
                        format_diag(&cgroup_failure_diag)
                    ));
                }
            }
        }
        if !new_found {
            break;
        }
    }

    for _ in 0..poll_iters.max(1) {
        let remaining = backend.discover_pids();
        let mut all_stopped = true;
        for pid in remaining {
            match backend.is_pid_stopped(pid) {
                Ok(true) => {}
                Ok(false) => {
                    all_stopped = false;
                    break;
                }
                Err(e) => {
                    return Err(format!(
                        "cannot verify stopped state for pid {pid}: {e}{}",
                        format_diag(&cgroup_failure_diag)
                    ));
                }
            }
        }
        if all_stopped {
            return Ok("sigstop".to_owned());
        }
        if !poll_sleep.is_zero() {
            std::thread::sleep(poll_sleep);
        }
    }

    Err(format!(
        "SIGSTOP fallback timed out waiting for stopped state{}",
        format_diag(&cgroup_failure_diag)
    ))
}

/// Thaw workloads across both cgroup v2 (`frozen 0` verified) and `SIGCONT`.
/// Always attempts `SIGCONT` even if cgroup unfreeze fails, and NEVER treats successful `SIGCONT`
/// as proof that cgroup thaw succeeded.
pub fn thaw_with_backend<B: FreezeBackend>(
    backend: &B,
    poll_iters: usize,
    poll_sleep: Duration,
) -> Result<(), String> {
    let cgroup_res = if backend.ensure_cgroup() {
        unfreeze_cgroup_verified(backend, poll_iters, poll_sleep)
    } else {
        Ok(())
    };

    let mut sig_errs = Vec::new();
    for pid in backend.discover_pids() {
        if let Err(e) = backend.send_signal(pid, SIGCONT_NUM) {
            if !is_missing_process_err(&e) {
                sig_errs.push(format!("pid {pid}: {e}"));
            }
        }
    }

    match (cgroup_res, sig_errs.is_empty()) {
        (Ok(()), true) => Ok(()),
        (Err(cg_err), true) => Err(format!("cgroup thaw failed: {cg_err}")),
        (Ok(()), false) => Err(format!("SIGCONT failed for: {}", sig_errs.join(", "))),
        (Err(cg_err), false) => Err(format!(
            "cgroup thaw failed ({cg_err}); SIGCONT also failed ({})",
            sig_errs.join(", ")
        )),
    }
}

fn is_missing_process_err(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(target_os = "linux")]
    if err.raw_os_error() == Some(libc::ESRCH) {
        return true;
    }
    false
}

fn format_diag(diag: &Option<String>) -> String {
    match diag {
        Some(d) => format!(" (prior cgroup2 failure: {d})"),
        None => String::new(),
    }
}

/// Platform-specific workload freezer + socket destroyer + signaler.
#[cfg(target_os = "linux")]
pub mod linux_ops {
    use std::collections::HashSet;
    use std::fs;
    use std::path::Path;
    use std::time::Duration;

    use super::{freeze_with_backend, thaw_with_backend, FreezeBackend};

    const CGROUP_ROOT: &str = "/sys/fs/cgroup";
    const CGROUP_WORKLOAD: &str = "/sys/fs/cgroup/cordon-workload";

    struct LinuxFreezeBackend;

    impl FreezeBackend for LinuxFreezeBackend {
        fn discover_pids(&self) -> Vec<i32> {
            discover_workload_pids()
        }

        fn ensure_cgroup(&self) -> bool {
            ensure_cgroup2_workload().is_some()
        }

        fn write_cgroup_proc(&self, pid: i32) -> std::io::Result<()> {
            fs::write(
                format!("{CGROUP_WORKLOAD}/cgroup.procs"),
                format!("{pid}\n"),
            )
        }

        fn read_cgroup_procs(&self) -> std::io::Result<HashSet<i32>> {
            let content = fs::read_to_string(format!("{CGROUP_WORKLOAD}/cgroup.procs"))?;
            Ok(content
                .lines()
                .filter_map(|l| l.trim().parse::<i32>().ok())
                .collect())
        }

        fn write_cgroup_freeze(&self, freeze: bool) -> std::io::Result<()> {
            let val = if freeze { b"1\n" } else { b"0\n" };
            fs::write(format!("{CGROUP_WORKLOAD}/cgroup.freeze"), val)
        }

        fn read_cgroup_frozen(&self) -> std::io::Result<bool> {
            let ev = fs::read_to_string(format!("{CGROUP_WORKLOAD}/cgroup.events"))?;
            for line in ev.lines() {
                let trimmed = line.trim();
                if trimmed == "frozen 1" {
                    return Ok(true);
                }
                if trimmed == "frozen 0" {
                    return Ok(false);
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "frozen state missing from cgroup.events",
            ))
        }

        fn send_signal(&self, pid: i32, sig: i32) -> std::io::Result<()> {
            let rc = unsafe { libc::kill(pid, sig) };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }

        fn is_pid_stopped(&self, pid: i32) -> std::io::Result<bool> {
            match fs::read_to_string(format!("/proc/{pid}/status")) {
                Ok(status) => Ok(status
                    .lines()
                    .find(|l| l.starts_with("State:"))
                    .map(|l| l.contains("\tT") || l.contains("\tt") || l.contains("stopped"))
                    .unwrap_or(false)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
                Err(e) => Err(e),
            }
        }
    }

    /// Enumerate user workload PIDs while strictly excluding PID 1 (`virtax-init`),
    /// self (`cordon-agent`), sibling `/virtax/services/*` (via kernel-resolved `/proc/<pid>/exe`,
    /// NOT spoofable `argv[0]`/`cmdline`), and kernel threads (empty `/proc/<pid>/cmdline`).
    pub fn discover_workload_pids() -> Vec<i32> {
        let my_pid = std::process::id() as i32;
        let my_exe = fs::read_link("/proc/self/exe").ok();
        let mut pids = Vec::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return pids;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Ok(pid) = name.to_string_lossy().parse::<i32>() else {
                continue;
            };
            if pid <= 1 || pid == my_pid {
                continue;
            }
            let cmdline_path = format!("/proc/{pid}/cmdline");
            let Ok(cmdline) = fs::read(&cmdline_path) else {
                continue;
            };
            if cmdline.is_empty() {
                continue;
            }
            if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
                if my_exe.as_ref() == Some(&exe) {
                    continue;
                }
                if exe.starts_with("/virtax/services/") {
                    continue;
                }
            }
            pids.push(pid);
        }
        pids.sort_unstable();
        pids
    }

    fn ensure_cgroup2_workload() -> Option<String> {
        let freeze_file = format!("{CGROUP_WORKLOAD}/cgroup.freeze");
        if Path::new(&freeze_file).exists() {
            return Some(freeze_file);
        }
        let _ = fs::create_dir_all(CGROUP_ROOT);
        if !Path::new(&format!("{CGROUP_ROOT}/cgroup.controllers")).exists() {
            unsafe {
                let src = b"none\0".as_ptr() as *const libc::c_char;
                let dst = b"/sys/fs/cgroup\0".as_ptr() as *const libc::c_char;
                let fstype = b"cgroup2\0".as_ptr() as *const libc::c_char;
                let _ = libc::mount(src, dst, fstype, 0, std::ptr::null());
            }
        }
        let _ = fs::create_dir_all(CGROUP_WORKLOAD);
        if Path::new(&freeze_file).exists() {
            Some(freeze_file)
        } else {
            None
        }
    }

    pub fn freeze_workloads() -> Result<String, String> {
        freeze_with_backend(&LinuxFreezeBackend, 50, Duration::from_millis(2))
    }

    pub fn thaw_workloads(_mode: &str) -> Result<(), String> {
        thaw_with_backend(&LinuxFreezeBackend, 50, Duration::from_millis(2))
    }

    pub fn signal_workloads(sig: i32) -> Vec<i32> {
        let pids = discover_workload_pids();
        let mut delivered = Vec::new();
        for pid in pids {
            if unsafe { libc::kill(pid, sig) } == 0 {
                delivered.push(pid);
            }
        }
        delivered
    }

    /// Destroy stale pre-fork TCP sockets (ESTABLISHED / SYN_SENT) via Linux Netlink `SOCK_DESTROY`
    /// for both IPv4 (`/proc/net/tcp`) and IPv6 (`/proc/net/tcp6`).
    pub fn destroy_stale_tcp_sockets() -> u64 {
        let Ok(content) = fs::read_to_string("/proc/net/tcp") else {
            return 0;
        };
        let mut targets: Vec<(u32, u16, u32, u16)> = Vec::new();
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let st = parts[3];
            if st != "01" && st != "02" {
                continue;
            }
            let Some((lip_hex, lport_hex)) = parts[1].split_once(':') else {
                continue;
            };
            let Some((rip_hex, rport_hex)) = parts[2].split_once(':') else {
                continue;
            };
            let (Ok(lip), Ok(lport), Ok(rip), Ok(rport)) = (
                u32::from_str_radix(lip_hex, 16),
                u16::from_str_radix(lport_hex, 16),
                u32::from_str_radix(rip_hex, 16),
                u16::from_str_radix(rport_hex, 16),
            ) else {
                continue;
            };
            if (lip & 0xff) == 0x7f && (rip & 0xff) == 0x7f {
                continue;
            }
            targets.push((lip, lport, rip, rport));
        }

        const NETLINK_SOCK_DIAG: libc::c_int = 4;
        const SOCK_DESTROY: u16 = 21;
        const NLM_F_REQUEST: u16 = 0x01;
        const NLM_F_ACK: u16 = 0x04;

        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM, NETLINK_SOCK_DIAG) };
        if fd < 0 {
            return 0;
        }

        let mut destroyed = 0u64;
        for (seq, (lip, lport, rip, rport)) in targets.into_iter().enumerate() {
            let mut buf = [0u8; 72];
            buf[0..4].copy_from_slice(&72u32.to_ne_bytes());
            buf[4..6].copy_from_slice(&SOCK_DESTROY.to_ne_bytes());
            buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
            buf[8..12].copy_from_slice(&((seq as u32) + 1).to_ne_bytes());
            buf[16] = libc::AF_INET as u8;
            buf[17] = libc::IPPROTO_TCP as u8;
            buf[20..24].copy_from_slice(&((1u32 << 1) | (1u32 << 2)).to_ne_bytes());
            buf[24..26].copy_from_slice(&lport.to_be_bytes());
            buf[26..28].copy_from_slice(&rport.to_be_bytes());
            buf[28..32].copy_from_slice(&lip.to_ne_bytes());
            buf[44..48].copy_from_slice(&rip.to_ne_bytes());
            buf[64..68].copy_from_slice(&u32::MAX.to_ne_bytes());
            buf[68..72].copy_from_slice(&u32::MAX.to_ne_bytes());

            let sent = unsafe { libc::send(fd, buf.as_ptr() as *const libc::c_void, buf.len(), 0) };
            if sent == buf.len() as isize {
                let mut ack = [0u8; 128];
                let n = unsafe {
                    libc::recv(
                        fd,
                        ack.as_mut_ptr() as *mut libc::c_void,
                        ack.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n >= 20 && i32::from_ne_bytes([ack[16], ack[17], ack[18], ack[19]]) == 0 {
                    destroyed += 1;
                }
            }
        }

        if let Ok(content6) = fs::read_to_string("/proc/net/tcp6") {
            let v6_targets = super::parse_proc_net_tcp6(&content6);
            for (seq, (lip6, lport, rip6, rport)) in v6_targets.into_iter().enumerate() {
                let mut buf = [0u8; 72];
                buf[0..4].copy_from_slice(&72u32.to_ne_bytes());
                buf[4..6].copy_from_slice(&SOCK_DESTROY.to_ne_bytes());
                buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
                buf[8..12].copy_from_slice(&((seq as u32) + 10_000).to_ne_bytes());
                buf[16] = libc::AF_INET6 as u8;
                buf[17] = libc::IPPROTO_TCP as u8;
                buf[20..24].copy_from_slice(&((1u32 << 1) | (1u32 << 2)).to_ne_bytes());
                buf[24..26].copy_from_slice(&lport.to_be_bytes());
                buf[26..28].copy_from_slice(&rport.to_be_bytes());
                buf[28..44].copy_from_slice(&lip6);
                buf[44..60].copy_from_slice(&rip6);
                buf[64..68].copy_from_slice(&u32::MAX.to_ne_bytes());
                buf[68..72].copy_from_slice(&u32::MAX.to_ne_bytes());

                let sent =
                    unsafe { libc::send(fd, buf.as_ptr() as *const libc::c_void, buf.len(), 0) };
                if sent == buf.len() as isize {
                    let mut ack = [0u8; 128];
                    let n = unsafe {
                        libc::recv(
                            fd,
                            ack.as_mut_ptr() as *mut libc::c_void,
                            ack.len(),
                            libc::MSG_DONTWAIT,
                        )
                    };
                    if n >= 20 && i32::from_ne_bytes([ack[16], ack[17], ack[18], ack[19]]) == 0 {
                        destroyed += 1;
                    }
                }
            }
        }
        unsafe {
            libc::close(fd);
        }
        destroyed
    }
}

#[cfg(not(target_os = "linux"))]
pub mod linux_ops {
    pub fn freeze_workloads() -> Result<String, String> {
        Ok("noop-non-linux".to_owned())
    }
    pub fn thaw_workloads(_mode: &str) -> Result<(), String> {
        Ok(())
    }
    pub fn signal_workloads(_sig: i32) -> Vec<i32> {
        vec![]
    }
    pub fn destroy_stale_tcp_sockets() -> u64 {
        0
    }
}

/// Parse `/proc/net/tcp6` for ESTABLISHED (`01`) and SYN_SENT (`02`) non-loopback IPv6 sockets.
pub fn parse_proc_net_tcp6(content: &str) -> Vec<([u8; 16], u16, [u8; 16], u16)> {
    const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        if parts[3] != "01" && parts[3] != "02" {
            continue;
        }
        let Some((lip_hex, lport_hex)) = parts[1].split_once(':') else {
            continue;
        };
        let Some((rip_hex, rport_hex)) = parts[2].split_once(':') else {
            continue;
        };
        if lip_hex.len() != 32 || rip_hex.len() != 32 {
            continue;
        }
        let (Ok(lport), Ok(rport)) = (
            u16::from_str_radix(lport_hex, 16),
            u16::from_str_radix(rport_hex, 16),
        ) else {
            continue;
        };
        let (Some(lip), Some(rip)) = (parse_proc_ipv6(lip_hex), parse_proc_ipv6(rip_hex)) else {
            continue;
        };
        if lip == LOOPBACK6 && rip == LOOPBACK6 {
            continue;
        }
        out.push((lip, lport, rip, rport));
    }
    out
}

fn parse_proc_ipv6(hex32: &str) -> Option<[u8; 16]> {
    let mut bytes = [0u8; 16];
    for word_idx in 0..4 {
        let w = u32::from_str_radix(&hex32[word_idx * 8..(word_idx + 1) * 8], 16).ok()?;
        bytes[word_idx * 4..(word_idx + 1) * 4].copy_from_slice(&w.to_ne_bytes());
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct MockFreezeState {
        pids: Vec<i32>,
        cgroup_available: bool,
        cgroup_procs: HashSet<i32>,
        cgroup_frozen: bool,
        never_reach_frozen_1: bool,
        stuck_frozen_1: bool,
        fail_unfreeze_write: bool,
        signals_sent: Vec<(i32, i32)>,
        stopped_pids: HashSet<i32>,
    }

    struct MockFreezeBackend {
        st: RefCell<MockFreezeState>,
    }

    impl MockFreezeBackend {
        fn new(pids: Vec<i32>) -> Self {
            Self {
                st: RefCell::new(MockFreezeState {
                    pids,
                    cgroup_available: true,
                    ..Default::default()
                }),
            }
        }
    }

    impl FreezeBackend for MockFreezeBackend {
        fn discover_pids(&self) -> Vec<i32> {
            self.st.borrow().pids.clone()
        }

        fn ensure_cgroup(&self) -> bool {
            self.st.borrow().cgroup_available
        }

        fn write_cgroup_proc(&self, pid: i32) -> std::io::Result<()> {
            self.st.borrow_mut().cgroup_procs.insert(pid);
            Ok(())
        }

        fn read_cgroup_procs(&self) -> std::io::Result<HashSet<i32>> {
            Ok(self.st.borrow().cgroup_procs.clone())
        }

        fn write_cgroup_freeze(&self, freeze: bool) -> std::io::Result<()> {
            let mut st = self.st.borrow_mut();
            if !freeze && st.fail_unfreeze_write {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "EACCES writing 0 to cgroup.freeze",
                ));
            }
            if freeze {
                if !st.never_reach_frozen_1 {
                    st.cgroup_frozen = true;
                }
            } else if !st.stuck_frozen_1 {
                st.cgroup_frozen = false;
            }
            Ok(())
        }

        fn read_cgroup_frozen(&self) -> std::io::Result<bool> {
            Ok(self.st.borrow().cgroup_frozen)
        }

        fn send_signal(&self, pid: i32, sig: i32) -> std::io::Result<()> {
            let mut st = self.st.borrow_mut();
            st.signals_sent.push((pid, sig));
            if sig == SIGSTOP_NUM {
                st.stopped_pids.insert(pid);
            } else if sig == SIGCONT_NUM {
                st.stopped_pids.remove(&pid);
            }
            Ok(())
        }

        fn is_pid_stopped(&self, pid: i32) -> std::io::Result<bool> {
            Ok(self.st.borrow().stopped_pids.contains(&pid))
        }
    }

    #[test]
    fn freeze_and_thaw_cgroup2_success() {
        let backend = MockFreezeBackend::new(vec![101, 102]);
        let mode = freeze_with_backend(&backend, 5, Duration::ZERO).unwrap();
        assert_eq!(mode, "cgroup2");
        assert!(backend.st.borrow().cgroup_frozen);

        thaw_with_backend(&backend, 5, Duration::ZERO).unwrap();
        assert!(!backend.st.borrow().cgroup_frozen);
        assert_eq!(
            backend.st.borrow().signals_sent,
            vec![(101, SIGCONT_NUM), (102, SIGCONT_NUM)]
        );
    }

    #[test]
    fn freeze_cgroup2_timeout_cleans_up_and_falls_back_to_sigstop() {
        let backend = MockFreezeBackend::new(vec![201]);
        backend.st.borrow_mut().never_reach_frozen_1 = true;

        let mode = freeze_with_backend(&backend, 3, Duration::ZERO).unwrap();
        assert_eq!(mode, "sigstop");
        assert!(!backend.st.borrow().cgroup_frozen);
        assert!(backend.st.borrow().stopped_pids.contains(&201));
    }

    #[test]
    fn freeze_cgroup2_unfreeze_write_error_aborts_without_sigstop() {
        let backend = MockFreezeBackend::new(vec![301]);
        {
            let mut st = backend.st.borrow_mut();
            st.never_reach_frozen_1 = true;
            st.fail_unfreeze_write = true;
        }

        let err = freeze_with_backend(&backend, 3, Duration::ZERO).unwrap_err();
        assert!(err.contains("cgroup2 freeze failed"));
        assert!(err.contains("EACCES writing 0 to cgroup.freeze"));
        assert!(
            backend.st.borrow().signals_sent.is_empty(),
            "SIGSTOP fallback must NOT run when cgroup unfreeze fails"
        );
    }

    #[test]
    fn freeze_cgroup2_stuck_frozen_1_aborts_without_sigstop() {
        let backend = MockFreezeBackend::new(vec![401, 402]);
        {
            let mut st = backend.st.borrow_mut();
            // Simulate partial membership (402 missing) while cgroup stays stuck frozen 1.
            st.stuck_frozen_1 = true;
            st.cgroup_frozen = true;
            // Remove 402 from cgroup_procs by failing verification via a custom wrapper below:
        }
        // Directly exercise stuck frozen 1 during unfreeze after timeout:
        struct PartialStuckBackend(MockFreezeBackend);
        impl FreezeBackend for PartialStuckBackend {
            fn discover_pids(&self) -> Vec<i32> {
                self.0.discover_pids()
            }
            fn ensure_cgroup(&self) -> bool {
                true
            }
            fn write_cgroup_proc(&self, pid: i32) -> std::io::Result<()> {
                if pid == 401 {
                    self.0.write_cgroup_proc(pid)
                } else {
                    Ok(()) // Simulate pid 402 silently missing from cgroup.procs
                }
            }
            fn read_cgroup_procs(&self) -> std::io::Result<HashSet<i32>> {
                self.0.read_cgroup_procs()
            }
            fn write_cgroup_freeze(&self, freeze: bool) -> std::io::Result<()> {
                self.0.write_cgroup_freeze(freeze)
            }
            fn read_cgroup_frozen(&self) -> std::io::Result<bool> {
                self.0.read_cgroup_frozen()
            }
            fn send_signal(&self, pid: i32, sig: i32) -> std::io::Result<()> {
                self.0.send_signal(pid, sig)
            }
            fn is_pid_stopped(&self, pid: i32) -> std::io::Result<bool> {
                self.0.is_pid_stopped(pid)
            }
        }
        let wrapped = PartialStuckBackend(backend);
        let err = freeze_with_backend(&wrapped, 3, Duration::ZERO).unwrap_err();
        assert!(err.contains("missing PIDs"));
        assert!(err.contains("remained frozen 1"));
        assert!(
            wrapped.0.st.borrow().signals_sent.is_empty(),
            "SIGSTOP fallback must NOT run while cgroup remains frozen 1"
        );
    }

    #[test]
    fn thaw_propagates_cgroup_failure_and_still_attempts_sigcont() {
        let backend = MockFreezeBackend::new(vec![501, 502]);
        {
            let mut st = backend.st.borrow_mut();
            st.cgroup_frozen = true;
            st.stuck_frozen_1 = true;
            st.stopped_pids.insert(501);
            st.stopped_pids.insert(502);
        }

        let err = thaw_with_backend(&backend, 3, Duration::ZERO).unwrap_err();
        assert!(err.contains("cgroup thaw failed"));
        assert!(err.contains("remained frozen 1"));
        // SIGCONT MUST still be attempted even though cgroup unfreeze failed,
        // and successful SIGCONT MUST NOT mask the failed cgroup thaw!
        assert_eq!(
            backend.st.borrow().signals_sent,
            vec![(501, SIGCONT_NUM), (502, SIGCONT_NUM)]
        );
        assert!(backend.st.borrow().stopped_pids.is_empty());
    }

    #[test]
    fn partial_cgroup_migration_is_rejected() {
        let discovered = vec![101, 102, 103];
        let partial: HashSet<i32> = [101, 103].into_iter().collect();
        let err = verify_cgroup_membership_set(&discovered, &partial).unwrap_err();
        assert_eq!(err, vec![102]);

        let complete: HashSet<i32> = [101, 102, 103].into_iter().collect();
        assert!(verify_cgroup_membership_set(&discovered, &complete).is_ok());
    }

    #[test]
    fn process_appearing_during_freeze_must_be_swept_before_success() {
        let mut cgroup_members: HashSet<i32> = [101, 102].into_iter().collect();
        let discovered_after_fork = vec![101, 102, 103];
        assert_eq!(
            verify_cgroup_membership_set(&discovered_after_fork, &cgroup_members),
            Err(vec![103])
        );
        cgroup_members.insert(103);
        assert!(verify_cgroup_membership_set(&discovered_after_fork, &cgroup_members).is_ok());
    }

    #[test]
    fn parse_proc_net_tcp6_skips_loopback_and_parses_established() {
        let sample = "\
  sl  local_address                         remote_address                        st
   0: 00000000000000000000000001000000:1F90 00000000000000000000000001000000:C350 01
   1: 000080FE000000000000000001000000:1F90 000080FE000000000000000002000000:01BB 01
   2: 000080FE000000000000000001000000:1F90 000080FE000000000000000002000000:01BB 0A
";
        let parsed = parse_proc_net_tcp6(sample);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].1, 0x1F90);
        assert_eq!(parsed[0].3, 0x01BB);
    }

    /// Real Linux kernel cgroup v2 verification test (requires root + mounted `/sys/fs/cgroup`).
    /// Run explicitly on a Linux host with:
    ///   `sudo cargo test -p cordon-agent live_linux_cgroup2_freeze_unfreeze_and_failure_verification -- --ignored --nocapture`
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root privileges on a real Linux cgroup v2 host"]
    fn live_linux_cgroup2_freeze_unfreeze_and_failure_verification() {
        use std::fs;
        use std::process::Command;

        let cg_dir = format!("/sys/fs/cgroup/cordon-live-verify-{}", std::process::id());
        fs::create_dir_all(&cg_dir).expect("create real cgroup2 test dir");

        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep workload");
        let child_pid = child.id() as i32;

        struct RealTestCgroupBackend {
            dir: String,
            pid: i32,
        }
        impl FreezeBackend for RealTestCgroupBackend {
            fn discover_pids(&self) -> Vec<i32> {
                vec![self.pid]
            }
            fn ensure_cgroup(&self) -> bool {
                Path::new(&format!("{}/cgroup.freeze", self.dir)).exists()
            }
            fn write_cgroup_proc(&self, pid: i32) -> std::io::Result<()> {
                fs::write(format!("{}/cgroup.procs", self.dir), format!("{pid}\n"))
            }
            fn read_cgroup_procs(&self) -> std::io::Result<HashSet<i32>> {
                let s = fs::read_to_string(format!("{}/cgroup.procs", self.dir))?;
                Ok(s.lines().filter_map(|l| l.trim().parse().ok()).collect())
            }
            fn write_cgroup_freeze(&self, freeze: bool) -> std::io::Result<()> {
                fs::write(
                    format!("{}/cgroup.freeze", self.dir),
                    if freeze { b"1\n" } else { b"0\n" },
                )
            }
            fn read_cgroup_frozen(&self) -> std::io::Result<bool> {
                let ev = fs::read_to_string(format!("{}/cgroup.events", self.dir))?;
                for line in ev.lines() {
                    if line.trim() == "frozen 1" {
                        return Ok(true);
                    }
                    if line.trim() == "frozen 0" {
                        return Ok(false);
                    }
                }
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "missing frozen field in cgroup.events",
                ))
            }
            fn send_signal(&self, pid: i32, sig: i32) -> std::io::Result<()> {
                if unsafe { libc::kill(pid, sig) } == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            }
            fn is_pid_stopped(&self, pid: i32) -> std::io::Result<bool> {
                match fs::read_to_string(format!("/proc/{pid}/status")) {
                    Ok(s) => Ok(s
                        .lines()
                        .find(|l| l.starts_with("State:"))
                        .map(|l| l.contains("\tT") || l.contains("\tt"))
                        .unwrap_or(false)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
                    Err(e) => Err(e),
                }
            }
        }

        let backend = RealTestCgroupBackend {
            dir: cg_dir.clone(),
            pid: child_pid,
        };

        // 1. Freeze real child process in real kernel cgroup v2 -> verify frozen 1!
        let mode = freeze_with_backend(&backend, 50, Duration::from_millis(2))
            .expect("real cgroup2 freeze must succeed");
        assert_eq!(mode, "cgroup2");
        let ev_frozen = fs::read_to_string(format!("{cg_dir}/cgroup.events")).unwrap();
        println!("AFTER FREEZE cgroup.events:\n{ev_frozen}");
        assert!(ev_frozen.lines().any(|l| l.trim() == "frozen 1"));

        // 2. Thaw real child process -> verify frozen 0!
        thaw_with_backend(&backend, 50, Duration::from_millis(2))
            .expect("real cgroup2 thaw must succeed");
        let ev_thawed = fs::read_to_string(format!("{cg_dir}/cgroup.events")).unwrap();
        println!("AFTER THAW cgroup.events:\n{ev_thawed}");
        assert!(ev_thawed.lines().any(|l| l.trim() == "frozen 0"));

        // 3. Failure handling against nonexistent cgroup path -> unfreeze_cgroup_verified MUST return Err!
        let broken = RealTestCgroupBackend {
            dir: "/sys/fs/cgroup/cordon-nonexistent-verify".to_owned(),
            pid: child_pid,
        };
        let err = unfreeze_cgroup_verified(&broken, 5, Duration::ZERO).unwrap_err();
        println!("FAILURE HANDLING verified: {err}");
        assert!(err.contains("failed writing 0 to cgroup.freeze"));

        // Clean up child process & test cgroup dir.
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_dir(&cg_dir);
    }
}
