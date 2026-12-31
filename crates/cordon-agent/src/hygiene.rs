use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};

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

/// Platform-specific workload freezer + socket destroyer + signaler.
#[cfg(target_os = "linux")]
pub mod linux_ops {
    use std::collections::HashSet;
    use std::fs;
    use std::path::Path;

    const CGROUP_ROOT: &str = "/sys/fs/cgroup";
    const CGROUP_WORKLOAD: &str = "/sys/fs/cgroup/cordon-workload";

    /// Verify that every discovered workload PID is present in `cgroup.procs` (rejects partial migration).
    pub fn verify_cgroup_membership(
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

    fn read_cgroup_procs(procs_file: &str) -> Result<HashSet<i32>, std::io::Error> {
        let content = fs::read_to_string(procs_file)?;
        Ok(content
            .lines()
            .filter_map(|l| l.trim().parse::<i32>().ok())
            .collect())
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
            // Kernel threads (including virtax-reseed) have empty /proc/<pid>/cmdline.
            if cmdline.is_empty() {
                continue;
            }
            // Use kernel-resolved /proc/<pid>/exe rather than spoofable cmdline strings.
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

    fn is_pid_stopped(pid: i32) -> Result<bool, std::io::Error> {
        match fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) => Ok(status
                .lines()
                .find(|l| l.starts_with("State:"))
                .map(|l| l.contains("\tT") || l.contains("\tt") || l.contains("stopped"))
                .unwrap_or(false)),
            // Only NotFound proves the process exited; PermissionDenied/other errors fail closed!
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e),
        }
    }

    pub fn freeze_workloads() -> Result<String, String> {
        let pids = discover_workload_pids();
        if let Some(freeze_file) = ensure_cgroup2_workload() {
            let procs_file = format!("{CGROUP_WORKLOAD}/cgroup.procs");
            let events_file = format!("{CGROUP_WORKLOAD}/cgroup.events");
            let mut migration_ok = true;
            for pid in &pids {
                if let Err(e) = fs::write(&procs_file, format!("{pid}\n")) {
                    if e.kind() != std::io::ErrorKind::NotFound && e.raw_os_error() != Some(libc::ESRCH) {
                        migration_ok = false;
                    }
                }
            }
            if migration_ok && fs::write(&freeze_file, b"1\n").is_ok() {
                // Verify BOTH `frozen 1` in cgroup.events AND complete cgroup.procs membership!
                for _ in 0..50 {
                    let current = discover_workload_pids();
                    for pid in &current {
                        let _ = fs::write(&procs_file, format!("{pid}\n"));
                    }
                    let is_frozen = fs::read_to_string(&events_file)
                        .map(|ev| ev.lines().any(|l| l.trim() == "frozen 1"))
                        .unwrap_or(false);
                    if is_frozen {
                        if let Ok(members) = read_cgroup_procs(&procs_file) {
                            if verify_cgroup_membership(&current, &members).is_ok() {
                                return Ok("cgroup2".to_owned());
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                // Clean up cgroup.freeze before falling back to SIGSTOP so processes are never
                // left permanently frozen in cgroup2 when thaw_workloads("sigstop") runs!
                let _ = fs::write(&freeze_file, b"0\n");
            }
        }
        // Convergent multi-pass SIGSTOP fallback with explicit /proc/<pid>/status verification.
        let mut stopped = HashSet::new();
        for _ in 0..3 {
            let current = discover_workload_pids();
            let mut new_found = false;
            for pid in current {
                if stopped.insert(pid) {
                    new_found = true;
                }
                unsafe {
                    libc::kill(pid, libc::SIGSTOP);
                }
            }
            if !new_found {
                break;
            }
        }
        for _ in 0..25 {
            let remaining = discover_workload_pids();
            let mut all_stopped = true;
            for pid in remaining {
                match is_pid_stopped(pid) {
                    Ok(true) => {}
                    Ok(false) => {
                        all_stopped = false;
                        break;
                    }
                    Err(e) => {
                        return Err(format!("cannot verify stopped state for pid {pid}: {e}"));
                    }
                }
            }
            if all_stopped {
                return Ok("sigstop".to_owned());
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        Err("failed to verify workload freeze via cgroup2 or SIGSTOP".to_owned())
    }

    pub fn thaw_workloads(_mode: &str) {
        // Always attempt cgroup2 unfreeze defensively in addition to SIGCONT.
        let freeze_file = format!("{CGROUP_WORKLOAD}/cgroup.freeze");
        let _ = fs::write(&freeze_file, b"0\n");
        for pid in discover_workload_pids() {
            unsafe {
                libc::kill(pid, libc::SIGCONT);
            }
        }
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

    /// Destroy stale pre-fork TCP sockets (ESTABLISHED / SYN_SENT) via Linux Netlink `SOCK_DESTROY`.
    /// Pure Rust syscall implementation — zero external `ss` or `conntrack` binary dependency.
    pub fn destroy_stale_tcp_sockets() -> u64 {
        // Parse /proc/net/tcp for ESTABLISHED (01) and SYN_SENT (02) IPv4 sockets that are not
        // loopback (127.0.0.1 = 0x0100007F) and issue SOCK_DESTROY via NETLINK_SOCK_DIAG.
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
            let Some((lip_hex, lport_hex)) = parts[1].split_once(':') else { continue };
            let Some((rip_hex, rport_hex)) = parts[2].split_once(':') else { continue };
            let (Ok(lip), Ok(lport), Ok(rip), Ok(rport)) = (
                u32::from_str_radix(lip_hex, 16),
                u16::from_str_radix(lport_hex, 16),
                u32::from_str_radix(rip_hex, 16),
                u16::from_str_radix(rport_hex, 16),
            ) else {
                continue;
            };
            // Skip loopback (127.x.x.x in little-endian host byte order has low byte 0x7f).
            if (lip & 0xff) == 0x7f && (rip & 0xff) == 0x7f {
                continue;
            }
            targets.push((lip, lport, rip, rport));
        }

        if targets.is_empty() {
            return 0;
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
            // nlmsghdr (16 bytes) + inet_diag_req_v2 (56 bytes) = 72 bytes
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

        // Also inspect IPv6 ESTABLISHED / SYN_SENT sockets in /proc/net/tcp6 (skipping ::1 loopback).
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
    pub fn thaw_workloads(_mode: &str) {}
    pub fn signal_workloads(_sig: i32) -> Vec<i32> {
        vec![]
    }
    pub fn destroy_stale_tcp_sockets() -> u64 {
        0
    }
}

/// Platform-independent helper: verify every discovered PID appears in `cgroup.procs` (rejects partial migration).
pub fn verify_cgroup_membership_set(
    discovered: &[i32],
    members: &std::collections::HashSet<i32>,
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
        let Some((lip_hex, lport_hex)) = parts[1].split_once(':') else { continue };
        let Some((rip_hex, rport_hex)) = parts[2].split_once(':') else { continue };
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
    use std::collections::HashSet;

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
        // Simulate pass 1 migrating [101, 102], then PID 103 forks mid-freeze before verification:
        // pass 2 MUST reject until PID 103 is also migrated into cgroup.procs (pass 3).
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
}
