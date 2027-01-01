use anyhow::{Context, Result, bail};
use log::{info, warn};
use std::fs;
use std::os::fd::{FromRawFd, OwnedFd};
use std::process::Command;

use crate::utils;

/// Exact anon-inode names of KernelSU fds. Matching by substring would also
/// select processes holding an unrelated regular file whose path merely
/// contains e.g. "[ksu_driver", and get them SIGKILLed.
const KSU_FD_TARGETS: [&str; 4] = [
    "anon_inode:[ksu_driver]",
    "anon_inode:[ksu_driver_su]",
    "anon_inode:[ksu_fdwrapper]",
    "anon_inode:[ksu_uid_policy]",
];

fn is_ksu_fd_target(target: &str) -> bool {
    KSU_FD_TARGETS.contains(&target)
}

/// A process pinned by pidfd. Signalling through the pidfd can never hit a
/// different process that reused the PID after the original exited, unlike
/// kill(pid) after a /proc scan (TOCTOU).
struct PinnedProcess {
    pid: i32,
    pidfd: OwnedFd,
}

fn pin_process(pid: i32) -> Option<PinnedProcess> {
    // SYS_pidfd_open; not exposed by libc on all targets.
    const SYS_PIDFD_OPEN: libc::c_long = 434;
    let fd = unsafe { libc::syscall(SYS_PIDFD_OPEN, pid, 0) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            warn!("unload: pidfd_open({pid}) failed: {err}, skipping");
        }
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let pidfd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    Some(PinnedProcess { pid, pidfd })
}

impl PinnedProcess {
    fn kill(&self, signal: i32) {
        use std::os::fd::AsRawFd;
        // SYS_pidfd_send_signal; not exposed by libc on all targets.
        const SYS_PIDFD_SEND_SIGNAL: libc::c_long = 424;
        let ret = unsafe {
            libc::syscall(
                SYS_PIDFD_SEND_SIGNAL,
                self.pidfd.as_raw_fd(),
                signal,
                std::ptr::null_mut::<libc::siginfo_t>(),
                0,
            )
        };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            // ESRCH just means it already exited, which is what we wanted.
            if err.raw_os_error() != Some(libc::ESRCH) {
                warn!("unload: killing pid {} failed: {err}", self.pid);
            }
        }
    }
}

fn candidate_pids() -> Vec<i32> {
    let my_pid = i32::try_from(std::process::id()).unwrap_or(-1);
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        // Never kill ourselves or init.
        if pid <= 1 || pid == my_pid {
            continue;
        }
        pids.push(pid);
    }
    pids
}

/// Pin first, then verify: the pidfd fixes the process identity before the
/// /proc checks run, so the process we later signal is the one we checked.
fn find_su_domain_processes() -> Vec<PinnedProcess> {
    let mut processes = Vec::new();
    for pid in candidate_pids() {
        let Some(process) = pin_process(pid) else {
            continue;
        };
        let attr_path = format!("/proc/{pid}/attr/current");
        if let Ok(context) = fs::read_to_string(&attr_path) {
            let context = context.trim().trim_end_matches('\0');
            if context == "u:r:ksu:s0" {
                processes.push(process);
            }
        }
    }
    processes
}

/// Find processes holding KernelSU driver, wrapper or UID policy fds.
fn find_ksu_fd_holders() -> Vec<PinnedProcess> {
    let mut processes = Vec::new();
    for pid in candidate_pids() {
        let Some(process) = pin_process(pid) else {
            continue;
        };
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        let holds_ksu_fd = fds.flatten().any(|fd_entry| {
            fs::read_link(fd_entry.path())
                .is_ok_and(|target| is_ksu_fd_target(&target.to_string_lossy()))
        });
        if holds_ksu_fd {
            processes.push(process);
        }
    }
    processes
}

/// Close KernelSU driver, wrapper and UID policy fds held by the current process.
fn close_ksu_fds() {
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return;
    };

    for entry in entries.flatten() {
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if let Ok(target) = fs::read_link(entry.path()) {
            let target_str = target.to_string_lossy();
            if is_ksu_fd_target(&target_str) {
                info!("unload: closing fd {fd} -> {target_str}");
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

pub fn unload() -> Result<()> {
    info!("unload: starting KernelSU unload sequence");

    // 0. Switch cgroups so we don't get killed along with our parent shell
    utils::switch_cgroups();

    // 1. stop (Android init stop command - stops all services)
    info!("unload: stopping Android services...");
    match Command::new("stop").status() {
        Ok(status) if !status.success() => warn!("unload: stop exited with {status}"),
        Err(e) => warn!("unload: failed to run stop: {e}"),
        _ => {}
    }

    // 2. Kill all su domain processes and processes holding ksu fds (except
    // ourselves), then give them a moment to actually exit before trying
    // to remove the module.
    for attempt in 0..20 {
        let su_processes = find_su_domain_processes();
        let fd_processes = find_ksu_fd_holders();
        if su_processes.is_empty() && fd_processes.is_empty() {
            break;
        }
        if attempt == 0 {
            info!(
                "unload: killing {} su domain and {} ksu fd holder processes",
                su_processes.len(),
                fd_processes.len()
            );
        }
        for process in su_processes.iter().chain(fd_processes.iter()) {
            process.kill(libc::SIGKILL);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    // 3. Close all our own KernelSU fds
    info!("unload: closing all ksu fds...");
    close_ksu_fds();

    // 4. delete_module("kernelsu")
    info!("unload: removing kernelsu module...");
    let delete_result = rustix::system::delete_module(c"kernelsu", 0)
        .map_err(|e| anyhow::anyhow!("delete_module kernelsu failed: {e}"));

    // 5. start (Android init start command - restarts all services), even
    // when the module could not be removed: leaving userspace stopped
    // would be worse than a failed unload.
    info!("unload: restarting Android services...");
    let start_result = Command::new("start")
        .status()
        .context("failed to run start")
        .and_then(|status| {
            if status.success() {
                Ok(())
            } else {
                bail!("start exited with {status}")
            }
        });

    // 6. Report the real outcome instead of always exiting 0.
    delete_result?;
    start_result?;
    info!("unload: done");
    Ok(())
}
