use anyhow::{Context, Result};
use log::{error, info, warn};
use rustix::cstr;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::Path,
    process::Command,
    time::Instant,
};

use crate::module::{ScriptWait, handle_updated_modules, prune_modules};
use crate::{assets, defs, init_event, ksucalls, metamodule, restorecon, utils};

fn dump_process_info(label: &str) {
    use rustix::process::{getgid, getgroups, getpid, getuid};

    let pid = getpid().as_raw_nonzero();
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    let groups: Vec<String> = getgroups()
        .unwrap_or_default()
        .iter()
        .map(|g| g.as_raw().to_string())
        .collect();
    let selinux = std::fs::read_to_string("/proc/self/attr/current")
        .unwrap_or_else(|_| "unknown".to_string());
    let seccomp = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Seccomp:"))
                .map(|l| l.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());

    info!(
        "[{label}] pid={pid}, uid={uid}, gid={gid}, groups=[{}], selinux={}, {seccomp}",
        groups.join(","),
        selinux.trim(),
    );
}

const LATE_LOAD_DONE_MARKER: &str = "/data/adb/ksu/.late_load_done";
const STAGES_LOCK_DIR: &str = "/data/adb/ksu/.stages.lock.d";

/// RAII guard for the shared stages lock; dropping it removes the lock
/// directory, but only if it is still ours. This is deliberately a mkdir
/// lock, not flock: stage scripts spawn long-lived daemons and background
/// subshells that inherit open fds, so an flock held across stage replay
/// can stay held forever by a module daemon and every later
/// late-load/soft-reboot would silently skip its stages. A lock directory
/// is owned by the token recorded inside it (pid + boot id + process
/// start time, so pid reuse and stale locks from a previous boot are
/// recognised), and a dead owner's lock is reclaimed.
pub struct StagesLock {
    dir: std::path::PathBuf,
    token: String,
}

impl Drop for StagesLock {
    fn drop(&mut self) {
        // Only remove the lock if it still carries our token; if it was
        // reclaimed and recreated by someone else, it is theirs now.
        if read_lock_token(&self.dir).as_deref() == Some(self.token.as_str()) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn process_start_time(pid: i32) -> Option<String> {
    // /proc/<pid>/stat field 22 (starttime); comm in parens may contain
    // spaces/parens, so split after the last ')'.
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    // Fields after comm start at field 3, so starttime (22) is index 19.
    after_comm.split_whitespace().nth(19).map(str::to_string)
}

fn own_lock_token() -> String {
    let pid = std::process::id();
    let boot_id = current_boot_id().unwrap_or_default();
    let start = process_start_time(pid as i32).unwrap_or_default();
    format!("{pid}:{boot_id}:{start}")
}

fn read_lock_token(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join("owner"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Some(true) = owner alive, Some(false) = stale, None = owner not
/// recorded (yet). A token from another boot or with a mismatched start
/// time is stale even if the pid currently exists (pid reuse).
fn stages_lock_owner_alive(dir: &Path) -> Option<bool> {
    let token = read_lock_token(dir)?;
    let mut parts = token.splitn(3, ':');
    let pid: i32 = parts.next()?.parse().ok()?;
    if pid <= 0 {
        return Some(false);
    }
    if let Some(boot_id) = parts.next()
        && !boot_id.is_empty()
        && current_boot_id().is_some_and(|current| current != boot_id)
    {
        return Some(false);
    }
    // kill(pid, 0): 0 = alive, EPERM = alive but not ours, ESRCH = dead.
    let ret = unsafe { libc::kill(pid, 0) };
    if ret != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
        return Some(false);
    }
    if let Some(start) = parts.next()
        && !start.is_empty()
        && process_start_time(pid).is_some_and(|current| current != start)
    {
        return Some(false);
    }
    Some(true)
}

fn lock_dir_is_old(dir: &Path) -> bool {
    // An ownerless lock older than a few seconds is a creator that died
    // between mkdir and writing the owner, not one still starting up.
    std::fs::metadata(dir)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age > std::time::Duration::from_secs(10))
}

/// Try to take the lock shared by late-load and soft-reboot stage replays.
///
/// Both replay the same module stages, so running them concurrently (or
/// twice) double-mounts modules and replays service scripts. This is
/// deliberately non-blocking: the second process logs and exits instead of
/// queueing up a stale replay behind the first. Returns `Ok(None)` when
/// another stages run already holds the lock.
pub fn try_acquire_stages_lock(owner: &str) -> Result<Option<StagesLock>> {
    let dir = Path::new(STAGES_LOCK_DIR);
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    for attempt in 0..2 {
        match std::fs::create_dir(dir) {
            Ok(()) => {
                let token = own_lock_token();
                if let Err(e) = std::fs::write(dir.join("owner"), &token) {
                    // A lock without a recorded owner would block every
                    // later run forever; fail instead of holding it.
                    let _ = std::fs::remove_dir_all(dir);
                    return Err(e)
                        .with_context(|| format!("{owner}: failed to record stages lock owner"));
                }
                return Ok(Some(StagesLock {
                    dir: dir.to_path_buf(),
                    token,
                }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let observed_token = read_lock_token(dir);
                let stale = match stages_lock_owner_alive(dir) {
                    Some(true) => false,
                    Some(false) => true,
                    // Owner not recorded yet: only reclaim once the
                    // directory is old enough that its creator must
                    // have died before writing it.
                    None => lock_dir_is_old(dir),
                };
                if !stale {
                    warn!(
                        "{owner}: another late-load/soft-reboot stages run is already \
                         in progress ({STAGES_LOCK_DIR} held), skipping"
                    );
                    return Ok(None);
                }
                if attempt > 0 {
                    return Ok(None);
                }
                // Owner died without releasing (crash/_exit): reclaim by
                // renaming aside, then verify the renamed lock is the
                // stale one we observed. If another reclaimer already
                // replaced it with a fresh lock, put that lock back and
                // skip instead of stealing it.
                let trash = dir.with_extension(format!("stale.{}", std::process::id()));
                if std::fs::rename(dir, &trash).is_err() {
                    return Ok(None);
                }
                if read_lock_token(&trash) != observed_token {
                    if dir.exists() {
                        let _ = std::fs::remove_dir_all(&trash);
                    } else {
                        let _ = std::fs::rename(&trash, dir);
                    }
                    warn!("{owner}: stages lock changed while reclaiming, skipping");
                    return Ok(None);
                }
                let _ = std::fs::remove_dir_all(&trash);
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to create stages lock {STAGES_LOCK_DIR}"));
            }
        }
    }
    Ok(None)
}

fn current_boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// True when a previous late-load already ran to completion in this boot.
/// The marker stores the boot id because /data/adb survives reboots while
/// the late-loaded kernel module does not.
fn late_load_already_done() -> bool {
    let Some(boot_id) = current_boot_id() else {
        return false;
    };
    std::fs::read_to_string(LATE_LOAD_DONE_MARKER).is_ok_and(|s| s.trim() == boot_id)
}

/// Write the done marker atomically (tmp file + fsync + rename + dir fsync)
/// so a crash or power loss mid-write can never leave a truncated marker
/// that looks valid, and surface failures instead of swallowing them.
fn mark_late_load_done() -> Result<()> {
    let boot_id = current_boot_id().context("failed to read current boot id for marker")?;
    let marker = Path::new(LATE_LOAD_DONE_MARKER);
    let tmp = marker.with_extension("tmp");
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("failed to open marker tmp {}", tmp.display()))?;
        file.write_all(boot_id.as_bytes())
            .with_context(|| format!("failed to write marker tmp {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to fsync marker tmp {}", tmp.display()))?;
    }
    std::fs::rename(&tmp, marker)
        .with_context(|| format!("failed to rename marker tmp to {}", marker.display()))?;
    if let Some(parent) = marker.parent() {
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .with_context(|| format!("failed to fsync marker dir {}", parent.display()))?;
    }
    Ok(())
}

pub fn run(package_name: &String, kmi: Option<String>, allow_shell: bool) -> Result<()> {
    utils::daemonize(false)?;
    // Hold the shared stages lock for the whole run so a concurrent
    // late-load or soft-reboot cannot replay the stages at the same time.
    let Some(_stages_lock) = try_acquire_stages_lock("late-load")? else {
        return Ok(());
    };
    info!("late-load command triggered!");
    dump_process_info("late-load start");

    // 1. Check if KernelSU is already loaded
    if ksuinit::has_kernelsu() {
        if !ksucalls::is_late_load() {
            // KernelSU came up with the kernel on a normal (flashed) boot,
            // so init already ran the stages. Replaying them here would
            // double-mount modules and re-run service scripts.
            info!("KernelSU loaded at boot (not late-load), skipping late-load stages");
            return Ok(());
        }
        if late_load_already_done() {
            // Re-running the stages would double-mount modules and replay
            // service scripts; a completed late-load in this boot is final.
            // If the marker is missing, a previous run died midway and the
            // stages below are the recovery path, so fall through.
            info!("late-load already completed in this boot, skipping");
            return Ok(());
        }
        info!("KernelSU already loaded, skip loading ko");
    } else {
        // 2. Detect current KMI version
        let kmi = kmi.map_or_else(
            || crate::boot_patch::get_current_kmi().context("Failed to detect current KMI version"),
            Ok,
        )?;
        info!("Detected KMI: {kmi}");

        // 3. Get kernelsu.ko from embedded assets
        let ko_name = format!("{kmi}_kernelsu.ko");
        let ko_data = assets::get_asset_data(&ko_name)
            .with_context(|| format!("Failed to get {ko_name} from assets"))?;

        // 4. Load kernelsu.ko from memory with manual relocation
        info!("Loading kernelsu.ko for KMI {kmi}...");
        // bundled flag is meaningless in jailbreak mode since we can't flash boot to update it.
        let params = if allow_shell {
            cstr!("allow_shell=1")
        } else {
            cstr!("")
        };
        ksuinit::load_module(&ko_data, params).context("Failed to load kernelsu.ko")?;
        info!("kernelsu.ko loaded successfully!");
        dump_process_info("after load_module");
    }

    // We need to reset stdin/stdout/stderr; otherwise, sending file descriptors via cmd transactions
    // will be blocked by SELinux because its fsec->sid is still u:r:su:s0 instead of u:r:ksu:s0.
    utils::reset_std()?;

    // Late-load inherits the caller's mount namespace, so switch to init's.
    utils::switch_mnt_ns(1).context("Failed to switch to init mount namespace")?;

    utils::umask(0);

    if let Err(e) = crate::module_config::clear_all_temp_configs() {
        warn!("clear temp configs failed: {e}");
    }

    utils::install(None, None).context("Failed to install ksud")?;

    crate::module::init_module_dirs();
    crate::hot_install::clean_trash();

    // Critical stage failures must not be marked done: without the marker
    // a later late-load in this boot retries the stages as recovery.
    // 5. Handle module updates
    let mut critical_failed = if let Err(e) = handle_updated_modules() {
        warn!("handle updated modules failed: {e}");
        true
    } else {
        false
    };

    if let Err(e) = prune_modules() {
        warn!("prune modules failed: {e}");
    }

    if let Err(e) = restorecon::restorecon() {
        warn!("restorecon failed: {e}");
    }

    // 6. Load SELinux rules
    if crate::module::load_sepolicy_rule().is_err() {
        warn!("load sepolicy.rule failed");
    }

    if let Err(e) = crate::profile::apply_sepolies() {
        warn!("apply root profile sepolicy failed: {e}");
    }

    // 7. Initialize features
    crate::feature::init_forced_features();
    if let Err(e) = crate::feature::init_features() {
        warn!("init features failed: {e}");
    }

    // 8. Execute late-load stage scripts with a shared boot deadline
    let wait = ScriptWait::Until(Instant::now() + defs::BOOT_STAGE_TIMEOUT);
    init_event::run_stage("late-load", wait);

    // 9. Load system.prop
    if let Err(e) = crate::module::load_system_prop() {
        warn!("load system.prop failed: {e}");
    }

    // 10. Execute metamodule mount script (OverlayFS)
    if let Err(e) = metamodule::exec_mount_script(defs::MODULE_DIR) {
        warn!("execute metamodule mount failed: {e}");
        critical_failed = true;
    }

    // 11. Execute post-mount stage scripts using the same deadline
    init_event::run_stage("post-mount", wait);

    // 12. Execute service stage scripts (non-blocking)
    init_event::run_stage("service", ScriptWait::NoWait);

    // 13. Execute boot-completed stage scripts (non-blocking)
    init_event::run_stage("boot-completed", ScriptWait::NoWait);

    let marker_result = if critical_failed {
        error!("critical late-load stage failed, not writing done marker; a retry can recover");
        Ok(())
    } else {
        mark_late_load_done()
    };
    if let Err(e) = &marker_result {
        error!("write late-load marker failed: {e:#}");
    }

    // 14. Restart Manager so it gets a fresh ksu fd from the newly loaded kernel module
    info!("Restarting KernelSU Manager {package_name}...");
    let _ = Command::new("am")
        .args(["force-stop", package_name])
        .status();
    let _ = Command::new("am")
        .args([
            "start",
            "-n",
            &format!("{package_name}/me.weishu.kernelsu.ui.MainActivity"),
        ])
        .status();

    // Surface marker write failures after the Manager restart above, so
    // the error is visible without skipping the restart.
    marker_result
}
