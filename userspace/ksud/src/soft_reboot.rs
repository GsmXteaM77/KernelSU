use std::{
    fs::File,
    io::Write,
    os::fd::{AsRawFd, OwnedFd},
    process::{Child, Command},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use libc::_exit;
use log::{error, info, warn};
use prop_rs_android::{resetprop::ResetProp, sys_prop};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{MemfdFlags, Timespec, memfd_create},
    io::{Errno, FdFlags, fcntl_getfd, fcntl_setfd, read},
    pipe::{PipeFlags, pipe_with},
    process::chdir,
};

use crate::{
    assets, defs,
    init_event::{on_boot_completed, on_post_fs_data, on_services, run_stage},
    ksucalls,
    late_load::try_acquire_stages_lock,
    module::ScriptWait,
    utils::{self, switch_mnt_ns},
};

const WAITSYS_FD_ENV: &str = "KSU_WAITSYS_FD";

struct Waitsys {
    child: Child,
    read_fd: OwnedFd,
}

impl Waitsys {
    fn spawn() -> Result<Self> {
        let waitsys = assets::get_asset_data("waitsys").context("waitsys is not embedded")?;
        let executable_fd = memfd_create("waitsys", MemfdFlags::CLOEXEC)
            .context("failed to create waitsys memfd")?;
        let mut executable = File::from(executable_fd);
        executable
            .write_all(&waitsys)
            .context("failed to write waitsys to memfd")?;

        let (read_fd, write_fd) =
            pipe_with(PipeFlags::CLOEXEC).context("failed to create waitsys pipe")?;
        fcntl_setfd(
            &write_fd,
            fcntl_getfd(&write_fd).context("get write_fd flags")? & !FdFlags::CLOEXEC,
        )
        .context("set write_fd flags")?;

        let mut cmd = Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()));
        cmd.env(WAITSYS_FD_ENV, format!("{}", write_fd.as_raw_fd()));
        let child = cmd.spawn()?;

        drop(write_fd);
        drop(executable);
        Ok(Self { child, read_fd })
    }

    fn wait_for_signal(&self, expected: u8, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("timed out waiting for signal {expected}");
            }
            let remaining = Timespec::try_from(remaining)?;
            let mut poll_fd = [PollFd::new(&self.read_fd, PollFlags::IN)];
            let ready = match poll(&mut poll_fd, Some(&remaining)) {
                Err(Errno::INTR) => continue,
                result => result,
            }?;
            if ready == 0 {
                bail!("timed out waiting for signal {expected}");
            }

            let mut signal = [0_u8; 1];
            let bytes_read = match read(&self.read_fd, &mut signal) {
                Err(Errno::INTR) => continue,
                result => result,
            }?;
            ensure!(
                bytes_read == 1,
                "waitsys pipe closed before signal {expected}"
            );
            let signal = signal[0];
            ensure!(
                signal == expected,
                "unexpected waitsys signal {signal}, expected {expected}"
            );
            return Ok(());
        }
    }

    fn terminate(&mut self) -> Result<()> {
        self.child.kill().ok();
        self.child.wait().context("wait for waitsys")?;
        Ok(())
    }
}

impl Drop for Waitsys {
    fn drop(&mut self) {
        if let Err(error) = self.terminate() {
            warn!("failed to clean up waitsys: {error:#}");
        }
    }
}

fn terminate_waitsys(waitsys: &mut Option<Waitsys>) {
    if let Some(mut waitsys) = waitsys.take()
        && let Err(error) = waitsys.terminate()
    {
        warn!("failed to clean up waitsys: {error:#}");
    }
}

const fn resetprop() -> ResetProp {
    ResetProp {
        skip_svc: true,
        persistent: false,
        persist_only: false,
        verbose: false,
        show_context: false,
        rebuild: false,
    }
}

fn reset_boot_completed() -> Result<()> {
    sys_prop::init().context("Failed to initialize system property API")?;
    let rp = resetprop();
    // Set prop value to 0 in advance to ensure resetprop -w works
    info!("reset boot complete prop to 0");
    rp.set("sys.boot_completed", "0")
        .context("Failed to set sys.boot_completed to 0")?;
    // Avoid running into rescue party
    info!("reset rashrecovery prop to 0");
    rp.set("crashrecovery.rescue_boot_count", "0")
        .context("Failed to set crashrecovery.rescue_boot_count to 0")?;
    Ok(())
}

/// Undo `reset_boot_completed` when aborting before `stop`: userspace was
/// never restarted, so leaving sys.boot_completed at 0 would strand apps
/// waiting on it.
fn restore_boot_completed() {
    if sys_prop::init().is_err() {
        return;
    }
    if let Err(e) = resetprop().set("sys.boot_completed", "1") {
        warn!("restore boot completed failed: {e}");
    }
}

const BOOT_COMPLETED_TIMEOUT: Duration = Duration::from_secs(120);
/// Extra wait for waitsys signal 2 after the first stop timeout, before
/// post-fs-data replays while services may still be stopping.
const WAITSYS_STOP_GRACE_TIMEOUT: Duration = Duration::from_secs(5);

fn wait_for_boot_completed() -> Result<()> {
    sys_prop::init().context("Failed to initialize system property API")?;
    let rp = resetprop();
    info!("waiting for boot complete");
    // Bounded wait: if sys.boot_completed never flips (a service is stuck),
    // still run the boot-completed stage instead of hanging forever with
    // the stages lock held.
    match rp.wait(
        "sys.boot_completed",
        Some("0"),
        Some(BOOT_COMPLETED_TIMEOUT),
    ) {
        Ok(true) => Ok(()),
        Ok(false) => {
            warn!(
                "timed out after {}s waiting for sys.boot_completed, \
                 running boot-completed stage anyway",
                BOOT_COMPLETED_TIMEOUT.as_secs()
            );
            Ok(())
        }
        Err(e) => Err(e).context("wait for sys.boot_completed failed"),
    }
}

pub fn soft_reboot() -> Result<()> {
    // check it avoid user click "soft_reboot" in manager when version mismatch
    if let Err(e) = ksucalls::ensure_uapi_version_matched() {
        error!("{e:#}, skip soft_reboot");
        return Ok(());
    }

    utils::daemonize_with(true, || -> Result<()> {
        switch_mnt_ns(1)?;
        chdir("/")?;
        Ok(())
    })?;

    // Hold the shared stages lock for the whole replay so a concurrent
    // late-load or second soft-reboot cannot replay the stages at the
    // same time. `_exit` below skips Drop, but the lock records this
    // pid and the next run reclaims it once the pid is dead.
    let Some(_stages_lock) = try_acquire_stages_lock("soft-reboot")? else {
        return Ok(());
    };

    info!("emulating soft_reboot!");
    // Let module scripts distinguish a soft-reboot replay from a cold
    // boot so they can clean up stale state of their own (e.g. a daemon
    // exit marker left by the teardown stage below).
    unsafe { std::env::set_var("KSU_EMULATED_SOFT_REBOOT", "1") };
    if let Err(e) = reset_boot_completed() {
        warn!("reset boot completed failed: {e}");
    }
    run_stage(
        "emulated-soft-reboot",
        ScriptWait::Until(Instant::now() + defs::EMULATED_SOFT_REBOOT_TIMEOUT),
    );

    // Fail-safe: without waitsys there is no teardown barrier, and
    // stopping userspace anyway races post-fs-data against services that
    // are still stopping. Nothing has been stopped yet, so aborting here
    // is safe; aborting after `stop` would risk a stuck boot logo.
    let mut waitsys = match Waitsys::spawn() {
        Ok(waitsys) => waitsys,
        Err(error) => {
            error!("failed to start waitsys, aborting soft reboot before stop: {error:#}");
            restore_boot_completed();
            return Ok(());
        }
    };
    if let Err(error) = waitsys.wait_for_signal(1, defs::WAITSYS_READY_TIMEOUT) {
        error!("waitsys failed to collect services, aborting soft reboot before stop: {error:#}");
        terminate_waitsys(&mut Some(waitsys));
        restore_boot_completed();
        return Ok(());
    }
    let mut waitsys = Some(waitsys);

    info!("stop");
    let status = Command::new("/system/bin/stop")
        .status()
        .context("stop failed")?;
    if !status.success() {
        warn!("stop exited with status: {status}");
    }

    if let Some(waitsys) = waitsys.as_ref()
        && let Err(error) = waitsys.wait_for_signal(2, defs::WAITSYS_STOP_TIMEOUT)
    {
        // Userspace is already stopped, so aborting is not an option:
        // give services a grace period to finish stopping before
        // post-fs-data replays, then continue regardless so the device
        // cannot get stuck on the boot logo.
        warn!("waitsys timed out waiting for services to stop, waiting grace period: {error:#}");
        if let Err(error) = waitsys.wait_for_signal(2, WAITSYS_STOP_GRACE_TIMEOUT) {
            warn!("waitsys still not stopped after grace period, continuing: {error:#}");
        }
    }
    terminate_waitsys(&mut waitsys);

    // Second teardown pass: emulated-soft-reboot scripts may only signal
    // their daemons to exit. Userspace is stopped now, so re-running the
    // stage gives those daemons a chance to actually terminate before
    // post-fs-data replays their startup scripts. Idempotent teardown
    // scripts are safe to run twice.
    run_stage(
        "emulated-soft-reboot",
        ScriptWait::Until(Instant::now() + defs::EMULATED_SOFT_REBOOT_TIMEOUT),
    );

    info!("post-fs-data");
    let post_fs_data = on_post_fs_data();
    // Userspace must come back even if post-fs-data failed; returning
    // here would leave the device stuck on the boot logo.
    info!("start");
    match Command::new("/system/bin/start").status() {
        Ok(status) if !status.success() => warn!("start exited with status: {status}"),
        Err(error) => warn!("start failed: {error:#}"),
        _ => {}
    }
    // A post-fs-data failure must not skip the remaining stages: services
    // and boot-completed scripts still need their replay.
    if let Err(e) = post_fs_data {
        error!("post-fs-data failed, continuing with services/boot-completed: {e:#}");
    }
    info!("services");
    on_services();
    if let Err(e) = wait_for_boot_completed() {
        warn!("wait for boot completed failed: {e}");
    }
    on_boot_completed();

    unsafe {
        _exit(0);
    }
}
