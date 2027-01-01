use adb_client::ADBDeviceExt;
use adb_client::tcp::ADBTcpDevice;
use anyhow::{Context, Result, bail};
use log::{error, info};
use prop_rs_android::resetprop::ResetProp;
use prop_rs_android::sys_prop;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;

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

fn exec_shell_commands(commands: &[(&str, &[&str])], log_prefix: &str) -> Result<()> {
    for (cmd, args) in commands {
        info!("{log_prefix}: {cmd} {}", args.join(" "));
        let status = Command::new(cmd)
            .args(*args)
            .status()
            .with_context(|| format!("Failed to execute {cmd}"))?;
        if !status.success() {
            bail!("{cmd} {} exited with {status}", args.join(" "));
        }
    }
    Ok(())
}

fn enable_adb_root(port: u16) -> Result<()> {
    // We are in limited root by magica
    anyhow::ensure!(
        rustix::process::getuid().as_raw() == 0,
        "must be run as root"
    );

    sys_prop::init().context("Failed to initialize system property API")?;
    let rp = resetprop();

    let debuggable_context = sys_prop::get_context("ro.debuggable")
        .context("Failed to get context for ro.debuggable")?;
    info!("ro.debuggable context: {debuggable_context}");

    let adb_secure_context = sys_prop::get_context("ro.adb.secure")
        .context("Failed to get context for ro.adb.secure")?;
    info!("ro.adb.secure context: {adb_secure_context}");

    // Contexts become file names under /dev/__properties__; refuse
    // anything that could escape that directory before chmod-ing it.
    for context in [&debuggable_context, &adb_secure_context] {
        anyhow::ensure!(
            !context.is_empty()
                && !context.contains('/')
                && !context.contains('\0')
                && context != "."
                && context != "..",
            "unexpected property context: {context:?}"
        );
    }

    let props_serial = "/dev/__properties__/properties_serial";
    let debuggable_context = format!("/dev/__properties__/{debuggable_context}");
    let adb_secure_context = format!("/dev/__properties__/{adb_secure_context}");
    let port_str = port.to_string();

    let restore_permissions = || {
        let _ = exec_shell_commands(
            &[
                ("chmod", &["0444", props_serial]),
                ("chmod", &["0444", &debuggable_context]),
                ("chmod", &["0444", &adb_secure_context]),
            ],
            "Restoring",
        );
    };

    // chmod property files to writable, set the properties, then restore
    // permissions and restart adbd. Any failure after the chmod must put
    // the permissions back instead of leaving property files writable.
    let result = (|| -> Result<()> {
        exec_shell_commands(
            &[
                ("chmod", &["0644", props_serial]),
                ("chmod", &["0644", &debuggable_context]),
                ("chmod", &["0644", &adb_secure_context]),
            ],
            "Executing",
        )?;

        // Set properties via internal API
        rp.set("ro.debuggable", "1")
            .context("Failed to set ro.debuggable")?;
        info!("Executing: resetprop -n ro.debuggable 1");
        rp.set("ro.adb.secure", "0")
            .context("Failed to set ro.adb.secure")?;
        info!("Executing: resetprop -n ro.adb.secure 0");

        restore_permissions();

        exec_shell_commands(
            &[
                ("setprop", &["service.adb.root", "1"]),
                ("setprop", &["service.adb.tcp.port", &port_str]),
                ("setprop", &["ctl.restart", "adbd"]),
            ],
            "Executing",
        )?;
        Ok(())
    })();

    restore_permissions();
    result
}

pub fn disable_adb_root() -> Result<()> {
    // We have full root now, no need to chmod
    sys_prop::init().context("Failed to initialize system property API")?;
    let rp = resetprop();

    info!("Restoring: resetprop -n ro.debuggable 0");
    rp.set("ro.debuggable", "0")
        .context("Failed to set ro.debuggable")?;

    info!("Restoring: resetprop -n ro.adb.secure 1");
    rp.set("ro.adb.secure", "1")
        .context("Failed to set ro.adb.secure")?;

    for prop in &[
        "service.adb.root",
        "service.adb.tcp.port",
        "ro.boot.selinux",
    ] {
        info!("Restoring: resetprop --delete {prop}");
        let _ = rp.delete(prop);
        if let Ok(ctx) = sys_prop::get_context(prop) {
            let _ = rp.rebuild(&ctx);
        }
    }

    exec_shell_commands(&[("setprop", &["ctl.restart", "adbd"])], "Restoring")?;

    Ok(())
}

fn connect_to_device(port: u16) -> Result<ADBTcpDevice> {
    const MAX_RETRIES: u32 = 30;
    for attempt in 1..=MAX_RETRIES {
        info!("Waiting for adbd to restart... (attempt {attempt}/{MAX_RETRIES})");
        std::thread::sleep(std::time::Duration::from_secs(1));

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        info!("Connecting to ADB device at {addr}");
        match ADBTcpDevice::new(addr).context("Failed to create ADBTcpDevice") {
            Ok(device) => return Ok(device),
            Err(e) => {
                error!("Failed to connect to ADB device: {e:?}, retry after 1s");
            }
        }
    }
    bail!("Failed to connect to ADB device after {MAX_RETRIES} attempts")
}

/// Single-quote a string for POSIX shell: wrap in '...' and escape any
/// embedded single quote as '\''.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn run(port: u16, package_name: &String, allow_shell: bool) -> Result<()> {
    // The package name is interpolated into an adb shell command below;
    // reject anything that is not a plain package name first.
    crate::utils::validate_package_name(package_name)?;

    enable_adb_root(port)?;

    let mut device = connect_to_device(port)?;

    let self_path = std::env::current_exe().context("Failed to get self exe path")?;
    let self_path = self_path
        .to_str()
        .context("self exe path is not valid UTF-8")?;

    // Execute late-load with --post-magica via adb shell.
    // The late-load process has full root + su domain and will:
    // 1. Load kernelsu.ko, enforce SELinux, run stage scripts
    // 2. Restore adb properties (disable adb root/tcp mode)
    // Both interpolated values are shell-quoted: unquoted, a package name
    // or path containing shell metacharacters would inject extra commands
    // into this root shell. The trailing echo reports the launch exit
    // status, which adb shell itself does not return; late-load daemonizes,
    // so this proves the process started, not that every stage succeeded.
    let allow_shell_arg = if allow_shell { " --allow-shell" } else { "" };
    let cmd = format!(
        "{} late-load --post-magica --package-name {}{}; echo __KSU_MAGICA_EXIT:$?",
        shell_quote(self_path),
        shell_quote(package_name),
        allow_shell_arg
    );
    info!("Executing '{cmd}' via adb shell...");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let shell_result = device.shell_command(&cmd, Some(&mut stdout), Some(&mut stderr));
    if !stdout.is_empty() {
        info!("stdout: {}", String::from_utf8_lossy(&stdout));
    }
    if !stderr.is_empty() {
        info!("stderr: {}", String::from_utf8_lossy(&stderr));
    }
    shell_result.context("adb shell command to launch late-load failed")?;

    let stdout = String::from_utf8_lossy(&stdout);
    let exit_code = stdout
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("__KSU_MAGICA_EXIT:"))
        .and_then(|code| code.trim().parse::<i32>().ok());
    match exit_code {
        Some(0) => Ok(()),
        Some(code) => bail!("late-load launch via adb shell exited with status {code}"),
        None => bail!("late-load launch via adb shell did not report an exit status"),
    }
}
