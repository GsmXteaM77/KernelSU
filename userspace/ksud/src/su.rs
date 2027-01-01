use crate::{
    defs, ksucalls,
    utils::{self, umask},
};
use anyhow::{Context, Ok, Result, anyhow, bail};
use getopts::Options;
use libc::c_int;
use log::error;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::{env, io};
use std::{
    ffi::{CStr, CString},
    process::Command,
};

use crate::ksucalls::get_wrapped_fd;
use rustix::{
    process::getuid,
    thread::{Gid, Uid, set_thread_res_gid, set_thread_res_uid},
};

pub fn grant_root(global_mnt: bool) -> Result<()> {
    crate::ksucalls::grant_root()?;

    let mut command = Command::new("sh");
    let command = unsafe {
        command.pre_exec(move || {
            if global_mnt {
                utils::switch_mnt_ns(1)
                    .map_err(|e| std::io::Error::other(format!("switch mount namespace: {e:#}")))?;
            }
            Result::Ok(())
        })
    };
    // add /data/adb/ksu/bin to PATH
    add_path_to_env(defs::BINARY_DIR)?;
    Err(command.exec().into())
}

fn print_usage(program: &str, opts: &Options) {
    let brief = format!("KernelSU\n\nUsage: {program} [options] [-] [user [argument...]]");
    print!("{}", opts.usage(&brief));
}

fn set_identity(uid: u32, gid: u32, groups: &[u32]) -> Result<()> {
    rustix::thread::set_thread_groups(
        groups
            .iter()
            .map(|g| Gid::from_raw(*g))
            .collect::<Vec<_>>()
            .as_ref(),
    )
    .with_context(|| format!("setgroups {groups:?}"))?;
    let gid = Gid::from_raw(gid);
    let uid = Uid::from_raw(uid);
    set_thread_res_gid(gid, gid, gid).with_context(|| format!("setresgid {gid}"))?;
    set_thread_res_uid(uid, uid, uid).with_context(|| format!("setresuid {uid}"))?;
    Ok(())
}

fn resolve_uid(user: &str) -> Result<u32> {
    let c_user = CString::new(user).with_context(|| format!("Invalid user: {user}"))?;
    let pw = unsafe { libc::getpwnam(c_user.as_ptr()).as_ref() };

    if let Some(pw) = pw {
        return Ok(pw.pw_uid);
    }

    user.parse::<u32>()
        .map_err(|_| anyhow::anyhow!("Unknown user: {user}"))
}

fn set_selinux_context(context: &str) -> Result<()> {
    std::fs::write("/proc/thread-self/attr/current", context)?;
    Ok(())
}

fn wrap_tty(fd: c_int) {
    let inner_fn = move || -> Result<()> {
        if unsafe { libc::isatty(fd) != 1 }
            && io::Error::last_os_error().raw_os_error() != Some(libc::EACCES)
        {
            return Ok(());
        }

        // The root profile is already active here, so its SELinux domain may
        // return EACCES while querying the original terminal. In that case,
        // check the wrapped fd instead, since that descriptor is intended to
        // bypass this restriction.
        let new_fd = get_wrapped_fd(fd).context("get_wrapped_fd")?;
        if unsafe { libc::isatty(new_fd) != 1 } {
            unsafe { libc::close(new_fd) };
            return Ok(());
        }
        let dup_result = unsafe { libc::dup2(new_fd, fd) };
        let dup_errno = unsafe { *libc::__errno() };
        unsafe { libc::close(new_fd) };
        if dup_result == -1 {
            bail!("dup {new_fd} -> {fd} errno: {dup_errno}");
        }
        Ok(())
    };

    if let Err(e) = inner_fn() {
        error!("wrap tty {fd}: {e:?}");
    }
}

/// Pre-scan su arguments into (args for getopts, executable, exec_args).
///
/// Supported shapes, matching the historical behaviour:
/// - `su [options] [-] [user]`            interactive shell
/// - `su [options] [user] -c cmd args...` everything after -c is the command
/// - `su [options] user executable args...` run executable directly
///
/// The previous windows(3) heuristic mistook option values for the user
/// when options were combined or attached (`-ls /bin/sh root cmd` ran
/// `root` as the executable, `-s/bin/sh root cmd` silently dropped `cmd`),
/// so options are now scanned properly: value options (c/g/G/s/Z and the
/// long forms) consume their value, attached or separate, and only the
/// second free token is the executable. Note `su -c cmd user` remains
/// ambiguous with `su -c cmd args...` and keeps the historical meaning
/// (the whole rest is the command); put the user before -c to switch user.
fn prescan_su_args(
    env_args: &[String],
) -> (Vec<String>, Option<String>, Option<Vec<String>>) {
    const LONG_VALUE_OPTS: [&str; 5] = ["command", "group", "supp-group", "shell", "context"];

    let mut args: Vec<String> = env_args.iter().take(1).cloned().collect();
    let mut user_seen = false;
    let mut i = 1;
    while i < env_args.len() {
        let arg = &env_args[i];

        // A free token: first is the user, second is the executable.
        let mut free_token = |args: &mut Vec<String>, user_seen: &mut bool| -> bool {
            if *user_seen {
                false
            } else {
                *user_seen = true;
                args.push(arg.clone());
                true
            }
        };

        if arg == "--" {
            // Everything after -- is free: [user [executable args...]]
            i += 1;
            while i < env_args.len() {
                if user_seen {
                    return (
                        args,
                        Some(env_args[i].clone()),
                        Some(env_args[i + 1..].to_vec()),
                    );
                }
                user_seen = true;
                args.push(env_args[i].clone());
                i += 1;
            }
            break;
        }

        if arg == "-" && !user_seen {
            // Login shell marker, the user may still follow.
            args.push(arg.clone());
            i += 1;
            continue;
        }

        if !arg.starts_with('-') || arg == "-" {
            if free_token(&mut args, &mut user_seen) {
                i += 1;
                continue;
            }
            return (args, Some(arg.clone()), Some(env_args[i + 1..].to_vec()));
        }

        // Legacy combined forms rewritten before getopts below.
        if arg == "-mm" || arg == "-cn" {
            args.push(arg.clone());
            i += 1;
            continue;
        }

        if let Some(long) = arg.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (long, None),
            };
            if LONG_VALUE_OPTS.contains(&name) {
                if name == "command" {
                    let mut command: Vec<String> = attached.into_iter().collect();
                    command.extend_from_slice(&env_args[i + 1..]);
                    args.push("-c".to_string());
                    if !command.is_empty() {
                        args.push(command.join(" "));
                    }
                    return (args, None, None);
                }
                args.push(arg.clone());
                i += 1;
                if attached.is_none() && i < env_args.len() {
                    args.push(env_args[i].clone());
                    i += 1;
                }
                continue;
            }
            args.push(arg.clone());
            i += 1;
            continue;
        }

        // Short option cluster, e.g. -lp, -ls /bin/sh, -s/bin/sh, -lc cmd.
        let cluster: Vec<char> = arg[1..].chars().collect();
        let mut consumed_next = false;
        let mut command: Option<(Option<String>, Vec<String>)> = None;
        for (pos, ch) in cluster.iter().enumerate() {
            if !matches!(ch, 'c' | 'g' | 'G' | 's' | 'Z') {
                continue;
            }
            // Value option: the rest of the cluster is its value, or the
            // next argv token when nothing is attached.
            let attached: String = cluster[pos + 1..].iter().collect();
            if *ch == 'c' {
                let mut parts: Vec<String> = Vec::new();
                if !attached.is_empty() {
                    parts.push(attached);
                }
                parts.extend_from_slice(&env_args[i + 1..]);
                // Flags before c in the cluster (e.g. -lc) still apply.
                let prefix = (pos > 0).then(|| {
                    format!("-{}", cluster[..pos].iter().collect::<String>())
                });
                command = Some((prefix, parts));
            } else if attached.is_empty() && i + 1 < env_args.len() {
                consumed_next = true;
            }
            break;
        }
        if let Some((prefix, command)) = command {
            if let Some(prefix) = prefix {
                args.push(prefix);
            }
            args.push("-c".to_string());
            if !command.is_empty() {
                args.push(command.join(" "));
            }
            return (args, None, None);
        }
        args.push(arg.clone());
        i += 1;
        if consumed_next {
            args.push(env_args[i].clone());
            i += 1;
        }
    }

    (args, None, None)
}

#[allow(clippy::similar_names)]
pub fn root_shell() -> Result<()> {
    // The kernel has already applied the selected root profile.

    // A su-session driver fd deliberately survives the exec into ksud. Claim
    // it before handling any arguments and restore FD_CLOEXEC so it cannot
    // leak into the target shell, including when fd wrapping is disabled.
    ksucalls::claim_inherited_driver_fd().context("claim inherited KernelSU driver fd")?;

    // env::args() panics on non-UTF-8 argv; report it as an error instead.
    let env_args: Vec<String> = env::args_os()
        .map(|arg| {
            arg.into_string()
                .map_err(|_| anyhow!("su arguments must be valid UTF-8"))
        })
        .collect::<Result<Vec<_>>>()?;
    let program = env_args.first().cloned().unwrap_or_default();
    let (args, executable, exec_args) = prescan_su_args(&env_args);

    let mut opts = Options::new();
    opts.optopt(
        "c",
        "command",
        "pass COMMAND to the invoked shell",
        "COMMAND",
    );
    opts.optflag("h", "help", "display this help message and exit");
    opts.optflag("l", "login", "pretend the shell to be a login shell");
    opts.optflag(
        "p",
        "preserve-environment",
        "preserve the entire environment",
    );
    opts.optopt(
        "s",
        "shell",
        "use SHELL instead of the default /system/bin/sh",
        "SHELL",
    );
    opts.optflag("v", "version", "display version number and exit");
    opts.optflag("V", "", "display version code and exit");
    opts.optflag(
        "M",
        "mount-master",
        "force run in the global mount namespace",
    );
    opts.optopt("g", "group", "Specify the primary group", "GROUP");
    opts.optmulti(
        "G",
        "supp-group",
        "Specify a supplementary group. The first specified supplementary group is also used as a primary group if the option -g is not specified.",
        "GROUP",
    );
    opts.optflag("W", "no-wrapper", "don't use ksu fd wrapper");
    opts.optflag(
        "",
        "ksu-no-new-privs",
        "Prevent this process (and its children) from privilege re-escalation via KernelSU",
    );
    opts.optopt("Z", "context", "Specify the SELinux context", "CONTEXT");

    // Replace -cn with -z, -mm with -M for supporting getopt_long
    let args = args
        .into_iter()
        .map(|e| {
            if e == "-mm" {
                "-M".to_string()
            } else if e == "-cn" {
                "-z".to_string()
            } else {
                e
            }
        })
        .collect::<Vec<String>>();

    let matches = match opts.parse(&args[1..]) {
        Result::Ok(m) => m,
        Err(f) => {
            println!("{f}");
            print_usage(&program, &opts);
            std::process::exit(-1);
        }
    };

    if matches.opt_present("h") {
        print_usage(&program, &opts);
        return Ok(());
    }

    if matches.opt_present("v") {
        println!("{}:KernelSU", defs::VERSION_NAME);
        return Ok(());
    }

    if matches.opt_present("V") {
        println!("{}", defs::VERSION_CODE);
        return Ok(());
    }

    let shell = matches
        .opt_str("s")
        .unwrap_or_else(|| "/system/bin/sh".to_string());
    let mut is_login = matches.opt_present("l");
    let preserve_env = matches.opt_present("p");
    let mount_master = matches.opt_present("M");
    let use_fd_wrapper = !matches.opt_present("W");
    let ksu_no_new_privs = matches.opt_present("ksu-no-new-privs");
    let selinux_context = matches.opt_str("Z");

    let groups = matches
        .opt_strs("G")
        .into_iter()
        .map(|g| g.parse::<u32>().map_err(|_| anyhow!("Invalid GID: {g}")))
        .collect::<Result<Vec<_>, _>>()?;

    // if -g provided, use it.
    let mut gid = matches
        .opt_str("g")
        .map(|g| g.parse::<u32>().map_err(|_| anyhow!("Invalid GID: {g}")))
        .transpose()?;

    // otherwise, use the first gid of groups.
    if gid.is_none() && !groups.is_empty() {
        gid = Some(groups[0]);
    }

    // we've make sure that -c is the last option and it already contains the whole command, no need to construct it again
    let args = exec_args.unwrap_or_else(|| {
        matches
            .opt_str("c")
            .map_or_else(Vec::new, |cmd| vec!["-c".to_string(), cmd])
    });

    let mut free_idx = 0;
    if !matches.free.is_empty() && matches.free[free_idx] == "-" {
        is_login = true;
        free_idx += 1;
    }

    let identity_requested = free_idx < matches.free.len() || gid.is_some() || !groups.is_empty();

    // use current uid if no user specified, these has been done in kernel!
    let uid = if free_idx < matches.free.len() {
        resolve_uid(&matches.free[free_idx])?
    } else {
        getuid().as_raw()
    };

    // if there is no gid provided, use uid.
    let gid = gid.unwrap_or(uid);
    let executable = executable.as_ref().unwrap_or(&shell);
    // https://github.com/topjohnwu/Magisk/blob/master/native/src/su/su_daemon.cpp#L408
    let arg0 = if is_login { "-" } else { executable };

    let mut command = Command::new(executable);

    if !preserve_env {
        // This is actually incorrect, i don't know why.
        // command = command.env_clear();

        let pw = unsafe { libc::getpwuid(uid).as_ref() };

        if let Some(pw) = pw {
            let home = unsafe { CStr::from_ptr(pw.pw_dir) };
            let pw_name = unsafe { CStr::from_ptr(pw.pw_name) };

            let home = home.to_string_lossy();
            let pw_name = pw_name.to_string_lossy();

            command
                .env("HOME", home.as_ref())
                .env("USER", pw_name.as_ref())
                .env("LOGNAME", pw_name.as_ref())
                .env("SHELL", &shell);
        }
    }

    // add /data/adb/ksu/bin to PATH
    add_path_to_env(defs::BINARY_DIR)?;

    // when KSURC_PATH exists and ENV is not set, set ENV to KSURC_PATH
    if PathBuf::from(defs::KSURC_PATH).exists() && env::var("ENV").is_err() {
        command.env("ENV", defs::KSURC_PATH);
    }

    if ksu_no_new_privs {
        ksucalls::set_ksu_no_new_privs().context("set KSU_NO_NEW_PRIVS")?;
    }

    // escape from the current cgroup and become session leader
    // WARNING!!! This cause some root shell hang forever!
    // command = command.process_group(0);

    command.args(args).arg0(arg0);
    umask(0o22);
    utils::switch_cgroups();

    // Switch to global mount namespace. -M was explicitly requested, so
    // failing to switch is an error, not a silent fallback.
    if mount_master {
        utils::switch_mnt_ns(1).context("switch to global mount namespace")?;
    }

    if use_fd_wrapper {
        wrap_tty(0);
        wrap_tty(1);
        wrap_tty(2);
    }

    if identity_requested {
        set_identity(uid, gid, &groups)?;
    }
    if let Some(context) = selinux_context.as_deref() {
        set_selinux_context(context).with_context(|| format!("setcontext {context}"))?;
    }
    Err(command.exec().into())
}

fn add_path_to_env(path: &str) -> Result<()> {
    let mut paths =
        env::var_os("PATH").map_or(Vec::new(), |val| env::split_paths(&val).collect::<Vec<_>>());
    let new_path = PathBuf::from(path.trim_end_matches('/'));
    paths.push(new_path);
    let new_path_env = env::join_paths(paths)?;
    unsafe { env::set_var("PATH", new_path_env) };
    Ok(())
}
