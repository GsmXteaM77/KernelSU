//! Feature ids shared by the feature manager and boot-patch (which also runs on the host).

#![cfg_attr(not(target_os = "android"), allow(dead_code))]

use anyhow::{Result, bail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum FeatureId {
    SuCompat = 0,
    KernelUmount = 1,
    Sulog = 2,
    AdbRoot = 3,
    SelinuxHide = 4,
    // 5 was webview_zygote_umount (v3.3.0), keep it unused so stale configs don't apply
    ShellSuAdbOnly = 6,
    Susfs = 7,
    SusfsSpoofUname = 8,
    SusfsSpoofCmdline = 9,
    SusfsAvcSpoof = 10,
}

impl FeatureId {
    pub const ALL: [Self; 10] = [
        Self::SuCompat,
        Self::KernelUmount,
        Self::Sulog,
        Self::AdbRoot,
        Self::SelinuxHide,
        Self::ShellSuAdbOnly,
        Self::Susfs,
        Self::SusfsSpoofUname,
        Self::SusfsSpoofCmdline,
        Self::SusfsAvcSpoof,
    ];

    pub const fn from_u32(id: u32) -> Option<Self> {
        match id {
            0 => Some(Self::SuCompat),
            1 => Some(Self::KernelUmount),
            2 => Some(Self::Sulog),
            3 => Some(Self::AdbRoot),
            4 => Some(Self::SelinuxHide),
            6 => Some(Self::ShellSuAdbOnly),
            7 => Some(Self::Susfs),
            8 => Some(Self::SusfsSpoofUname),
            9 => Some(Self::SusfsSpoofCmdline),
            10 => Some(Self::SusfsAvcSpoof),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::SuCompat => "su_compat",
            Self::KernelUmount => "kernel_umount",
            Self::Sulog => "sulog",
            Self::AdbRoot => "adb_root",
            Self::SelinuxHide => "selinux_hide",
            Self::ShellSuAdbOnly => "shell_su_adb_only",
            Self::Susfs => "susfs",
            Self::SusfsSpoofUname => "susfs_spoof_uname",
            Self::SusfsSpoofCmdline => "susfs_spoof_cmdline",
            Self::SusfsAvcSpoof => "susfs_avc_spoof",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::SuCompat => {
                "SU Compatibility Mode - allows authorized apps to gain root via traditional 'su' command"
            }
            Self::KernelUmount => {
                "Kernel Umount - controls whether kernel automatically unmounts modules when not needed"
            }
            Self::Sulog => {
                "SU Log - streams kernel sulog events to userspace and persists them to disk"
            }
            Self::AdbRoot => "ADB Root - Enable adbd root",
            Self::SelinuxHide => {
                "SELinux Hide - sanitize /sys/fs/selinux access results for app UIDs"
            }
            Self::ShellSuAdbOnly => {
                "Shell SU ADB Only - when shell is granted root, additionally require the process to be spawned by adbd or a KernelSU root process (ksu domain)"
            }
            Self::Susfs => {
                "SusFS - hide sus_path and sus_mount entries from apps, including directory listings; sus_kstat spoofs stat metadata and open_redirect redirects opens (sub-toggles, default OFF)"
            }
            Self::SusfsSpoofUname => {
                "SusFS spoof uname - show a spoofed kernel release/version to apps (sub-toggle, default OFF)"
            }
            Self::SusfsSpoofCmdline => {
                "SusFS spoof cmdline - normalize /proc/cmdline and bootconfig for apps (sub-toggle, default OFF)"
            }
            Self::SusfsAvcSpoof => {
                "SusFS AVC spoof - mask root contexts in AVC lines read by apps (sub-toggle, default OFF)"
            }
        }
    }
}

pub fn parse_feature_id(name: &str) -> Result<FeatureId> {
    match name {
        "su_compat" | "0" => Ok(FeatureId::SuCompat),
        "kernel_umount" | "1" => Ok(FeatureId::KernelUmount),
        "sulog" | "2" => Ok(FeatureId::Sulog),
        "adb_root" | "3" => Ok(FeatureId::AdbRoot),
        "selinux_hide" | "4" => Ok(FeatureId::SelinuxHide),
        "shell_su_adb_only" | "6" => Ok(FeatureId::ShellSuAdbOnly),
        "susfs" | "7" => Ok(FeatureId::Susfs),
        "susfs_spoof_uname" | "8" => Ok(FeatureId::SusfsSpoofUname),
        "susfs_spoof_cmdline" | "9" => Ok(FeatureId::SusfsSpoofCmdline),
        "susfs_avc_spoof" | "10" => Ok(FeatureId::SusfsAvcSpoof),
        _ => bail!("Unknown feature: {name}"),
    }
}
