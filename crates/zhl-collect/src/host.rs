//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 主机基本信息、发行版、内核、启动时间、容器与虚拟化识别。

use crate::fsutil::{rfc3339, rfc3339_epoch, RootFs};
use chrono::{Duration, Utc};
use std::collections::HashMap;
use std::time::SystemTime;
use zhl_core::{ClockInfo, HostInfo};

fn first_line(text: &str) -> Option<String> {
    text.lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .map(|l| l.to_string())
}

fn parse_os_release(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
            map.insert(k.trim().to_string(), v);
        }
    }
    map
}

/// 采集时钟/NTP 同步证据（不做外部命令调用，仅读取已知状态文件）
fn collect_clock(fs: &RootFs) -> ClockInfo {
    let adjtime = fs
        .read_lossy("/etc/adjtime", 4096)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let timesync_synchronized = fs.exists("/run/systemd/timesync/synchronized");
    let chrony_drift_present = fs.exists("/var/lib/chrony/drift");
    let ntp_drift_present = fs.exists("/var/lib/ntp/ntp.drift") || fs.exists("/var/lib/ntp/drift");
    let mut warnings = Vec::new();
    if adjtime.is_none() && !timesync_synchronized && !chrony_drift_present && !ntp_drift_present {
        warnings.push(
            "未发现 NTP/时钟同步证据（无 /etc/adjtime、timesyncd 同步标记、chrony/ntpd drift 文件），时间线时间可信度存疑，需与日志时间源交叉校验"
                .to_string(),
        );
    }
    ClockInfo {
        adjtime,
        timesync_synchronized,
        chrony_drift_present,
        ntp_drift_present,
        warnings,
    }
}

/// 从目标机的 ELF 可执行文件头识别 CPU 架构（离线分析镜像时不能依赖采集机自身架构）
fn detect_arch(fs: &RootFs) -> String {
    for bin in ["/bin/sh", "/bin/ls", "/usr/bin/env", "/usr/bin/ls"] {
        let abs = match fs.resolve_abs(bin) {
            Ok(a) => a,
            Err(_) => continue,
        };
        let bytes = match fs.read_bytes(&abs, 20) {
            Ok((b, _)) => b,
            Err(_) => continue,
        };
        if bytes.len() >= 20 && bytes[..4] == *b"\x7fELF" {
            let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
            let name = match machine {
                0x3e => "x86_64",
                0x03 => "x86",
                0xb7 => "aarch64",
                0x28 => "arm",
                0xf3 => "riscv64",
                0x102 => "loongarch64",
                0x15 => "ppc64",
                0x16 => "s390x",
                other => return format!("elf-{other:#x}"),
            };
            return name.to_string();
        }
    }
    if fs.is_live() {
        std::env::consts::ARCH.to_string()
    } else {
        "unknown".to_string()
    }
}

/// 读取 /proc/stat 中的 btime（系统启动时间戳，秒）
pub fn read_btime(fs: &RootFs) -> Option<i64> {
    let text = fs.read_lossy("/proc/stat", 4 * 1024 * 1024).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse::<i64>().ok();
        }
    }
    None
}

fn uptime_info(fs: &RootFs) -> (Option<f64>, Option<String>) {
    let text = match fs.read_lossy("/proc/uptime", 4096) {
        Ok(t) => t,
        Err(_) => return (None, None),
    };
    let secs: f64 = match text.split_whitespace().next().and_then(|v| v.parse().ok()) {
        Some(v) => v,
        None => return (None, None),
    };
    let boot = Utc::now() - Duration::milliseconds((secs * 1000.0) as i64);
    (
        Some((secs * 100.0).round() / 100.0),
        Some(boot.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
    )
}

fn timezone(fs: &RootFs) -> Option<String> {
    if let Ok(tz) = fs.read_lossy("/etc/timezone", 1024) {
        let tz = tz.trim();
        if !tz.is_empty() {
            return Some(tz.to_string());
        }
    }
    fs.read_link("/etc/localtime")
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

fn detect_container(fs: &RootFs) -> Option<String> {
    if fs.exists("/.dockerenv") {
        return Some("docker".into());
    }
    let cgroup = fs
        .read_lossy("/proc/1/cgroup", 64 * 1024)
        .unwrap_or_default();
    let lower = cgroup.to_lowercase();
    for (needle, name) in [
        ("kubepods", "kubernetes"),
        ("docker", "docker"),
        ("containerd", "containerd"),
        ("lxc", "lxc"),
        ("podman", "podman"),
    ] {
        if lower.contains(needle) {
            return Some(name.into());
        }
    }
    None
}

fn detect_virtualization(fs: &RootFs) -> Option<String> {
    let product = fs
        .read_lossy("/sys/class/dmi/id/product_name", 4096)
        .ok()?
        .to_lowercase();
    for (needle, name) in [
        ("qemu", "kvm/qemu"),
        ("kvm", "kvm/qemu"),
        ("vmware", "vmware"),
        ("virtualbox", "virtualbox"),
        ("hyper-v", "hyperv"),
        ("bochs", "bochs"),
        ("xen", "xen"),
    ] {
        if product.contains(needle) {
            return Some(name.into());
        }
    }
    None
}

/// 采集主机基本信息（缺失项留空，不视为错误）
pub fn collect(fs: &RootFs) -> HostInfo {
    let os_release = parse_os_release(
        &fs.read_lossy("/etc/os-release", 64 * 1024)
            .unwrap_or_default(),
    );
    let kernel_release = first_line(
        &fs.read_lossy("/proc/sys/kernel/osrelease", 4096)
            .unwrap_or_default(),
    );
    let hostname =
        first_line(&fs.read_lossy("/etc/hostname", 4096).unwrap_or_default()).or_else(|| {
            first_line(
                &fs.read_lossy("/proc/sys/kernel/hostname", 4096)
                    .unwrap_or_default(),
            )
        });
    let (uptime_seconds, uptime_boot) = uptime_info(fs);
    let boot_time = read_btime(fs).map(rfc3339_epoch).or(uptime_boot);
    let arch = detect_arch(fs);
    let collected_at = rfc3339(SystemTime::now());
    HostInfo {
        hostname,
        os_id: os_release.get("ID").cloned(),
        os_name: os_release.get("NAME").cloned(),
        os_version: os_release.get("VERSION_ID").cloned(),
        os_pretty: os_release.get("PRETTY_NAME").cloned(),
        kernel_release,
        arch,
        boot_time,
        uptime_seconds,
        timezone: timezone(fs),
        container: detect_container(fs),
        virtualization: detect_virtualization(fs),
        collected_at,
        clock: Some(collect_clock(fs)),
    }
}
