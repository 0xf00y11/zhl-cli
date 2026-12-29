//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 进程快照采集（/proc 直读），现场模式含短时 CPU 采样。

use crate::fsutil::{rfc3339_epoch, RootFs};
use crate::host;
use crate::Ctx;
use anyhow::Result;
use std::collections::HashMap;
use std::time::Duration;
use zhl_core::{ProcessFacts, ProcessInfo};

const MAX_CMDLINE: u64 = 64 * 1024;
const MAX_STATUS: u64 = 64 * 1024;
const MAX_ENVIRON: u64 = 64 * 1024;
const SAMPLE_INTERVAL_MS: u64 = 250;
/// 读取内核实际 USER_HZ（getconf CLK_TCK），失败时回退 100
fn sysconf_ticks_per_sec() -> u32 {
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 {
        v as u32
    } else {
        100
    }
}

/// 读取内核页大小（KB），失败时回退 4KB
fn sysconf_page_size_kb() -> u64 {
    let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if v > 0 {
        (v as u64) / 1024
    } else {
        4
    }
}

/// 解析 /proc/mounts 中 /proc 的 hidepid 选项
fn read_hidepid(fs: &RootFs) -> Option<u32> {
    let text = fs.read_lossy("/proc/mounts", 1024 * 1024).ok()?;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 4 && f[1] == "/proc" {
            if let Some(v) = f[3].split(',').find_map(|o| o.strip_prefix("hidepid=")) {
                return v.parse::<u32>().ok();
            }
        }
    }
    None
}

struct CpuSample {
    total: u64,
    ncpu: u64,
    per_pid: HashMap<i64, u64>,
}

fn parse_pid(name: &str) -> Option<i64> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    name.parse().ok()
}

pub(crate) fn list_pids(fs: &RootFs) -> Vec<i64> {
    let mut pids: Vec<i64> = fs
        .list_dir("/proc")
        .unwrap_or_default()
        .iter()
        .filter_map(|n| parse_pid(n))
        .collect();
    pids.sort_unstable();
    pids
}

/// 解析 /proc/<pid>/stat：返回 (comm, 剩余字段)
fn split_stat(text: &str) -> Option<(String, Vec<&str>)> {
    let left = text.find('(')?;
    let right = text.rfind(')')?;
    if right <= left {
        return None;
    }
    let comm = text[left + 1..right].to_string();
    let rest: Vec<&str> = text[right + 1..].split_whitespace().collect();
    if rest.len() < 22 {
        return None;
    }
    Some((comm, rest))
}

fn read_cpu_sample(fs: &RootFs, pids: &[i64]) -> Option<CpuSample> {
    let stat = fs.read_lossy("/proc/stat", 4 * 1024 * 1024).ok()?;
    let mut total: u64 = 0;
    let mut ncpu: u64 = 0;
    let mut found_cpu = false;
    for line in stat.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            total = rest
                .split_whitespace()
                .filter_map(|v| v.parse::<u64>().ok())
                .sum();
            found_cpu = true;
        } else if line.starts_with("cpu") {
            ncpu += 1;
        }
    }
    if !found_cpu {
        return None;
    }
    let mut per_pid: HashMap<i64, u64> = HashMap::new();
    for pid in pids {
        let text = match fs.read_lossy(&format!("/proc/{pid}/stat"), 8192) {
            Ok(t) => t,
            Err(_) => continue,
        };
        if let Some((_, rest)) = split_stat(&text) {
            let utime: u64 = rest[11].parse().unwrap_or(0);
            let stime: u64 = rest[12].parse().unwrap_or(0);
            per_pid.insert(*pid, utime + stime);
        }
    }
    Some(CpuSample {
        total,
        ncpu: ncpu.max(1),
        per_pid,
    })
}

fn cpu_percent(pid: i64, prev: &CpuSample, curr: &CpuSample) -> Option<f64> {
    let delta_total = curr.total.checked_sub(prev.total)?;
    if delta_total == 0 {
        return Some(0.0);
    }
    let a = *prev.per_pid.get(&pid)?;
    let b = *curr.per_pid.get(&pid)?;
    let delta_pid = b.saturating_sub(a);
    let pct = delta_pid as f64 / delta_total as f64 * curr.ncpu as f64 * 100.0;
    Some((pct * 100.0).round() / 100.0)
}

fn read_proc(
    fs: &RootFs,
    pid: i64,
    boot: Option<i64>,
    cpu_percent: Option<f64>,
    ticks_per_sec: u32,
    page_size_kb: u64,
) -> Option<ProcessInfo> {
    let stat_text = fs.read_lossy(&format!("/proc/{pid}/stat"), 8192).ok()?;
    let (comm, rest) = split_stat(&stat_text)?;
    let state = rest[0].to_string();
    let ppid: i64 = rest[1].parse().unwrap_or(0);
    let threads: Option<u32> = rest[17].parse().ok();
    let start_ticks: i64 = rest[19].parse().unwrap_or(0);
    let rss_pages: u64 = rest[21].parse().unwrap_or(0);

    let status = fs
        .read_lossy(&format!("/proc/{pid}/status"), MAX_STATUS)
        .unwrap_or_default();
    let uid = status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u32>().ok());

    let raw_cmd = fs
        .read_bytes(&format!("/proc/{pid}/cmdline"), MAX_CMDLINE)
        .map(|(b, _)| b)
        .unwrap_or_default();
    let mut cmdline: Vec<String> = raw_cmd
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    if cmdline.is_empty() {
        cmdline.push(comm.clone());
    }

    let raw_env = fs
        .read_bytes(&format!("/proc/{pid}/environ"), MAX_ENVIRON)
        .map(|(b, _)| b)
        .unwrap_or_default();
    let environ: Vec<String> = raw_env
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();

    let exe_link = fs
        .read_link(&format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let (exe, exe_deleted) = match exe_link {
        Some(link) if link.ends_with(" (deleted)") => (
            Some(link[..link.len() - " (deleted)".len()].to_string()),
            true,
        ),
        other => (other, false),
    };
    let cwd = fs
        .read_link(&format!("/proc/{pid}/cwd"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let netns = fs
        .read_link(&format!("/proc/{pid}/ns/net"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    let start_time = boot.map(|b| {
        let ticks = start_ticks as f64 / ticks_per_sec.max(1) as f64;
        rfc3339_epoch(b + ticks as i64)
    });

    Some(ProcessInfo {
        pid,
        ppid,
        comm,
        state,
        uid,
        cmdline,
        environ,
        exe,
        exe_deleted,
        cwd,
        netns,
        start_time,
        cpu_percent,
        rss_kb: Some(rss_pages * page_size_kb),
        threads,
    })
}

/// 采集进程快照
pub fn collect(ctx: &mut Ctx) -> Result<(ProcessFacts, usize)> {
    let ticks_per_sec = sysconf_ticks_per_sec();
    let page_size_kb = sysconf_page_size_kb();
    let hidepid = read_hidepid(&ctx.fs);
    if ctx.fs.is_live() && !ctx.privileged {
        ctx.skip(
            "processes",
            "/proc",
            "unprivileged: 非 root 运行，其它用户进程的 environ/fd/ns 等可能不可读",
        );
    }
    if hidepid.unwrap_or(0) > 0 {
        ctx.skip(
            "processes",
            "/proc",
            format!(
                "hidepid: procfs 启用 hidepid={}，其它用户进程信息可能被隐藏",
                hidepid.unwrap_or(0)
            ),
        );
    }
    let pids = list_pids(&ctx.fs);
    if pids.is_empty() {
        ctx.skip("processes", "/proc", "not_found: /proc 不可读或无进程");
        return Ok((
            ProcessFacts {
                sampled: false,
                sampling_ms: 0,
                clock_ticks_per_sec: ticks_per_sec,
                page_size_kb,
                hidepid,
                netns_ids: Vec::new(),
                vanished_pids: Vec::new(),
                kill_invisible_pids: Vec::new(),
                processes: Vec::new(),
            },
            0,
        ));
    }
    let boot = host::read_btime(&ctx.fs);

    // 仅现场根且 /proc 为动态数据时做 CPU 采样；离线镜像无法采样。
    // 采样窗口内重新枚举 PID 以记录短生命周期进程（churn）。
    let mut vanished_pids: Vec<i64> = Vec::new();
    let (sample_prev, sample_curr) = if ctx.fs.is_live() {
        let prev = read_cpu_sample(&ctx.fs, &pids);
        if prev.is_some() {
            std::thread::sleep(Duration::from_millis(SAMPLE_INTERVAL_MS));
        }
        let pids_after = list_pids(&ctx.fs);
        let curr = prev
            .as_ref()
            .and_then(|_| read_cpu_sample(&ctx.fs, &pids_after));
        for p in &pids {
            if !pids_after.contains(p) {
                vanished_pids.push(*p);
            }
        }
        (prev, curr)
    } else {
        (None, None)
    };
    let sampled = matches!((&sample_prev, &sample_curr), (Some(_), Some(_)));

    let mut processes: Vec<ProcessInfo> = Vec::new();
    let mut netns_ids: Vec<String> = Vec::new();
    for pid in &pids {
        let cpu = match (&sample_prev, &sample_curr) {
            (Some(p), Some(c)) => cpu_percent(*pid, p, c),
            _ => None,
        };
        match read_proc(&ctx.fs, *pid, boot, cpu, ticks_per_sec, page_size_kb) {
            Some(p) => {
                if let Some(ns) = &p.netns {
                    if !netns_ids.contains(ns) {
                        netns_ids.push(ns.clone());
                    }
                }
                processes.push(p);
            }
            None => ctx.skip(
                "processes",
                &format!("/proc/{pid}"),
                "unreadable: 进程可能已退出、被隐藏或无权限",
            ),
        }
    }
    netns_ids.sort();
    // kill(pid,0) 交叉校验：/proc/<pid> 存在但内核返回 ESRCH → 隐藏进程或刚退出
    let mut kill_invisible_pids: Vec<i64> = Vec::new();
    if ctx.fs.is_live() {
        for pid in &pids {
            if *pid <= 1 {
                continue;
            }
            let rc = unsafe { libc::kill(*pid as libc::pid_t, 0) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    kill_invisible_pids.push(*pid);
                }
            }
        }
    }
    let count = processes.len();
    Ok((
        ProcessFacts {
            sampled,
            sampling_ms: if sampled { SAMPLE_INTERVAL_MS } else { 0 },
            clock_ticks_per_sec: ticks_per_sec,
            page_size_kb,
            hidepid,
            netns_ids,
            vanished_pids,
            kill_invisible_pids,
            processes,
        },
        count,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stat_with_spaces_in_comm() {
        let line = "123 (my proc) S 1 123 123 0 -1 4194560 100 0 0 0 10 20 0 0 20 0 3 0 555 12345 100 18446744073709551615";
        let (comm, rest) = split_stat(line).unwrap();
        assert_eq!(comm, "my proc");
        assert_eq!(rest[0], "S");
        assert_eq!(rest[1], "1");
        assert_eq!(rest[19], "555");
    }
}
