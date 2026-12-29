//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 认证、登录、系统日志与 web 访问日志（含轮转、gzip 压缩文件）原始副本采集。

use crate::fsutil::{sanitize_name, sha256_hex};
use crate::Ctx;
use anyhow::Result;
use std::io::Read;
use zhl_core::{LogFacts, LogFile, ServiceInfo};

const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;

const LOG_PREFIXES: &[&str] = &[
    "secure",
    "auth.log",
    "wtmp",
    "btmp",
    "lastlog",
    "cron",
    "syslog",
    "messages",
    "kern.log",
    "daemon.log",
    "audit",
];

fn matches_log(name: &str) -> bool {
    LOG_PREFIXES.iter().any(|p| {
        name == *p || name.starts_with(&format!("{p}.")) || name.starts_with(&format!("{p}-"))
    })
}

/// 解压 gzip 数据，最多输出 max 字节
fn gunzip(data: &[u8], max: u64) -> std::io::Result<(Vec<u8>, bool)> {
    let decoder = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    let mut limited = decoder.take(max);
    limited.read_to_end(&mut out)?;
    let truncated = out.len() as u64 >= max;
    Ok((out, truncated))
}

/// 收集 web 访问日志的轮转文件（同目录下以 basename 开头的文件，如 access.log.1、access.log-20261220.gz）
fn add_rotated(ctx: &mut Ctx, log_path: &str, candidates: &mut Vec<String>) {
    let (parent, base) = match log_path.rsplit_once('/') {
        Some((p, b)) if !b.is_empty() => (if p.is_empty() { "/" } else { p }, b),
        _ => return,
    };
    match ctx.fs.list_dir(parent) {
        Ok(names) => {
            for n in names {
                if n != base && n.starts_with(base) {
                    let p = format!("{}/{}", parent.trim_end_matches('/'), n);
                    if ctx.fs.is_file(&p) && !candidates.contains(&p) {
                        candidates.push(p);
                    }
                }
            }
        }
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                ctx.skip_io("logs", parent, &e);
            }
        }
    }
}

/// 采集日志原始副本（轮转文件一并收集，gzip 自动解压后存储为文本）
pub fn collect(ctx: &mut Ctx, services: &[ServiceInfo]) -> Result<(LogFacts, usize)> {
    let mut candidates: Vec<String> = Vec::new();
    match ctx.fs.list_dir("/var/log") {
        Ok(names) => {
            for n in names {
                if matches_log(&n) {
                    let p = format!("/var/log/{n}");
                    if ctx.fs.is_file(&p) {
                        candidates.push(p);
                    }
                }
            }
        }
        Err(e) => ctx.skip_io("logs", "/var/log", &e),
    }
    for s in services {
        for l in &s.log_paths {
            if l.starts_with('/') && ctx.fs.is_file(l) && !candidates.contains(l) {
                candidates.push(l.clone());
            }
            if l.starts_with('/') {
                add_rotated(ctx, l, &mut candidates);
            }
        }
    }
    candidates.sort();
    candidates.dedup();

    let mut files: Vec<LogFile> = Vec::new();
    for path in candidates {
        match ctx.fs.read_bytes(&path, MAX_LOG_BYTES) {
            Ok((raw, raw_truncated)) => {
                let is_gz = raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b;
                let (data, decompressed, gz_truncated) = if is_gz {
                    match gunzip(&raw, MAX_LOG_BYTES) {
                        Ok((d, t)) => (d, true, t),
                        Err(e) => {
                            ctx.skip("logs", &path, format!("gunzip_failed: {e}"));
                            (raw.clone(), false, false)
                        }
                    }
                } else {
                    (raw.clone(), false, false)
                };
                let raw_ref = if decompressed {
                    format!("raw/logs/{}.decompressed", sanitize_name(&path))
                } else {
                    format!("raw/logs/{}", sanitize_name(&path))
                };
                let sha = sha256_hex(&data);
                match ctx.out.write_bytes(&raw_ref, &data) {
                    Ok(_) => files.push(LogFile {
                        original_path: path,
                        raw_ref,
                        bytes: data.len() as u64,
                        truncated: raw_truncated || gz_truncated,
                        sha256: sha,
                        decompressed,
                    }),
                    Err(e) => ctx.skip("logs", &path, format!("write_raw_failed: {e:#}")),
                }
            }
            Err(e) => ctx.skip_io("logs", &path, &e),
        }
    }
    let count = files.len();
    Ok((LogFacts { files }, count))
}
