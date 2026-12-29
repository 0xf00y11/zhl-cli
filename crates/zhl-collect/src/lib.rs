//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: zhl-cli 只读采集器编排：按域采集证据并写出证据包与清单。

pub mod files;
pub mod fsutil;
pub mod host;
pub mod integrity;
pub mod journald;
pub mod logs;
pub mod mounts;
pub mod network;
pub mod persistence;
pub mod processes;
pub mod services;
pub mod store;
pub mod users;
pub mod webcontent;

pub use store::{write_private, Ctx, OutStore};

use anyhow::Result;
use chrono::{SecondsFormat, Utc};
use fsutil::{sha256_hex, RootFs};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use zhl_core::{
    CoverageItem, CoverageStatus, HostInfo, Manifest, ProcessFacts, ServiceInfo, SCHEMA_VERSION,
    TOOL_VERSION,
};

/// 采集档位
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Quick,
    Full,
}

/// 采集选项
#[derive(Debug, Clone)]
pub struct CollectOptions {
    pub root: PathBuf,
    pub out: PathBuf,
    pub profile: Profile,
}

/// 采集结果
#[derive(Debug)]
pub struct CollectResult {
    pub manifest: Manifest,
    pub out_dir: PathBuf,
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn is_privileged() -> bool {
    fs::metadata("/proc/self")
        .map(|m| m.uid() == 0)
        .unwrap_or(false)
}

fn hash_artifacts(dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for entry in walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(dir)?
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "manifest.json" {
            continue;
        }
        let mut file = fs::File::open(entry.path())?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        map.insert(rel, hex::encode(hasher.finalize()));
    }
    Ok(map)
}

/// 执行只读采集，生成证据包
pub fn collect(opts: &CollectOptions) -> Result<CollectResult> {
    let started_at = now_rfc3339();
    let fs = RootFs::new(&opts.root)?;
    let out = OutStore::new(&opts.out)?;
    let privileged = is_privileged();
    let mut ctx = Ctx {
        fs,
        out,
        profile: opts.profile,
        privileged,
        skipped: Vec::new(),
        skipped_truncated: false,
        max_skips: 2000,
    };

    let mut coverage: Vec<CoverageItem> = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();

    let host_info: HostInfo = host::collect(&ctx.fs);
    coverage.push(CoverageItem {
        domain: "host".into(),
        status: CoverageStatus::Complete,
        detail: "主机基本信息与发行版识别".into(),
        count: 1,
    });
    counts.insert("host".into(), 1);
    ctx.out.write_json("facts/host.json", &host_info)?;

    // 单域执行：自动统计跳过项并写覆盖记录
    macro_rules! domain {
        ($name:expr, $detail:expr, $call:expr, $write:expr) => {{
            let before = ctx.skipped.iter().filter(|s| s.domain == $name).count();
            match $call(&mut ctx) {
                Ok((value, count)) => {
                    let after = ctx.skipped.iter().filter(|s| s.domain == $name).count();
                    let status = if after > before {
                        CoverageStatus::Partial
                    } else {
                        CoverageStatus::Complete
                    };
                    counts.insert($name.to_string(), count);
                    coverage.push(CoverageItem {
                        domain: $name.to_string(),
                        status,
                        detail: $detail.to_string(),
                        count,
                    });
                    if let Err(e) = $write(&ctx, &value) {
                        coverage.push(CoverageItem {
                            domain: format!("{}.write", $name),
                            status: CoverageStatus::Failed,
                            detail: format!("{e:#}"),
                            count: 0,
                        });
                    }
                    Some(value)
                }
                Err(e) => {
                    counts.insert($name.to_string(), 0);
                    coverage.push(CoverageItem {
                        domain: $name.to_string(),
                        status: CoverageStatus::Failed,
                        detail: format!("{e:#}"),
                        count: 0,
                    });
                    None
                }
            }
        }};
    }

    domain!(
        "users",
        "账户、口令状态、sudoers、授权公钥、敏感文件权限",
        |c: &mut Ctx| users::collect(c),
        |c: &Ctx, v: &zhl_core::UserFacts| c.out.write_json("facts/users.json", v)
    );

    let procs: Option<ProcessFacts> = domain!(
        "processes",
        "进程快照（/proc 直读，现场采集含 CPU 采样）",
        |c: &mut Ctx| processes::collect(c),
        |c: &Ctx, v: &ProcessFacts| c.out.write_json("facts/processes.json", v)
    );

    let net: Option<zhl_core::NetworkFacts> = domain!(
        "network",
        "套接字、监听端口、网卡状态（/proc/net 与 /sys/class/net 直读）",
        |c: &mut Ctx| network::collect(c),
        |c: &Ctx, v: &zhl_core::NetworkFacts| c.out.write_json("facts/network.json", v)
    );

    let svcs: Vec<ServiceInfo> = domain!(
        "services",
        "监听端口到进程与服务的自动识别，解析 web 根目录与日志路径",
        |c: &mut Ctx| services::collect(c, procs.as_ref(), net.as_ref()),
        |c: &Ctx, v: &Vec<ServiceInfo>| c.out.write_json("facts/services.json", v)
    )
    .unwrap_or_default();

    domain!(
        "persistence",
        "cron、systemd、init、profile、ld.so.preload、xinetd、sshd、modprobe 等持久化位置",
        |c: &mut Ctx| persistence::collect(c),
        |c: &Ctx, v: &zhl_core::PersistenceFacts| c.out.write_json("facts/persistence.json", v)
    );

    let web_roots: Vec<String> = svcs
        .iter()
        .flat_map(|s| s.web_roots.iter().cloned())
        .collect();

    domain!(
        "files",
        "重要目录文件元数据与哈希（含跳过项说明）",
        |c: &mut Ctx| files::collect(c, &web_roots),
        |c: &Ctx, v: &Vec<zhl_core::FileMeta>| c.out.write_ndjson("facts/files.ndjson", v)
    );

    domain!(
        "mounts",
        "挂载点信息（用于识别 /proc/<pid> 被 bind mount 隐藏等）",
        |c: &mut Ctx| mounts::collect(c),
        |c: &Ctx, v: &zhl_core::MountFacts| c.out.write_json("facts/mounts.json", v)
    );

    domain!(
        "journald",
        "systemd journal 原始副本与条目解析（MESSAGE/标识/单元/时间）",
        |c: &mut Ctx| journald::collect(c),
        |c: &Ctx, v: &zhl_core::JournalFacts| c.out.write_json("facts/journald.json", v)
    );

    domain!(
        "webcontent",
        "自动发现 web 根目录下的脚本文件内容副本（供 WebShell 内容规则扫描）",
        |c: &mut Ctx| webcontent::collect(c, &web_roots),
        |c: &Ctx, v: &zhl_core::WebContentFacts| c.out.write_json("facts/webcontent.json", v)
    );

    domain!(
        "logs",
        "认证、登录、系统日志与 web 访问日志原始副本",
        |c: &mut Ctx| logs::collect(c, &svcs),
        |c: &Ctx, v: &zhl_core::LogFacts| c.out.write_json("facts/logs.json", v)
    );

    let collector_integrity = integrity::collect(&ctx.fs);
    let finished_at = now_rfc3339();
    let artifacts_sha256 = hash_artifacts(ctx.out.dir())?;
    let out_dir = ctx.out.dir().to_path_buf();
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION.to_string(),
        tool_version: TOOL_VERSION.to_string(),
        collect_id: format!(
            "zhl-cli-{}-{}",
            Utc::now().format("%Y%m%d%H%M%S"),
            std::process::id()
        ),
        started_at,
        finished_at,
        root: ctx.fs.root().display().to_string(),
        privileged,
        host: host_info,
        coverage,
        skipped: ctx.skipped,
        skipped_truncated: ctx.skipped_truncated,
        counts,
        artifacts_sha256,
        collector_integrity,
    };
    write_private(
        &out_dir.join("manifest.json"),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    Ok(CollectResult { manifest, out_dir })
}

/// 计算字节内容的 sha256（供其他模块复用）
pub fn content_sha256(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

/// 计算普通文件 sha256（供规则合规校验等复用）
pub fn fsutil_sha256_file(path: &std::path::Path) -> std::io::Result<String> {
    match fsutil::sha256_file(path, u64::MAX)? {
        Some(h) => Ok(h),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "不是普通文件",
        )),
    }
}
