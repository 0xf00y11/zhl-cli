//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 持久化位置采集（cron、systemd、init、profile、ld.so.preload、xinetd、sshd、modprobe）。

use crate::fsutil::{rfc3339, sanitize_name};
use crate::Ctx;
use anyhow::Result;
use std::collections::BTreeMap;
use zhl_core::{PersistenceFacts, PersistenceItem};

const RAW_MAX: u64 = 512 * 1024;
const EXCERPT_MAX: usize = 8192;

/// (类型, 绝对路径, 是否枚举子项)
const SPECS: &[(&str, &str, bool)] = &[
    ("cron", "/etc/crontab", false),
    ("cron", "/etc/anacrontab", false),
    ("cron", "/var/spool/cron", true),
    ("cron", "/var/spool/cron/crontabs", true),
    ("cron", "/etc/cron.d", true),
    ("cron", "/etc/cron.daily", true),
    ("cron", "/etc/cron.hourly", true),
    ("cron", "/etc/cron.weekly", true),
    ("cron", "/etc/cron.monthly", true),
    ("cron", "/var/spool/at", true),
    ("cron", "/var/spool/atjobs", true),
    ("systemd-unit", "/etc/systemd/system", true),
    ("systemd-unit", "/etc/systemd/user", true),
    ("init", "/etc/init.d", true),
    ("init", "/etc/rc.d/init.d", true),
    ("init", "/etc/rc.local", false),
    ("init", "/etc/init.d/rc.local", false),
    ("profile", "/etc/profile", false),
    ("profile", "/etc/bashrc", false),
    ("profile", "/etc/bash.bashrc", false),
    ("profile", "/etc/environment", false),
    ("profile", "/etc/profile.d", true),
    ("profile", "/etc/csh.cshrc", false),
    ("profile", "/etc/csh.login", false),
    ("ld-preload", "/etc/ld.so.preload", false),
    ("ld-preload", "/etc/ld.so.conf", false),
    ("ld-preload", "/etc/ld.so.conf.d", true),
    ("xinetd", "/etc/xinetd.conf", false),
    ("xinetd", "/etc/xinetd.d", true),
    ("inetd", "/etc/inetd.conf", false),
    ("sshd", "/etc/ssh/sshd_config", false),
    ("sshd", "/etc/ssh/sshd_config.d", true),
    ("modprobe", "/etc/modprobe.d", true),
    ("modprobe", "/proc/modules", false),
];

const USER_DOTFILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".bash_logout",
    ".cshrc",
    ".tcshrc",
];

fn join_abs(dir: &str, name: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/'), name)
}

fn add_item(ctx: &mut Ctx, items: &mut BTreeMap<String, PersistenceItem>, kind: &str, abs: &str) {
    let meta = match ctx.fs.symlink_metadata(abs) {
        Ok(m) => m,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                ctx.skip_io("persistence", abs, &e);
            }
            return;
        }
    };
    let is_symlink = meta.file_type().is_symlink();
    let is_dir = meta.is_dir();
    let mut link_target = None;
    let mut resolved_target = None;
    if is_symlink {
        link_target = ctx
            .fs
            .read_link(abs)
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        resolved_target = ctx.fs.resolve_abs(abs).ok();
    }
    // 普通文件，或指向根内普通文件的符号链接（如 /etc/rc.local → /etc/rc.d/rc.local），读取内容作证据
    let source_abs = if meta.is_file() {
        Some(abs.to_string())
    } else if is_symlink {
        resolved_target
            .as_ref()
            .filter(|t| {
                ctx.fs
                    .symlink_metadata(t)
                    .map(|m| m.is_file() && m.len() <= RAW_MAX)
                    .unwrap_or(false)
            })
            .cloned()
    } else {
        None
    };
    let mut raw_ref = None;
    let mut excerpt = None;
    if let Some(src) = source_abs {
        if meta.is_file() && meta.len() > RAW_MAX {
            // 超限文件不复制原文，仅在元数据中保留大小
        } else {
            match ctx.fs.read_bytes(&src, RAW_MAX) {
                Ok((bytes, _)) => {
                    let rel = format!("raw/persistence/{}", sanitize_name(abs));
                    match ctx.out.write_bytes(&rel, &bytes) {
                        Ok(_) => {
                            let text = String::from_utf8_lossy(&bytes);
                            excerpt = Some(text.chars().take(EXCERPT_MAX).collect());
                            raw_ref = Some(rel);
                        }
                        Err(e) => ctx.skip("persistence", abs, format!("write_raw_failed: {e:#}")),
                    }
                }
                Err(e) => ctx.skip_io("persistence", &src, &e),
            }
        }
    }
    items.insert(
        format!("{kind}|{abs}"),
        PersistenceItem {
            kind: kind.to_string(),
            path: abs.to_string(),
            exists: true,
            is_dir,
            is_symlink,
            link_target,
            resolved_target,
            size: if meta.is_file() {
                Some(meta.len())
            } else {
                None
            },
            mtime: meta.modified().ok().map(rfc3339),
            raw_ref,
            excerpt,
        },
    );
}

fn add_path(
    ctx: &mut Ctx,
    items: &mut BTreeMap<String, PersistenceItem>,
    kind: &str,
    abs: &str,
    enumerate: bool,
) {
    if !enumerate {
        add_item(ctx, items, kind, abs);
        return;
    }
    let names = match ctx.fs.list_dir(abs) {
        Ok(v) => v,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                ctx.skip_io("persistence", abs, &e);
            }
            return;
        }
    };
    for name in names {
        let child = join_abs(abs, &name);
        let child_is_dir = ctx.fs.is_dir(&child);
        if child_is_dir && (name.ends_with(".wants") || name.ends_with(".requires")) {
            // systemd 启用链接目录
            match ctx.fs.list_dir(&child) {
                Ok(entries) => {
                    for e in entries {
                        add_item(ctx, items, "systemd-enable", &join_abs(&child, &e));
                    }
                }
                Err(e) => ctx.skip_io("persistence", &child, &e),
            }
            continue;
        }
        if child_is_dir && name.ends_with(".d") {
            match ctx.fs.list_dir(&child) {
                Ok(entries) => {
                    for e in entries {
                        add_item(ctx, items, kind, &join_abs(&child, &e));
                    }
                }
                Err(e) => ctx.skip_io("persistence", &child, &e),
            }
            continue;
        }
        add_item(ctx, items, kind, &child);
    }
}

/// 采集持久化位置
pub fn collect(ctx: &mut Ctx) -> Result<(PersistenceFacts, usize)> {
    if !ctx.fs.is_dir("/etc") {
        ctx.skip(
            "persistence",
            "/etc",
            "not_found: /etc 不存在，无法采集持久化位置",
        );
        return Ok((PersistenceFacts { items: Vec::new() }, 0));
    }
    let mut items: BTreeMap<String, PersistenceItem> = BTreeMap::new();
    for (kind, path, enumerate) in SPECS {
        add_path(ctx, &mut items, kind, path, *enumerate);
    }

    // 各用户家目录的 shell 配置文件
    let mut user_dirs: Vec<String> = Vec::new();
    if ctx.fs.is_dir("/root") {
        user_dirs.push("/root".to_string());
    }
    if let Ok(homes) = ctx.fs.list_dir("/home") {
        for h in homes {
            let d = format!("/home/{h}");
            if ctx.fs.is_dir(&d) {
                user_dirs.push(d);
            }
        }
    }
    for dir in &user_dirs {
        for dot in USER_DOTFILES {
            let p = join_abs(dir, dot);
            if ctx.fs.path(&p).symlink_metadata().is_ok() {
                add_item(ctx, &mut items, "profile", &p);
            }
        }
    }

    let list: Vec<PersistenceItem> = items.into_values().collect();
    let count = list.len();
    Ok((PersistenceFacts { items: list }, count))
}
