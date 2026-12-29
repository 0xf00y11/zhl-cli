//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 重要目录文件元数据与哈希采集（不跟随符号链接）。

use crate::fsutil::{rfc3339, rfc3339_epoch, sha256_file};
use crate::{Ctx, Profile};
use anyhow::Result;
use std::fs;
use std::os::unix::fs::MetadataExt;
use walkdir::WalkDir;
use zhl_core::FileMeta;

fn scan_roots(profile: Profile, web_roots: &[String]) -> Vec<String> {
    let mut roots: Vec<String> = ["/etc", "/tmp", "/var/tmp", "/dev/shm", "/root", "/home"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if profile == Profile::Full {
        for r in [
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/usr/local",
            "/opt",
            "/srv",
            "/var/www",
        ] {
            roots.push(r.to_string());
        }
    }
    for w in web_roots {
        if w.starts_with('/') && !roots.iter().any(|r| r == w.trim_end_matches('/')) {
            roots.push(w.trim_end_matches('/').to_string());
        }
    }
    roots
}

fn build_meta(local: &std::path::Path, abs: &str, hash_cap: u64) -> Option<FileMeta> {
    let meta = match fs::symlink_metadata(local) {
        Ok(m) => m,
        Err(_) => return None,
    };
    let ft = meta.file_type();
    let is_symlink = ft.is_symlink();
    if !is_symlink && !ft.is_file() {
        return None;
    }
    let link_target = if is_symlink {
        fs::read_link(local)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    } else {
        None
    };
    let sha256 = if ft.is_file() {
        sha256_file(local, hash_cap).ok().flatten()
    } else {
        None
    };
    let mode = meta.mode();
    Some(FileMeta {
        path: abs.to_string(),
        size: if ft.is_file() { meta.len() } else { 0 },
        mode: format!("{:04o}", mode & 0o7777),
        uid: meta.uid(),
        gid: meta.gid(),
        inode: meta.ino(),
        is_symlink,
        link_target,
        setuid: mode & 0o4000 != 0,
        setgid: mode & 0o2000 != 0,
        mtime: meta.modified().ok().map(rfc3339),
        ctime: Some(rfc3339_epoch(meta.ctime())),
        sha256,
    })
}

/// 采集文件元数据
pub fn collect(ctx: &mut Ctx, web_roots: &[String]) -> Result<(Vec<FileMeta>, usize)> {
    let max_entries: usize = match ctx.profile {
        Profile::Quick => 100_000,
        Profile::Full => 500_000,
    };
    let hash_cap: u64 = match ctx.profile {
        Profile::Quick => 16 * 1024 * 1024,
        Profile::Full => 64 * 1024 * 1024,
    };

    let roots = scan_roots(ctx.profile, web_roots);
    // 解析符号链接根（/bin→/usr/bin、/home→/var/home 等），并去除被其他根包含的重复根
    let mut resolved: Vec<String> = Vec::new();
    for r in &roots {
        match ctx.fs.resolve_abs(r) {
            Ok(abs) => {
                if resolved
                    .iter()
                    .any(|x| abs == *x || abs.starts_with(&format!("{x}/")))
                {
                    continue;
                }
                resolved.retain(|x| !x.starts_with(&format!("{abs}/")));
                resolved.push(abs);
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    ctx.skip_io("files", r, &e);
                }
            }
        }
    }

    let mut out: Vec<FileMeta> = Vec::new();
    'outer: for root_abs in &resolved {
        let base = ctx.fs.path(root_abs);
        let meta = match fs::metadata(&base) {
            Ok(m) => m,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    ctx.skip_io("files", root_abs, &e);
                }
                continue;
            }
        };
        if !meta.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&base).follow_links(false).into_iter() {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    ctx.skip("files", root_abs, format!("walk_error: {err}"));
                    continue;
                }
            };
            if entry.depth() == 0 {
                continue;
            }
            if out.len() >= max_entries {
                ctx.skip(
                    "files",
                    root_abs,
                    format!("limit: 已达 {max_entries} 条上限，后续文件未采集"),
                );
                break 'outer;
            }
            let local = entry.path();
            let abs = match local.strip_prefix(ctx.fs.root()) {
                Ok(rel) => format!("/{}", rel.to_string_lossy()),
                Err(_) => local.to_string_lossy().into_owned(),
            };
            if let Some(meta) = build_meta(local, &abs, hash_cap) {
                out.push(meta);
            }
        }
    }
    if out.is_empty() {
        ctx.skip("files", "", "not_found: 扫描根目录均不存在或不可读");
    }
    let count = out.len();
    Ok((out, count))
}
