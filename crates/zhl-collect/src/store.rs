//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 证据包输出目录管理与采集上下文（跳过项记录）。

use crate::fsutil::RootFs;
use crate::Profile;
use anyhow::{bail, Result};
use serde::Serialize;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zhl_core::SkippedItem;

/// 证据包输出目录管理
pub struct OutStore {
    dir: PathBuf,
}

impl OutStore {
    pub fn new(dir: &Path) -> Result<Self> {
        if dir.exists() {
            if !dir.is_dir() {
                bail!("输出路径已存在且不是目录: {}", dir.display());
            }
            let mut rd = fs::read_dir(dir)?;
            if rd.next().is_some() {
                bail!("输出目录非空，拒绝覆盖: {}", dir.display());
            }
        } else {
            fs::create_dir_all(dir)?;
        }
        let dir = fs::canonicalize(dir)?;
        // 证据包含日志、命令行、主机配置等敏感内容：目录 0700、文件 0600
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        for sub in [
            "facts",
            "raw",
            "raw/persistence",
            "raw/logs",
            "raw/journald",
        ] {
            fs::create_dir_all(dir.join(sub))?;
            fs::set_permissions(dir.join(sub), fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn write_json<T: Serialize>(&self, rel: &str, value: &T) -> Result<()> {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        write_private(&p, &serde_json::to_vec_pretty(value)?)?;
        Ok(())
    }

    pub fn write_ndjson<T: Serialize>(&self, rel: &str, items: &[T]) -> Result<()> {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut buf = Vec::new();
        for item in items {
            buf.extend_from_slice(serde_json::to_string(item)?.as_bytes());
            buf.push(b'\n');
        }
        write_private(&p, &buf)?;
        Ok(())
    }

    pub fn write_bytes(&self, rel: &str, bytes: &[u8]) -> Result<()> {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        write_private(&p, bytes)?;
        Ok(())
    }
}

/// 以 0600 权限写文件（证据包内文件不对其他用户可读）
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// 单次采集的上下文
pub struct Ctx {
    pub fs: RootFs,
    pub out: OutStore,
    pub profile: Profile,
    pub privileged: bool,
    pub skipped: Vec<SkippedItem>,
    pub skipped_truncated: bool,
    pub max_skips: usize,
}

impl Ctx {
    pub fn skip(&mut self, domain: &str, path: &str, reason: impl Into<String>) {
        if self.skipped.len() < self.max_skips {
            self.skipped.push(SkippedItem {
                domain: domain.to_string(),
                path: path.to_string(),
                reason: reason.into(),
            });
        } else {
            self.skipped_truncated = true;
        }
    }

    pub fn skip_io(&mut self, domain: &str, path: &str, err: &std::io::Error) {
        let kind = match err.kind() {
            std::io::ErrorKind::PermissionDenied => "permission_denied",
            std::io::ErrorKind::NotFound => "not_found",
            _ => "io_error",
        };
        self.skip(domain, path, format!("{kind}: {err}"));
    }
}
