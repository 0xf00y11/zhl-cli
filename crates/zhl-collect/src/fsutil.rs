//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 以目标根目录为边界的安全只读文件访问与哈希工具。

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// 目标根文件系统视图：所有路径都相对 --root 解析，防止符号链接越界。
#[derive(Debug, Clone)]
pub struct RootFs {
    root: PathBuf,
}

impl RootFs {
    pub fn new(root: &Path) -> Result<Self> {
        let canonical = fs::canonicalize(root)
            .with_context(|| format!("无法访问根目录: {}", root.display()))?;
        if !canonical.is_dir() {
            bail!("根目录不是目录: {}", canonical.display());
        }
        Ok(Self { root: canonical })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 是否运行在真实系统根（现场采集）
    pub fn is_live(&self) -> bool {
        self.root == Path::new("/")
    }

    /// 将目标系统内部的绝对路径映射为本地路径（不跟随符号链接）
    pub fn path(&self, abs: &str) -> PathBuf {
        self.root.join(abs.trim_start_matches('/'))
    }

    pub fn exists(&self, abs: &str) -> bool {
        self.path(abs).exists()
    }

    pub fn is_file(&self, abs: &str) -> bool {
        self.path(abs).is_file()
    }

    pub fn is_dir(&self, abs: &str) -> bool {
        self.path(abs).is_dir()
    }

    /// 校验符号链接解析后的真实路径不越出根目录
    pub fn ensure_contained(&self, p: &Path) -> io::Result<()> {
        if self.is_live() {
            return Ok(());
        }
        let canon = fs::canonicalize(p)?;
        if canon.starts_with(&self.root) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("符号链接越出根目录: {}", p.display()),
            ))
        }
    }

    /// 只读打开并读取至多 max 字节；返回 (数据, 是否被截断)。
    /// 仅允许普通文件（含指向普通文件的符号链接）：拒绝目录、FIFO、设备等，避免阻塞或无限读取。
    pub fn read_bytes(&self, abs: &str, max: u64) -> io::Result<(Vec<u8>, bool)> {
        let p = self.path(abs);
        self.ensure_contained(&p)?;
        let meta = fs::metadata(&p)?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("目标不是普通文件: {abs}"),
            ));
        }
        let truncated = meta.len() > max;
        let file = fs::File::open(&p)?;
        let mut buf = Vec::new();
        file.take(max).read_to_end(&mut buf)?;
        Ok((buf, truncated))
    }

    /// 将目标系统内路径解析为根内的真实绝对路径（跟随符号链接）。
    /// 符号链接越出 --root 时返回 PermissionDenied。
    pub fn resolve_abs(&self, abs: &str) -> io::Result<String> {
        let canon = fs::canonicalize(self.path(abs))?;
        if !self.is_live() && !canon.starts_with(&self.root) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("符号链接越出根目录: {abs}"),
            ));
        }
        let rel = canon.strip_prefix(&self.root).unwrap_or(&canon);
        let rel_str = rel.to_string_lossy();
        if rel_str.is_empty() {
            Ok("/".to_string())
        } else {
            Ok(format!("/{rel_str}"))
        }
    }

    /// 以有损 UTF-8 方式读取文本
    pub fn read_lossy(&self, abs: &str, max: u64) -> io::Result<String> {
        let (bytes, _) = self.read_bytes(abs, max)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn read_link(&self, abs: &str) -> io::Result<PathBuf> {
        fs::read_link(self.path(abs))
    }

    pub fn symlink_metadata(&self, abs: &str) -> io::Result<fs::Metadata> {
        fs::symlink_metadata(self.path(abs))
    }

    /// 列出目录项名称（已排序）
    pub fn list_dir(&self, abs: &str) -> io::Result<Vec<String>> {
        let mut names: Vec<String> = fs::read_dir(self.path(abs))?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        Ok(names)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// 流式计算文件 sha256；超过上限或非普通文件返回 None
pub fn sha256_file(path: &Path, max: u64) -> io::Result<Option<String>> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() || meta.len() > max {
        return Ok(None);
    }
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(hex::encode(hasher.finalize())))
}

/// 把绝对路径转成可作为原始证据文件名的安全形式
pub fn sanitize_name(abs: &str) -> String {
    abs.trim_start_matches('/').replace('/', "__")
}

pub fn rfc3339(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn rfc3339_epoch(secs: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_bytes_rejects_non_regular_files() {
        let dir = std::env::temp_dir().join(format!("zhl-fsutil-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ok.txt"), b"hello").unwrap();
        fs::create_dir(dir.join("sub")).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.join("dev")).unwrap();
        let rfs = RootFs::new(&dir).unwrap();
        assert_eq!(rfs.read_bytes("/ok.txt", 16).unwrap().0, b"hello");
        // 目录不是普通文件
        assert_eq!(
            rfs.read_bytes("/sub", 16).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // 指向根外的符号链接（/dev/null）被边界校验拦截
        assert_eq!(
            rfs.read_bytes("/dev", 16).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
