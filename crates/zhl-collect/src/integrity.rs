//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 采集器自身可信性自检与目标机 ld.so.preload 预加载库采集。

use crate::fsutil::{sha256_hex, RootFs};
use zhl_core::{CollectorIntegrity, Linkage, PreloadFile, PreloadLib};

const MAX_PRELOAD_FILE: u64 = 64 * 1024;
const MAX_PRELOAD_LIB: u64 = 64 * 1024 * 1024;
const EXCERPT_MAX: usize = 2048;

/// 当前进程环境中需要关注的可执行劫持类变量
const PRELOAD_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AOUT_PRELOAD",
    "LD_ELF_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
];

/// 判断当前采集器二进制是否为静态链接。
/// 静态 musl 在编译期即可确定；其余情况（Linux）通过自身进程内存映射中是否存在动态链接器判断。
pub fn detect_linkage() -> Linkage {
    if cfg!(all(target_env = "musl", target_feature = "crt-static")) {
        return Linkage::Static;
    }
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
        let lower = maps.to_lowercase();
        let has_loader = lower.contains("ld-linux")
            || lower.contains("ld-musl")
            || lower.contains("/libc.so")
            || lower.contains("/libc-")
            || lower.contains("/libc.");
        if has_loader {
            return Linkage::Dynamic;
        }
        return Linkage::Static;
    }
    Linkage::Unknown
}

fn env_preload_vars() -> Vec<String> {
    let mut out = Vec::new();
    for name in PRELOAD_ENV_VARS {
        if let Some(v) = std::env::var_os(name) {
            if !v.is_empty() {
                out.push((*name).to_string());
            }
        }
    }
    out
}

fn collect_preload_lib(fs: &RootFs, raw_path: &str) -> PreloadLib {
    let path = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };
    match fs.symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => {
            let size = Some(meta.len());
            let sha256 = fs
                .read_bytes(&path, MAX_PRELOAD_LIB)
                .ok()
                .filter(|(_, truncated)| !truncated)
                .map(|(bytes, _)| sha256_hex(&bytes));
            PreloadLib {
                path,
                exists: true,
                size,
                sha256,
            }
        }
        _ => PreloadLib {
            path,
            exists: false,
            size: None,
            sha256: None,
        },
    }
}

fn collect_target_preload(fs: &RootFs) -> Option<PreloadFile> {
    let (bytes, _truncated) = fs.read_bytes("/etc/ld.so.preload", MAX_PRELOAD_FILE).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let entries: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .flat_map(|l| l.split_whitespace())
        .collect();
    if entries.is_empty() && text.trim().is_empty() {
        return None;
    }
    let excerpt: String = text.chars().take(EXCERPT_MAX).collect();
    let libraries: Vec<PreloadLib> = entries.iter().map(|p| collect_preload_lib(fs, p)).collect();
    Some(PreloadFile {
        path: "/etc/ld.so.preload".to_string(),
        content_excerpt: excerpt,
        sha256: sha256_hex(&bytes),
        libraries,
    })
}

/// 执行采集器可信性自检并读取目标机预加载配置
pub fn collect(fs: &RootFs) -> CollectorIntegrity {
    let linkage = detect_linkage();
    let env_vars = env_preload_vars();
    let target_preload = collect_target_preload(fs);
    let mut warnings: Vec<String> = Vec::new();

    if linkage == Linkage::Dynamic {
        warnings.push(
            "采集器当前为动态链接，目标机存在 /etc/ld.so.preload 或 LD_PRELOAD 时其读取结果可能被劫持；请使用静态链接（musl）版本重新采集"
                .to_string(),
        );
    }
    if !env_vars.is_empty() {
        warnings.push(format!(
            "采集器进程环境存在预加载类变量 {}；静态版本不受影响，动态版本结果不可信",
            env_vars.join(", ")
        ));
    }
    if let Some(p) = &target_preload {
        let libs: Vec<&str> = p.libraries.iter().map(|l| l.path.as_str()).collect();
        warnings.push(format!(
            "目标机 /etc/ld.so.preload 存在预加载配置（{}），可能通过动态链接器劫持进程输出，已采集预加载库哈希，请结合静态采集结果核验",
            libs.join(", ")
        ));
    }
    CollectorIntegrity {
        linkage,
        env_preload_vars: env_vars,
        target_ld_so_preload: target_preload,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn detects_preload_entries_from_fixture() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mini_root");
        let fs = RootFs::new(&root).unwrap();
        let pf = collect_target_preload(&fs).expect("夹具应存在 ld.so.preload");
        assert_eq!(pf.path, "/etc/ld.so.preload");
        assert_eq!(pf.libraries.len(), 1);
        assert_eq!(pf.libraries[0].path, "/tmp/rootkit.so");
        assert!(pf.libraries[0].exists);
        assert_eq!(pf.sha256.len(), 64);
    }

    #[test]
    fn missing_preload_returns_none() {
        let dir = std::env::temp_dir().join(format!("zhl-integrity-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let fs = RootFs::new(&dir).unwrap();
        assert!(collect_target_preload(&fs).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
