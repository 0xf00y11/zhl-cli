//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 规则数据来源与许可证合规校验（rules/sources.json）。

use anyhow::{bail, Result};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

/// 允许随项目再分发的许可证白名单（SPDX 标识）
pub const ALLOWED_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "CC0-1.0",
];

#[derive(Debug, Deserialize)]
pub struct Sources {
    pub sources: Vec<SourceEntry>,
}

#[derive(Debug, Deserialize)]
pub struct SourceEntry {
    pub path: String,
    pub project: String,
    pub source_url: String,
    pub license: String,
    pub acquired_at: String,
    pub sha256: String,
}

fn collect_files(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        if p.is_dir() {
            collect_files(&p, base, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p));
        }
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String> {
    Ok(zhl_collect::fsutil_sha256_file(path)?)
}

/// 校验规则目录：data/ 下每个文件必须登记来源、允许的许可证与正确的 sha256
pub fn check_data(dir: &Path) -> Result<usize> {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_files(&dir.join("data"), dir, &mut files)?;
    files.sort();

    let sources_path = dir.join("sources.json");
    let sources: Sources = if sources_path.exists() {
        serde_json::from_str(&fs::read_to_string(&sources_path)?)
            .map_err(|e| anyhow::anyhow!("sources.json 解析失败: {e}"))?
    } else {
        Sources {
            sources: Vec::new(),
        }
    };
    if !files.is_empty() && !sources_path.exists() {
        bail!("规则目录存在 data/ 数据文件，但缺少 sources.json 来源登记文件");
    }

    let mut errors: Vec<String> = Vec::new();
    for (rel, path) in &files {
        let entry = sources.sources.iter().find(|s| s.path == *rel);
        let Some(entry) = entry else {
            errors.push(format!("{rel}: 未在 sources.json 登记来源与许可证"));
            continue;
        };
        for (field, val) in [
            ("project", &entry.project),
            ("source_url", &entry.source_url),
            ("license", &entry.license),
            ("acquired_at", &entry.acquired_at),
            ("sha256", &entry.sha256),
        ] {
            if val.trim().is_empty() {
                errors.push(format!("{rel}: 来源登记缺少必填字段 {field}"));
            }
        }
        if !ALLOWED_LICENSES.contains(&entry.license.as_str()) {
            errors.push(format!(
                "{rel}: 许可证 {} 不在允许清单内（{}），须人工确认授权",
                entry.license,
                ALLOWED_LICENSES.join("/")
            ));
        }
        match sha256_file(path) {
            Ok(actual) if actual.eq_ignore_ascii_case(entry.sha256.trim()) => {}
            Ok(actual) => errors.push(format!(
                "{rel}: sha256 不一致（登记 {}，实际 {actual}）",
                entry.sha256
            )),
            Err(e) => errors.push(format!("{rel}: 计算 sha256 失败: {e}")),
        }
    }
    for s in &sources.sources {
        if !files.iter().any(|(rel, _)| rel == &s.path) {
            errors.push(format!("sources.json 登记的 {} 在 data/ 下不存在", s.path));
        }
    }
    if !errors.is_empty() {
        bail!("规则数据合规校验失败：\n  - {}", errors.join("\n  - "));
    }
    Ok(files.len())
}

/// CLI 入口：执行校验并打印结果
pub fn run_check(dir: &Path) -> Result<()> {
    let n = check_data(dir)?;
    println!("规则数据合规校验通过：{n} 个数据文件均已完成来源/许可证/sha256 登记");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mut p = std::env::temp_dir();
        p.push(format!("zhl-rules-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(p.join("data")).unwrap();
        p
    }

    fn sha(path: &Path) -> String {
        zhl_collect::fsutil_sha256_file(path).unwrap()
    }

    #[test]
    fn empty_rules_dir_passes() {
        let dir = temp_dir("empty");
        fs::remove_dir_all(dir.join("data")).unwrap();
        assert_eq!(check_data(&dir).unwrap(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn registered_file_passes_and_bad_cases_fail() {
        let dir = temp_dir("ok");
        let data = dir.join("data/ports.txt");
        fs::write(&data, "4444 backdoor\n").unwrap();
        let entry = serde_json::json!({
            "path": "data/ports.txt", "project": "demo", "source_url": "https://example.invalid/p",
            "license": "MIT", "acquired_at": "2026-12-28", "sha256": sha(&data)
        });
        fs::write(
            dir.join("sources.json"),
            serde_json::to_string(&serde_json::json!({"sources":[entry]})).unwrap(),
        )
        .unwrap();
        assert_eq!(check_data(&dir).unwrap(), 1);

        // 许可证不在白名单
        let bad = fs::read_to_string(dir.join("sources.json"))
            .unwrap()
            .replace("MIT", "Proprietary");
        fs::write(dir.join("sources.json"), bad).unwrap();
        assert!(format!("{:#}", check_data(&dir).unwrap_err()).contains("许可证"));

        // 内容被篡改（sha256 不一致）
        let ok = fs::read_to_string(dir.join("sources.json"))
            .unwrap()
            .replace("Proprietary", "MIT");
        fs::write(dir.join("sources.json"), ok).unwrap();
        fs::write(&data, "tampered\n").unwrap();
        assert!(format!("{:#}", check_data(&dir).unwrap_err()).contains("sha256"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unregistered_data_file_fails() {
        let dir = temp_dir("unreg");
        fs::write(dir.join("data/x.txt"), "x").unwrap();
        assert!(check_data(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
