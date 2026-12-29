//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: web 根目录下脚本文件内容副本采集（供 WebShell 内容规则扫描）。

use crate::fsutil::sanitize_name;
use crate::Ctx;
use anyhow::Result;
use std::fs;
use walkdir::WalkDir;
use zhl_core::{WebContentFacts, WebContentFile};

const MAX_SCRIPT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_FILES: usize = 5000;
const EXTS: &[&str] = &[
    ".php", ".php5", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi", ".pl", ".py",
    ".sh",
];

fn is_script(path: &str) -> bool {
    let l = path.to_lowercase();
    EXTS.iter().any(|e| l.ends_with(e))
}

/// 采集 web 脚本内容
pub fn collect(ctx: &mut Ctx, web_roots: &[String]) -> Result<(WebContentFacts, usize)> {
    let mut files: Vec<WebContentFile> = Vec::new();
    let mut roots: Vec<String> = Vec::new();
    for r in web_roots {
        if !roots.contains(r) {
            roots.push(r.clone());
        }
    }
    for root_abs in &roots {
        let base = ctx.fs.path(root_abs);
        if !base.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&base)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if files.len() >= MAX_FILES {
                ctx.skip(
                    "webcontent",
                    root_abs,
                    format!("limit: 已达 {MAX_FILES} 个文件上限"),
                );
                break;
            }
            let local = entry.path();
            if !entry.file_type().is_file() {
                continue;
            }
            let abs = match local.strip_prefix(ctx.fs.root()) {
                Ok(rel) => format!("/{}", rel.to_string_lossy()),
                Err(_) => local.to_string_lossy().into_owned(),
            };
            if !is_script(&abs) {
                continue;
            }
            let size = match fs::metadata(local) {
                Ok(m) => m.len(),
                Err(_) => continue,
            };
            if size == 0 || size > MAX_SCRIPT_BYTES {
                continue;
            }
            match ctx.fs.read_bytes(&abs, MAX_SCRIPT_BYTES) {
                Ok((bytes, truncated)) => {
                    let raw_ref = format!("raw/webcontent/{}", sanitize_name(&abs));
                    match ctx.out.write_bytes(&raw_ref, &bytes) {
                        Ok(_) => files.push(WebContentFile {
                            path: abs,
                            raw_ref,
                            size: bytes.len() as u64,
                            truncated,
                        }),
                        Err(e) => ctx.skip("webcontent", &abs, format!("write_raw_failed: {e:#}")),
                    }
                }
                Err(e) => ctx.skip_io("webcontent", &abs, &e),
            }
        }
    }
    let count = files.len();
    Ok((WebContentFacts { files }, count))
}
