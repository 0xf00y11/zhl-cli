//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: systemd journal 文件原始副本采集与条目解析（线性扫描对象，提取调查相关字段）。

use crate::fsutil::{rfc3339_epoch, sanitize_name};
use crate::Ctx;
use anyhow::Result;
use std::io::Cursor;
use zhl_core::{JournalEntry, JournalFacts, JournalFileInfo, JournalStats};

const MAX_JOURNAL_FILE: u64 = 128 * 1024 * 1024;
const MAX_ENTRIES: usize = 50_000;
const MAX_FILES: usize = 16;

fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

pub struct Parsed {
    pub entries: Vec<JournalEntry>,
    pub stats: JournalStats,
}

fn parse_entry(b: &[u8], off: usize, size: usize, out: &mut Parsed, max_entries: usize) {
    let realtime = rd_u64(b, off + 24).unwrap_or(0);
    let items_end = off + size;
    let mut message: Option<String> = None;
    let mut hostname: Option<String> = None;
    let mut ident: Option<String> = None;
    let mut pid: Option<i64> = None;
    let mut unit: Option<String> = None;
    let mut o = off + 64;
    while o + 16 <= items_end && out.entries.len() < max_entries {
        let obj_off = match rd_u64(b, o) {
            Some(v) => v as usize,
            None => break,
        };
        o += 16;
        // DATA_OBJECT: 类型 1，对象头 16 字节 + 6 个 u64 字段 = 负载从 +64 开始
        if obj_off + 64 > b.len() || b[obj_off] != 1 {
            continue;
        }
        let osize = match rd_u64(b, obj_off + 8) {
            Some(s) if s >= 64 => s as usize,
            _ => continue,
        };
        if obj_off + osize > b.len() {
            continue;
        }
        let flags = b[obj_off + 1];
        let payload = &b[obj_off + 64..obj_off + osize];
        let owned;
        let pbytes: &[u8] = if flags & 0x1 != 0 {
            // OBJECT_COMPRESSED_XZ
            let mut d = Vec::new();
            match lzma_rs::xz_decompress(&mut Cursor::new(payload), &mut d) {
                Ok(_) => {
                    owned = d;
                    &owned
                }
                Err(_) => {
                    out.stats.decompress_errors += 1;
                    continue;
                }
            }
        } else if flags & 0x6 != 0 {
            // LZ4 / ZSTD 暂不支持
            out.stats.compressed_skipped += 1;
            continue;
        } else {
            payload
        };
        // 对象按 8 字节对齐，字符串负载尾部可能有 NUL 填充
        let trimmed = match pbytes.iter().position(|b| *b == 0) {
            Some(i) => &pbytes[..i],
            None => pbytes,
        };
        let text = String::from_utf8_lossy(trimmed);
        let (k, v) = match text.split_once('=') {
            Some(x) => x,
            None => continue,
        };
        match k {
            "MESSAGE" => message = Some(v.to_string()),
            "_HOSTNAME" => hostname = Some(v.to_string()),
            "SYSLOG_IDENTIFIER" | "_COMM" => {
                if ident.is_none() {
                    ident = Some(v.to_string())
                }
            }
            "_PID" => pid = v.parse().ok(),
            "_SYSTEMD_UNIT" | "UNIT" if unit.is_none() => unit = Some(v.to_string()),
            _ => {}
        }
    }
    if let Some(msg) = message {
        out.entries.push(JournalEntry {
            realtime: if realtime > 0 {
                Some(rfc3339_epoch((realtime / 1_000_000) as i64))
            } else {
                None
            },
            hostname,
            ident,
            pid,
            unit,
            message: msg,
        });
        out.stats.entries += 1;
    }
}

/// 线性扫描 journal 文件对象，提取 ENTRY_OBJECT 中调查相关字段
pub fn parse_journal_bytes(b: &[u8], max_entries: usize) -> Parsed {
    let mut out = Parsed {
        entries: Vec::new(),
        stats: JournalStats::default(),
    };
    if b.len() < 96 || &b[..8] != b"LPKSHHRH" {
        return out;
    }
    let header_size = match rd_u64(b, 88) {
        Some(v) if v >= 64 => v as usize,
        _ => return out,
    };
    let arena_size = rd_u64(b, 96).unwrap_or(0) as usize;
    let end = header_size.saturating_add(arena_size).min(b.len());
    let mut pos = header_size;
    while pos + 16 <= end && out.entries.len() < max_entries {
        let otype = b[pos];
        let size = match rd_u64(b, pos + 8) {
            Some(s) if s >= 16 && s % 8 == 0 => s as usize,
            _ => break,
        };
        if pos.checked_add(size).is_none_or(|e| e > end) {
            break;
        }
        if otype == 3 {
            parse_entry(b, pos, size, &mut out, max_entries);
        }
        pos += size;
    }
    out
}

fn walk_journal_dir(ctx: &mut Ctx, dir: &str, depth: usize, out: &mut Vec<String>) {
    if depth > 3 || out.len() >= MAX_FILES {
        return;
    }
    match ctx.fs.list_dir(dir) {
        Ok(names) => {
            for n in names {
                if out.len() >= MAX_FILES {
                    break;
                }
                let p = format!("{}/{}", dir.trim_end_matches('/'), n);
                if ctx.fs.is_dir(&p) {
                    walk_journal_dir(ctx, &p, depth + 1, out);
                } else if n.ends_with(".journal") {
                    out.push(p);
                }
            }
        }
        Err(e) => ctx.skip_io("journald", dir, &e),
    }
}

/// 采集 systemd journal：原始副本 + 解析条目
pub fn collect(ctx: &mut Ctx) -> Result<(JournalFacts, usize)> {
    let mut paths: Vec<String> = Vec::new();
    for base in ["/var/log/journal", "/run/log/journal"] {
        if ctx.fs.is_dir(base) {
            walk_journal_dir(ctx, base, 0, &mut paths);
        }
    }
    paths.sort();
    paths.dedup();
    if paths.len() > MAX_FILES {
        ctx.skip(
            "journald",
            "",
            format!("limit: journal 文件超过 {MAX_FILES} 个，仅解析前 {MAX_FILES} 个"),
        );
        paths.truncate(MAX_FILES);
    }

    let mut files: Vec<JournalFileInfo> = Vec::new();
    let mut entries: Vec<JournalEntry> = Vec::new();
    for path in paths {
        if entries.len() >= MAX_ENTRIES {
            break;
        }
        match ctx.fs.read_bytes(&path, MAX_JOURNAL_FILE) {
            Ok((bytes, truncated)) => {
                let raw_ref = format!("raw/journald/{}", sanitize_name(&path));
                if let Err(e) = ctx.out.write_bytes(&raw_ref, &bytes) {
                    ctx.skip("journald", &path, format!("write_raw_failed: {e:#}"));
                    continue;
                }
                let remaining = MAX_ENTRIES.saturating_sub(entries.len());
                let parsed = parse_journal_bytes(&bytes, remaining);
                entries.extend(parsed.entries);
                files.push(JournalFileInfo {
                    original_path: path,
                    raw_ref,
                    bytes: bytes.len() as u64,
                    truncated,
                    stats: parsed.stats,
                });
            }
            Err(e) => ctx.skip_io("journald", &path, &e),
        }
    }
    let count = entries.len();
    Ok((JournalFacts { files, entries }, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj_header(otype: u8, flags: u8, size: usize) -> Vec<u8> {
        let mut v = vec![0u8; 16];
        v[0] = otype;
        v[1] = flags;
        v[8..16].copy_from_slice(&(size as u64).to_le_bytes());
        v
    }

    fn data_obj(payload: &[u8], flags: u8) -> Vec<u8> {
        // journal 对象大小按 8 字节对齐
        let size = (64 + payload.len() + 7) & !7;
        let mut v = obj_header(1, flags, size);
        v.resize(64, 0);
        v.extend_from_slice(payload);
        v.resize(size, 0);
        v
    }

    fn entry_obj(realtime_usec: u64, items: &[(usize, u64)]) -> Vec<u8> {
        let size = 64 + items.len() * 16;
        let mut v = vec![0u8; size];
        v[0] = 3;
        v[8..16].copy_from_slice(&(size as u64).to_le_bytes());
        v[24..32].copy_from_slice(&realtime_usec.to_le_bytes());
        let mut o = 64;
        for (off, hash) in items {
            v[o..o + 8].copy_from_slice(&(*off as u64).to_le_bytes());
            v[o + 8..o + 16].copy_from_slice(&hash.to_le_bytes());
            o += 16;
        }
        v
    }

    const HEADER_SIZE: usize = 104;

    /// 构造：header_size=104，header[88..96]=104，header[96..104]=arena_size，其后为对象
    fn build_journal(data_payload: &[u8], data_flags: u8) -> Vec<u8> {
        let data = data_obj(data_payload, data_flags);
        let entry = entry_obj(1_700_000_000_000_000, &[(HEADER_SIZE, 0)]);
        let arena_size = data.len() + entry.len();
        let mut file = vec![0u8; HEADER_SIZE];
        file[..8].copy_from_slice(b"LPKSHHRH");
        file[88..96].copy_from_slice(&(HEADER_SIZE as u64).to_le_bytes());
        file[96..104].copy_from_slice(&(arena_size as u64).to_le_bytes());
        file.extend_from_slice(&data);
        file.extend_from_slice(&entry);
        file
    }

    #[test]
    fn parses_uncompressed_entry() {
        let file = build_journal(b"MESSAGE=hello world", 0);
        let parsed = parse_journal_bytes(&file, 10);
        assert_eq!(parsed.stats.entries, 1);
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].message, "hello world");
        assert_eq!(
            parsed.entries[0].realtime.as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
    }

    #[test]
    fn parses_xz_compressed_payload() {
        let payload = b"MESSAGE=xz compressed";
        let mut comp = Vec::new();
        lzma_rs::xz_compress(&mut Cursor::new(&payload[..]), &mut comp).unwrap();
        let file = build_journal(&comp, 0x1);
        let parsed = parse_journal_bytes(&file, 10);
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].message, "xz compressed");
    }

    #[test]
    fn counts_unsupported_compression() {
        let file = build_journal(b"xxxx", 0x4);
        let parsed = parse_journal_bytes(&file, 10);
        assert!(parsed.entries.is_empty());
        assert_eq!(parsed.stats.compressed_skipped, 1);
    }

    #[test]
    fn rejects_non_journal_bytes() {
        let parsed = parse_journal_bytes(b"not a journal file", 10);
        assert!(parsed.entries.is_empty());
    }
}
