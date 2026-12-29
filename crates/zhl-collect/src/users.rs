//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 账户、口令状态、用户组、sudoers、授权公钥与敏感文件权限采集。

use crate::fsutil::sha256_hex;
use crate::Ctx;
use anyhow::Result;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use zhl_core::{AuthorizedKey, FilePerm, GroupEntry, UserAccount, UserFacts};

const MAX_TEXT: u64 = 4 * 1024 * 1024;

fn password_status(hash: Option<&String>) -> String {
    match hash {
        None => "unknown".to_string(),
        Some(h) if h.is_empty() => "empty".to_string(),
        Some(h) if h.starts_with('!') || h.starts_with('*') => "locked".to_string(),
        Some(_) => "hash".to_string(),
    }
}

fn is_key_type(token: &str) -> bool {
    token.starts_with("ssh-")
        || token.starts_with("ecdsa-sha2-")
        || token.starts_with("sk-ssh-")
        || token.starts_with("sk-ecdsa-")
}

/// 解析单行 authorized_keys（跳过空行与注释）
fn parse_key_line(line: &str, user: &str, path: &str) -> Option<AuthorizedKey> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let idx = tokens.iter().position(|t| is_key_type(t))?;
    if idx + 1 >= tokens.len() {
        return None;
    }
    let options = tokens[..idx].join(" ");
    let key_type = tokens[idx].to_string();
    let blob = tokens[idx + 1];
    let comment = tokens[idx + 2..].join(" ");
    Some(AuthorizedKey {
        user: user.to_string(),
        path: path.to_string(),
        key_type,
        fingerprint_sha256: sha256_hex(blob.as_bytes()),
        comment,
        options,
    })
}

/// 采集账户相关信息
pub fn collect(ctx: &mut Ctx) -> Result<(UserFacts, usize)> {
    let passwd_text = match ctx.fs.read_lossy("/etc/passwd", MAX_TEXT) {
        Ok(t) => t,
        Err(e) => {
            ctx.skip_io("users", "/etc/passwd", &e);
            String::new()
        }
    };
    let shadow_text = match ctx.fs.read_lossy("/etc/shadow", MAX_TEXT) {
        Ok(t) => t,
        Err(e) => {
            ctx.skip_io("users", "/etc/shadow", &e);
            String::new()
        }
    };
    let shadow_map: HashMap<String, String> = shadow_text
        .lines()
        .filter_map(|l| {
            let mut it = l.split(':');
            Some((it.next()?.to_string(), it.next()?.to_string()))
        })
        .collect();

    let mut accounts: Vec<UserAccount> = Vec::new();
    for line in passwd_text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let uid: u32 = match fields[2].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let gid: u32 = fields[3].parse().unwrap_or(0);
        accounts.push(UserAccount {
            name: fields[0].to_string(),
            uid,
            gid,
            gecos: fields[4].to_string(),
            home: fields[5].to_string(),
            shell: fields[6].to_string(),
            password_status: password_status(shadow_map.get(fields[0])),
        });
    }

    let group_text = match ctx.fs.read_lossy("/etc/group", MAX_TEXT) {
        Ok(t) => t,
        Err(e) => {
            ctx.skip_io("users", "/etc/group", &e);
            String::new()
        }
    };
    let groups: Vec<GroupEntry> = group_text
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 4 {
                return None;
            }
            let gid: u32 = fields[2].parse().ok()?;
            let members: Vec<String> = fields[3]
                .split(',')
                .filter(|m| !m.is_empty())
                .map(|m| m.to_string())
                .collect();
            Some(GroupEntry {
                name: fields[0].to_string(),
                gid,
                members,
            })
        })
        .collect();

    // sudoers 非注释配置行
    let mut sudoers_lines: Vec<String> = Vec::new();
    let mut sudo_paths: Vec<String> = vec!["/etc/sudoers".to_string()];
    if let Ok(names) = ctx.fs.list_dir("/etc/sudoers.d") {
        for n in names {
            sudo_paths.push(format!("/etc/sudoers.d/{n}"));
        }
    }
    for path in &sudo_paths {
        let (bytes, truncated) = match ctx.fs.read_bytes(path, MAX_TEXT) {
            Ok(v) => v,
            Err(e) => {
                if path == "/etc/sudoers" || e.kind() != std::io::ErrorKind::NotFound {
                    ctx.skip_io("users", path, &e);
                }
                continue;
            }
        };
        if truncated {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if sudoers_lines.len() < 500 {
                sudoers_lines.push(format!("{path}: {l}"));
            }
        }
    }

    // 各账户授权公钥
    let mut authorized_keys: Vec<AuthorizedKey> = Vec::new();
    let mut seen_key_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    for acc in &accounts {
        if !acc.home.starts_with('/') || acc.home == "/" {
            continue;
        }
        let key_path = format!("{}/.ssh/authorized_keys", acc.home.trim_end_matches('/'));
        if !seen_key_paths.insert(key_path.clone()) {
            continue;
        }
        let text = match ctx.fs.read_lossy(&key_path, MAX_TEXT) {
            Ok(t) => t,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    ctx.skip_io("users", &key_path, &e);
                }
                continue;
            }
        };
        for line in text.lines() {
            if let Some(k) = parse_key_line(line, &acc.name, &key_path) {
                authorized_keys.push(k);
            }
        }
    }

    // 敏感文件权限
    let mut file_perms: Vec<FilePerm> = Vec::new();
    for path in [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/sudoers",
    ] {
        let meta = match ctx.fs.symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound && path != "/etc/shadow" {
                    ctx.skip_io("users", path, &e);
                }
                continue;
            }
        };
        file_perms.push(FilePerm {
            path: path.to_string(),
            mode: format!("{:04o}", meta.mode() & 0o7777),
            uid: meta.uid(),
            gid: meta.gid(),
        });
    }

    let count = accounts.len() + groups.len() + authorized_keys.len() + sudoers_lines.len();
    Ok((
        UserFacts {
            accounts,
            groups,
            sudoers_lines,
            authorized_keys,
            file_perms,
        },
        count,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_key_with_options() {
        let line =
            r#"from="10.248.17.63" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyBlob nora@host-x"#;
        let key = parse_key_line(line, "nora", "/home/nora/.ssh/authorized_keys").unwrap();
        assert_eq!(key.key_type, "ssh-ed25519");
        assert_eq!(key.options, r#"from="10.248.17.63""#);
        assert_eq!(key.comment, "nora@host-x");
        assert_eq!(key.fingerprint_sha256.len(), 64);
    }

    #[test]
    fn skips_comment_and_garbage() {
        assert!(parse_key_line("# comment", "u", "/p").is_none());
        assert!(parse_key_line("", "u", "/p").is_none());
        assert!(parse_key_line("not a key", "u", "/p").is_none());
    }
}
