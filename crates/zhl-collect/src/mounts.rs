//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 挂载信息采集（/proc/mounts），用于识别 /proc/<pid> 被 bind mount 隐藏等异常。

use crate::Ctx;
use anyhow::Result;
use zhl_core::{MountFacts, MountInfo};

const MAX_MOUNTS_FILE: u64 = 4 * 1024 * 1024;

/// 采集挂载信息
pub fn collect(ctx: &mut Ctx) -> Result<(MountFacts, usize)> {
    let text = match ctx.fs.read_lossy("/proc/mounts", MAX_MOUNTS_FILE) {
        Ok(t) => t,
        Err(e) => {
            ctx.skip_io("mounts", "/proc/mounts", &e);
            return Ok((MountFacts { mounts: Vec::new() }, 0));
        }
    };
    let mounts: Vec<MountInfo> = text
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            Some(MountInfo {
                source: f[0].to_string(),
                mount_point: f[1].to_string(),
                fs_type: f[2].to_string(),
                options: f[3].to_string(),
            })
        })
        .collect();
    let count = mounts.len();
    Ok((MountFacts { mounts }, count))
}
