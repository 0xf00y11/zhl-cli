//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 套接字表、inode→进程映射、网卡状态采集（/proc/net 与 /sys/class/net）。

use crate::fsutil::RootFs;
use crate::processes::list_pids;
use crate::Ctx;
use anyhow::Result;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use zhl_core::{InterfaceInfo, NetworkFacts, SocketInfo};

const MAX_NET_FILE: u64 = 8 * 1024 * 1024;
const MAX_FDS_PER_PROC: usize = 2048;

fn decode_ipv4(hex: &str) -> Option<String> {
    if hex.len() != 8 {
        return None;
    }
    let word = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(word.to_le_bytes()).to_string())
}

fn decode_ipv6(hex: &str) -> Option<String> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    Some(Ipv6Addr::from(bytes).to_string())
}

fn decode_addr(proto: &str, field: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if proto.ends_with('6') {
        decode_ipv6(ip_hex)?
    } else {
        decode_ipv4(ip_hex)?
    };
    Some((ip, port))
}

fn tcp_state(code: &str) -> String {
    match code {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
    .to_string()
}

fn parse_net_line(proto: &str, line: &str) -> Option<SocketInfo> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 10 || !fields[0].ends_with(':') {
        return None;
    }
    let (local_ip, local_port) = decode_addr(proto, fields[1])?;
    let (remote_ip, remote_port) = decode_addr(proto, fields[2])?;
    let state_code = fields[3];
    let state = if proto.starts_with("tcp") {
        tcp_state(state_code)
    } else if remote_port != 0 {
        "ESTABLISHED".to_string()
    } else {
        "UNCONN".to_string()
    };
    let uid = fields[7].parse::<u32>().ok();
    let inode = fields[9].parse::<u64>().ok().filter(|v| *v != 0);
    Some(SocketInfo {
        proto: proto.to_string(),
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        state,
        inode,
        uid,
        pid: None,
        process: None,
    })
}

/// 扫描 /proc/<pid>/fd，建立 socket inode → (pid, comm) 映射
fn socket_pid_map(fs: &RootFs) -> HashMap<u64, (i64, String)> {
    let mut map: HashMap<u64, (i64, String)> = HashMap::new();
    for pid in list_pids(fs) {
        let comm = fs
            .read_lossy(&format!("/proc/{pid}/comm"), 1024)
            .unwrap_or_default()
            .trim()
            .to_string();
        let fds = match fs.list_dir(&format!("/proc/{pid}/fd")) {
            Ok(v) => v,
            Err(_) => continue,
        };
        for fd in fds.into_iter().take(MAX_FDS_PER_PROC) {
            let link = match fs.read_link(&format!("/proc/{pid}/fd/{fd}")) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(_) => continue,
            };
            if let Some(rest) = link.strip_prefix("socket:[") {
                if let Some(num) = rest.strip_suffix(']').and_then(|s| s.parse::<u64>().ok()) {
                    map.entry(num).or_insert((pid, comm.clone()));
                }
            }
        }
    }
    map
}

fn read_interfaces(fs: &RootFs) -> Vec<InterfaceInfo> {
    let names = match fs.list_dir("/sys/class/net") {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for name in names {
        let base = format!("/sys/class/net/{name}");
        let flags_hex = fs
            .read_lossy(&format!("{base}/flags"), 64)
            .unwrap_or_default();
        let flags = u32::from_str_radix(flags_hex.trim().trim_start_matches("0x"), 16).unwrap_or(0);
        let mac = fs
            .read_lossy(&format!("{base}/address"), 64)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let operstate = fs
            .read_lossy(&format!("{base}/operstate"), 64)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        out.push(InterfaceInfo {
            name,
            up: flags & 0x1 != 0,
            promisc: flags & 0x100 != 0,
            loopback: flags & 0x8 != 0,
            mac,
            operstate,
        });
    }
    out
}

/// 采集网络信息
pub fn collect(ctx: &mut Ctx) -> Result<(NetworkFacts, usize)> {
    let pid_map = socket_pid_map(&ctx.fs);
    let mut sockets: Vec<SocketInfo> = Vec::new();
    for (proto, path) in [
        ("tcp", "/proc/net/tcp"),
        ("tcp6", "/proc/net/tcp6"),
        ("udp", "/proc/net/udp"),
        ("udp6", "/proc/net/udp6"),
    ] {
        match ctx.fs.read_lossy(path, MAX_NET_FILE) {
            Ok(text) => {
                for line in text.lines().skip(1) {
                    if let Some(mut s) = parse_net_line(proto, line) {
                        if let Some(inode) = s.inode {
                            if let Some((pid, comm)) = pid_map.get(&inode) {
                                s.pid = Some(*pid);
                                s.process = Some(comm.clone());
                            }
                        }
                        sockets.push(s);
                    }
                }
            }
            Err(e) => ctx.skip_io("network", path, &e),
        }
    }
    let interfaces = read_interfaces(&ctx.fs);
    let count = sockets.len();
    Ok((
        NetworkFacts {
            sockets,
            interfaces,
        },
        count,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ipv4_little_endian() {
        assert_eq!(decode_ipv4("0100007F").unwrap(), "127.0.0.1");
        assert_eq!(decode_ipv4("00000000").unwrap(), "0.0.0.0");
    }

    #[test]
    fn decodes_ipv6_loopback() {
        let hex = "00000000000000000000000001000000";
        assert_eq!(decode_ipv6(hex).unwrap(), "::1");
    }

    #[test]
    fn parses_tcp_listen_line() {
        let line = "  0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 123456 1 0000000000000000 100 0 0 10 0";
        let s = parse_net_line("tcp", line).unwrap();
        assert_eq!(s.local_ip, "0.0.0.0");
        assert_eq!(s.local_port, 80);
        assert_eq!(s.state, "LISTEN");
        assert_eq!(s.inode, Some(123456));
    }
}
