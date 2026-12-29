//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 各采集域的事实数据结构（用户、进程、网络、持久化、服务、文件、日志）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePerm {
    pub path: String,
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAccount {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
    /// empty | locked | hash | unknown
    pub password_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedKey {
    pub user: String,
    pub path: String,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub comment: String,
    pub options: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserFacts {
    pub accounts: Vec<UserAccount>,
    pub groups: Vec<GroupEntry>,
    pub sudoers_lines: Vec<String>,
    pub authorized_keys: Vec<AuthorizedKey>,
    pub file_perms: Vec<FilePerm>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: i64,
    pub ppid: i64,
    pub comm: String,
    pub state: String,
    pub uid: Option<u32>,
    pub cmdline: Vec<String>,
    /// /proc/<pid>/environ（NUL 分隔，最多约 64KB；含 LD_PRELOAD 等检测证据）
    pub environ: Vec<String>,
    pub exe: Option<String>,
    pub exe_deleted: bool,
    pub cwd: Option<String>,
    pub netns: Option<String>,
    pub start_time: Option<String>,
    pub cpu_percent: Option<f64>,
    pub rss_kb: Option<u64>,
    pub threads: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessFacts {
    pub sampled: bool,
    pub sampling_ms: u64,
    /// 采样采用的 USER_HZ（现场取 sysconf，离线为分析机值）
    pub clock_ticks_per_sec: u32,
    /// 采样采用的页大小（KB）
    pub page_size_kb: u64,
    /// procfs hidepid 挂载选项（Some(n) 表示进程信息对非特权/跨用户隐藏）
    pub hidepid: Option<u32>,
    /// 采集到的进程所属网络命名空间（可见范围）
    pub netns_ids: Vec<String>,
    /// 采样窗口内已消失的短生命周期进程（现场采样）
    pub vanished_pids: Vec<i64>,
    /// /proc 目录中存在但 kill(pid,0) 返回 ESRCH 的 PID（隐藏进程/瞬时退出线索，仅现场采集）
    pub kill_invisible_pids: Vec<i64>,
    pub processes: Vec<ProcessInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketInfo {
    pub proto: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub inode: Option<u64>,
    pub uid: Option<u32>,
    pub pid: Option<i64>,
    pub process: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub up: bool,
    pub promisc: bool,
    pub loopback: bool,
    pub mac: Option<String>,
    pub operstate: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkFacts {
    pub sockets: Vec<SocketInfo>,
    pub interfaces: Vec<InterfaceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceItem {
    pub kind: String,
    pub path: String,
    pub exists: bool,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub link_target: Option<String>,
    /// 符号链接在 --root 内解析后的真实绝对路径
    pub resolved_target: Option<String>,
    pub size: Option<u64>,
    pub mtime: Option<String>,
    pub raw_ref: Option<String>,
    pub excerpt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceFacts {
    pub items: Vec<PersistenceItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMeta {
    pub path: String,
    pub size: u64,
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
    pub inode: u64,
    pub is_symlink: bool,
    pub link_target: Option<String>,
    pub setuid: bool,
    pub setgid: bool,
    pub mtime: Option<String>,
    pub ctime: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub kind: Option<String>,
    pub pid: i64,
    pub exe: Option<String>,
    pub cmdline: String,
    pub listen_ports: Vec<u16>,
    pub config_paths: Vec<String>,
    pub web_roots: Vec<String>,
    pub log_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogFile {
    pub original_path: String,
    pub raw_ref: String,
    pub bytes: u64,
    pub truncated: bool,
    pub sha256: String,
    /// 原始文件为 gzip 压缩，raw_ref 为解压后文本
    #[serde(default)]
    pub decompressed: bool,
}

/// systemd journal 解析条目（仅保留调查相关字段）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    pub realtime: Option<String>,
    pub hostname: Option<String>,
    pub ident: Option<String>,
    pub pid: Option<i64>,
    pub unit: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct JournalStats {
    pub entries: usize,
    pub compressed_skipped: usize,
    pub decompress_errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalFileInfo {
    pub original_path: String,
    pub raw_ref: String,
    pub bytes: u64,
    pub truncated: bool,
    pub stats: JournalStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalFacts {
    pub files: Vec<JournalFileInfo>,
    pub entries: Vec<JournalEntry>,
}

/// 挂载信息（用于识别 /proc 被 bind mount 隐藏等）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountInfo {
    pub source: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountFacts {
    pub mounts: Vec<MountInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogFacts {
    pub files: Vec<LogFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebContentFile {
    pub path: String,
    pub raw_ref: String,
    pub size: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebContentFacts {
    pub files: Vec<WebContentFile>,
}
