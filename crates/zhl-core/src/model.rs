//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 证据包清单、事件、检测发现的数据结构。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 证据包结构版本
pub const SCHEMA_VERSION: &str = "0.1";

/// 证据包清单（manifest.json）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: String,
    pub tool_version: String,
    pub collect_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub root: String,
    pub privileged: bool,
    pub host: HostInfo,
    pub coverage: Vec<CoverageItem>,
    pub skipped: Vec<SkippedItem>,
    pub skipped_truncated: bool,
    pub counts: BTreeMap<String, usize>,
    pub artifacts_sha256: BTreeMap<String, String>,
    /// 采集器自身可信性自检（静态链接、环境变量、目标机 ld.so.preload 等）
    pub collector_integrity: CollectorIntegrity,
}

/// 采集器链接方式
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Linkage {
    Static,
    Dynamic,
    Unknown,
}

/// 目标机 /etc/ld.so.preload 中列出的预加载库
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreloadLib {
    pub path: String,
    pub exists: bool,
    pub size: Option<u64>,
    pub sha256: Option<String>,
}

/// 目标机 /etc/ld.so.preload 采集结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreloadFile {
    pub path: String,
    pub content_excerpt: String,
    pub sha256: String,
    pub libraries: Vec<PreloadLib>,
}

/// 采集器可信性自检结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorIntegrity {
    pub linkage: Linkage,
    pub env_preload_vars: Vec<String>,
    pub target_ld_so_preload: Option<PreloadFile>,
    pub warnings: Vec<String>,
}

/// 采集域覆盖状态
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Complete,
    Partial,
    Failed,
}

/// 采集域覆盖情况
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageItem {
    pub domain: String,
    pub status: CoverageStatus,
    pub detail: String,
    pub count: usize,
}

/// 跳过项（无权限、缺失、越界、超限等），绝不可渲染为“无异常”
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedItem {
    pub domain: String,
    pub path: String,
    pub reason: String,
}

/// 主机基本信息
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: Option<String>,
    pub os_id: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub os_pretty: Option<String>,
    pub kernel_release: Option<String>,
    pub arch: String,
    pub boot_time: Option<String>,
    pub uptime_seconds: Option<f64>,
    pub timezone: Option<String>,
    pub container: Option<String>,
    pub virtualization: Option<String>,
    pub collected_at: String,
    pub clock: Option<ClockInfo>,
}

/// 主机时钟/NTP 同步证据（用于评估时间线的可信度）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClockInfo {
    pub adjtime: Option<String>,
    pub timesync_synchronized: bool,
    pub chrony_drift_present: bool,
    pub ntp_drift_present: bool,
    pub warnings: Vec<String>,
}

/// 事件实体
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Entity {
    Host(String),
    User(String),
    Ip(String),
    Process {
        pid: i64,
        start_time: Option<String>,
    },
    File {
        path: String,
        sha256: Option<String>,
    },
    Socket(String),
    Service(String),
    Unit(String),
    Account(String),
}

/// 事件类型
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    AuthFail,
    AuthSuccess,
    ProcessStart,
    SocketConnect,
    SocketListen,
    FileCreate,
    FileWrite,
    PersistenceChange,
    AccountChange,
    PackageInstall,
    CommandHistory,
    WebshellHit,
    Other(String),
}

/// 事件置信度：观测 / 解析 / 推断
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventConfidence {
    Observed,
    Parsed,
    Inferred,
}

/// 归一化事件
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub ts: Option<String>,
    pub source: String,
    pub kind: EventKind,
    pub actor: Option<Entity>,
    pub target: Option<Entity>,
    pub summary: String,
    pub raw_excerpt: String,
    pub confidence: EventConfidence,
}

/// 风险级别
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// 检测发现
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub check_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: EventConfidence,
    pub subject: Vec<Entity>,
    pub evidence: Vec<String>,
    pub observed_at: Option<String>,
    pub description: String,
    pub advice: String,
    pub references: Vec<String>,
    pub mitre: Vec<String>,
    pub source_rule: Option<String>,
}

/// 入侵报告（analyze 产物 / chain.json）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntrusionReport {
    pub schema_version: String,
    pub generated_at: String,
    pub collect_id: String,
    pub host_summary: String,
    pub findings: Vec<Finding>,
    pub timeline: Vec<TimelineItem>,
    pub entry_candidates: Vec<EntryCandidate>,
    pub chain: Vec<ChainNode>,
    pub hypotheses: Vec<String>,
    pub evidence_gaps: Vec<String>,
    pub coverage: Vec<CoverageItem>,
    pub collector_warnings: Vec<String>,
    pub ai_summary: Option<String>,
}

/// 时间线条目
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineItem {
    pub ts: Option<String>,
    pub source: String,
    pub kind: String,
    pub summary: String,
    pub evidence: String,
}

/// 入侵入口候选
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryCandidate {
    pub id: String,
    pub kind: String,
    pub source_ip: Option<String>,
    pub account: Option<String>,
    pub service: Option<String>,
    pub first_seen: Option<String>,
    pub evidence: Vec<String>,
    pub confidence: String,
}

/// 攻击链路节点
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainNode {
    pub seq: usize,
    pub ts: Option<String>,
    pub phase: String,
    pub title: String,
    pub evidence: Vec<String>,
    pub confidence: String,
}
