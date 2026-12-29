//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 确定性检测器：读取证据包事实，输出 Finding 与归一化 Event（不依赖 AI 与外部数据包）。

use aho_corasick::AhoCorasickBuilder;
use anyhow::Result;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use zhl_core::*;

const BRUTE_FAIL_THRESHOLD: usize = 20;
const MAX_WEB_HITS: usize = 20;

/// 规则数据（来自 --rules <dir>/data，缺失时使用内置最小集合）
struct Rules {
    ioc: Vec<String>,
    keywords: Vec<String>,
    ports: Vec<(u16, String)>,
    rootkit: Vec<(String, String)>,
    webshell: Vec<(String, Regex)>,
}

fn read_rule_lines(dir: &Path, name: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(dir.join("data").join(name)) else {
        return Vec::new();
    };
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

impl Rules {
    fn load(dir: Option<&Path>) -> Self {
        let mut r = Rules {
            ioc: read_rule_lines(dir.unwrap_or(Path::new("")), "ioc_strings.txt"),
            keywords: read_rule_lines(dir.unwrap_or(Path::new("")), "keywords.txt"),
            ports: read_rule_lines(dir.unwrap_or(Path::new("")), "ports.txt")
                .iter()
                .filter_map(|l| {
                    let mut it = l.splitn(2, char::is_whitespace);
                    let p: u16 = it.next()?.parse().ok()?;
                    Some((p, it.next().unwrap_or("可疑端口").trim().to_string()))
                })
                .collect(),
            rootkit: read_rule_lines(dir.unwrap_or(Path::new("")), "rootkit_paths.txt")
                .iter()
                .filter_map(|l| {
                    let (name, path) = l.split_once('|')?;
                    Some((name.trim().to_string(), path.trim().to_string()))
                })
                .collect(),
            webshell: read_rule_lines(dir.unwrap_or(Path::new("")), "webshell_patterns.txt")
                .iter()
                .filter_map(|l| {
                    let (name, pat) = l.split_once('|')?;
                    Regex::new(pat.trim())
                        .ok()
                        .map(|re| (name.trim().to_string(), re))
                })
                .collect(),
        };
        if r.keywords.is_empty() {
            r.keywords = [
                "minerd",
                "xmrig",
                "kinsing",
                "kdevtmpfsi",
                "watchbog",
                "kworkerds",
                "stratum+tcp",
                "--donate-level",
                "masscan",
                "sqlmap",
                "hydra",
                "aircrack",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
        }
        if r.ports.is_empty() {
            r.ports = vec![
                (4444, "常见反弹shell端口".into()),
                (5555, "常见后门端口".into()),
                (6666, "IRC bot/后门端口".into()),
                (6667, "IRC bot/后门端口".into()),
                (6668, "IRC bot/后门端口".into()),
                (6669, "IRC bot/后门端口".into()),
                (31337, "历史后门端口".into()),
                (1337, "常见后门端口".into()),
                (9001, "常见代理/后门端口".into()),
            ];
        }
        if r.ioc.is_empty() {
            r.ioc = [
                "stratum+tcp://",
                "/dev/tcp/",
                "LD_PRELOAD=",
                "base64 -d",
                "base64 --decode",
                "chmod +s",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
        }
        r
    }
}

/// 解析 syslog 风格时间戳（"Dec 20 03:12:41"），年份按采集时间推断并在跨年月份回退
fn parse_syslog_ts(line: &str, collect_year: i32, collect_month: u32) -> Option<String> {
    let t = line.trim_start();
    let mut parts = t.split_whitespace();
    let mon_s = parts.next()?;
    let day: u32 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == mon_s)? as u32
        + 1;
    if mon > collect_month {
        // 年份回退到上一年
    }
    let year = if mon > collect_month {
        collect_year - 1
    } else {
        collect_year
    };
    Some(format!("{year:04}-{mon:02}-{day:02}T{time}Z"))
}

/// 解析 web 访问日志时间戳 "[20/Dec/2026:03:12:41 +0000]"
fn parse_access_ts(line: &str) -> Option<String> {
    let start = line.find('[')? + 1;
    let end = line[start..].find(']')? + start;
    let inner = &line[start..end];
    let dt = DateTime::parse_from_str(inner, "%d/%b/%Y:%H:%M:%S %z").ok()?;
    Some(
        dt.with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
}

/// 检测输出
#[derive(Debug, Clone, Default)]
pub struct DetectOutput {
    pub findings: Vec<Finding>,
    pub events: Vec<Event>,
    pub stats: BTreeMap<String, usize>,
}

fn read_facts<T: DeserializeOwned>(pack: &Path, rel: &str) -> Option<T> {
    let text = fs::read_to_string(pack.join(rel)).ok()?;
    serde_json::from_str(&text).ok()
}

fn read_ndjson<T: DeserializeOwned>(pack: &Path, rel: &str) -> Vec<T> {
    fs::read_to_string(pack.join(rel))
        .map(|t| {
            t.lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        })
        .unwrap_or_default()
}

struct Ctx {
    findings: Vec<Finding>,
    events: Vec<Event>,
    stats: BTreeMap<String, usize>,
}

impl Ctx {
    #[allow(clippy::too_many_arguments)]
    fn finding(
        &mut self,
        check_id: &str,
        title: &str,
        severity: Severity,
        confidence: EventConfidence,
        subject: Vec<Entity>,
        observed_at: Option<String>,
        description: String,
        evidence: Vec<String>,
    ) -> String {
        let id = format!("F-{:04}", self.findings.len() + 1);
        *self.stats.entry(check_id.to_string()).or_insert(0) += 1;
        self.findings.push(Finding {
            id: id.clone(),
            check_id: check_id.to_string(),
            title: title.to_string(),
            severity,
            confidence,
            subject,
            evidence,
            observed_at,
            description,
            advice: advice_for(check_id).to_string(),
            references: Vec::new(),
            mitre: Vec::new(),
            source_rule: None,
        });
        id
    }

    #[allow(clippy::too_many_arguments)]
    fn event(
        &mut self,
        kind: EventKind,
        source: &str,
        ts: Option<String>,
        actor: Option<Entity>,
        target: Option<Entity>,
        summary: String,
        raw_excerpt: String,
    ) -> String {
        let id = format!("E-{:04}", self.events.len() + 1);
        self.events.push(Event {
            id: id.clone(),
            ts,
            source: source.to_string(),
            kind,
            actor,
            target,
            summary,
            raw_excerpt,
            confidence: EventConfidence::Parsed,
        });
        id
    }
}

/// 处置建议只做取证优先的提示，不给出直接执行的破坏性命令
pub fn advice_for(check_id: &str) -> &'static str {
    match check_id {
        "persistence.ld_so_preload" => {
            "先备份 /etc/ld.so.preload 与所指共享库并计算哈希，再评估移除；移除前记录所有依赖进程。"
        }
        "persistence.cron_suspicious" | "persistence.alias_hijack" => {
            "固定 cron/配置文件原件与时间戳，核对创建时间与入口事件，再决定清理。"
        }
        "process.reverse_shell" | "process.suspicious_name" => {
            "先保存 /proc/<pid>（命令行、exe、fd、maps）与网络连接证据，再结束进程。"
        }
        "process.exe_deleted" | "process.ld_preload_env" => {
            "保存进程环境与内存镜像后再处理；确认是否为合法升级后的残留进程。"
        }
        "logs.ssh_brute_success" => {
            "立即固定认证日志，重置相关账号凭据并排查 authorized_keys，封禁来源 IP 前先留存证据。"
        }
        "logs.ssh_brute_force" => "结合成功登录记录判断是否被突破；核对同一 IP 的 Accept 事件。",
        "logs.web_script_post" | "files.hidden_dotdot" => {
            "固定文件原件、哈希与访问日志，确认脚本用途后再隔离处置。"
        }
        "files.setuid_tmp" => "保存文件哈希与属主信息，确认来源后移除 setuid/setgid 位或隔离文件。",
        "users.uid0_extra" | "users.empty_password" => {
            "核对账号来源与最近登录记录，固定 passwd/shadow 原件后再禁用账号。"
        }
        "network.suspicious_port" => "关联对应进程与启动来源，保存连接记录后处置。",
        "process.hidden_pid" | "mounts.proc_mount" => {
            "记录 /proc 挂载信息与隐藏 PID，优先做内存取证，再卸载异常 bind mount。"
        }
        _ => "保留原始证据（文件哈希、时间戳、日志原文），人工复核后按流程处置。",
    }
}

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("内置正则必须合法")
}

fn is_script_ext(path: &str) -> bool {
    let lower = path.to_lowercase();
    let p = lower.split('?').next().unwrap_or(&lower);
    [
        ".php", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".do", ".action",
    ]
    .iter()
    .any(|e| p.ends_with(e))
}

/// 执行全部确定性检测
pub fn detect(pack: &Path) -> Result<DetectOutput> {
    detect_with_rules(pack, None)
}

/// 使用指定规则目录执行检测
pub fn detect_with_rules(pack: &Path, rules_dir: Option<&Path>) -> Result<DetectOutput> {
    let rules = Rules::load(rules_dir);
    let manifest: Manifest =
        serde_json::from_str(&fs::read_to_string(pack.join("manifest.json"))?)?;
    let collect_year: i32 = manifest
        .finished_at
        .get(0..4)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2026);
    let collect_month: u32 = manifest
        .finished_at
        .get(5..7)
        .and_then(|s| s.parse().ok())
        .unwrap_or(12);
    let mut cx = Ctx {
        findings: Vec::new(),
        events: Vec::new(),
        stats: BTreeMap::new(),
    };

    // ---------- 采集器完整性：目标机 ld.so.preload ----------
    if let Some(pf) = &manifest.collector_integrity.target_ld_so_preload {
        if !pf.libraries.is_empty() {
            let ev: Vec<String> = pf
                .libraries
                .iter()
                .map(|l| {
                    format!(
                        "{} exists={} sha256={}",
                        l.path,
                        l.exists,
                        l.sha256.as_deref().unwrap_or("unknown")
                    )
                })
                .collect();
            cx.finding(
                "persistence.ld_so_preload",
                "ld.so.preload 预加载劫持配置",
                Severity::Critical,
                EventConfidence::Observed,
                vec![Entity::File {
                    path: "/etc/ld.so.preload".into(),
                    sha256: Some(pf.sha256.clone()),
                }],
                None,
                format!(
                    "目标机 /etc/ld.so.preload 非空，动态链接进程启动时将强制加载: {}",
                    pf.content_excerpt.trim()
                ),
                ev,
            );
        }
    }

    // ---------- 用户与账号 ----------
    if let Some(users) = read_facts::<UserFacts>(pack, "facts/users.json") {
        for acc in &users.accounts {
            if acc.uid == 0 && acc.name != "root" {
                cx.finding(
                    "users.uid0_extra",
                    "额外的 UID 0 特权账户",
                    Severity::High,
                    EventConfidence::Parsed,
                    vec![Entity::Account(acc.name.clone())],
                    None,
                    format!(
                        "账户 {} 具有 UID 0 权限（home={} shell={}）",
                        acc.name, acc.home, acc.shell
                    ),
                    vec![format!(
                        "uid={} gid={} password_status={}",
                        acc.uid, acc.gid, acc.password_status
                    )],
                );
            }
            if acc.password_status == "empty" {
                cx.finding(
                    "users.empty_password",
                    "空口令账户",
                    Severity::Critical,
                    EventConfidence::Parsed,
                    vec![Entity::Account(acc.name.clone())],
                    None,
                    format!("账户 {} 的 shadow 口令字段为空（可无口令登录）", acc.name),
                    vec![format!("shell={} home={}", acc.shell, acc.home)],
                );
            }
        }
        for line in &users.sudoers_lines {
            if line.contains("NOPASSWD") {
                cx.finding(
                    "users.sudo_nopasswd",
                    "sudoers 免密提权配置",
                    Severity::Medium,
                    EventConfidence::Parsed,
                    vec![Entity::File {
                        path: line
                            .split(':')
                            .next()
                            .unwrap_or("/etc/sudoers")
                            .trim()
                            .into(),
                        sha256: None,
                    }],
                    None,
                    format!("sudoers 存在 NOPASSWD 配置: {line}"),
                    vec![line.clone()],
                );
            }
        }
        for perm in &users.file_perms {
            let shadow_like = ["/etc/shadow", "/etc/gshadow"];
            if shadow_like.contains(&perm.path.as_str()) {
                let m = u32::from_str_radix(perm.mode.trim(), 8).unwrap_or(0);
                if m & 0o007 != 0 {
                    cx.finding(
                        "users.shadow_perm",
                        "口令文件权限过宽",
                        Severity::High,
                        EventConfidence::Parsed,
                        vec![Entity::File {
                            path: perm.path.clone(),
                            sha256: None,
                        }],
                        None,
                        format!(
                            "{} 权限 {} 对其他用户可读/写（uid={} gid={}）",
                            perm.path, perm.mode, perm.uid, perm.gid
                        ),
                        vec![format!("mode={}", perm.mode)],
                    );
                }
            }
        }
    }

    // ---------- 持久化位置 ----------
    let shell_rx = rx(
        r"(?i)(/dev/tcp/|bash\s+-i|sh\s+-i|nc\s+(-[a-z]*e)\s|ncat\s+.*-e\s|socat\s+.*exec|python[0-9.]*\s+-c\s+.*socket|perl\s+-e\s+.*socket|base64\s+(-d|--decode)|curl\s+[^|;]*\|\s*(ba|z)?sh|wget\s+[^|;]*\|\s*(ba|z)?sh|mkfifo\s+.*&&)",
    );
    let alias_rx = rx(
        r"(?m)^\s*alias\s+(ps|netstat|ss|ls|find|grep|ssh|wget|curl|iptables|who|last|top|ifconfig|kill|lsattr|chattr)\s*=",
    );
    if let Some(pers) = read_facts::<PersistenceFacts>(pack, "facts/persistence.json") {
        for item in &pers.items {
            let Some(excerpt) = &item.excerpt else {
                continue;
            };
            if item.kind == "cron" {
                let hits: Vec<&str> = excerpt
                    .lines()
                    .filter(|l| !l.trim().starts_with('#') && shell_rx.is_match(l))
                    .collect();
                if !hits.is_empty() {
                    cx.finding(
                        "persistence.cron_suspicious",
                        "cron 中存在反弹/下载执行类配置",
                        Severity::High,
                        EventConfidence::Parsed,
                        vec![Entity::File {
                            path: item.path.clone(),
                            sha256: None,
                        }],
                        item.mtime.clone(),
                        format!("{} 中存在可疑定时任务内容", item.path),
                        hits.iter().take(5).map(|s| s.trim().to_string()).collect(),
                    );
                }
            }
            if item.kind == "profile" && alias_rx.is_match(excerpt) {
                let hits: Vec<String> = excerpt
                    .lines()
                    .filter(|l| alias_rx.is_match(l))
                    .map(|s| s.trim().to_string())
                    .take(5)
                    .collect();
                cx.finding(
                    "persistence.alias_hijack",
                    "shell 配置中存在系统命令 alias 劫持",
                    Severity::Medium,
                    EventConfidence::Parsed,
                    vec![Entity::File {
                        path: item.path.clone(),
                        sha256: None,
                    }],
                    item.mtime.clone(),
                    format!("{} 中存在可疑 alias 设置", item.path),
                    hits,
                );
            }
            if item.kind == "ld-preload" && item.path == "/etc/ld.so.preload" {
                // 已在采集器完整性中作为 finding 输出，这里不重复
            }
        }
    }

    // ---------- 进程 ----------
    if let Some(procs) = read_facts::<ProcessFacts>(pack, "facts/processes.json") {
        let suspicious_rx = rx(
            r"(?i)(minerd|xmrig|kinsing|kdevtmpfsi|watchbog|kworkerds|stratum\+tcp|--donate-level|masscan|sqlmap|hydra|aircrack)",
        );
        for p in &procs.processes {
            let cmd = p.cmdline.join(" ");
            let subj = vec![Entity::Process {
                pid: p.pid,
                start_time: p.start_time.clone(),
            }];
            if shell_rx.is_match(&cmd) {
                cx.finding(
                    "process.reverse_shell",
                    "进程命令行命中反弹 shell 特征",
                    Severity::Critical,
                    EventConfidence::Parsed,
                    subj.clone(),
                    p.start_time.clone(),
                    format!("PID {} ({}) 命令行疑似反弹 shell", p.pid, p.comm),
                    vec![cmd.clone()],
                );
            }
            if suspicious_rx.is_match(&cmd) || suspicious_rx.is_match(&p.comm) {
                cx.finding(
                    "process.suspicious_name",
                    "进程命中可疑工具/挖矿关键词",
                    Severity::Medium,
                    EventConfidence::Parsed,
                    subj.clone(),
                    p.start_time.clone(),
                    format!("PID {} ({}) 命中可疑关键词", p.pid, p.comm),
                    vec![cmd.clone()],
                );
            }
            if p.exe_deleted {
                cx.finding(
                    "process.exe_deleted",
                    "运行中进程的可执行文件已被删除",
                    Severity::Medium,
                    EventConfidence::Parsed,
                    subj.clone(),
                    p.start_time.clone(),
                    format!(
                        "PID {} ({}) 的 exe 已被删除（可能是内存/临时落地后自删）",
                        p.pid, p.comm
                    ),
                    vec![cmd.clone()],
                );
            }
            if let Some(env) = p.environ.iter().find(|e| e.starts_with("LD_PRELOAD=")) {
                cx.finding(
                    "process.ld_preload_env",
                    "进程环境变量存在 LD_PRELOAD",
                    Severity::High,
                    EventConfidence::Observed,
                    subj.clone(),
                    p.start_time.clone(),
                    format!("PID {} ({}) 环境包含 {env}", p.pid, p.comm),
                    vec![env.clone(), cmd.clone()],
                );
            }
        }
    }
    // 隐藏进程线索：/proc/<pid> 目录存在但读取失败；以及 /proc/<pid> 被挂载覆盖
    let proc_pid_rx = rx(r"^/proc/[0-9]+$");
    for s in &manifest.skipped {
        if s.domain == "processes"
            && proc_pid_rx.is_match(&s.path)
            && s.reason.starts_with("unreadable:")
        {
            cx.finding(
                "process.hidden_pid",
                "/proc 中存在不可读的进程目录",
                Severity::High,
                EventConfidence::Inferred,
                vec![Entity::File {
                    path: s.path.clone(),
                    sha256: None,
                }],
                None,
                format!(
                    "{} 存在于 /proc 但无法读取进程信息（可能被隐藏、已退出或无权限）: {}",
                    s.path, s.reason
                ),
                vec![s.reason.clone()],
            );
        }
    }
    if let Some(mounts) = read_facts::<MountFacts>(pack, "facts/mounts.json") {
        for m in &mounts.mounts {
            if proc_pid_rx.is_match(&m.mount_point) {
                cx.finding(
                    "mounts.proc_mount",
                    "/proc/<pid> 被异常挂载覆盖（隐藏进程手法）",
                    Severity::Critical,
                    EventConfidence::Observed,
                    vec![Entity::File {
                        path: m.mount_point.clone(),
                        sha256: None,
                    }],
                    None,
                    format!(
                        "{} 挂载点被 {} ({}) 覆盖，经典隐藏进程手法",
                        m.mount_point, m.source, m.fs_type
                    ),
                    vec![format!(
                        "source={} fs_type={} options={}",
                        m.source, m.fs_type, m.options
                    )],
                );
            }
        }
    }

    if let Some(procs) = read_facts::<ProcessFacts>(pack, "facts/processes.json") {
        for pid in &procs.kill_invisible_pids {
            cx.finding(
                "process.hidden_pid_kill",
                "/proc 目录存在但 kill(pid,0) 返回 ESRCH（疑似隐藏进程）",
                Severity::High,
                EventConfidence::Inferred,
                vec![Entity::Process {
                    pid: *pid,
                    start_time: None,
                }],
                None,
                format!(
                    "PID {pid} 在 /proc 目录中存在但内核报告不存在（可能被挂载隐藏或刚好退出）"
                ),
                vec!["kill(pid,0)=ESRCH".to_string()],
            );
        }
    }

    // ---------- 网络 ----------
    if let Some(net) = read_facts::<NetworkFacts>(pack, "facts/network.json") {
        for i in &net.interfaces {
            if i.promisc {
                cx.finding(
                    "network.promisc",
                    "网卡开启混杂模式",
                    Severity::Medium,
                    EventConfidence::Parsed,
                    vec![Entity::Host(i.name.clone())],
                    None,
                    format!("网卡 {} 处于混杂模式，可能用于流量嗅探", i.name),
                    vec![format!("mac={}", i.mac.as_deref().unwrap_or("unknown"))],
                );
            }
        }
        for s in &net.sockets {
            if s.state == "ESTABLISHED" {
                if let Some((_, desc)) = rules.ports.iter().find(|(p, _)| *p == s.remote_port) {
                    cx.finding(
                        "network.suspicious_port",
                        "外联使用可疑端口",
                        Severity::Medium,
                        EventConfidence::Parsed,
                        vec![Entity::Socket(format!(
                            "{}:{}->{}:{}",
                            s.local_ip, s.local_port, s.remote_ip, s.remote_port
                        ))],
                        None,
                        format!(
                            "连接 {}:{} -> {}:{} 命中可疑端口（{}）",
                            s.local_ip, s.local_port, s.remote_ip, s.remote_port, desc
                        ),
                        vec![format!(
                            "process={} pid={:?}",
                            s.process.as_deref().unwrap_or("unknown"),
                            s.pid
                        )],
                    );
                }
            }
        }
    }

    // ---------- 文件元数据 ----------
    let files: Vec<FileMeta> = read_ndjson(pack, "facts/files.ndjson");
    for f in &files {
        let name = f.path.rsplit('/').next().unwrap_or("");
        if name.starts_with("..") && name.len() > 2 {
            cx.finding(
                "files.hidden_dotdot",
                "可疑隐藏命名文件（.. 前缀）",
                Severity::Medium,
                EventConfidence::Parsed,
                vec![Entity::File {
                    path: f.path.clone(),
                    sha256: f.sha256.clone(),
                }],
                f.mtime.clone(),
                format!("{} 以 .. 开头，常见于隐藏文件手法", f.path),
                vec![format!("mode={} size={}", f.mode, f.size)],
            );
        }
        let tmp = ["/tmp/", "/var/tmp/", "/dev/shm/"];
        if (f.setuid || f.setgid) && tmp.iter().any(|t| f.path.starts_with(t)) {
            cx.finding(
                "files.setuid_tmp",
                "临时目录中存在 setuid/setgid 文件",
                Severity::High,
                EventConfidence::Parsed,
                vec![Entity::File {
                    path: f.path.clone(),
                    sha256: f.sha256.clone(),
                }],
                f.mtime.clone(),
                format!(
                    "{} 位于临时目录且带 setuid={} setgid={}",
                    f.path, f.setuid, f.setgid
                ),
                vec![format!("mode={} uid={} gid={}", f.mode, f.uid, f.gid)],
            );
        }
    }

    // ---------- 日志：SSH 爆破/成功、Web 脚本 POST ----------
    let ssh_fail_rx = rx(r"Failed password for (?:invalid user )?(\S+) from ([0-9A-Fa-f:.]+)");
    let ssh_ok_rx = rx(r"Accepted (?:password|publickey) for (\S+) from ([0-9A-Fa-f:.]+)");
    let mut fail_counts: HashMap<String, usize> = HashMap::new();
    let mut fail_sample: HashMap<String, String> = HashMap::new();
    let mut accepted: Vec<(String, String, String, Option<String>)> = Vec::new();

    let scan_ssh_text = |text: &str,
                         source: &str,
                         default_ts: Option<String>,
                         accepted: &mut Vec<(String, String, String, Option<String>)>,
                         fail_counts: &mut HashMap<String, usize>,
                         fail_sample: &mut HashMap<String, String>| {
        for line in text.lines() {
            let ts =
                parse_syslog_ts(line, collect_year, collect_month).or_else(|| default_ts.clone());
            if let Some(c) = ssh_fail_rx.captures(line) {
                let ip = c.get(2).map(|m| m.as_str().to_string()).unwrap_or_default();
                *fail_counts.entry(ip.clone()).or_insert(0) += 1;
                fail_sample
                    .entry(ip)
                    .or_insert_with(|| line.trim().chars().take(300).collect());
            }
            if let Some(c) = ssh_ok_rx.captures(line) {
                let user = c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default();
                let ip = c.get(2).map(|m| m.as_str().to_string()).unwrap_or_default();
                accepted.push((ip, user, source.to_string(), ts));
            }
        }
    };

    if let Some(logs) = read_facts::<LogFacts>(pack, "facts/logs.json") {
        for lf in &logs.files {
            let name = lf.original_path.to_lowercase();
            if name.contains("secure") || name.contains("auth.log") {
                if let Ok(text) = fs::read_to_string(pack.join(&lf.raw_ref)) {
                    scan_ssh_text(
                        &text,
                        &lf.original_path,
                        None,
                        &mut accepted,
                        &mut fail_counts,
                        &mut fail_sample,
                    );
                }
            }
        }
        let mut web_hits = 0usize;
        for lf in &logs.files {
            let name = lf.original_path.to_lowercase();
            if !(name.contains("access.log") || name.contains("nginx") || name.contains("apache")) {
                continue;
            }
            let Ok(text) = fs::read_to_string(pack.join(&lf.raw_ref)) else {
                continue;
            };
            for line in text.lines() {
                if web_hits >= MAX_WEB_HITS {
                    break;
                }
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 9 {
                    continue;
                }
                let method = f[5].trim_matches('"');
                let path = f[6];
                let status = f[8];
                if method == "POST" && status == "200" && is_script_ext(path) {
                    let ip = f[0].to_string();
                    let ts = parse_access_ts(line);
                    web_hits += 1;
                    let eid = cx.event(
                        EventKind::WebshellHit,
                        &lf.original_path,
                        ts,
                        Some(Entity::Ip(ip.clone())),
                        Some(Entity::File {
                            path: path.to_string(),
                            sha256: None,
                        }),
                        format!("POST {path} -> 200（来源 {ip}）"),
                        line.trim().chars().take(300).collect(),
                    );
                    cx.finding(
                        "logs.web_script_post",
                        "Web 访问日志存在脚本路径的 POST 200 请求",
                        Severity::Medium,
                        EventConfidence::Inferred,
                        vec![
                            Entity::Ip(ip.clone()),
                            Entity::File {
                                path: path.to_string(),
                                sha256: None,
                            },
                        ],
                        None,
                        format!(
                            "{} 记录到 {ip} POST {path} 返回 200（{eid}）",
                            lf.original_path
                        ),
                        vec![line.trim().chars().take(300).collect()],
                    );
                }
            }
        }
    }
    // journald 中的认证记录同样参与统计
    if let Some(jd) = read_facts::<JournalFacts>(pack, "facts/journald.json") {
        for e in &jd.entries {
            if e.message.contains("Failed password") || e.message.contains("Accepted ") {
                let msg = e.message.clone();
                scan_ssh_text(
                    &msg,
                    "journald",
                    e.realtime.clone(),
                    &mut accepted,
                    &mut fail_counts,
                    &mut fail_sample,
                );
            }
        }
    }
    let mut accepted_ips: HashMap<String, (String, Option<String>)> = HashMap::new();
    for (ip, user, _src, ts) in &accepted {
        accepted_ips
            .entry(ip.clone())
            .or_insert_with(|| (user.clone(), ts.clone()));
    }
    let mut fail_sorted: Vec<(String, usize)> =
        fail_counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
    fail_sorted.sort();
    for (ip, count) in &fail_sorted {
        if *count >= BRUTE_FAIL_THRESHOLD {
            cx.finding(
                "logs.ssh_brute_force",
                "SSH 口令爆破行为",
                Severity::High,
                EventConfidence::Parsed,
                vec![Entity::Ip(ip.clone())],
                None,
                format!("来源 {ip} 的 SSH 失败登录 {count} 次（阈值 {BRUTE_FAIL_THRESHOLD}）"),
                vec![fail_sample.get(ip).cloned().unwrap_or_default()],
            );
            if let Some((user, ts)) = accepted_ips.get(ip) {
                let eid = cx.event(
                    EventKind::AuthSuccess,
                    "auth-log",
                    ts.clone(),
                    Some(Entity::Ip(ip.clone())),
                    Some(Entity::User(user.clone())),
                    format!("爆破后成功登录：{ip} -> {user}"),
                    format!("失败 {count} 次后出现来自 {ip} 对 {user} 的成功登录"),
                );
                cx.finding(
                    "logs.ssh_brute_success",
                    "SSH 爆破后成功登录（疑似入口）",
                    Severity::Critical,
                    EventConfidence::Parsed,
                    vec![Entity::Ip(ip.clone()), Entity::User(user.clone())],
                    ts.clone(),
                    format!("来源 {ip} 在 {count} 次失败后成功登录账号 {user}（{eid}）"),
                    vec![
                        fail_sample.get(ip).cloned().unwrap_or_default(),
                        format!("accepted_user={user}"),
                    ],
                );
            }
        }
    }
    for (ip, user, src, ts) in &accepted {
        if !fail_counts.contains_key(ip) {
            cx.event(
                EventKind::AuthSuccess,
                src,
                ts.clone(),
                Some(Entity::Ip(ip.clone())),
                Some(Entity::User(user.clone())),
                format!("登录成功：{ip} -> {user}"),
                format!("Accepted {user} from {ip}"),
            );
        }
    }

    // ---------- Rootkit 特征路径 ----------
    let mut all_paths: HashSet<String> = files.iter().map(|f| f.path.clone()).collect();
    if let Some(pers) = read_facts::<PersistenceFacts>(pack, "facts/persistence.json") {
        for it in &pers.items {
            all_paths.insert(it.path.clone());
        }
    }
    if let Some(wc) = read_facts::<WebContentFacts>(pack, "facts/webcontent.json") {
        for w in &wc.files {
            all_paths.insert(w.path.clone());
        }
    }
    for (name, path) in &rules.rootkit {
        if let Some(fp) = all_paths
            .iter()
            .find(|fp| *fp == path || fp.starts_with(&format!("{path}/")))
        {
            cx.finding(
                "rootkit.path",
                &format!("命中 rootkit 特征路径: {name}"),
                Severity::High,
                EventConfidence::Parsed,
                vec![Entity::File {
                    path: fp.clone(),
                    sha256: None,
                }],
                None,
                format!(
                    "文件 {} 命中 rootkit 特征路径 {}（规则 {}）",
                    fp, path, name
                ),
                vec![format!("rule={name} path={path}")],
            );
        }
    }

    // ---------- WebShell 内容规则扫描 ----------
    if let Some(wc) = read_facts::<WebContentFacts>(pack, "facts/webcontent.json") {
        for w in &wc.files {
            let Ok(data) = fs::read(pack.join(&w.raw_ref)) else {
                continue;
            };
            let text = String::from_utf8_lossy(&data);
            for (name, re) in &rules.webshell {
                if re.is_match(&text) {
                    let line = text
                        .lines()
                        .find(|l| re.is_match(l))
                        .unwrap_or("")
                        .trim()
                        .chars()
                        .take(200)
                        .collect::<String>();
                    cx.finding(
                        "webshell.content",
                        &format!("Web 脚本命中 WebShell 特征: {name}"),
                        Severity::Critical,
                        EventConfidence::Parsed,
                        vec![Entity::File {
                            path: w.path.clone(),
                            sha256: None,
                        }],
                        None,
                        format!("{} 内容命中规则 {}（样本：{}）", w.path, name, line),
                        vec![format!("rule={name}"), line],
                    );
                }
            }
        }
    }

    // ---------- YARA-X WebShell 规则扫描 ----------
    if let Some(dir) = rules_dir {
        let mut yar_files: Vec<std::path::PathBuf> = Vec::new();
        fn walk_yar(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
            if let Ok(rd) = fs::read_dir(dir) {
                for e in rd.filter_map(|e| e.ok()) {
                    let p = e.path();
                    if p.is_dir() {
                        walk_yar(&p, out);
                    } else if let Some(ext) = p.extension() {
                        if ext == "yar" || ext == "yara" {
                            out.push(p);
                        }
                    }
                }
            }
        }
        walk_yar(&dir.join("data"), &mut yar_files);
        yar_files.sort();
        if !yar_files.is_empty() {
            let mut compiler = yara_x::Compiler::new();
            let mut source = String::new();
            for f in &yar_files {
                if let Ok(t) = fs::read_to_string(f) {
                    source.push_str(&t);
                    source.push('\n');
                }
            }
            if compiler.add_source(source.as_str()).is_ok() {
                let compiled = compiler.build();
                if let Some(wc) = read_facts::<WebContentFacts>(pack, "facts/webcontent.json") {
                    for w in &wc.files {
                        let Ok(data) = fs::read(pack.join(&w.raw_ref)) else {
                            continue;
                        };
                        let mut scanner = yara_x::Scanner::new(&compiled);
                        if let Ok(results) = scanner.scan(&data) {
                            for rule in results.matching_rules() {
                                let id = rule.identifier().to_string();
                                cx.finding(
                                    "webshell.yara",
                                    &format!("Web 脚本命中 YARA-X 规则: {id}"),
                                    Severity::Critical,
                                    EventConfidence::Parsed,
                                    vec![Entity::File {
                                        path: w.path.clone(),
                                        sha256: None,
                                    }],
                                    None,
                                    format!("{} 命中 YARA-X 规则 {id}", w.path),
                                    vec![format!("yara_rule={id}")],
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // ---------- IOC 字符串扫描（Aho-Corasick 索引，文本证据） ----------
    let mut corpus: Vec<(String, String)> = Vec::new();
    if let Some(pers) = read_facts::<PersistenceFacts>(pack, "facts/persistence.json") {
        for it in &pers.items {
            if let Some(ex) = &it.excerpt {
                corpus.push((it.path.clone(), ex.clone()));
            }
        }
    }
    if let Some(procs) = read_facts::<ProcessFacts>(pack, "facts/processes.json") {
        for p in &procs.processes {
            corpus.push((
                format!("pid:{}", p.pid),
                format!("{} {}", p.cmdline.join(" "), p.environ.join(" ")),
            ));
        }
    }
    if let Some(logs) = read_facts::<LogFacts>(pack, "facts/logs.json") {
        for lf in &logs.files {
            if let Ok(mut f) = fs::File::open(pack.join(&lf.raw_ref)) {
                let mut buf = vec![0u8; 2 * 1024 * 1024];
                if let Ok(n) = f.read(&mut buf) {
                    buf.truncate(n);
                    corpus.push((
                        lf.original_path.clone(),
                        String::from_utf8_lossy(&buf).into_owned(),
                    ));
                }
            }
        }
    }
    if let Some(jd) = read_facts::<JournalFacts>(pack, "facts/journald.json") {
        for e in &jd.entries {
            corpus.push(("journald".to_string(), e.message.clone()));
        }
    }
    if let Some(wc) = read_facts::<WebContentFacts>(pack, "facts/webcontent.json") {
        for w in &wc.files {
            if let Ok(d) = fs::read(pack.join(&w.raw_ref)) {
                corpus.push((w.path.clone(), String::from_utf8_lossy(&d).into_owned()));
            }
        }
    }
    if !rules.ioc.is_empty() {
        let patterns: Vec<String> = rules.ioc.iter().map(|s| s.to_lowercase()).collect();
        if let Ok(ac) = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&patterns)
        {
            let mut ioc_seen: HashSet<(String, String)> = HashSet::new();
            for (label, text) in &corpus {
                for m in ac.find_iter(text) {
                    let ind = &rules.ioc[m.pattern().as_usize()];
                    if ioc_seen.insert((ind.clone(), label.clone())) {
                        cx.finding(
                            "ioc.match",
                            &format!("文本证据命中 IOC 特征: {ind}"),
                            Severity::High,
                            EventConfidence::Parsed,
                            vec![Entity::File {
                                path: label.clone(),
                                sha256: None,
                            }],
                            None,
                            format!("来源 {label} 的文本中出现特征 {ind}"),
                            vec![format!("indicator={ind}")],
                        );
                    }
                }
            }
        }
    }

    Ok(DetectOutput {
        findings: cx.findings,
        events: cx.events,
        stats: cx.stats,
    })
}
