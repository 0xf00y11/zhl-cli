//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 关联引擎：基于检测发现与事件构建入口候选、攻击链路与报告结构（确定性，可复现）。

use anyhow::Result;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use zhl_core::*;
use zhl_detect::DetectOutput;

fn confidence_cn(c: EventConfidence) -> &'static str {
    match c {
        EventConfidence::Observed => "实锤（原始观测）",
        EventConfidence::Parsed => "高置信（解析事实）",
        EventConfidence::Inferred => "推断（需人工验证）",
    }
}

fn phase_for(check_id: &str) -> &'static str {
    if check_id.starts_with("logs.") {
        "初始访问"
    } else if check_id.starts_with("process.") || check_id.starts_with("mounts.") {
        "执行/防御规避"
    } else if check_id.starts_with("persistence.") || check_id.starts_with("files.") {
        "持久化/投放"
    } else if check_id.starts_with("users.") {
        "账号/提权"
    } else if check_id.starts_with("network.") {
        "C2/外联"
    } else {
        "其他"
    }
}

/// 生成入侵报告结构
pub fn build_report(
    pack: &Path,
    manifest: &Manifest,
    det: &DetectOutput,
) -> Result<IntrusionReport> {
    let mut entry_candidates: Vec<EntryCandidate> = Vec::new();
    let mut hypotheses: Vec<String> = Vec::new();
    let mut gaps: Vec<String> = Vec::new();

    // 入口候选 1：SSH 爆破后成功（认证日志）
    let brute_success: Vec<&Finding> = det
        .findings
        .iter()
        .filter(|f| f.check_id == "logs.ssh_brute_success")
        .collect();
    for f in &brute_success {
        let mut ip = None;
        let mut user = None;
        for e in &f.subject {
            match e {
                Entity::Ip(v) => ip = Some(v.clone()),
                Entity::User(v) => user = Some(v.clone()),
                _ => {}
            }
        }
        let evs: Vec<String> = det
            .events
            .iter()
            .filter(|ev| {
                ev.kind == EventKind::AuthSuccess
                    && ev.actor == Some(Entity::Ip(ip.clone().unwrap_or_default()))
            })
            .map(|ev| ev.id.clone())
            .chain(std::iter::once(f.id.clone()))
            .collect();
        entry_candidates.push(EntryCandidate {
            id: format!("C-{:04}", entry_candidates.len() + 1),
            kind: "ssh_brute_force".into(),
            source_ip: ip.clone(),
            account: user.clone(),
            service: Some("ssh".into()),
            first_seen: f.observed_at.clone(),
            evidence: evs,
            confidence: "高置信（认证日志：爆破失败后出现成功登录）".into(),
        });
        hypotheses.push(format!(
            "疑似入口为 SSH 爆破：来源 {} 登录账号 {}，建议核对该 IP 的其它时段记录与后续持久化项时间先后",
            ip.unwrap_or_default(),
            user.unwrap_or_default()
        ));
    }

    // 入口候选 2：Web 脚本 POST（访问日志）
    let services: Vec<ServiceInfo> = fs::read_to_string(pack.join("facts/services.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let mut seen: HashMap<(String, String), bool> = HashMap::new();
    for ev in &det.events {
        if ev.kind != EventKind::WebshellHit {
            continue;
        }
        let (Some(Entity::Ip(ip)), Some(Entity::File { path, .. })) =
            (ev.actor.clone(), ev.target.clone())
        else {
            continue;
        };
        if seen.insert((ip.clone(), path.clone()), true).is_some() {
            continue;
        }
        let svc = services
            .iter()
            .find(|s| s.web_roots.iter().any(|r| path.starts_with(r.as_str())))
            .map(|s| s.kind.clone().unwrap_or_else(|| "web".into()));
        let fid = det
            .findings
            .iter()
            .find(|f| {
                f.check_id == "logs.web_script_post"
                    && f.description.contains(&ip)
                    && f.description.contains(&path)
            })
            .map(|f| f.id.clone());
        let ws_ids: Vec<String> = det
            .findings
            .iter()
            .filter(|f| f.check_id == "webshell.content" && f.description.contains(&path))
            .map(|f| f.id.clone())
            .collect();
        let mut evs = vec![ev.id.clone()];
        evs.extend(fid);
        evs.extend(ws_ids.iter().cloned());
        let confidence = if ws_ids.is_empty() {
            "推断（仅访问日志 POST 200，需结合文件创建时间/WebShell 检测印证）"
        } else {
            "高置信（访问日志 + WebShell 内容规则印证）"
        };
        entry_candidates.push(EntryCandidate {
            id: format!("C-{:04}", entry_candidates.len() + 1),
            kind: "web_script_post".into(),
            source_ip: Some(ip.clone()),
            account: None,
            service: svc.clone(),
            first_seen: None,
            evidence: evs,
            confidence: confidence.into(),
        });
        hypotheses.push(format!(
            "疑似 Web 入口：来源 {ip} 向脚本路径 {path} 发起 POST 并返回 200，需核对文件创建时间与 WebShell 内容特征"
        ));
    }

    // 入口候选 3：账号后门（UID0 额外账户/空口令）
    for f in det
        .findings
        .iter()
        .filter(|f| f.check_id == "users.uid0_extra" || f.check_id == "users.empty_password")
    {
        let acc = f.subject.iter().find_map(|e| match e {
            Entity::Account(v) => Some(v.clone()),
            _ => None,
        });
        entry_candidates.push(EntryCandidate {
            id: format!("C-{:04}", entry_candidates.len() + 1),
            kind: "account_backdoor".into(),
            source_ip: None,
            account: acc,
            service: Some("local".into()),
            first_seen: None,
            evidence: vec![f.id.clone()],
            confidence: "推断（账户配置异常，可能是持久化后门而非初始入口）".into(),
        });
    }
    // 入口候选 4：已删除 exe 的运行进程（可能是落地执行后自删）
    for f in det
        .findings
        .iter()
        .filter(|f| f.check_id == "process.exe_deleted")
    {
        entry_candidates.push(EntryCandidate {
            id: format!("C-{:04}", entry_candidates.len() + 1),
            kind: "exe_deleted_process".into(),
            source_ip: None,
            account: None,
            service: Some("process".into()),
            first_seen: f.observed_at.clone(),
            evidence: vec![f.id.clone()],
            confidence: "推断（进程 exe 已删除，需内存取证确认来源）".into(),
        });
    }

    // 攻击链路：按发现时间排序（有时间的在前），生成带阶段与置信度的有序节点
    let mut ordered: Vec<&Finding> = det.findings.iter().collect();
    ordered.sort_by(|a, b| match (&a.observed_at, &b.observed_at) {
        (Some(x), Some(y)) => x.cmp(y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    let chain: Vec<ChainNode> = ordered
        .iter()
        .enumerate()
        .map(|(i, f)| ChainNode {
            seq: i + 1,
            ts: f.observed_at.clone(),
            phase: phase_for(&f.check_id).to_string(),
            title: format!("[{}] {}", f.severity_str(), f.title),
            evidence: vec![f.id.clone()],
            confidence: confidence_cn(f.confidence).to_string(),
        })
        .collect();

    // 时间线
    let mut timeline: Vec<TimelineItem> = Vec::new();
    for ev in &det.events {
        timeline.push(TimelineItem {
            ts: ev.ts.clone(),
            source: ev.source.clone(),
            kind: format!("{:?}", ev.kind),
            summary: ev.summary.clone(),
            evidence: ev.id.clone(),
        });
    }
    for f in &det.findings {
        timeline.push(TimelineItem {
            ts: f.observed_at.clone(),
            source: f.check_id.clone(),
            kind: "finding".into(),
            summary: f.description.clone(),
            evidence: f.id.clone(),
        });
    }

    // 证据缺口
    for c in &manifest.coverage {
        if c.status != CoverageStatus::Complete {
            gaps.push(format!(
                "采集域 {} 不完整（{:?}）：{}",
                c.domain, c.status, c.detail
            ));
        }
    }
    if !manifest.skipped.is_empty() {
        let sample: Vec<String> = manifest
            .skipped
            .iter()
            .take(8)
            .map(|s| format!("{} {} {}", s.domain, s.path, s.reason))
            .collect();
        gaps.push(format!(
            "共有 {} 项跳过/未采集（前 {} 项：{}）",
            manifest.skipped.len(),
            sample.len(),
            sample.join("；")
        ));
    }
    for w in &manifest.collector_integrity.warnings {
        gaps.push(format!("采集器完整性告警：{w}"));
    }
    if let Some(clock) = &manifest.host.clock {
        for w in &clock.warnings {
            gaps.push(w.clone());
        }
    }
    if entry_candidates.is_empty() {
        gaps.push("未形成入口候选：当前证据不足以定位入侵来源，需补充网络侧日志、审计日志、内存镜像或人工排查。".into());
    }
    if let Some(procs) = fs::read_to_string(pack.join("facts/processes.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<ProcessFacts>(&t).ok())
    {
        if !procs.vanished_pids.is_empty() {
            gaps.push(format!(
                "CPU 采样窗口内有 {} 个短生命周期进程已退出（{:?}），可能未被完整记录",
                procs.vanished_pids.len(),
                procs.vanished_pids
            ));
        }
        if procs.hidepid.unwrap_or(0) > 0 {
            gaps.push(format!(
                "procfs 启用了 hidepid={}，部分进程信息可能不可见",
                procs.hidepid.unwrap_or(0)
            ));
        }
        if procs.netns_ids.len() > 1 {
            gaps.push(format!(
                "存在 {} 个网络命名空间（{}），当前套接字仅覆盖根命名空间",
                procs.netns_ids.len(),
                procs.netns_ids.join(",")
            ));
        }
    }
    if let Ok(t) = fs::read_to_string(pack.join("facts/journald.json")) {
        if let Ok(jd) = serde_json::from_str::<JournalFacts>(&t) {
            let skipped: usize = jd
                .files
                .iter()
                .map(|f| f.stats.compressed_skipped + f.stats.decompress_errors)
                .sum();
            if skipped > 0 {
                gaps.push(format!(
                    "journal 解析中有 {skipped} 个条目因不支持的压缩格式/解压失败被跳过"
                ));
            }
        }
    }
    if det.events.iter().any(|e| e.ts.is_none()) {
        gaps.push("部分日志事件未解析出绝对时间（缺年份/时区）：对应时间线节点时间可能不完整，需交叉核对原始日志".into());
    }
    if hypotheses.is_empty() {
        hypotheses.push(
            "当前仅为规则化证据聚合，未形成可验证的攻击假设；建议结合人工访谈与外部日志补充".into(),
        );
    }

    Ok(IntrusionReport {
        schema_version: "0.1".into(),
        generated_at: chrono_now(),
        collect_id: manifest.collect_id.clone(),
        host_summary: format!(
            "{} | {} | 内核 {}",
            manifest.host.hostname.as_deref().unwrap_or("未知主机"),
            manifest.host.os_pretty.as_deref().unwrap_or("未知发行版"),
            manifest
                .host
                .kernel_release
                .as_deref()
                .unwrap_or("未知内核")
        ),
        findings: det.findings.clone(),
        timeline,
        entry_candidates,
        chain,
        hypotheses,
        evidence_gaps: gaps,
        coverage: manifest.coverage.clone(),
        collector_warnings: manifest.collector_integrity.warnings.clone(),
        ai_summary: None,
    })
}

trait SeverityStr {
    fn severity_str(&self) -> &'static str;
}
impl SeverityStr for Finding {
    fn severity_str(&self) -> &'static str {
        match self.severity {
            Severity::Critical => "严重",
            Severity::High => "高危",
            Severity::Medium => "中危",
            Severity::Low => "低危",
            Severity::Info => "提示",
        }
    }
}

fn chrono_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
