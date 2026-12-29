//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 入侵报告 Markdown 渲染（结论摘要、入口、链路、发现、缺口、AI 辅助）。

use zhl_core::*;

fn sev(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "严重",
        Severity::High => "高危",
        Severity::Medium => "中危",
        Severity::Low => "低危",
        Severity::Info => "提示",
    }
}

fn subject_str(e: &Entity) -> String {
    match e {
        Entity::Host(v) => format!("host:{v}"),
        Entity::User(v) => format!("user:{v}"),
        Entity::Ip(v) => format!("ip:{v}"),
        Entity::Process { pid, .. } => format!("pid:{pid}"),
        Entity::File { path, .. } => path.clone(),
        Entity::Socket(v) => format!("socket:{v}"),
        Entity::Service(v) => format!("service:{v}"),
        Entity::Unit(v) => format!("unit:{v}"),
        Entity::Account(v) => format!("account:{v}"),
    }
}

/// 渲染 Markdown 入侵报告
pub fn render_markdown(r: &IntrusionReport) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "# {TOOL_NAME} · 入侵分析报告\n\n> {TOOL_NAME}（zhl-cli）· {TOOL_TAGLINE}\n\n"
    ));
    s.push_str(&format!(
        "- 生成时间: {}\n- 采集编号: {}\n- 主机: {}\n- 报告结构版本: {}\n\n",
        r.generated_at, r.collect_id, r.host_summary, r.schema_version
    ));

    s.push_str("## 1. 结论摘要\n\n");
    let critical = r
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high = r
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium = r
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    s.push_str(&format!(
        "- 检测发现共 {} 条（严重 {} / 高危 {} / 中危 {}）\n",
        r.findings.len(),
        critical,
        high,
        medium
    ));
    if r.entry_candidates.is_empty() {
        s.push_str("- **入侵来源：当前证据不足以定位入口候选**（见第 6 节证据缺口）\n");
    } else {
        for c in &r.entry_candidates {
            s.push_str(&format!(
                "- 入侵来源候选 {}：类型 `{}`，来源 IP `{}`，账号 `{}`，服务 `{}`，置信度：{}\n",
                c.id,
                c.kind,
                c.source_ip.as_deref().unwrap_or("-"),
                c.account.as_deref().unwrap_or("-"),
                c.service.as_deref().unwrap_or("-"),
                c.confidence
            ));
        }
    }
    s.push_str(&format!(
        "- 攻击链路节点 {} 个；证据缺口 {} 条\n\n",
        r.chain.len(),
        r.evidence_gaps.len()
    ));

    s.push_str("## 2. 取证范围与局限\n\n| 采集域 | 状态 | 数量 | 说明 |\n|---|---|---|---|\n");
    for c in &r.coverage {
        s.push_str(&format!(
            "| {} | {:?} | {} | {} |\n",
            c.domain, c.status, c.count, c.detail
        ));
    }
    if !r.collector_warnings.is_empty() {
        s.push_str("\n采集器完整性告警：\n");
        for w in &r.collector_warnings {
            s.push_str(&format!("- {w}\n"));
        }
    }
    s.push('\n');

    s.push_str("## 3. 入侵来源（入口点）\n\n");
    if r.entry_candidates.is_empty() {
        s.push_str("未发现满足规则的入口候选。\n\n");
    } else {
        for c in &r.entry_candidates {
            s.push_str(&format!("### {} 类型 `{}`\n\n- 来源 IP: {}\n- 涉及账号: {}\n- 服务: {}\n- 首次时间: {}\n- 置信度: {}\n- 证据: {}\n\n",
                c.id, c.kind, c.source_ip.as_deref().unwrap_or("未知"), c.account.as_deref().unwrap_or("-"), c.service.as_deref().unwrap_or("-"), c.first_seen.as_deref().unwrap_or("未知"), c.confidence, c.evidence.join(", ")));
        }
    }

    s.push_str("## 4. 攻击链路时间线\n\n");
    if r.chain.is_empty() {
        s.push_str("无链路节点。\n\n");
    } else {
        s.push_str("| 序号 | 时间 | 阶段 | 事件 | 置信度 | 证据 |\n|---|---|---|---|---|---|\n");
        for n in &r.chain {
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                n.seq,
                n.ts.as_deref().unwrap_or("未知"),
                n.phase,
                n.title.replace('|', "\\|"),
                n.confidence,
                n.evidence.join(",")
            ));
        }
        s.push('\n');
    }

    s.push_str("## 5. 检测发现明细\n\n");
    for f in &r.findings {
        s.push_str(&format!("### {} [{}] {}（置信度：{:?}）\n\n- 检测项: {}\n- 对象: {}\n- 时间: {}\n- 描述: {}\n- 证据: {}\n- 处置建议: {}\n\n",
            f.id, sev(f.severity), f.title, f.confidence, f.check_id, f.subject.iter().map(subject_str).collect::<Vec<_>>().join(", "), f.observed_at.as_deref().unwrap_or("未知"), f.description, f.evidence.join("；"), f.advice));
    }

    s.push_str("## 6. 未证实假设与证据缺口\n\n");
    s.push_str("待验证假设：\n");
    for h in &r.hypotheses {
        s.push_str(&format!("- {h}\n"));
    }
    s.push_str("\n证据缺口/局限：\n");
    for g in &r.evidence_gaps {
        s.push_str(&format!("- {g}\n"));
    }
    s.push('\n');

    s.push_str("## 7. AI 研判（辅助，需人工复核）\n\n");
    match &r.ai_summary {
        Some(t) => s.push_str(t),
        None => s.push_str("未启用 AI 研判（使用 --ai 并配置模型后生成）。"),
    }
    s.push('\n');
    s
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// 渲染单文件 HTML 报告（无外部资源）
pub fn render_html(r: &IntrusionReport) -> String {
    let mut h = String::new();
    h.push_str(&format!("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>{TOOL_NAME} · {TOOL_TAGLINE}</title>"));
    h.push_str("<style>body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.6}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:.35rem;text-align:left;vertical-align:top}code{background:#f3f3f3;padding:0 .2rem}h1,h2{color:#111}.sev-Critical{color:#b00020;font-weight:600}.sev-High{color:#c25e00;font-weight:600}</style></head><body>");
    h.push_str(&format!(
        "<h1>{TOOL_NAME} · 入侵分析报告</h1><p>{TOOL_TAGLINE} (zhl-cli) | 生成时间: {} | 采集编号: {} | 主机: {}</p>",
        esc(&r.generated_at),
        esc(&r.collect_id),
        esc(&r.host_summary)
    ));
    h.push_str("<h2>1. 结论摘要</h2><ul>");
    h.push_str(&format!("<li>检测发现 {} 条</li>", r.findings.len()));
    if r.entry_candidates.is_empty() {
        h.push_str("<li>当前证据不足以定位入口候选</li>");
    } else {
        for c in &r.entry_candidates {
            h.push_str(&format!(
                "<li>入口候选 {}：{}，来源 IP {}，置信度 {}</li>",
                esc(&c.id),
                esc(&c.kind),
                esc(c.source_ip.as_deref().unwrap_or("-")),
                esc(&c.confidence)
            ));
        }
    }
    h.push_str("</ul><h2>2. 入侵来源（入口点）</h2>");
    if r.entry_candidates.is_empty() {
        h.push_str("<p>未发现入口候选。</p>");
    } else {
        h.push_str("<ul>");
        for c in &r.entry_candidates {
            h.push_str(&format!(
                "<li><b>{}</b> {} — IP {} / 账号 {} / 服务 {} / 证据 {} / {}</li>",
                esc(&c.id),
                esc(&c.kind),
                esc(c.source_ip.as_deref().unwrap_or("-")),
                esc(c.account.as_deref().unwrap_or("-")),
                esc(c.service.as_deref().unwrap_or("-")),
                esc(&c.evidence.join(", ")),
                esc(&c.confidence)
            ));
        }
        h.push_str("</ul>");
    }
    h.push_str("<h2>3. 攻击链路时间线</h2><table><tr><th>#</th><th>时间</th><th>阶段</th><th>事件</th><th>置信度</th></tr>");
    for n in &r.chain {
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            n.seq,
            esc(n.ts.as_deref().unwrap_or("未知")),
            esc(&n.phase),
            esc(&n.title),
            esc(&n.confidence)
        ));
    }
    h.push_str("</table><h2>4. 检测发现明细</h2><table><tr><th>ID</th><th>级别</th><th>标题</th><th>描述</th><th>建议</th></tr>");
    for f in &r.findings {
        h.push_str(&format!("<tr><td>{}</td><td><span class=\"sev-{:?}\">{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>", esc(&f.id), f.severity, esc(sev(f.severity)), esc(&f.title), esc(&f.description), esc(&f.advice)));
    }
    h.push_str("</table><h2>5. 证据缺口与局限</h2><ul>");
    for g in &r.evidence_gaps {
        h.push_str(&format!("<li>{}</li>", esc(g)));
    }
    h.push_str("</ul><h2>6. AI 研判（辅助，需人工复核）</h2>");
    match &r.ai_summary {
        Some(t) => h.push_str(&format!(
            "<pre style=\"white-space:pre-wrap\">{}</pre>",
            esc(t)
        )),
        None => h.push_str("<p>未启用 AI 研判。</p>"),
    }
    h.push_str("</body></html>");
    h
}
