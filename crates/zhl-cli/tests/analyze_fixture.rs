//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 端到端集成测试：夹具采集 → 确定性检测 → 关联（入口/链路）→ 报告渲染。

use std::fs;
use std::path::{Path, PathBuf};
use zhl_collect::{collect, CollectOptions, Profile};
use zhl_core::Manifest;

struct TempPath(PathBuf);
impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_out() -> TempPath {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut p = std::env::temp_dir();
    p.push(format!("zhl-e2e-{}-{nanos}", std::process::id()));
    TempPath(p)
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../zhl-collect/tests/fixtures/mini_root")
}

#[test]
fn end_to_end_from_fixture_to_report() {
    let out = temp_out();
    let res = collect(&CollectOptions {
        root: fixture_root(),
        out: out.0.clone(),
        profile: Profile::Quick,
    })
    .unwrap();
    let manifest: Manifest =
        serde_json::from_str(&fs::read_to_string(out.0.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.collect_id, res.manifest.collect_id);

    let det = zhl_detect::detect(&out.0).unwrap();
    let ids: Vec<&str> = det.findings.iter().map(|f| f.check_id.as_str()).collect();
    for expect in [
        "persistence.ld_so_preload",
        "persistence.alias_hijack",
        "process.ld_preload_env",
        "users.uid0_extra",
        "users.empty_password",
        "files.hidden_dotdot",
        "network.promisc",
        "logs.web_script_post",
    ] {
        assert!(ids.contains(&expect), "缺少检测项 {expect}，实际: {ids:?}");
    }
    // cron 中 curl|sh 应命中
    assert!(det
        .findings
        .iter()
        .any(|f| f.check_id == "persistence.cron_suspicious"));

    let report = zhl_correlate::build_report(&out.0, &manifest, &det).unwrap();
    assert!(
        report
            .entry_candidates
            .iter()
            .any(|c| c.kind == "web_script_post" && c.source_ip.as_deref() == Some("203.0.113.182")),
        "应从访问日志得到 Web 入口候选: {:?}",
        report.entry_candidates
    );
    assert!(!report.chain.is_empty());
    assert!(report.evidence_gaps.iter().any(|g| g.contains("NTP")));

    let md = zhl_report::render_markdown(&report);
    for section in [
        "## 1. 结论摘要",
        "## 3. 入侵来源",
        "## 4. 攻击链路时间线",
        "## 5. 检测发现明细",
        "## 6. 未证实假设与证据缺口",
        "## 7. AI 研判",
    ] {
        assert!(md.contains(section), "报告缺少章节 {section}");
    }
    assert!(md.contains("203.0.113.182"));
    assert!(md.contains("F-0001"));
    assert!(md.contains("未启用 AI 研判"));
}

#[test]
fn rules_based_detection_and_timestamps() {
    let out = temp_out();
    collect(&CollectOptions {
        root: fixture_root(),
        out: out.0.clone(),
        profile: Profile::Quick,
    })
    .unwrap();
    let rules_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let det = zhl_detect::detect_with_rules(&out.0, Some(&rules_dir)).unwrap();
    let ids: Vec<&str> = det.findings.iter().map(|f| f.check_id.as_str()).collect();
    assert!(
        ids.contains(&"webshell.content"),
        "应命中 WebShell 内容规则: {ids:?}"
    );
    assert!(
        ids.contains(&"rootkit.path"),
        "应命中 rootkit 特征路径: {ids:?}"
    );
    assert!(ids.contains(&"ioc.match"), "应命中 IOC 字符串: {ids:?}");
    let web_ev = det
        .events
        .iter()
        .find(|e| e.kind == zhl_core::EventKind::WebshellHit)
        .expect("Web 事件");
    assert_eq!(web_ev.ts.as_deref(), Some("2026-12-20T03:12:41Z"));
    let manifest: Manifest =
        serde_json::from_str(&fs::read_to_string(out.0.join("manifest.json")).unwrap()).unwrap();
    let report = zhl_correlate::build_report(&out.0, &manifest, &det).unwrap();
    let web = report
        .entry_candidates
        .iter()
        .find(|c| c.kind == "web_script_post")
        .unwrap();
    assert!(
        web.confidence.contains("高置信"),
        "WebShell 规则印证后应升级置信度: {}",
        web.confidence
    );
    let html = zhl_report::render_html(&report);
    assert!(html.contains("<html") && html.contains("203.0.113.182") && html.contains("F-0001"));
}
