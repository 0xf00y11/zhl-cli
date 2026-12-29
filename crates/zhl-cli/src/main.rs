//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 烛龙 (zhl-cli) 专业应急响应系统入口：collect / scan / analyze / diff / ask / search / rules check。

mod rules;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::fs;
use std::path::{Path, PathBuf};
use zhl_ai::AiConfig;
use zhl_collect::{collect, write_private, CollectOptions, Profile};
use zhl_core::{FileMeta, Finding, Manifest};

#[derive(Parser)]
#[command(
    name = "zhl-cli",
    version,
    about = "烛龙 (zhl-cli) · 专业应急响应系统 — 主机入侵排查与取证分析"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 只读采集目标主机证据，生成证据包
    Collect(CollectArgs),
    /// collect + analyze 一步到位（现场用）
    Scan(ScanArgs),
    /// 分析证据包：确定性检测 → 入口候选 → 攻击链路 → 入侵报告
    Analyze(AnalyzeArgs),
    /// 两个已分析证据包的检测结果差分（新增/消失）
    Diff(DiffArgs),
    /// AI 交互追问（只读查询证据包结构化结果，需配置 ZHL_AI_*）
    Ask(AskArgs),
    /// 按时间范围检索证据包中改动过的文件（--time 'START~END'）
    Search(SearchArgs),
    /// 规则数据来源与许可证合规校验
    Rules(RulesArgs),
}

#[derive(Args)]
struct CollectArgs {
    #[arg(long, default_value = "/")]
    root: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long, value_enum, default_value_t = ProfileArg::Quick)]
    profile: ProfileArg,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProfileArg {
    Quick,
    Full,
}
impl From<ProfileArg> for Profile {
    fn from(v: ProfileArg) -> Self {
        match v {
            ProfileArg::Quick => Profile::Quick,
            ProfileArg::Full => Profile::Full,
        }
    }
}

#[derive(Args)]
struct ScanArgs {
    #[arg(long, default_value = "/")]
    root: PathBuf,
    /// 证据包输出目录（必须不存在或为空）
    #[arg(long)]
    out: PathBuf,
    #[arg(long, value_enum, default_value_t = ProfileArg::Quick)]
    profile: ProfileArg,
    #[arg(long, value_enum, default_value_t = OutputFormat::Md)]
    format: OutputFormat,
    /// 报告另存文件
    #[arg(long)]
    report: Option<PathBuf>,
    /// 启用 AI 辅助研判
    #[arg(long)]
    ai: bool,
    #[arg(long, default_value = "rules")]
    rules: PathBuf,
}

#[derive(Args)]
struct AnalyzeArgs {
    pack: PathBuf,
    #[arg(long, value_enum, default_value_t = OutputFormat::Md)]
    format: OutputFormat,
    #[arg(long)]
    out: Option<PathBuf>,
    /// 启用 AI 辅助研判（需配置 ZHL_AI_* 环境变量；默认不联网）
    #[arg(long)]
    ai: bool,
    /// 规则目录（rules/data 下的规则文件）
    #[arg(long, default_value = "rules")]
    rules: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Md,
    Json,
    Html,
}

#[derive(Args)]
struct DiffArgs {
    old: PathBuf,
    new: PathBuf,
}

#[derive(Args)]
struct AskArgs {
    pack: PathBuf,
    /// 追问内容
    question: String,
    #[arg(long, default_value = "rules")]
    rules: PathBuf,
}

#[derive(Args)]
struct SearchArgs {
    pack: PathBuf,
    /// 时间范围 'START~END'，例 '2026-12-20 00:00:00~2026-12-21 00:00:00'（UTC）
    #[arg(long)]
    time: String,
}

#[derive(Args)]
struct RulesArgs {
    #[command(subcommand)]
    cmd: RulesCmd,
}

#[derive(Subcommand)]
enum RulesCmd {
    /// 校验 rules/data 下每个文件的来源、许可证与 sha256 登记
    Check {
        #[arg(long, default_value = "rules")]
        rules: PathBuf,
    },
}

/// 命令行启动 Logo（输出到 stderr，避免污染 analyze 的 stdout 报告/JSON）
const BANNER: &str = r#"
         .-~~~~~~~-.
       .'           '.    烛龙 · zhl-cli · by 0xf00y11
      /    .-~~~-.    \   专业应急响应系统  Open eye for daylight. Close eye for the abyss.
     |    (  (o)  )    |
      \    '-...-'    /
       '.           .'
         '-.......-'
"#;

fn main() {
    if let Err(e) = run() {
        eprintln!("错误: {e:#}");
        std::process::exit(1);
    }
}

fn load_manifest(pack: &Path) -> Result<Manifest> {
    let p = pack.join("manifest.json");
    serde_json::from_str(
        &fs::read_to_string(&p).with_context(|| format!("无法读取 {}", p.display()))?,
    )
    .context("manifest.json 解析失败")
}

fn rules_opt(dir: &Path) -> Option<&Path> {
    if dir.join("data").is_dir() {
        Some(dir)
    } else {
        None
    }
}

fn do_analyze(
    pack: &Path,
    format: OutputFormat,
    out: Option<&Path>,
    ai: bool,
    rules_dir: &Path,
) -> Result<()> {
    let manifest = load_manifest(pack)?;
    let det = zhl_detect::detect_with_rules(pack, rules_opt(rules_dir))?;
    let mut nd = String::new();
    for f in &det.findings {
        nd.push_str(&serde_json::to_string(f)?);
        nd.push('\n');
    }
    let _ = write_private(&pack.join("findings.ndjson"), nd.as_bytes());

    let mut report = zhl_correlate::build_report(pack, &manifest, &det)?;
    if ai {
        match AiConfig::from_env() {
            Ok(cfg) => match zhl_ai::summarize(&report, &cfg) {
                Ok(text) => {
                    let _ = fs::create_dir_all(pack.join("ai"));
                    let _ = write_private(&pack.join("ai/llm-summary.md"), text.as_bytes());
                    report.ai_summary = Some(text);
                }
                Err(e) => eprintln!("AI 研判失败（不影响确定性报告）: {e:#}"),
            },
            Err(e) => eprintln!("AI 配置不可用（跳过 AI 研判）: {e:#}"),
        }
    }
    let json = serde_json::to_string_pretty(&report)?;
    let _ = write_private(&pack.join("chain.json"), json.as_bytes());
    let md = zhl_report::render_markdown(&report);
    let _ = write_private(&pack.join("report.md"), md.as_bytes());
    let _ = write_private(
        &pack.join("report.html"),
        zhl_report::render_html(&report).as_bytes(),
    );
    let body = match format {
        OutputFormat::Md => md,
        OutputFormat::Json => json,
        OutputFormat::Html => zhl_report::render_html(&report),
    };
    match out {
        Some(p) => {
            write_private(p, body.as_bytes())?;
            println!("报告已写入: {}", p.display());
        }
        None => print!("{body}"),
    }
    Ok(())
}

fn read_findings(pack: &Path) -> Result<Vec<Finding>> {
    let p = pack.join("findings.ndjson");
    let text = fs::read_to_string(&p)
        .with_context(|| format!("无法读取 {}（请先对证据包执行 analyze）", p.display()))?;
    Ok(text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<_>, _>>()?)
}

fn parse_dt(s: &str) -> Result<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Ok(d.with_timezone(&Utc));
    }
    for f in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(n) = NaiveDateTime::parse_from_str(s, f) {
            return Ok(Utc.from_utc_datetime(&n));
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        if let Some(n) = d.and_hms_opt(0, 0, 0) {
            return Ok(Utc.from_utc_datetime(&n));
        }
    }
    bail!("无法解析时间: {s}")
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    eprintln!("{BANNER}");
    match cli.command {
        Commands::Collect(args) => {
            let res = collect(&CollectOptions {
                root: args.root,
                out: args.out,
                profile: args.profile.into(),
            })?;
            let m = &res.manifest;
            println!("证据包已生成: {}", res.out_dir.display());
            println!(
                "主机: {} | {} | 内核 {}",
                m.host.hostname.as_deref().unwrap_or("未知"),
                m.host.os_pretty.as_deref().unwrap_or("未知发行版"),
                m.host.kernel_release.as_deref().unwrap_or("未知")
            );
            println!("采集编号: {}", m.collect_id);
            for c in &m.coverage {
                println!(
                    "  {:<12} {:<8} 数量={:<6} {}",
                    c.domain,
                    format!("{:?}", c.status),
                    c.count,
                    c.detail
                );
            }
            println!("采集器链接方式: {:?}", m.collector_integrity.linkage);
            for w in &m.collector_integrity.warnings {
                println!("  警告: {w}");
            }
            if let Some(clock) = &m.host.clock {
                for w in &clock.warnings {
                    println!("  时钟告警: {w}");
                }
            }
            if !m.skipped.is_empty() || m.skipped_truncated {
                println!(
                    "跳过/未采集 {} 项{}（原因见 manifest.json 的 skipped 字段）",
                    m.skipped.len(),
                    if m.skipped_truncated {
                        "（已截断）"
                    } else {
                        ""
                    }
                );
            }
            Ok(())
        }
        Commands::Scan(args) => {
            let res = collect(&CollectOptions {
                root: args.root,
                out: args.out.clone(),
                profile: args.profile.into(),
            })?;
            println!("证据包已生成: {}", res.out_dir.display());
            do_analyze(
                &res.out_dir,
                args.format,
                args.report.as_deref(),
                args.ai,
                &args.rules,
            )
        }
        Commands::Analyze(args) => do_analyze(
            &args.pack,
            args.format,
            args.out.as_deref(),
            args.ai,
            &args.rules,
        ),
        Commands::Diff(args) => {
            let old = read_findings(&args.old)?;
            let new = read_findings(&args.new)?;
            let key =
                |f: &Finding| format!("{}\u{1f}{}\u{1f}{}", f.check_id, f.title, f.description);
            let old_keys: std::collections::HashSet<String> = old.iter().map(&key).collect();
            let new_keys: std::collections::HashSet<String> = new.iter().map(&key).collect();
            let added: Vec<&Finding> = new.iter().filter(|f| !old_keys.contains(&key(f))).collect();
            let resolved: Vec<&Finding> =
                old.iter().filter(|f| !new_keys.contains(&key(f))).collect();
            println!(
                "差分结果：新增 {} 条，消失 {} 条",
                added.len(),
                resolved.len()
            );
            for f in &added {
                println!(
                    "  [+] {} [{:?}] {} — {}",
                    f.id, f.severity, f.title, f.check_id
                );
            }
            for f in &resolved {
                println!(
                    "  [-] {} [{:?}] {} — {}",
                    f.id, f.severity, f.title, f.check_id
                );
            }
            Ok(())
        }
        Commands::Ask(args) => {
            let manifest = load_manifest(&args.pack)?;
            let det = zhl_detect::detect_with_rules(&args.pack, rules_opt(&args.rules))?;
            let report = zhl_correlate::build_report(&args.pack, &manifest, &det)?;
            let cfg = AiConfig::from_env().context("需要配置 ZHL_AI_* 环境变量才能使用 ask")?;
            let answer = zhl_ai::ask(&report, &args.question, &cfg)?;
            println!("{answer}");
            Ok(())
        }
        Commands::Search(args) => {
            let (s, e) = args
                .time
                .split_once('~')
                .context("--time 格式应为 'START~END'")?;
            let start = parse_dt(s)?;
            let end = parse_dt(e)?;
            if start > end {
                bail!("时间范围非法：START 晚于 END");
            }
            let text = fs::read_to_string(args.pack.join("facts/files.ndjson"))
                .context("无法读取 facts/files.ndjson")?;
            let mut n = 0usize;
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let Ok(f) = serde_json::from_str::<FileMeta>(line) else {
                    continue;
                };
                let Some(mt) = f.mtime.as_deref() else {
                    continue;
                };
                let Ok(dt) = DateTime::parse_from_rfc3339(mt) else {
                    continue;
                };
                let dt = dt.with_timezone(&Utc);
                if dt >= start && dt <= end {
                    n += 1;
                    println!("{}  {}  (size={})", mt, f.path, f.size);
                }
            }
            println!(
                "时间范围 {} ~ {} 内改动的文件共 {} 个",
                start.to_rfc3339(),
                end.to_rfc3339(),
                n
            );
            Ok(())
        }
        Commands::Rules(a) => match a.cmd {
            RulesCmd::Check { rules } => rules::run_check(&rules),
        },
    }
}
