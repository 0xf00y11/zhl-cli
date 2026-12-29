//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 采集器集成测试（伪造根文件系统夹具），验证证据包结构与关键事实。

use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use zhl_collect::{collect, CollectOptions, Profile};
use zhl_core::*;

/// 测试用临时路径，Drop 时自动清理（仅清理本次测试创建路径）
struct TempPath(PathBuf);
impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_path(tag: &str) -> TempPath {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut p = std::env::temp_dir();
    p.push(format!("zhl-test-{tag}-{}-{nanos}", std::process::id()));
    TempPath(p)
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mini_root")
}

fn read_json<T: DeserializeOwned>(out: &Path, rel: &str) -> T {
    let text = fs::read_to_string(out.join(rel)).unwrap_or_else(|e| panic!("读取 {rel} 失败: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("解析 {rel} 失败: {e}"))
}

fn read_ndjson<T: DeserializeOwned>(out: &Path, rel: &str) -> Vec<T> {
    let text = fs::read_to_string(out.join(rel)).unwrap();
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn sha256_file(path: &Path) -> String {
    let mut h = Sha256::new();
    h.update(fs::read(path).unwrap());
    hex::encode(h.finalize())
}

fn coverage(m: &Manifest, domain: &str) -> CoverageItem {
    m.coverage
        .iter()
        .find(|c| c.domain == domain)
        .unwrap_or_else(|| panic!("缺少覆盖项 {domain}"))
        .clone()
}

#[test]
fn collects_all_domains_from_fixture() {
    let out = temp_path("out");
    let res = collect(&CollectOptions {
        root: fixture_root(),
        out: out.0.clone(),
        profile: Profile::Quick,
    })
    .expect("夹具采集应成功");
    let m = &res.manifest;

    // 清单基础字段
    assert_eq!(m.schema_version, SCHEMA_VERSION);
    assert_eq!(
        m.root,
        fixture_root().canonicalize().unwrap().display().to_string()
    );
    assert!(m.collect_id.starts_with("zhl-cli-"));

    // 夹具内容完整：所有域应为 Complete，且无跳过项
    for d in [
        "host",
        "users",
        "processes",
        "network",
        "services",
        "persistence",
        "files",
        "logs",
        "mounts",
        "journald",
    ] {
        let c = coverage(m, d);
        assert_eq!(
            c.status,
            CoverageStatus::Complete,
            "域 {d} 应为 Complete: {c:?}"
        );
    }
    assert!(m.skipped.is_empty(), "夹具不应有跳过项: {:?}", m.skipped);

    // host
    let host = &m.host;
    assert_eq!(host.hostname.as_deref(), Some("node-7b3e9c41"));
    assert_eq!(host.os_id.as_deref(), Some("rocky"));
    assert_eq!(host.os_version.as_deref(), Some("9.4"));
    assert!(host.kernel_release.as_deref().unwrap().starts_with("5.14"));
    assert!(host.boot_time.is_some());
    assert_eq!(host.uptime_seconds, Some(86400.5));
    assert_eq!(
        host.arch, "x86_64",
        "应从目标机 ELF 头识别架构，而非采集机架构"
    );

    // users
    let users: UserFacts = read_json(&out.0, "facts/users.json");
    let find_user = |n: &str| users.accounts.iter().find(|u| u.name == n).unwrap();
    assert_eq!(find_user("root").password_status, "locked");
    assert_eq!(find_user("nora").password_status, "hash");
    assert_eq!(find_user("toor").uid, 0);
    assert_eq!(find_user("toor").password_status, "empty");
    assert_eq!(find_user("nologinuser").password_status, "locked");
    assert!(users
        .groups
        .iter()
        .any(|g| g.name == "wheel" && g.members == vec!["nora"]));
    assert!(users
        .sudoers_lines
        .iter()
        .any(|l| l.contains("nora ALL=(ALL)")));
    assert!(users
        .sudoers_lines
        .iter()
        .any(|l| l.contains("/etc/sudoers.d/ops: ops")));
    assert_eq!(users.authorized_keys.len(), 2);
    let nora_key = users
        .authorized_keys
        .iter()
        .find(|k| k.user == "nora")
        .unwrap();
    assert_eq!(nora_key.key_type, "ssh-rsa");
    assert_eq!(nora_key.options, r#"from="10.248.17.63""#);
    assert_eq!(nora_key.comment, "nora@workstation-5c2f");
    assert_eq!(nora_key.fingerprint_sha256.len(), 64);
    assert!(users.file_perms.iter().any(|p| p.path == "/etc/shadow"));

    // processes
    let procs: ProcessFacts = read_json(&out.0, "facts/processes.json");
    assert!(!procs.sampled, "离线根目录不应做 CPU 采样");
    let p1 = procs.processes.iter().find(|p| p.pid == 1).unwrap();
    assert_eq!(p1.comm, "systemd");
    assert_eq!(p1.ppid, 0);
    assert_eq!(p1.uid, Some(0));
    let pn = procs.processes.iter().find(|p| p.pid == 4242).unwrap();
    assert_eq!(pn.comm, "nginx");
    assert_eq!(pn.ppid, 1);
    assert_eq!(pn.exe.as_deref(), Some("/usr/sbin/nginx"));
    assert!(!pn.exe_deleted);
    assert_eq!(pn.rss_kb, Some(80 * procs.page_size_kb));
    assert!(procs.clock_ticks_per_sec > 0);
    assert!(procs.page_size_kb > 0);
    assert!(pn.start_time.is_some());
    assert!(
        pn.environ.iter().any(|e| e == "LD_PRELOAD=/tmp/rootkit.so"),
        "应采集 /proc/<pid>/environ: {:?}",
        pn.environ
    );
    assert!(p1.environ.is_empty());

    // network
    let net: NetworkFacts = read_json(&out.0, "facts/network.json");
    let listen = net
        .sockets
        .iter()
        .find(|s| s.proto == "tcp" && s.local_port == 80)
        .expect("应解析到 80 端口监听");
    assert_eq!(listen.local_ip, "0.0.0.0");
    assert_eq!(listen.state, "LISTEN");
    assert_eq!(listen.inode, Some(123456));
    assert_eq!(listen.pid, Some(4242));
    assert_eq!(listen.process.as_deref(), Some("nginx"));
    let est = net
        .sockets
        .iter()
        .find(|s| s.state == "ESTABLISHED")
        .unwrap();
    assert_eq!(est.local_ip, "127.0.0.1");
    assert_eq!(est.local_port, 8080);
    assert_eq!(est.remote_port, 443);
    let eth0 = net.interfaces.iter().find(|i| i.name == "eth0").unwrap();
    assert!(eth0.up && eth0.promisc && !eth0.loopback);
    assert_eq!(eth0.mac.as_deref(), Some("52:54:00:12:34:56"));
    let lo = net.interfaces.iter().find(|i| i.name == "lo").unwrap();
    assert!(lo.loopback && !lo.promisc);

    // services
    let svcs: Vec<ServiceInfo> = read_json(&out.0, "facts/services.json");
    assert_eq!(svcs.len(), 1);
    let nginx = &svcs[0];
    assert_eq!(nginx.kind.as_deref(), Some("nginx"));
    assert_eq!(nginx.pid, 4242);
    assert_eq!(nginx.listen_ports, vec![80]);
    assert!(nginx.web_roots.contains(&"/var/www/html".to_string()));
    assert!(nginx.web_roots.contains(&"/var/www".to_string()));
    assert_eq!(nginx.config_paths, vec!["/etc/nginx/nginx.conf"]);
    assert_eq!(nginx.log_paths, vec!["/var/log/nginx/access.log"]);

    // persistence
    let pers: PersistenceFacts = read_json(&out.0, "facts/persistence.json");
    let find_item = |kind: &str, path: &str| {
        pers.items
            .iter()
            .find(|i| i.kind == kind && i.path == path)
            .unwrap_or_else(|| panic!("缺少持久化项 {kind} {path}"))
    };
    let crontab = find_item("cron", "/etc/crontab");
    assert!(crontab
        .excerpt
        .as_deref()
        .unwrap()
        .contains("198.51.100.234"));
    assert!(crontab.raw_ref.is_some());
    let evil = find_item("systemd-unit", "/etc/systemd/system/evil.service");
    assert!(evil.excerpt.as_deref().unwrap().contains("ExecStart"));
    let enable = find_item(
        "systemd-enable",
        "/etc/systemd/system/multi-user.target.wants/evil.service",
    );
    assert!(enable.is_symlink);
    assert_eq!(
        enable.link_target.as_deref(),
        Some("/etc/systemd/system/evil.service")
    );
    find_item("profile", "/root/.bashrc");
    find_item("ld-preload", "/etc/ld.so.preload");
    find_item(
        "systemd-unit",
        "/etc/systemd/system/nginx.service.d/override.conf",
    );

    // files
    let files: Vec<FileMeta> = read_ndjson(&out.0, "facts/files.ndjson");
    let file = |p: &str| files.iter().find(|f| f.path == p);
    let unique: std::collections::HashSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(unique.len(), files.len(), "files.ndjson 不应有重复路径");
    assert!(file("/etc/passwd").is_some(), "应包含 /etc 下的文件");
    assert!(!files
        .iter()
        .any(|f| f.path.starts_with("/var/www/html/var/www")));
    let suspicious = file("/tmp/suspicious.sh").expect("应采到 /tmp/suspicious.sh");
    assert_eq!(suspicious.sha256.as_deref().map(|s| s.len()), Some(64));
    assert!(!suspicious.setuid);
    assert!(file("/tmp/..hidden").is_some());
    assert!(file("/tmp/weird name;$(id).sh").is_some());
    assert!(file("/var/www/html/upload/shell.php").is_some());
    assert!(file("/home/nora/.bash_history").is_some());

    // logs
    let logs: LogFacts = read_json(&out.0, "facts/logs.json");
    let log = |p: &str| logs.files.iter().find(|f| f.original_path == p);
    let secure = log("/var/log/secure").expect("应采到 secure 日志");
    assert!(out.0.join(&secure.raw_ref).exists());
    assert_eq!(sha256_file(&out.0.join(&secure.raw_ref)), secure.sha256);
    assert!(log("/var/log/wtmp").is_some());
    assert!(log("/var/log/nginx/access.log").is_some());

    // 产物哈希与真实文件一致
    let host_hash = m
        .artifacts_sha256
        .get("facts/host.json")
        .expect("产物哈希应包含 facts/host.json");
    assert_eq!(host_hash, &sha256_file(&out.0.join("facts/host.json")));
    assert!(m
        .artifacts_sha256
        .contains_key("raw/persistence/etc__crontab"));
    assert!(m.artifacts_sha256.contains_key("raw/logs/var__log__secure"));
    assert!(!m.artifacts_sha256.contains_key("manifest.json"));

    // 采集器可信性自检与目标机 ld.so.preload
    let ci = &m.collector_integrity;
    let preload = ci
        .target_ld_so_preload
        .as_ref()
        .expect("夹具应采集到 /etc/ld.so.preload");
    assert_eq!(preload.content_excerpt.trim(), "/tmp/rootkit.so");
    assert_eq!(preload.libraries.len(), 1);
    assert_eq!(preload.libraries[0].path, "/tmp/rootkit.so");
    assert!(preload.libraries[0].exists);
    assert_eq!(
        preload.libraries[0].sha256.as_deref().map(|s| s.len()),
        Some(64)
    );
    assert!(
        ci.warnings.iter().any(|w| w.contains("ld.so.preload")),
        "非空 ld.so.preload 必须产生警告: {:?}",
        ci.warnings
    );

    // 证据包权限收紧：目录 0700、文件 0600
    use std::os::unix::fs::PermissionsExt;
    let dir_mode = fs::metadata(&out.0).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let file_mode = fs::metadata(out.0.join("facts/host.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600);
    let manifest_mode = fs::metadata(out.0.join("manifest.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(manifest_mode, 0o600);
}

#[test]
fn refuses_non_empty_out_dir() {
    let out = temp_path("nonempty");
    fs::create_dir_all(&out.0).unwrap();
    fs::write(out.0.join("existing.txt"), "keep me").unwrap();
    let err = collect(&CollectOptions {
        root: fixture_root(),
        out: out.0.clone(),
        profile: Profile::Quick,
    })
    .expect_err("非空目录必须拒绝覆盖");
    assert!(format!("{err:#}").contains("非空"));
    assert_eq!(
        fs::read_to_string(out.0.join("existing.txt")).unwrap(),
        "keep me"
    );
}

#[test]
fn empty_root_is_reported_as_partial_not_silent() {
    let root = temp_path("emptyroot");
    fs::create_dir_all(&root.0).unwrap();
    let out = temp_path("emptyout");
    let res = collect(&CollectOptions {
        root: root.0.clone(),
        out: out.0.clone(),
        profile: Profile::Quick,
    })
    .expect("空根目录也应产出证据包并明确标注缺口");

    let m = &res.manifest;
    assert!(!m.skipped.is_empty(), "必须记录跳过/缺失项");
    for d in [
        "users",
        "processes",
        "network",
        "services",
        "persistence",
        "files",
        "logs",
        "mounts",
    ] {
        let c = coverage(m, d);
        assert!(
            matches!(c.status, CoverageStatus::Partial | CoverageStatus::Failed),
            "域 {d} 在空根目录下不得报 Complete: {c:?}"
        );
    }
    assert_eq!(coverage(m, "host").status, CoverageStatus::Complete);
    assert!(m.host.os_id.is_none());
    assert!(m.skipped.iter().any(|s| s.domain == "processes"));
    assert!(m.skipped.iter().any(|s| s.domain == "logs"));
    assert!(m.skipped.iter().any(|s| s.domain == "persistence"));
    assert!(m.collector_integrity.target_ld_so_preload.is_none());
}

#[test]
fn clock_and_procfs_metadata_are_recorded() {
    let out = temp_path("meta");
    let res = collect(&CollectOptions {
        root: fixture_root(),
        out: out.0.clone(),
        profile: Profile::Quick,
    })
    .unwrap();
    let clock = res
        .manifest
        .host
        .clock
        .as_ref()
        .expect("应记录时钟同步证据");
    // 夹具未放置任何 NTP 同步证据文件，必须给出告警
    assert!(
        clock.warnings.iter().any(|w| w.contains("NTP")),
        "无 NTP 证据时应告警: {:?}",
        clock.warnings
    );
    let procs: ProcessFacts = read_json(&out.0, "facts/processes.json");
    assert_eq!(procs.hidepid, None);
    assert!(procs.netns_ids.is_empty());
    assert!(procs.vanished_pids.is_empty());
    let mounts: MountFacts = read_json(&out.0, "facts/mounts.json");
    assert!(mounts.mounts.iter().any(|m| m.mount_point == "/proc"));
}
