//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: 由监听端口反查进程并识别服务类型，解析 web 根目录、配置与日志路径。

use crate::fsutil::RootFs;
use crate::Ctx;
use anyhow::Result;
use regex::Regex;
use std::collections::BTreeMap;
use zhl_core::{NetworkFacts, ProcessFacts, ServiceInfo};

const MAX_CONF: u64 = 1024 * 1024;

/// 根据可执行文件名与命令行识别已知服务
pub fn classify(exe: &str, cmdline: &str) -> Option<String> {
    let hay = format!("{} {}", exe.to_lowercase(), cmdline.to_lowercase());
    let table: &[(&str, &str)] = &[
        ("nginx", "nginx"),
        ("apache2", "apache"),
        ("httpd", "apache"),
        ("catalina", "tomcat"),
        ("tomcat", "tomcat"),
        ("jetty", "jetty"),
        ("resin", "resin"),
        ("jboss", "jboss"),
        ("wildfly", "jboss"),
        ("weblogic", "weblogic"),
        ("lighttpd", "lighttpd"),
        ("php-fpm", "php-fpm"),
        ("sshd", "sshd"),
        ("mysqld", "mysql"),
        ("mariadbd", "mysql"),
        ("redis-server", "redis"),
        ("dockerd", "container"),
        ("containerd", "container"),
    ];
    for (needle, kind) in table {
        if hay.contains(needle) {
            return Some((*kind).to_string());
        }
    }
    None
}

fn read_conf(fs: &RootFs, path: &str) -> Option<String> {
    fs.read_lossy(path, MAX_CONF).ok()
}

/// 展开配置目录中的候选文件
fn conf_files(fs: &RootFs, dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(names) = fs.list_dir(dir) {
        for n in names {
            let p = format!("{}/{}", dir.trim_end_matches('/'), n);
            if fs.is_file(&p) {
                out.push(p);
            }
        }
    }
    out
}

fn collect_candidates(
    fs: &RootFs,
    candidates: &[String],
    regex: &Regex,
    found: &mut Vec<String>,
    configs: &mut Vec<String>,
) {
    for path in candidates {
        let text = match read_conf(fs, path) {
            Some(t) => t,
            None => continue,
        };
        if !configs.contains(path) {
            configs.push(path.clone());
        }
        for cap in regex.captures_iter(&text) {
            if let Some(m) = cap.get(1) {
                let v = m
                    .as_str()
                    .trim()
                    .trim_matches('"')
                    .trim_end_matches(';')
                    .trim();
                if v.starts_with('/') && !found.iter().any(|x| x == v) {
                    found.push(v.to_string());
                }
            }
        }
    }
}

fn discover_web(
    kind: &str,
    cmdline: &str,
    ctx: &mut Ctx,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let fs = ctx.fs.clone();
    let mut configs: Vec<String> = Vec::new();
    let mut roots: Vec<String> = Vec::new();
    let mut logs: Vec<String> = Vec::new();
    match kind {
        "nginx" => {
            let mut files = vec!["/etc/nginx/nginx.conf".to_string()];
            files.extend(conf_files(&fs, "/etc/nginx/conf.d"));
            files.extend(conf_files(&fs, "/etc/nginx/sites-enabled"));
            let root_re = Regex::new(r"(?m)^\s*root\s+([^;\s]+)\s*;").unwrap();
            let log_re = Regex::new(r"(?m)^\s*access_log\s+([^;\s]+)").unwrap();
            collect_candidates(&fs, &files, &root_re, &mut roots, &mut configs);
            collect_candidates(&fs, &files, &log_re, &mut logs, &mut configs);
            for d in ["/var/www/html", "/usr/share/nginx/html", "/var/www"] {
                if fs.is_dir(d) && !roots.iter().any(|r| r == d) {
                    roots.push(d.to_string());
                }
            }
        }
        "apache" => {
            let mut files = vec![
                "/etc/apache2/apache2.conf".to_string(),
                "/etc/httpd/conf/httpd.conf".to_string(),
            ];
            files.extend(conf_files(&fs, "/etc/apache2/sites-enabled"));
            files.extend(conf_files(&fs, "/etc/httpd/conf.d"));
            let root_re = Regex::new(r#"(?mi)^\s*DocumentRoot\s+"?([^"\s]+)"?"#).unwrap();
            let log_re = Regex::new(r"(?mi)^\s*(?:CustomLog|ErrorLog)\s+(\S+)").unwrap();
            collect_candidates(&fs, &files, &root_re, &mut roots, &mut configs);
            collect_candidates(&fs, &files, &log_re, &mut logs, &mut configs);
            for d in ["/var/www/html", "/var/www"] {
                if fs.is_dir(d) && !roots.iter().any(|r| r == d) {
                    roots.push(d.to_string());
                }
            }
        }
        "tomcat" => {
            let base_re = Regex::new(r"-Dcatalina\.(?:base|home)=([^\s]+)").unwrap();
            if let Some(cap) = base_re.captures(cmdline) {
                if let Some(base) = cap.get(1) {
                    let base = base.as_str().trim_end_matches('/');
                    let webapps = format!("{base}/webapps");
                    if fs.is_dir(&webapps) {
                        roots.push(webapps);
                    }
                }
            }
            for d in [
                "/var/lib/tomcat/webapps",
                "/var/lib/tomcat9/webapps",
                "/var/lib/tomcat10/webapps",
                "/opt/tomcat/webapps",
                "/usr/share/tomcat/webapps",
            ] {
                if fs.is_dir(d) && !roots.iter().any(|r| r == d) {
                    roots.push(d.to_string());
                }
            }
        }
        "lighttpd" => {
            let files = vec!["/etc/lighttpd/lighttpd.conf".to_string()];
            let root_re = Regex::new(r#"(?m)server\.document-root\s*=\s*"([^"]+)""#).unwrap();
            collect_candidates(&fs, &files, &root_re, &mut roots, &mut configs);
        }
        _ => {
            for d in ["/var/www/html", "/var/www"] {
                if fs.is_dir(d) && !roots.iter().any(|r| r == d) {
                    roots.push(d.to_string());
                }
            }
        }
    }
    // 只保留存在的目录与文件
    roots.retain(|r| fs.is_dir(r));
    configs.retain(|c| fs.is_file(c));
    logs.retain(|l| fs.is_file(l));
    (configs, roots, logs)
}

/// 识别监听服务
pub fn collect(
    ctx: &mut Ctx,
    procs: Option<&ProcessFacts>,
    net: Option<&NetworkFacts>,
) -> Result<(Vec<ServiceInfo>, usize)> {
    let (procs, net) = match (procs, net) {
        (Some(p), Some(n)) => (p, n),
        _ => {
            ctx.skip(
                "services",
                "",
                "dependency_missing: 进程或网络事实缺失，无法识别服务",
            );
            return Ok((Vec::new(), 0));
        }
    };
    if procs.processes.is_empty() {
        ctx.skip(
            "services",
            "/proc",
            "no_process_data: 进程数据为空，无法识别监听服务",
        );
    }
    if net.sockets.is_empty() {
        ctx.skip(
            "services",
            "/proc/net",
            "no_socket_data: 套接字数据为空，无法识别监听服务",
        );
    }
    let listen_total = net.sockets.iter().filter(|s| s.state == "LISTEN").count();
    let mut by_pid: BTreeMap<i64, Vec<u16>> = BTreeMap::new();
    for s in &net.sockets {
        if s.state != "LISTEN" {
            continue;
        }
        if let Some(pid) = s.pid {
            let ports = by_pid.entry(pid).or_default();
            if !ports.contains(&s.local_port) {
                ports.push(s.local_port);
            }
        }
    }
    if listen_total > 0 && by_pid.is_empty() {
        ctx.skip(
            "services",
            "/proc/*/fd",
            format!(
                "no_pid_mapping: {listen_total} 个监听套接字无法映射到进程（权限不足或 procfs hidepid）"
            ),
        );
    }
    let mut services: Vec<ServiceInfo> = Vec::new();
    for (pid, mut ports) in by_pid {
        ports.sort_unstable();
        let pinfo = match procs.processes.iter().find(|p| p.pid == pid) {
            Some(p) => p,
            None => continue,
        };
        let exe = pinfo.exe.clone().unwrap_or_default();
        let cmdline = pinfo.cmdline.join(" ");
        let kind = classify(&exe, &cmdline);
        if kind.is_none() {
            continue;
        }
        let kind_str = kind.clone().unwrap_or_default();
        let (config_paths, web_roots, log_paths) = discover_web(&kind_str, &cmdline, ctx);
        services.push(ServiceInfo {
            kind,
            pid,
            exe: pinfo.exe.clone(),
            cmdline,
            listen_ports: ports,
            config_paths,
            web_roots,
            log_paths,
        });
    }
    let count = services.len();
    Ok((services, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_services() {
        assert_eq!(
            classify("/usr/sbin/nginx", "nginx: master").as_deref(),
            Some("nginx")
        );
        assert_eq!(
            classify("/usr/sbin/sshd", "sshd: /usr/sbin/sshd -D").as_deref(),
            Some("sshd")
        );
        assert_eq!(
            classify(
                "/usr/bin/java",
                "java -Dcatalina.base=/opt/tomcat org.apache.catalina.startup.Bootstrap"
            )
            .as_deref(),
            Some("tomcat")
        );
        assert_eq!(
            classify("/usr/bin/python3", "python3 app.py").as_deref(),
            None
        );
    }
}
