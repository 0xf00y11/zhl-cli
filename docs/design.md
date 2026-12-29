<!--
编码: UTF-8
作者: 0xf00y11
日期: 2026-12-28
功能描述: 烛龙 (zhl-cli) 专业应急响应系统总体设计
-->

# 烛龙（zhl-cli）设计文档

> 烛龙（Zhulong）· 专业应急响应系统

## 1. 目标与边界

**目标**：对主流 Linux 主机做只读取证采集与入侵分析，输出以证据为链、结论带置信度的**完整入侵报告**，定位**入侵来源（入口点）**与**入侵链路**。

**非目标**：不做自动处置（不删除、不杀进程、不改配置）；不做归因到人；不把推测写成事实。

**已确认约束**：

- 目标：主流 Linux 发行版（RHEL/CentOS/Rocky/Alma、Debian/Ubuntu、openEuler/麒麟/UOS 等，Alpine 尽力支持）；服务类型由系统自动识别；采集全程只读。
- 部署：单二进制；`collect`（目标机只读采集）与 `analyze`（分析机或目标机本地分析）可分离也可合并。
- AI：本地模型（Ollama / OpenAI 兼容）与外部 API（OpenAI 兼容 / Anthropic）均支持，显式开启。
- 范围：先完整覆盖参考实现的全部检测能力，再做链路与报告深化。

## 2. 总体形态

```
zhl-cli collect  --root / --out <证据包目录> [--profile quick|full]   # 只读采集，产物=证据包
zhl-cli scan     --root / --out <目录> [--format md|html|json] [--ai] # collect + analyze 一步到位
zhl-cli analyze  <证据包> [--format md|json|html] [--out 文件] [--ai] [--rules 目录]
zhl-cli diff     <旧证据包> <新证据包>                                  # 检测发现差分
zhl-cli ask      <证据包> "<问题>"                                     # AI 只读追问
zhl-cli search   <证据包> --time 'START~END'                           # 时间范围检索改动文件
zhl-cli rules    check --rules <规则目录>                              # 规则来源/许可证/sha256 合规校验
```

核心流水线：

```
collect(只读) → 证据包(snapshot) → 归一化事件(Event) → 检测器(Finding) → 关联引擎(入口+链路) → 报告
                                                          └──────────→ AI 叙述/追问（引用校验）──┘
```

采集与分析彻底解耦：分析端是对证据包的纯函数，可在分析机对离线镜像（`--root` 挂载点）或回传的证据包运行同一套代码。

## 3. 证据包（snapshot）格式

```
pack/
  manifest.json      # schema_version、系统版本、采集起止时间、主机信息、发行版、权限、覆盖清单、跳过清单、产物 sha256、采集器可信性自检
  raw/               # 原始证据副本：persistence/、logs/、config/ ...
  facts/
    host.json  users.json  processes.json  network.json  persistence.json
    services.json  logs.json
    files.ndjson     # 文件元数据：path,size,mode,uid,gid,inode,sha256,setuid/setgid,mtime,ctime
  findings.ndjson    # 检测器输出（P2 起）
  chain.json         # 入口候选 + 攻击链路（P3 起）
  report.md|html|json  # 渲染结果（P2 起）
  ai/                # AI 请求与响应存档（P4 起）
```

`manifest.json` 必须记录 `coverage`（各采集域是否完整）与 `skipped`（无权限/缺日志/平台不支持及原因）。**绝不把“没采到”渲染成“没问题”**。

## 4. 采集面（只读红线）

- 只用 `O_RDONLY` 打开目标文件；**绝不执行目标机上的任何二进制/脚本**；不经过 shell；符号链接不越出 `--root`；唯一写操作是 `--out` 目录。
- 不依赖外部命令，全部直读内核/系统接口：
  - 进程：`/proc/<pid>/{stat,status,cmdline,environ,exe,cwd,fd}`、ppid 进程树、启动时间、CPU 采样
  - 网络：`/proc/net/{tcp,tcp6,udp,udp6}` + inode→pid 映射、`/sys/class/net/*/flags`（混杂模式）
  - 登录：`/var/log/secure`（RHEL 系）、`/var/log/auth.log`（Debian 系）及轮转文件、wtmp/utmp/lastlog（原始副本）
  - 持久化：cron 全位置、systemd unit/timer 及启用链接、init.d、rc.local、profile/bashrc、`/etc/ld.so.preload`、xinetd/inetd、modprobe、at
  - 文件：`/etc`、`/tmp`、`/var/tmp`、`/dev/shm`、`/home/*`、`/root`、自动发现的 web 根目录；full 档追加系统可执行目录、`/usr/local`、`/opt`、`/srv`、`/var/www`
  - 证据包权限：输出目录 0700、包内文件 0600（含日志、命令行、环境变量、配置等敏感数据）
  - 只读取普通文件（含指向普通文件的符号链接），拒绝 FIFO/设备/目录，避免阻塞或无限读取
  - 授权数据：`/etc/passwd|shadow|group|gshadow`、sudoers、`authorized_keys`、sshd 配置
  - Web 日志：由服务发现得到的访问日志路径
- **服务自判**：监听 socket → inode → pid → 可执行文件/命令行 → 已知服务特征（nginx/apache/tomcat/jetty/resin/jboss/weblogic/lighttpd/php-fpm 等）→ 解析配置得到 web root 与日志路径。
- 权限：非 root 时降级并明确记录缺项；root 时完整采集。`--profile quick` 跳过大目录全扫但记录 skipped。

### 4.1 采集器可信性（抗 ld.so.preload / LD_PRELOAD 劫持）

**威胁**：`/etc/ld.so.preload` 或 `LD_PRELOAD` 可让动态链接器在任意动态链接进程启动时强制加载恶意共享库，hook `open/read/readdir/getdents/stat/readlink` 等 libc 函数，从而隐藏文件、隐藏进程、伪造 `/proc` 读取结果。调用目标机上的动态二进制（ps/netstat/strings，乃至动态链接的自身）都会中招。

**对策**：

1. **发布物强制静态链接**：Linux 发布版本一律使用 musl 静态目标（`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`，`.cargo/config.toml` 开启 `+crt-static`，`scripts/build-release.sh` 校验产物为 `statically linked`）。静态二进制不经过动态链接器，`ld.so.preload`/`LD_PRELOAD` 对其无效——`zhl-cli` 本体即“内置的静态 busybox”。
2. **不使用目标机外部命令**：所有数据直读内核接口（见第 4 节），不存在被替换的 `ps`/`netstat`/`find`/`strings`。
3. **启动自检并写入 `manifest.collector_integrity`**：
   - `linkage`：当前采集器是 `static` / `dynamic` / `unknown`（编译期 musl+static 直接判定，Linux 下辅以 `/proc/self/maps` 中是否存在动态链接器判断）
   - `env_preload_vars`：当前进程环境中非空的 `LD_PRELOAD`、`LD_AOUT_PRELOAD`、`LD_ELF_PRELOAD`、`LD_LIBRARY_PATH`、`LD_AUDIT`
   - `target_ld_so_preload`：目标机 `/etc/ld.so.preload` 原文摘录、sha256，以及每个预加载库的存在性、大小、sha256
   - `warnings`：动态链接版本运行、存在预加载环境变量、目标机 `ld.so.preload` 非空时均显式告警，CLI 同步输出
4. **busybox 式交叉校验（P2）**：可选 `--helper <静态 busybox 路径>`。当目标机存在 `ld.so.preload` 或结果可疑时，通过独立静态工具复核 `/proc` 进程列表、关键目录条目等，与直读结果比对不一致则标注“采集结果可能被劫持”。即优先保证本体静态可信，外部 helper 只是第二意见，且 helper 自身必须静态、记录 sha256。
5. **残余风险**：静态化只消除用户态动态链接器劫持；内核级 rootkit（LKM/eBPF）仍可伪造系统调用返回，需要内存取证、带外采集或更换可信环境复核，报告须标注此类局限。

## 5. 事件模型

```rust
Event {
  id, ts(UTC+原始时区+精度), source(文件:行/偏移),
  kind, actor, target, summary, raw_excerpt,
  confidence(observed | parsed | inferred)
}
```

实体统一为 `Host / User / IP / Process(pid+启动时间) / File(path+hash) / Socket / Service / Unit / Account`。

检测结果模型：

```rust
Finding {
  id, check_id, title, severity, confidence,
  subject(Entity[]), evidence(EventId[]), observed_at,
  description, advice, references, mitre, source_rule
}
```

## 6. 检测器（覆盖目标范围）

| 域（domain） | 检测内容 |
|---|---|
| host | 主机信息、发行版、内核、启动时间、容器/虚拟化识别（报告头事实） |
| persistence | alias/环境变量/PROMPT_COMMAND、LD_PRELOAD 类、`ld.so.preload`、cron 全位置、systemd、init.d/rc.local、profile/bashrc、xinetd/inetd、setuid/setgid、SSH 授权项与 sshd wrapper、内核模块 |
| file | 完整性基线对比（新增/修改/删除，sha256 + 元数据）、IOC 字符串扫描（Aho-Corasick 一次扫全量特征）、临时目录/用户目录/隐藏文件、可执行文件安全扫描 |
| history | 历史命令逐条解析（境外 IP、反弹 shell、下载执行、引用恶意文件） |
| process | CPU/内存异常（采集期采样）、隐藏进程（`/proc` 目录 + `kill(pid,0)` + mountinfo 交叉校验）、反弹 shell 进程、可疑进程名、exe 扫描 |
| network | 境外 IP 连接、可疑端口连接、网卡混杂模式 |
| account | UID 0 账户、特权组、空口令、sudoers 权限、登录公钥、密码文件权限 |
| log | secure/auth.log 爆破与爆破成功、wtmp/utmp/lastlog 境外登录 |
| config | DNS、防火墙（iptables/nftables）、hosts |
| rootkit | 已知 rootkit 特征（文件/目录/kallsyms 符号）、LKM 恶意模块、已知恶意软件特征 |
| webshell | 自动发现 web 根目录 + YARA-X 规则扫描 |
| correlate | 入口候选、攻击链路、时间线、差分、`--time` 时间搜索（真实生效） |

规则数据独立放 `rules/`（IOC 列表、rootkit.yaml、webshell/*.yar、ports.yaml、keywords.yaml），编译时内嵌为默认、运行时可 `--rules` 覆盖；每条数据须标注来源与许可证，不得使用未授权数据。

## 7. 关联引擎（入口定位与链路重建）

1. **事件归一化**：所有来源 → `Event`，统一时间线。
2. **入口候选生成**（规则化、可解释）：
   - SSH：同 IP 高频失败后成功；`authorized_keys` 新增/修改 ↔ 紧随其后的登录成功；sshd 被替换
   - Web：新出现/被修改的脚本文件 ↔ 访问日志中对它的请求（客户端 IP）；webshell 规则命中 ↔ 首末访问时间
   - 暴露服务：0.0.0.0 监听 + 对应程序/配置近期改动；弱口令/空口令面
   - 账户：UID 0 新增、空口令、sudoers 变更 ↔ 最近一次会话
   - 每个候选包含：类型、来源 IP、被利用账号/服务、首次时间、证据事件 ID、置信度。
3. **正向追链**：从最佳候选出发沿因果边扩展（会话→子进程→文件→外联 socket→持久化项→账户变更），每条边必须满足“实体连通 + 时间顺序合理”，并给出依据。
4. **置信度分级**：
   - 实锤：≥2 个独立来源相互印证
   - 高置信：单一来源强证据 + 时序自洽
   - 推断：仅时间邻近/间接关联
   - 缺口：链路应有证据而未采到（如日志已轮转）
   推测绝不写成事实，报告分栏展示。

链路节点标注入侵阶段（初始访问/执行/持久化/提权/防御规避/凭据/发现/横移/C2/影响）与 MITRE 技术编号（可人工校正）。

## 8. AI 设计（显式开启）

- **Provider**：`openai-compatible`（覆盖 Ollama/vLLM/DeepSeek 等本地与兼容 API）+ `anthropic`；配置来自 `zhl-cli.toml` 或 CLI 参数，密钥只读环境变量，不硬编码、不落盘。
- **默认不联网**；只有 `--ai` 开启才调用。外发前展示将发送内容摘要，支持字段脱敏白名单。
- **三类任务**：
  1. 报告叙述：把结构化事件/链路写成可读摘要、攻击链说明、处置建议。
  2. 假设与下一步：基于缺口给出“待人工验证的假设项”和排查建议。
  3. 交互追问：`zhl-cli ask` 只给模型只读查询接口（查事件、实体、检测项），不能触达主机。
- **护栏**：被检内容视为不可信输入（可含提示注入），严格分隔 + JSON Schema 输出 + 引用校验（每条结论引用的 Event/Finding ID 必须存在，否则降级为“未验证”）；AI 输出不驱动任何执行；AI 不可用时系统完整可用。

## 9. 报告输出

支持 Markdown（默认）/ HTML 单文件 / JSON（含 schema 版本） / console。章节固定：

1. 结论摘要
2. 取证范围与局限（coverage / skipped）
3. 入侵来源（入口点）
4. 攻击链路时间线
5. 持久化与后门
6. 外联与横向
7. 账号变更
8. IOC
9. 处置建议（取证优先，不自动执行）
10. 未证实假设与证据缺口
11. 附录：证据索引与哈希

## 10. 工程结构与分期

Cargo workspace：

```
crates/
  zhl-core       事件/发现/报告/证据包模型
  zhl-collect    只读采集与证据包写入
  zhl-detect     检测器与规则（P2）
  zhl-correlate  入口候选与链路构建（P3）
  zhl-report     报告渲染（P2/P3）
  zhl-ai         AI 研判辅助（P4）
  zhl-cli        命令行入口
rules/           规则数据包
tests/fixtures/  伪造 /proc、/etc、日志的测试根
docs/            设计文档
```

核心依赖：clap、serde/serde_json、chrono、rayon、aho-corasick、regex、walkdir、sha2、hex、anyhow、yara-x、flate2、ip2region/maxminddb、reqwest（feature 门控）。

| 阶段 | 交付物 |
|---|---|
| P1 证据层 | workspace + CLI + 证据包模型 + 采集器（host/process/network/users/persistence/services/files/logs）+ 覆盖/跳过清单 + 采集器可信性自检（静态链接/ld.so.preload）+ fixtures 测试 |
| P2 检测层 | 全部检测器 + 规则数据包 + Finding 输出 + 控制台/Markdown 报告 + diff + `--time` + 建议/处置文本 + `--helper` 静态工具交叉校验 |
| P3 关联层 | 事件时间线 + 入口候选 + 链路构建 + 置信度体系 + 完整入侵报告（MD/HTML/JSON） |
| P4 AI 层 | provider 抽象 + 叙述/假设/追问 + 引用校验 + 脱敏 + 存档 |
| P5 生产化 | 容器内跨发行版冒烟、性能调优、musl 静态构建、规则编写指南、发布文档 |

## 11. 残余风险与局限（评审记录）

> 注：本节为首次评审时的记录，其中日志/journald、procfs 元数据、采样参数、时钟证据、静态链接自检、YARA-X、Aho-Corasick、`kill(pid,0)` 等条目已在后续迭代中处理；最新状态以第 12 节为准。

1. **内核态伪造**：静态链接只消除用户态动态链接器（`ld.so.preload`/`LD_PRELOAD`）劫持；LKM/eBPF rootkit 可伪造系统调用返回，静态工具同样读不到真数据，需内存取证、带外流量/日志或在可信环境分析磁盘镜像。
2. **日志载体缺口**：systemd journal 二进制日志尚未解析，采集时记入 skipped 并把 logs 域标为 Partial；`/var/log` 下的轮转日志按前缀收集，但 web 访问日志的轮转/压缩文件尚未自动扩展（仅采集配置中指定的当前文件）。
3. **procfs 限制**：非 root、`hidepid`、其他网络命名空间（容器）中的进程/套接字不可见；监听套接字无法映射到进程时记录 `no_pid_mapping` 并标 Partial。
4. **瞬时快照**：进程、连接、文件为采集时刻快照，短生命周期进程可能错过；CPU 采样仅现场采集可用，且假设 `USER_HZ=100`、页大小 4KB。
5. **离线镜像限制**：离线镜像无动态 `/proc` 数据（运行进程、socket 关联、CPU、真实 uptime 不可得），架构由目标机 ELF 头推断，其余缺失项需对运行主机或内存镜像补充。
6. **时钟可信度**：采集时间与时间线依赖主机时钟，未校验 NTP 状态；关联分析前需与日志时间源交叉校验。
7. **静态发布构建验证**：macOS 本机未实际交叉编译 musl 目标，发布流水线必须在 Linux 环境运行 `scripts/build-release.sh` 并确认 `statically linked`；动态版本运行时会告警。
8. **证据包敏感与体积**：包内含命令行、进程环境变量、日志、主机配置（目录 0700、文件 0600）；原始日志单文件上限 64MB、无总体预算，超大日志目录可能占满输出盘；内存中的凭证可能随 environ/cmdline 进入证据包，外发/存档前需脱敏。
9. **检测能力进度**：P1 仅完成采集；检测器、入口定位、链路引擎、AI 与报告渲染尚未实现。coverage=Complete 只表示“采集完整”，不代表“主机无入侵”。
10. **强对抗 TOCTOU**：全程不经 shell，文件名不参与命令执行；哈希仍按路径打开，离线分析被篡改镜像存在理论竞态窗口，强对抗场景应在只读镜像/写保护环境下采集。
11. **规则数据合规**：IOC、rootkit 特征、YARA 规则数据尚未引入，引入前须逐项核对来源与许可证，不得使用未授权数据。

## 12. 实现进度与已知短板（当前）

- 已实现：只读采集（journald 解析、轮转/gzip 日志、挂载、时钟证据、procfs 元数据、web 脚本内容副本）、规则化检测（IOC 字符串、rootkit 特征路径、WebShell 内容规则、可疑关键词/端口、SSH 爆破与爆破后成功、Web 脚本 POST、账号/持久化/进程/网络/文件检测）、日志时间戳解析（syslog 年份推断、访问日志时区转 UTC）、入口候选（SSH 爆破成功、Web 脚本 POST、账号后门、已删除 exe 进程）、链路聚合、Markdown/HTML/JSON 报告、AI 研判与 `ask` 追问（引用校验、不可信数据隔离）、`collect/scan/analyze/diff/ask/search/rules check` 子命令、规则数据合规校验。
- 起步规则集：`rules/data/` 下 6 个自行编写、MIT 许可的数据文件（IOC 字符串、关键词、端口、rootkit 路径、WebShell 正则），需在合规前提下持续扩充；WebShell 扫描同时支持正则规则与 YARA-X 规则（`rules/data/webshell/*.yar`）。
- 已补齐：YARA-X 引擎扫描 `rules/data/**/*.yar`、Aho-Corasick 大小写不敏感多模式 IOC 匹配、现场采集 `kill(pid,0)` 交叉校验（`kill_invisible_pids` → `process.hidden_pid_kill`）。
- 尚未实现/不足：内存/无文件攻击证据、Windows/macOS 目标、跨发行版实机验证。
