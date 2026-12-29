# 烛龙 · zhl-cli

**简体中文** | [English](README.en.md)

[![CI](https://github.com/0xf00y11/zhl-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/0xf00y11/zhl-cli/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/0xf00y11/zhl-cli)](https://github.com/0xf00y11/zhl-cli/releases)
[![Website](https://img.shields.io/badge/website-GitHub%20Pages-blue.svg)](https://0xf00y11.github.io/zhl-cli/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-stable-orange.svg)

**烛龙（Zhulong）· 专业应急响应系统** — 面向 Linux 主机的**只读取证采集与入侵分析系统**。它把主机上的分散证据统一成事件与事实，经确定性检测与关联引擎输出以证据为链、带置信度分级的入侵报告，帮助应急响应人员定位**入侵来源（入口点）**与**入侵链路**。

> 仅用于已获授权的主机排查与应急响应。

<img width="966" height="807" alt="image" src="https://github.com/user-attachments/assets/89b0225d-a6b5-4f91-8295-5bbc5062c31c" />


## 特性

- **只读采集**：全程 `O_RDONLY`，不执行目标机上的任何程序，不经过 shell；符号链接不得越出 `--root`；输出目录 0700、包内文件 0600。
- **不依赖动态环境**：Linux 发布物为 musl 静态单二进制，不经过动态链接器，`ld.so.preload` / `LD_PRELOAD` 对其无效；采集器启动时自检链接方式与目标机预加载配置并显式告警。
- **清晰的覆盖度语义**：每个采集域标注 `Complete / Partial / Failed` 与跳过原因（权限、缺失、hidepid、未支持格式等）；**采集缺失不会被渲染为“无异常”**。
- **证据包与离线分析**：`collect`（证据包）与 `analyze`（分析）解耦，支持现场采集和离线磁盘镜像（`--root`）两种模式，同一套检测代码通吃。
- **确定性检测 + 规则数据**：账号、持久化、进程、网络、文件元数据、日志/SSH/Web 访问、journald、rootkit 特征路径、IOC（Aho-Corasick）、WebShell（YARA-X + 正则）；规则随源码以 MIT 发布，须通过来源/许可证登记校验。
- **关联与报告**：入口候选（SSH 爆破成功、Web 脚本 POST、账号后门、已删除 exe 进程）、按时间排序的攻击链路节点、时间线、证据缺口、Markdown / HTML / JSON 三种报告。
- **AI 辅助研判（可选）**：兼容 OpenAI / Anthropic 接口，`--ai` / `ask` 显式开启；输入不可信数据隔离，输出做引用编号校验；不启用时系统功能完整。

## 架构

```
zhl-cli collect  ──▶ 证据包（manifest.json + facts/ + raw/）
                         │
zhl-cli analyze  ──▶ 确定性检测（zhl-detect）──▶ 关联引擎（zhl-correlate）──▶ 报告渲染（zhl-report）
                         │                                │
                         └──── AI 辅助研判（zhl-ai，可选）─┘
```

| Crate | 职责 |
|---|---|
| `zhl-core` | 证据包清单、事实、事件、发现、报告数据结构 |
| `zhl-collect` | 只读采集：主机、账号、进程、网络、服务发现、持久化、挂载、文件、日志、journald、Web 内容 |
| `zhl-detect` | 确定性检测器与规则数据加载（IOC / rootkit / 端口 / 关键词 / WebShell） |
| `zhl-correlate` | 入口候选、攻击链路、时间线、证据缺口聚合 |
| `zhl-report` | Markdown / HTML 报告渲染 |
| `zhl-ai` | OpenAI 兼容 / Anthropic 研判、追问、引用校验 |
| `zhl-cli` | 命令行入口 |

设计文档见 [docs/design.md](docs/design.md)。

## 安装

### 发布二进制（推荐）

从 [Releases](https://github.com/0xf00y11/zhl-cli/releases) 下载对应架构的静态二进制，并校验完整性：

```bash
sha256sum -c SHA256SUMS
chmod +x zhl-cli-x86_64-unknown-linux-musl
sudo mv zhl-cli-x86_64-unknown-linux-musl /usr/local/bin/zhl-cli
```

> 正式现场采集请使用 `statically linked` 的 musl 静态版本。开发机默认 `cargo build` 的产物是动态链接的，若目标机存在 `/etc/ld.so.preload` 或自身为动态链接，`manifest.json` 的 `collector_integrity` 与 CLI 输出会显式告警。

### 源码构建

需要 Rust stable 工具链（1.96+ 已验证）。

```bash
git clone https://github.com/0xf00y11/zhl-cli && cd zhl-cli
cargo build --release -p zhl-cli

# Linux 静态发布（x86_64 / aarch64 musl，脚本会校验产物为 statically linked）
./scripts/build-release.sh
```

## 用法

| 命令 | 说明 |
|---|---|
| `zhl-cli collect --root / --out <目录> [--profile quick\|full]` | 只读采集主机证据，生成证据包 |
| `zhl-cli scan --root / --out <目录> [--format md\|html\|json] [--report <文件>] [--ai]` | 采集 + 分析一步到位 |
| `zhl-cli analyze <证据包> [--format md\|html\|json] [--out <文件>] [--rules <目录>] [--ai]` | 检测 → 关联 → 报告 |
| `zhl-cli diff <旧证据包> <新证据包>` | 对比两个已分析证据包的检测发现（新增 / 消失） |
| `zhl-cli search <证据包> --time 'START~END'` | 按时间范围检索 `files.ndjson` 中改动过的文件（UTC） |
| `zhl-cli ask <证据包> "<问题>" [--rules <目录>]` | AI 只读追问（需配置 `ZHL_AI_*`） |
| `zhl-cli rules check --rules <目录>` | 校验规则数据的来源、许可证与 sha256 登记 |

```bash
# 现场采集
zhl-cli collect --root / --out ./zhl-cli-pack-01 --profile quick

# 离线镜像分析
zhl-cli collect --root /mnt/image --out ./zhl-cli-pack-01 --profile full
zhl-cli analyze ./zhl-cli-pack-01 --format html --out report.html

# 规则合规校验
zhl-cli rules check --rules ./rules
```

### 证据包结构

```
pack/
  manifest.json      # 采集元信息、覆盖/跳过清单、采集器完整性自检、产物 sha256
  facts/             # 各采集域结构化事实（host/users/processes/network/services/...）
  raw/               # 原始证据副本（持久化配置、日志、journald、web 脚本等）
  findings.ndjson    # analyze 输出：检测发现
  chain.json         # analyze 输出：入口候选、攻击链路、时间线、证据缺口
  report.md|html     # analyze 输出：入侵报告
  ai/                # --ai 时的模型输出存档
```

### 报告章节

1. 结论摘要
2. 取证范围与局限（coverage / 跳过项 / 采集器告警）
3. 入侵来源（入口点）
4. 攻击链路时间线
5. 检测发现明细（级别、置信度、证据、处置建议）
6. 未证实假设与证据缺口
7. AI 研判（辅助，需人工复核）

### AI 配置（可选）

仅在 `--ai` 或 `ask` 时发起请求，密钥只读环境变量、不落盘：

```bash
export ZHL_AI_PROVIDER=openai            # openai | anthropic
export ZHL_AI_BASE_URL=http://localhost:11434/v1   # 例：本地 Ollama / OpenAI 兼容
export ZHL_AI_MODEL=<模型名>
export ZHL_AI_API_KEY=<密钥>              # 本地模型可填占位值
zhl-cli analyze ./zhl-cli-pack-01 --ai
```

## 安全模型与局限

- 静态链接只消除**用户态**动态链接器劫持；内核态 rootkit（LKM/eBPF）仍可伪造系统调用返回，需内存取证、带外日志或在可信环境分析镜像。
- 进程、连接为采集时刻快照，短生命周期对象可能错过；离线镜像无动态 `/proc` 数据。
- journald 支持解析未压缩与 XZ 负载，LZ4/ZSTD 条目计入跳过并在证据缺口提示。
- 关联与检测结果均带置信度分级，**coverage=Complete 仅表示采集完整，不代表主机无入侵**；处置建议以取证优先，不包含自动执行命令。
- 完整残余风险与已知短板见 [docs/design.md](docs/design.md) 第 11、12 节。

## 规则数据与合规

- `rules/data/` 下的规则数据（IOC 字符串、关键词、端口、rootkit 特征路径、WebShell 正则 / `.yar`）均为自编起步规则集（MIT）。
- 每个数据文件必须在 `rules/sources.json` 登记来源、许可证、获取日期与 sha256；许可证仅允许 `MIT / Apache-2.0 / BSD-2-Clause / BSD-3-Clause / ISC / CC0-1.0`，校验不通过会被拒绝。详见 [rules/README.md](rules/README.md)。
- 未获授权的威胁情报或大规模 IOC **不要**合入本仓库，应作为外部合规数据包单独维护。

## 开发

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -q -p zhl-cli -- rules check --rules ./rules
```

- CI（`.github/workflows/ci.yml`）执行以上全部检查；推送 `v*` tag 触发 Release 工作流，构建静态二进制并附带 `SHA256SUMS`。
- 测试夹具位于 `crates/zhl-collect/tests/fixtures/mini_root/`，为合成数据（虚构主机名、文档保留网段 IP），不含真实主机信息。

## 许可证与安全

- 许可证：[MIT](LICENSE)
- 漏洞报告与发布物校验：[SECURITY.md](SECURITY.md)（[English](SECURITY.en.md)）
- 本系统仅用于已获授权的主机排查与应急响应；使用者需自行确保授权合规。
