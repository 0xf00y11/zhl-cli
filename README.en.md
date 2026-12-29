# Zhulong · zhl-cli

[简体中文](README.md) | **English**

[![CI](https://github.com/0xf00y11/zhl-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/0xf00y11/zhl-cli/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/0xf00y11/zhl-cli)](https://github.com/0xf00y11/zhl-cli/releases)
[![Website](https://img.shields.io/badge/website-GitHub%20Pages-blue.svg)](https://0xf00y11.github.io/zhl-cli/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-stable-orange.svg)

**Zhulong (烛龙) · Professional Incident Response System** — **read-only forensic collection and intrusion analysis for Linux hosts.** zhl-cli turns scattered host evidence into normalized facts and events, runs deterministic detections and correlation, and produces an evidence-backed **incident report with confidence levels** that identifies the **intrusion source (entry point)** and the **attack chain**.

> For authorized incident response and host investigation only.

## Features

- **Read-only collection**: `O_RDONLY` access only; never executes binaries on the target; no shell; symlinks cannot escape `--root`; evidence directories are `0700` and files `0600`.
- **Immune to userland preload hijacking**: Linux release binaries are static musl builds (no dynamic loader), unaffected by `ld.so.preload` / `LD_PRELOAD`; the collector self-checks its linkage and the target's preload configuration and emits explicit warnings.
- **Honest coverage reporting**: every collection domain is marked `Complete / Partial / Failed` with skip reasons (permissions, missing files, hidepid, unsupported formats, etc.). **Missing evidence is never rendered as "no findings".**
- **Evidence packs and offline analysis**: `collect` produces a pack; `analyze` consumes it. The same detection code runs live (`--root /`) or against a mounted disk image (`--root /mnt/image`).
- **Deterministic detection + rule data**: accounts, persistence, processes, network, file metadata, logs (SSH/Web auth), journald, rootkit paths, IOC matching (Aho-Corasick), WebShell scanning (YARA-X + regex). Starter rules ship under MIT and must pass provenance/license validation.
- **Correlation and reporting**: entry-point candidates (SSH brute-force success, web script POST, account backdoor, deleted-exe process), time-ordered attack chain nodes, timeline, evidence gaps, and Markdown / HTML / JSON reports.
- **Optional AI assistance**: OpenAI-compatible and Anthropic providers, enabled only via `--ai` or `ask`; untrusted input is isolated and citations are validated. All deterministic features work without AI.

## Architecture

```
zhl-cli collect  ──▶ evidence pack (manifest.json + facts/ + raw/)
                         │
zhl-cli analyze  ──▶ deterministic detection (zhl-detect) ──▶ correlation (zhl-correlate) ──▶ report (zhl-report)
                         │                                          │
                         └──────── optional AI assistance (zhl-ai) ─┘
```

| Crate | Responsibility |
|---|---|
| `zhl-core` | Pack manifest, fact, event, finding and report models |
| `zhl-collect` | Read-only collection: host, accounts, processes, network, service discovery, persistence, mounts, files, logs, journald, web content |
| `zhl-detect` | Deterministic detectors and rule loading (IOC / rootkit / ports / keywords / WebShell) |
| `zhl-correlate` | Entry-point candidates, attack chain, timeline, evidence gaps |
| `zhl-report` | Markdown / HTML rendering |
| `zhl-ai` | OpenAI-compatible / Anthropic summarization, Q&A, citation validation |
| `zhl-cli` | Command-line entry point |

Design document (Chinese): [docs/design.md](docs/design.md).

## Installation

### Prebuilt binaries (recommended)

Download the static binary for your architecture from [Releases](https://github.com/0xf00y11/zhl-cli/releases) and verify it:

```bash
sha256sum -c SHA256SUMS
chmod +x zhl-cli-x86_64-unknown-linux-musl
sudo mv zhl-cli-x86_64-unknown-linux-musl /usr/local/bin/zhl-cli
```

> Use the `statically linked` musl build for real incident response. A plain `cargo build` produces a dynamically linked binary; when the target has `/etc/ld.so.preload` or the collector itself is dynamically linked, `collect` raises explicit warnings (see `collector_integrity` in `manifest.json`).

### Build from source

Requires Rust stable (verified on 1.96).

```bash
git clone https://github.com/0xf00y11/zhl-cli && cd zhl-cli
cargo build --release -p zhl-cli

# Linux release builds (x86_64 / aarch64 musl; verifies "statically linked")
./scripts/build-release.sh
```

## Usage

| Command | Description |
|---|---|
| `zhl-cli collect --root / --out <dir> [--profile quick\|full]` | Read-only collection; writes an evidence pack |
| `zhl-cli scan --root / --out <dir> [--format md\|html\|json] [--report <file>] [--ai]` | Collect + analyze in one step |
| `zhl-cli analyze <pack> [--format md\|html\|json] [--out <file>] [--rules <dir>] [--ai]` | Detect → correlate → report |
| `zhl-cli diff <old-pack> <new-pack>` | Diff findings between two analyzed packs (added / resolved) |
| `zhl-cli search <pack> --time 'START~END'` | List files in `files.ndjson` whose mtime falls in the range (UTC) |
| `zhl-cli ask <pack> "<question>" [--rules <dir>]` | Read-only AI Q&A (requires `ZHL_AI_*`) |
| `zhl-cli rules check --rules <dir>` | Validate rule provenance, licenses and sha256 |

```bash
# Live collection
zhl-cli collect --root / --out ./zhl-cli-pack-01 --profile quick

# Offline image analysis
zhl-cli collect --root /mnt/image --out ./zhl-cli-pack-01 --profile full
zhl-cli analyze ./zhl-cli-pack-01 --format html --out report.html

# Rule compliance check
zhl-cli rules check --rules ./rules
```

### Evidence pack layout

```
pack/
  manifest.json      # collection metadata, coverage/skip lists, collector integrity self-check, artifact sha256
  facts/             # structured facts per domain (host/users/processes/network/services/...)
  raw/               # raw evidence copies (persistence configs, logs, journald, web scripts, ...)
  findings.ndjson    # analyze output: findings
  chain.json         # analyze output: entry candidates, attack chain, timeline, evidence gaps
  report.md|html     # analyze output: incident report
  ai/                # archived model output when --ai is used
```

### Report sections

1. Executive summary
2. Scope and limitations (coverage / skipped items / collector warnings)
3. Intrusion source (entry point)
4. Attack chain timeline
5. Finding details (severity, confidence, evidence, advice)
6. Unverified hypotheses and evidence gaps
7. AI assessment (assistive; manual review required)

### AI configuration (optional)

Requests are made only when `--ai` or `ask` is used. API keys are read from environment variables and never written to disk:

```bash
export ZHL_AI_PROVIDER=openai            # openai | anthropic
export ZHL_AI_BASE_URL=http://localhost:11434/v1   # e.g. local Ollama / OpenAI-compatible endpoint
export ZHL_AI_MODEL=<model-name>
export ZHL_AI_API_KEY=<api-key>          # any placeholder for local models
zhl-cli analyze ./zhl-cli-pack-01 --ai
```

## Security model and limitations

- Static linking only removes **userland** dynamic-loader hijacking; kernel rootkits (LKM/eBPF) can still falsify syscall results. Use memory forensics, out-of-band logs, or analyze a disk image in a trusted environment.
- Process and socket data are point-in-time snapshots; short-lived objects may be missed. Offline images have no live `/proc` data.
- journald entries compressed with XZ (and uncompressed) are parsed; LZ4/ZSTD entries are counted as skipped and reported as evidence gaps.
- Findings carry confidence levels. **`coverage=Complete` only means collection was complete — it does not mean the host is clean.** Advice is forensic-first and never auto-executed.
- See sections 11–12 of [docs/design.md](docs/design.md) for the full risk register and current gaps.

## Rule data and compliance

- Every file under `rules/data/` (IOC strings, keywords, ports, rootkit paths, WebShell regex / `.yar`) must be registered in `rules/sources.json` with provenance, license, acquisition date and sha256. Only `MIT / Apache-2.0 / BSD-2-Clause / BSD-3-Clause / ISC / CC0-1.0` are accepted; anything else fails validation. See [rules/README.md](rules/README.md) (Chinese).
- Do **not** commit unlicensed threat intelligence or large IOC feeds; maintain them as a separate, properly licensed data pack.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -q -p zhl-cli -- rules check --rules ./rules
```

- CI (`.github/workflows/ci.yml`) runs all of the checks above. Pushing a `v*` tag triggers the release workflow, which builds static binaries and publishes `SHA256SUMS`.
- Test fixtures live in `crates/zhl-collect/tests/fixtures/mini_root/` and are synthetic (fabricated hostnames, documentation-range IPs); they contain no real host data.

## License and security

- License: [MIT](LICENSE)
- Vulnerability reporting and release verification: [SECURITY.en.md](SECURITY.en.md)
- Use only on hosts you are authorized to investigate.
