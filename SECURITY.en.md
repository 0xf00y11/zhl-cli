<!--
编码: UTF-8
作者: 0xf00y11
日期: 2026-12-28
功能描述: Security vulnerability reporting guide and release verification (English)
-->

# Security Policy

[简体中文](SECURITY.md) | **English**

## Reporting a vulnerability

Please **do not** open a public issue for security problems in this tool.
Instead, report them privately via this repository's GitHub
**Security → Report a vulnerability**. Please include as much of the following as possible:

- Affected version and commit, runtime environment (distribution / kernel / architecture)
- Reproduction steps, impact and possible exploitation path
- Suggested fix direction (if any)

We will acknowledge the report as soon as possible and coordinate a fix and disclosure timeline.

## Scope

We are particularly interested in:

- Out-of-bounds reads, symlink escapes, or command execution/injection during collection
- Violations of the read-only default, or data leaving the host without explicit opt-in (including `--ai`)
- Mismatches between static release artifacts and their checksums/signatures
- Evidence pack permission leaks, or rule data provenance/license problems

## Verifying release artifacts

- Every release ships with `SHA256SUMS`; verify after download: `sha256sum -c SHA256SUMS`
- Use the `statically linked` musl binary for real incident response. A dynamically linked build
  may return tampered results on hosts with `/etc/ld.so.preload`; the tool warns about this during `collect`
- Use this tool only on hosts you are **authorized** to investigate
