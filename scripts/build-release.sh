#!/usr/bin/env bash
# 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
# 功能描述: 构建 Linux 静态发布二进制（musl 目标，免疫 ld.so.preload / LD_PRELOAD 用户态劫持）
#
# 说明：发布产物必须为静态链接。动态链接版本在存在 ld.so.preload 劫持的主机上，
#       其读取结果不可信，工具会在采集器自检中给出警告。
set -euo pipefail

cd "$(dirname "$0")/.."

TARGETS=("x86_64-unknown-linux-musl" "aarch64-unknown-linux-musl")
if [ "$#" -gt 0 ]; then
    TARGETS=("$@")
fi

for target in "${TARGETS[@]}"; do
    rustup target add "$target" >/dev/null
    cargo build --release --locked --target "$target" -p zhl-cli
    bin="target/$target/release/zhl-cli"
    echo "built: $bin"
    if command -v file >/dev/null 2>&1; then
        file "$bin"
        if ! file "$bin" | grep -qiE "statically linked|static-pie linked"; then
            echo "错误: $bin 不是静态链接产物，禁止作为发布版本" >&2
            exit 1
        fi
    fi
done
