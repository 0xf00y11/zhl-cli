<!--
编码: UTF-8
作者: 0xf00y11
日期: 2026-12-28
功能描述: 规则数据来源与许可证合规登记规范
-->

# 规则数据合规规范

`rules/data/` 下允许存放 IOC、rootkit 特征、YARA、端口/关键词等规则数据，但**必须先完成来源与许可证登记**，否则校验不通过：

```bash
zhl-cli rules check --rules ./rules
```

## 登记文件 `rules/sources.json`

```json
{
  "sources": [
    {
      "path": "data/example.txt",
      "project": "数据来源项目名",
      "source_url": "https://…（来源地址）",
      "license": "MIT",
      "acquired_at": "2026-12-28",
      "sha256": "文件内容的 sha256（小写十六进制）"
    }
  ]
}
```

## 规则

- 每个 `data/` 下的文件（隐藏文件除外）都必须在 `sources.json` 中有且仅有对应登记。
- 允许的许可证白名单（可再分发）：`MIT`、`Apache-2.0`、`BSD-2-Clause`、`BSD-3-Clause`、`ISC`、`CC0-1.0`。
  其它许可证（如 GPL 系、自定义/未声明许可证）一律校验失败，须人工确认授权后由维护者调整白名单。
- `sha256` 必须与当前文件内容一致，内容更新后同步更新登记。
- 登记中不存在于 `data/` 的条目视为错误。
