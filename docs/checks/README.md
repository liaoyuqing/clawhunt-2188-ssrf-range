# 证据目录

本目录只放**实测输出**，不放总结性文字。交付正文里引用的每个数值都应能在这里找到同值行。

| 文件 | 对应验收 | 内容 |
| --- | --- | --- |
| `ac1-pytest-verbose.log` | AC1 | `pytest -v` 全量输出，62 行 PASSED，末行 `62 passed` |
| `ac1-pytest-quiet.log` | AC1 | `pytest -q` 全量输出（末行同为 `62 passed`） |
| `ac1-junit.xml` | AC1 / AC4 | junit 原始 XML，报告表由它生成 |
| `ac1-resource.log` | AC1 | 慢速流实测（注入超时 / 实际耗时 / 已读字节）与炸弹比值 |
| `ac1-headers.log` | AC1 | Set-Cookie 用例：第一跳下发的值、第二跳实际携带的 Cookie 头 |
| `ac2-pinning.log` | AC2 | 重绑定：校验 IP / 实际连接 IP / 解析次数，含漏洞对照组 |
| `ac3-offline-run.log` | AC3 | 外层闸生效时的全量运行输出 |
| `ac3-offline-guard.json` | AC3 | 外层闸台账：越界尝试 0 次 |
| `ac3-offline-guard-selftest.json` | AC3 | 外层闸自检台账：3 次越界全部被拦（证明闸是活的） |
| `guard-audit.json` | AC3 | 内层闸台账：违规 0、放行建连 34 |

