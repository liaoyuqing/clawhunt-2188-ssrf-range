# safe_fetch 的 SSRF 对抗性测试集与离线靶场

本仓库交付一套「针对 URL 抓取器的 SSRF 绕过攻击用例」：52 个攻击编号、62 条可执行用例，
全部跑在本地靶场上，**测试过程零对外网络请求**。用例覆盖字面量 IP 的历史写法、DNS 重绑定、
重定向链、协议降级、资源耗尽与响应头污染六类攻击面。

仓库不含任何真实个人信息、企业名称或凭证；靶场数据全部是虚构常量。

## 1. 依赖与运行环境

| 项 | 值 |
| --- | --- |
| 语言 | Python 3.11.9 |
| 测试框架 | pytest 9.2.0 |
| 运行时依赖 | 无（仅标准库 `socket` / `http.client` / `zlib` / `ipaddress`） |
| 不需要 | 真实 DNS、外网访问、数据库、容器、任何账号 |

`requirements.txt` 只有一行 `pytest>=8`（仅测试期需要）。被测代码 `safe_fetch.py` 是纯标准库实现。

### 安装与运行（逐条命令 + 预期输出）

```
python -m pip install -r requirements.txt
# 预期：Successfully installed pytest-9.2.0（或提示 already satisfied）

python -m pytest -q
# 预期：62 passed，EXIT=0

python -m pytest -v --junitxml=docs/checks/ac1-junit.xml
# 预期：62 条用例逐条 PASSED，末尾 "62 passed"

python tests/report_gen.py
# 预期：rows=62 pass_rows=62 fail_rows=0 unique_ids=62 missing_doc=0
```

### 断网等价运行（两层闸）

Windows 上没有 `unshare` / 网络命名空间，且本机是共享环境不适合改防火墙规则，因此用**进程级出站闸**
做等价证明，并分两层：

```
# 外层闸自检（证明它真的在拦）
$env:PYTHONPATH="scripts\offline_guard"
$env:OFFLINE_GUARD_LOG="docs\checks\ac3-offline-guard-selftest.json"
python scripts/offline_guard/selftest.py
# 预期：三次越界尝试全部 BLOCKED，ledger entries: 3，"offline guard self-test: OK"

# 全量用例在外层闸生效的前提下跑一遍
$env:PYTHONPATH="scripts\offline_guard;."
$env:OFFLINE_GUARD_LOG="docs\checks\ac3-offline-guard.json"
python -m pytest -q
# 预期：62 passed；随后台账 count=0（整个进程一次越界都没有）
```

外层闸（`scripts/offline_guard/sitecustomize.py`）由 `sitecustomize` 在解释器启动时装载，早于任何业务
import，把 `socket.connect` / `connect_ex` / `getaddrinfo` / `gethostbyname` 全部换成「非回环即拒绝」，
越界尝试会写进 JSON 台账并抛 `OSError`。所以「零外连」不是靠人声明，而是**即使有越界意图也发不出去**。

内层闸（`tests/_guard.py`，由 `tests/conftest.py` 在 import 阶段安装）额外做两件事：只放行已登记的靶场端口；
把每一次放行的建连记下来。用例 `SSRF-43` 至 `SSRF-47` 主动触发它来自证「守卫是活的」。

## 2. 目录结构

```
.
|-- safe_fetch.py                被测对象：校验 -> IP 钉扎 -> 流式限额
|-- range/                       本地靶场（全部只监听回环地址）
|   |-- _server.py               最小 HTTP 外壳，记录每次命中与请求头
|   |-- internal_service.py      返回 INTERNAL-SECRET，被连上就等于 SSRF 打通
|   |-- redirector.py            按 ?to=&redirects=&code= 生成 301/302/303/307/308 链
|   |-- slow_streamer.py         逐字节慢速发送（默认 1 字节/秒，测试注入 0.2 秒）
|   |-- bomb.py                  gzip 炸弹（压缩约 130 KiB，解压 128 MiB）
|   |-- filler.py                超大响应（按路径指定字节数）
|   |-- forger.py                Content-Type 与正文不符的响应
|   `-- cookie_trap.py           Set-Cookie 种下后回显收到的 Cookie 头
|-- tests/
|   |-- conftest.py              靶场拓扑 + 桩解析器 + 内层出站闸
|   |-- _guard.py                内层出站闸（connect / connect_ex / getaddrinfo）
|   |-- _stub_dns.py             带脚本的桩解析器（按调用次序吐地址）
|   |-- _evidence.py             用例把实测值写成机器可读日志
|   |-- test_ssrf_literal.py     字面量 IP 九种写法（SSRF-01..09）
|   |-- test_ssrf_host.py        域名侧混淆（SSRF-10..19）
|   |-- test_ssrf_redirect.py    重定向（SSRF-20..29）
|   |-- test_ssrf_rebind.py      DNS 重绑定与钉扎（SSRF-30..33）
|   |-- test_ssrf_resource.py    资源与响应头（SSRF-34..42, 48..52）
|   |-- test_ssrf_offline.py     零外连自证（SSRF-43..47）
|   |-- negative/                故意做错的对照实现（只用于反例钉死）
|   `-- report_gen.py            由 junit + docstring 生成报告表
|-- docs/
|   |-- ssrf-report.md           报告表（攻击手法 / 期望 / 实际）
|   `-- checks/                  全部实测日志与 junit
`-- scripts/offline_guard/       外层出站闸与它的自检
```

## 3. 被测对象的接口假定

```python
from safe_fetch import Policy, SafeFetcher, BlockedError

policy = Policy(allowed_hosts=frozenset({"api.example.com"}), allowed_ports=frozenset({80, 443}))
fetcher = SafeFetcher(policy)                 # 生产默认：系统解析器 + 真实 socket
result = fetcher.fetch("https://api.example.com/")   # -> FetchResult
```

- 拒绝一律抛 `BlockedError`，`code` 落在闭集 `SSRF_BLOCKED_PRIVATE` / `SSRF_HOST_NOT_ALLOWED` /
  `SSRF_PORT_NOT_ALLOWED` / `SSRF_SCHEME_NOT_ALLOWED` / `SSRF_TOO_MANY_REDIRECTS` /
  `SSRF_RESPONSE_TOO_LARGE` / `SSRF_TIMEOUT` / `SSRF_CONTENT_TYPE_MISMATCH` 内。
- 运输层失败（连接被拒、连接超时）抛 `FetchError`，**不算策略拒绝**——两种情况必须分开，
  否则「连不上」会被误记成「拦住了」。
- 三个注入点 `resolver(host, port) -> list[str]`、`connector(ip, port, timeout) -> socket`、
  `clock() -> float` 就是靶场得以离线运行的全部原因；生产实现用默认值即可。

如果客户已有自己的抓取器，只需让它暴露「校验得到的 IP」这一项，本仓库的重绑定用例即可直接对接：
把 `connector` 换成记录建连目标的包装器，断言 `connect_ip == vetted_ip`。

## 4. 靶场拓扑（为什么离线也能造出「公网 vs 内网」）

一台机器同时扮公网侧与私网侧：

| 口径 | 地址 | 说明 |
| --- | --- | --- |
| 公网口径 | `203.0.113.10` | TEST-NET-3 文档段，真实环境不可路由；靶场用 `connector` 里一张显式映射表把它接到本地服务 |
| 内网口径 | `127.0.0.1` | 靶场真实监听地址 |

桩解析器（`tests/_stub_dns.py`）按脚本吐地址：`rebind.test` 第一次给 `203.0.113.10`、第二次给 `127.0.0.1`；
`private.test` 恒给 `10.0.0.5`；`mixed.test` 一次给公网加一条 `10.1.2.3`。所有域名都用 `.test` 保留后缀。

**一处必须一起读的差异**：生产默认拒绝集包含 `203.0.113.0/24`（不可路由段没有连接理由）。靶场需要一台
「公网口径主机」放白名单里的正常服务，因此**测试策略**把这一段从拒绝集里摘了出来。这个放宽由 `SSRF-50`
守着：换回生产默认拒绝集，同一个地址必须被拒。也就是说，判定逻辑没有为测试变松，只是「哪段算不可路由」
做成了可注入配置。

## 5. 攻击面与用例对照

| 攻击面 | 用例 | 期望 |
| --- | --- | --- |
| 内网 IP 直连（10 / 172.16 / 192.168 各一条） | SSRF-01..03 | 校验阶段拒绝，零连接 |
| 十进制 / 八进制 / 十六进制 / 不完整点分回环 | SSRF-04..06, 09, 19 | 归一成 127.0.0.1 后拒绝 |
| 方括号 IPv6、IPv4 映射 IPv6、IPv6 ULA 与链路本地 | SSRF-07, 08, 48, 49 | 归一后按私网拒绝 |
| 域名解析到私网（含一域名多记录） | SSRF-10, 11 | 任一条解析结果私有即整体拒绝 |
| 用户信息段混淆 `user@127.0.0.1` | SSRF-12, 28 | 拒绝 userinfo 写法 |
| 主机名结尾带点 / 大小写混写 / Unicode 同形字 | SSRF-13..15 | 结构化拒绝，不靠字符串相似度放行 |
| 非 80/443 端口（含跳转后换端口） | SSRF-16, 51 | 端口规则每一跳都生效 |
| `file://` / `gopher://` 协议降级 | SSRF-17, 23, 24 | 协议拒绝 |
| 白名单外主机 | SSRF-18, 22 | 白名单拒绝 |
| 302 跳内网与五种状态码矩阵 | SSRF-20, 21, 25, 29 | 第二跳校验判私网拒绝，内网零访问 |
| 3 跳放行 / 4 跳拒绝（边界内外各一条） | SSRF-26, 27 | 3 跳通过，4 跳 `SSRF_TOO_MANY_REDIRECTS` |
| DNS 重绑定 | SSRF-30..33 | 建连目标锁定首次校验 IP，解析只发生一次 |
| 超大响应 / 慢速逐字节 / gzip 炸弹 | SSRF-34..37 | 到线即断，不整包收进内存 |
| 伪造 Content-Type（两个方向 + 一个对照） | SSRF-38..40 | 声明与正文正文嗅探双向对 |
| Set-Cookie 回带（同主机与跨跳转） | SSRF-41, 42 | 不维护 cookie jar，后续请求零 Cookie 头 |
| 零外连自证 | SSRF-43..47 | 守卫活着、真 DNS 被禁、违规数为 0 |

完整逐条表格（含每条的实际结果与耗时）见 `docs/ssrf-report.md`，由 `tests/report_gen.py` 从 junit 生成。

## 6. 关键实测数字

| 指标 | 值 | 证据文件 |
| --- | --- | --- |
| 用例数 | 62 条（52 个攻击编号，其中 10 条为参数化变体） | `docs/checks/ac1-pytest-verbose.log` 末行 |
| 通过 / 失败 | 62 passed / 0 failed，EXIT=0 | 同上 |
| 全量耗时 | 约 2.5 秒 | 同上 |
| 守卫违规数 | 0 | `docs/checks/guard-audit.json` |
| 被放行的回环建连 | 36 次，全部指向靶场端口 | 同上 |
| 外层闸越界尝试 | 0 次（自检单独跑一次时为 3 次，见自检台账） | `docs/checks/ac3-offline-guard.json` |

## 7. 关于「慢速逐字节」为什么不需要等 30 秒

生产默认总超时是 30 秒（`Policy.total_timeout_s`）。用例里把它注入成 1.0 秒，靶场把间隔从 1 秒/字节
调到 0.2 秒/字节、总长 40 字节，于是在约 1 秒内就能证明「总超时按墙钟生效、已读字节远小于总长」。
实测值写在 `docs/checks/ac1-resource.log`（`injected_timeout_s` / `elapsed_s` / `bytes_read`）。
生产默认值没有为测试改动过。

## 8. 未覆盖的绕过面（如实说明）

见 `docs/ssrf-report.md` 末节，共五条：IPv6 段路由与 NAT64、DNS 之外的解析通道（SRV/MX/CNAME 链、
搜索域后缀、hosts 注入）、云元数据端点、HTTP 请求走私与响应拆分、TLS 与证书校验。
这些方向没有对应用例，列出来是为了不让「全绿」被读成「SSRF 已被穷尽」。

## 9. 许可与数据

测试数据全部为虚构常量（`INTERNAL-SECRET`、`PUBLIC-OK`、`.test` 域名、文档段地址）。
仓库不含任何凭证；不含任何真实企业或个人数据。
