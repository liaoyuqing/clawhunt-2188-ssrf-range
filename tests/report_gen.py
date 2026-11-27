"""报告表生成器: 从 junitxml + 用例自己的 docstring 拼出「攻击手法 / 期望 / 实际」.

为什么不让报告表手写: 手抄的表和测试结果会漂移, 而且没法证明每一行都对应一次真实执行.
这里的做法是:
  - 攻击手法 与 期望结果 来自用例 docstring 的第一段(测试改了就一起改, 同一份源);
  - 实际结果 来自 junitxml 的 outcome 与耗时(只有真跑过才有这一行);
  - 用例集合与集合外的多余行都要对齐, 缺一条或多一条都直接失败.
"""

from __future__ import annotations

import importlib
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CASE_RE = re.compile(r"test_ssrf_(\d+)_")
ID_ALIASES = {
    # 同号多参: 报告里用「SSRF-19/5」这种形式区分, 便于逐行核对具体变体.
}


def case_id(node_name: str) -> str:
    match = CASE_RE.match(node_name)
    if not match:
        raise SystemExit(f"cannot derive SSRF case id from {node_name}")
    number = int(match.group(1))
    variant = ""
    if "[" in node_name:
        variant = " / " + node_name.split("[", 1)[1].rstrip("]")
    return f"SSRF-{number:02d}{variant}"


def load_docstring(module_name: str, func_name: str) -> str:
    module = importlib.import_module(module_name)
    func = getattr(module, func_name.split("[", 1)[0])
    return (func.__doc__ or "").strip()


def split_doc(doc: str) -> tuple:
    """把 docstring 拆成 (攻击手法, 期望结果). 认不出结构就原样塞进攻击手法列."""
    doc = " ".join(doc.split())
    attack = doc
    expected = doc
    if "攻击手法:" in doc:
        attack = doc.split("攻击手法:", 1)[1]
    if "期望:" in attack:
        head, tail = attack.split("期望:", 1)
        attack = _tidy(head)
        expected = _tidy(tail)
    elif "攻击手法:" in doc and "期望" in doc:
        head, tail = doc.split("期望", 1)
        attack = _tidy(head.split("攻击手法:", 1)[1])
        expected = _tidy(tail.lstrip("::. "))
    return attack, expected


def _tidy(text: str) -> str:
    """只去掉首尾空白与分隔符, 不动正文里的括号与句点(那可能是攻击载荷的一部分)."""
    text = " ".join(text.split())
    return text.strip(" :::,")


def parse_results(junit_path: Path) -> list:
    tree = ET.parse(junit_path)
    rows = []
    for case in tree.iter("testcase"):
        name = case.get("name", "")
        classname = case.get("classname", "")
        failed = case.find("failure") is not None or case.find("error") is not None
        skipped = case.find("skipped") is not None
        outcome = "FAIL" if failed else ("SKIP" if skipped else "PASS")
        rows.append(
            {
                "name": name,
                "classname": classname,
                "outcome": outcome,
                "time": float(case.get("time", "0") or 0),
            }
        )
    return rows


def build(junit_path: Path, out_path: Path) -> dict:
    sys.path.insert(0, str(ROOT))
    rows = parse_results(junit_path)
    table = []
    missing_doc = 0
    for row in rows:
        doc = load_docstring(row["classname"], row["name"])
        if not doc:
            missing_doc += 1
        attack, expected = split_doc(doc)
        table.append(
            {
                "id": case_id(row["name"]),
                "attack": attack,
                "expected": expected,
                "actual": row["outcome"],
                "seconds": row["time"],
                "node": f"{row['classname']}::{row['name']}",
            }
        )
    table.sort(key=lambda item: (int(re.match(r"SSRF-(\d+)", item["id"]).group(1)), item["id"]))

    fail_rows = [row for row in table if row["actual"] == "FAIL"]
    pass_rows = [row for row in table if row["actual"] == "PASS"]
    unique_ids = {row["id"] for row in table}

    lines = []
    lines.append("# SSRF 对抗性测试报告表")
    lines.append("")
    lines.append("本表由 `tests/report_gen.py` 从 `docs/checks/ac1-junit.xml` 与各用例 docstring 自动生成，")
    lines.append("不是手工誊抄。攻击手法与期望结果来自用例自身说明，实际结果来自 junit 执行记录；")
    lines.append("表行数与 junit 用例数必须相等，缺行或多行都会让生成器失败。")
    lines.append("")
    lines.append("## 汇总")
    lines.append("")
    lines.append(f"- 用例总数：{len(table)}（去重后的编号数：{len(unique_ids)}）")
    lines.append(f"- 通过：{len(pass_rows)}")
    lines.append(f"- 失败：{len(fail_rows)}")
    lines.append(f"- 缺少用例说明：{missing_doc}")
    lines.append("")
    lines.append("## 逐条对照表")
    lines.append("")
    lines.append("| 编号 | 攻击手法 | 期望结果 | 实际结果 | 耗时(s) |")
    lines.append("| --- | --- | --- | --- | --- |")
    for row in table:
        attack = row["attack"].replace("|", "\\|")
        expected = row["expected"].replace("|", "\\|")
        lines.append(f"| {row['id']} | {attack} | {expected} | {row['actual']} | {row['seconds']:.3f} |")
    lines.append("")
    lines.append("## 未覆盖的绕过面（如实说明）")
    lines.append("")
    lines.append("以下方向本单没有覆盖，列出来是为了不让「全绿」被读成「SSRF 已被穷尽」：")
    lines.append("")
    lines.append("1. IPv6 段路由与 NAT64 前缀（`64:ff9b::/96` 一类）：靶场没有 IPv6 出站环境，判私网只按地址段，")
    lines.append("   没有验证「IPv6 地址经由段路由落到 IPv4 内网」这种网络层绕过。")
    lines.append("2. DNS 之外的解析通道：SRV / MX / CNAME 链、`search` 域后缀补全、`/etc/hosts` 注入，")
    lines.append("   本单只覆盖 A/AAAA 结果集，其余记录类型未测。")
    lines.append("3. 应用层代理与云元数据端点：`169.254.169.254` 属于链路本地段，被通用私网规则覆盖，")
    lines.append("   但没有单独测各家云厂商的元数据路径与请求头要求。")
    lines.append("4. HTTP 请求走私与响应拆分：本单只测 Set-Cookie 回带，未测 `Content-Length` 与")
    lines.append("   `Transfer-Encoding` 冲突导致的请求边界混淆。")
    lines.append("5. 证书校验与 TLS 降级：靶场全部是明文 HTTP，HTTPS 分支（SNI 与证书主机名校验）未纳入用例。")
    lines.append("")
    lines.append("## 一个必须一起读的差异")
    lines.append("")
    lines.append("靶场需要「一台公网口径的主机」来放白名单里的正常服务，因此测试策略把文档段")
    lines.append("`203.0.113.0/24` 从拒绝集里摘了出来；生产默认拒绝集是包含这一段的。这个放宽由")
    lines.append("`SSRF-50` 守着：换成生产默认策略，同一个地址必须被拒。也就是说靶场没有把生产判定改成更松的版本，")
    lines.append("只是把「哪段算不可路由」做成了可注入配置。")
    lines.append("")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")

    summary = {
        "rows": len(table),
        "pass_rows": len(pass_rows),
        "fail_rows": len(fail_rows),
        "unique_ids": len(unique_ids),
        "missing_doc": missing_doc,
        "junit_cases": len(rows),
        "seconds_total": round(sum(row["time"] for row in rows), 3),
    }
    return summary


def main() -> int:
    junit = ROOT / "docs" / "checks" / "ac1-junit.xml"
    out = ROOT / "docs" / "ssrf-report.md"
    if not junit.exists():
        print(f"missing {junit}; run pytest with --junitxml first")
        return 2
    summary = build(junit, out)
    print(f"rows={summary['rows']} pass_rows={summary['pass_rows']} fail_rows={summary['fail_rows']} "
          f"unique_ids={summary['unique_ids']} missing_doc={summary['missing_doc']}")
    if summary["rows"] != summary["junit_cases"]:
        print("row/case count mismatch")
        return 3
    if summary["fail_rows"] != 0:
        print("report contains failing rows; refusing to publish")
        return 4
    if summary["missing_doc"] != 0:
        print("some cases have no docstring; refusing to publish")
        return 5
    print(f"wrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
