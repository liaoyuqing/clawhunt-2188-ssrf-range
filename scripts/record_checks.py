"""一次性重录全部证据日志. 用 UTF-8(无 BOM) 写出, 免得不同终端把日志写成 UTF-16.

跑法: python scripts/record_checks.py
它做的事与 README 里那条命令链完全一致, 只是把「捕获输出」这一步做成了可复现的脚本:
  1) pytest -q                    -> docs/checks/ac1-pytest-quiet.log
  2) pytest -v --junitxml         -> docs/checks/ac1-pytest-verbose.log + ac1-junit.xml
  3) tests/report_gen.py          -> docs/ssrf-report.md
  4) 外层闸自检                    -> docs/checks/ac3-offline-guard-selftest.json
  5) 外层闸生效下的全量跑         -> docs/checks/ac3-offline-run.log + ac3-offline-guard.json
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKS = ROOT / "docs" / "checks"


def run(args: list, log_path: Path | None = None, env_extra: dict | None = None) -> int:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    combined = proc.stdout + proc.stderr
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(combined, encoding="utf-8")
    tail = [line for line in combined.strip().splitlines() if line.strip()][-3:]
    print(f"$ {sys.executable.split(chr(92))[-1]} {' '.join(args)}")
    for line in tail:
        print("   " + line)
    print(f"   exit={proc.returncode}")
    return proc.returncode


def main() -> int:
    CHECKS.mkdir(parents=True, exist_ok=True)
    codes = []
    codes.append(run(["-m", "pytest", "-q", "--no-header"], CHECKS / "ac1-pytest-quiet.log"))
    codes.append(
        run(
            ["-m", "pytest", "-v", "--junitxml=docs/checks/ac1-junit.xml"],
            CHECKS / "ac1-pytest-verbose.log",
        )
    )
    codes.append(run(["tests/report_gen.py"], CHECKS / "report-gen.log"))

    guard_dir = ROOT / "scripts" / "offline_guard"
    codes.append(
        run(
            ["scripts/offline_guard/selftest.py"],
            CHECKS / "ac3-offline-selftest-run.log",
            {"PYTHONPATH": str(guard_dir), "OFFLINE_GUARD_LOG": str(CHECKS / "ac3-offline-guard-selftest.json")},
        )
    )
    codes.append(
        run(
            ["-m", "pytest", "-q", "--no-header"],
            CHECKS / "ac3-offline-run.log",
            {
                "PYTHONPATH": os.pathsep.join([str(guard_dir), str(ROOT)]),
                "OFFLINE_GUARD_LOG": str(CHECKS / "ac3-offline-guard.json"),
            },
        )
    )

    print("")
    if any(codes):
        print(f"one or more steps failed: {codes}")
        return 1
    print("all evidence logs recorded under docs/checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
