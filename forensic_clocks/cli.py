"""命令行入口。

用法::

    python -m forensic_clocks.cli solve  fixtures/four_event.json [-o output/report.json]
    python -m forensic_clocks.cli check fixtures/four_event.json assignment.json
    python -m forensic_clocks.cli enumerate fixtures/four_event.json   # 暴力枚举预言机

``solve`` 把完整 JSON 报告打印到 stdout（或写入 ``-o`` 文件）。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .checker import check_assignment
from .model import ProblemError, load_problem
from .oracle import brute_force_bounds
from .solver import solve


def _dump(value: Any, stream: Any = None) -> None:
    if stream is None:
        stream = sys.stdout
    json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=False)
    stream.write("\n")


def _cmd_solve(args: argparse.Namespace) -> int:
    problem = load_problem(args.problem)
    report = solve(problem)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        print(f"报告已写入 {out}")
        _print_summary(report)
    else:
        _dump(report)
    return 0 if report["status"] == "feasible" else 3


def _cmd_check(args: argparse.Namespace) -> int:
    problem = load_problem(args.problem)
    assignment = json.loads(Path(args.assignment).read_text(encoding="utf-8"))
    result = check_assignment(problem, assignment)
    _dump(result)
    return 0 if result["ok"] else 4


def _cmd_enumerate(args: argparse.Namespace) -> int:
    problem = load_problem(args.problem)
    result = brute_force_bounds(problem)
    # 去掉不可 JSON 化的集合（attainable_deltas 已转 list）。
    _dump(result)
    return 0


def _print_summary(report: dict[str, Any]) -> None:
    print("=" * 72)
    print("跨终端取证时钟 · 联合上下界摘要")
    print("=" * 72)
    if report["status"] == "contradictory":
        chain = report.get("violated_chain")
        print(f"状态：矛盾（{report['scale']['orientation_branches']} 个票分支"
              f"全部不可行，{report['contradiction_summary']['distinct_chains']} "
              f"条不同约束链）")
        if chain:
            print(chain["rendered"])
        return
    print(f"状态：可行；票分支 {report['scale']['feasible_orientation_branches']}/"
          f"{report['scale']['orientation_branches']} 可行；"
          f"降级锚点 {report['scale']['degraded_anchors']} 个（仅诊断）")
    for q in report["queries"]:
        lo = "−∞" if q["min_unbounded"] else q["min_delta"]
        hi = "+∞" if q["max_unbounded"] else q["max_delta"]
        print(f"- 查询 {q['id']} {q['a']}→{q['b']}："
              f"min={lo}  max={hi}  分类={q['ordering']}")
        if q["min_endpoint"]:
            ep = q["min_endpoint"]
            print(f"    最小端点 Δ={ep['actual_delta']}，复核 ok="
                  f"{ep['check']['ok']}，分支={ep['branch_orientation']}")
        if q["max_endpoint"]:
            ep = q["max_endpoint"]
            print(f"    最大端点 Δ={ep['actual_delta']}，复核 ok="
                  f"{ep['check']['ok']}，分支={ep['branch_orientation']}")
        if q["unbounded_evidence"]:
            print(f"    无界原因：{q['unbounded_evidence']['reason']}")
            for w in q["unbounded_evidence"]["witnesses"]:
                print(f"      平移 {w['shift']:+d} → Δ={w['delta']}，"
                      f"复核 ok={w['check_ok']}")
    for diag in report["diagnostics"]["degraded_anchors"]:
        print(f"诊断：降级锚点 {diag['id']} ({diag['terminal']}/"
              f"{diag['generation']}) 区间 {diag['offset_interval']}，未参与求解")
    print("=" * 72)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forensic_clocks",
        description="跨终端取证时钟的联合上下界求解与端点复核")
    sub = parser.add_subparsers(dest="command", required=True)

    p_solve = sub.add_parser("solve", help="求解问题并输出 JSON 报告")
    p_solve.add_argument("problem", help="问题 JSON 路径")
    p_solve.add_argument("-o", "--output", help="报告输出路径（同时打印摘要）")
    p_solve.set_defaults(func=_cmd_solve)

    p_check = sub.add_parser("check", help="用检查函数复核端点赋值")
    p_check.add_argument("problem", help="问题 JSON 路径")
    p_check.add_argument("assignment", help="端点赋值 JSON 路径")
    p_check.set_defaults(func=_cmd_check)

    p_enum = sub.add_parser("enumerate", help="暴力枚举有限夹具的全部赋值")
    p_enum.add_argument("problem", help="问题 JSON 路径")
    p_enum.set_defaults(func=_cmd_enumerate)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ProblemError as exc:
        print(f"输入错误：{exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        # 例如暴力枚举遇到无锚点的无限偏移域、赋值/文件无法解析等。
        print(f"执行失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
