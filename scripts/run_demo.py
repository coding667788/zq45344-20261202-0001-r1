#!/usr/bin/env python -B
"""端到端演示与交叉验证脚本。

做四件事：
1. 求解 fixtures/ 下全部夹具，报告写入 output/<name>_report.json；
2. 对 4 事件有限刻度夹具运行暴力枚举预言机，与图求解器逐查询比对；
3. 用 check_assignment 独立复核求解器给出的每个端点赋值；
4. 把汇总结果写入 output/demo_summary.json 并打印中文摘要。

用法（在仓库根目录）::

    python -B scripts/run_demo.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from forensic_clocks.checker import check_assignment  # noqa: E402
from forensic_clocks.model import load_problem  # noqa: E402
from forensic_clocks.oracle import brute_force_bounds  # noqa: E402
from forensic_clocks.solver import solve  # noqa: E402

FIXTURES = [
    "four_event.json",
    "shared_generation.json",
    "empty_anchor.json",
    "equality_boundary.json",
    "contradiction.json",
]
OUTPUT = ROOT / "output"


def main() -> int:
    OUTPUT.mkdir(exist_ok=True)
    summary: dict[str, Any] = {"fixtures": {}}
    all_ok = True

    for name in FIXTURES:
        path = ROOT / "fixtures" / name
        problem = load_problem(path)
        report = solve(problem)
        (OUTPUT / f"{path.stem}_report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

        fixture_info: dict[str, Any] = {"status": report["status"], "queries": {}}

        # 独立复核每个端点。
        for q in report.get("queries", []):
            for side in ("min_endpoint", "max_endpoint"):
                endpoint = q.get(side)
                if endpoint is None:
                    continue
                recheck = check_assignment(problem, endpoint["assignment"])
                if not recheck["ok"] or endpoint["actual_delta"] != endpoint["claimed_delta"]:
                    all_ok = False
                    fixture_info[side + "_recheck"] = {
                        "ok": False, "violations": recheck["violations"]}
            fixture_info["queries"][q["id"]] = {
                "min_delta": q["min_delta"], "max_delta": q["max_delta"],
                "classification": q["code"],
                "ordering": q["ordering"],
                "min_unbounded": q["min_unbounded"],
                "max_unbounded": q["max_unbounded"],
            }

        # 矛盾夹具：确认给出约束链。
        if report["status"] == "contradictory":
            chain = report.get("violated_chain")
            fixture_info["chain_refs"] = [
                (link["kind"], link["constraint_ref"]) for link in chain["links"]
            ] if chain else []
            fixture_info["chain_rendered"] = chain["rendered"] if chain else None

        summary["fixtures"][name] = fixture_info
        print(f"\n### {name} -> status={report['status']}")
        if report["status"] == "contradictory":
            print(report["violated_chain"]["rendered"])
        else:
            for q in report["queries"]:
                lo = "−∞" if q["min_unbounded"] else q["min_delta"]
                hi = "+∞" if q["max_unbounded"] else q["max_delta"]
                print(f"  {q['id']}: [{lo}, {hi}] {q['ordering']}")

    # 4 事件夹具：暴力枚举交叉验证。
    four = load_problem(ROOT / "fixtures" / "four_event.json")
    enum_result = brute_force_bounds(four)
    four_report = solve(four)
    cross_check = {}
    for q in four_report["queries"]:
        oracle = enum_result["queries"][q["id"]]
        match = (oracle["min_delta"] == q["min_delta"]
                 and oracle["max_delta"] == q["max_delta"])
        cross_check[q["id"]] = {
            "solver": [q["min_delta"], q["max_delta"]],
            "enumeration": [oracle["min_delta"], oracle["max_delta"]],
            "match": match,
            "attainable_deltas": oracle["attainable_deltas"],
        }
        if not match:
            all_ok = False
    # 枚举预言机给出的端点赋值也必须通过检查函数。
    oracle_endpoint_checks = []
    for qid, entry in enum_result["queries"].items():
        for side, assignment in (("min", entry["min_assignment"]),
                                 ("max", entry["max_assignment"])):
            if assignment is None:
                continue
            result = check_assignment(four, assignment)
            oracle_endpoint_checks.append(
                {"query": qid, "side": side, "ok": result["ok"],
                 "deltas": result["deltas"]})
            if not result["ok"]:
                all_ok = False

    summary["four_event_enumeration"] = {
        "stats": enum_result["stats"],
        "cross_check": cross_check,
        "oracle_endpoint_checks": oracle_endpoint_checks,
    }
    (OUTPUT / "enumeration_four_event.json").write_text(
        json.dumps(enum_result, ensure_ascii=False, indent=2, default=list),
        encoding="utf-8")
    (OUTPUT / "demo_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n" + "=" * 72)
    print("4 事件夹具暴力枚举交叉验证：")
    print(f"  候选赋值 {enum_result['stats']['enumerated_candidates']} 个，"
          f"可行赋值 {enum_result['stats']['feasible_assignments']} 个")
    for qid, cc in cross_check.items():
        print(f"  {qid}: solver={cc['solver']} enumeration={cc['enumeration']} "
              f"match={cc['match']} 可达时差集={cc['attainable_deltas']}")
    print("=" * 72)
    print("全部端点复核与枚举比对：", "通过 ✅" if all_ok else "存在失败 ❌")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
