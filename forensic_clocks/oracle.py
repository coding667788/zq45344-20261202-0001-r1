"""有限刻度夹具的暴力枚举预言机。

对小夹具枚举模型的全部整数自由度：

* 每个代次偏移 ``O_{t,g}`` 取授权锚点区间的笛卡尔积
  （夹具中每个代次都有授权锚点，故定义域有限）；
* 每个事件的观测残差 ``u_e ∈ [-eps_e, eps_e]``，真实时刻
  ``T_e = L_e + O_{t_e,g_e} + u_e``；
* 用 :func:`forensic_clocks.checker.check_assignment` 逐赋值复核全部原条件。

枚举得到的查询极值与端点赋值用于和差分约束求解器互相验证。
未被锚点限定的代次没有有限定义域，此时调用方应只对同代次查询使用
（偏移在时差中抵消），或显式给出 ``offset_box``。
"""

from __future__ import annotations

import itertools
from typing import Any, Iterator

from .checker import check_assignment
from .model import Problem


def offset_domains(problem: Problem) -> dict[str, range]:
    """每个出现过的代次的有限偏移定义域（取全部授权锚点区间交集）。"""
    domains: dict[str, tuple[int, int]] = {}
    for _term, _gen, key in problem.generation_nodes():
        domains[key] = (-(10 ** 9), 10 ** 9)  # 无锚点时的占位（不应被枚举到）
    for anchor in problem.anchors:
        key = problem.gen_key(anchor.terminal, anchor.generation)
        lo, hi = anchor.offset_interval()
        if key in domains:
            old_lo, old_hi = domains[key]
            domains[key] = (max(old_lo, lo), min(old_hi, hi))
        else:
            domains[key] = (lo, hi)
    return {key: range(lo, hi + 1) for key, (lo, hi) in domains.items()}


def iter_assignments(problem: Problem,
                     offset_box: dict[str, tuple[int, int]] | None = None,
                     *,
                     only_valid: bool = True) -> Iterator[dict[str, Any]]:
    """枚举全部候选赋值（偏移 × 事件残差），可选仅产出通过复核的赋值。"""
    domains = offset_domains(problem)
    keys = [key for _t, _g, key in problem.generation_nodes()]
    offset_ranges: list[range] = []
    for key in keys:
        if offset_box is not None and key in offset_box:
            lo, hi = offset_box[key]
            offset_ranges.append(range(lo, hi + 1))
        else:
            rng = domains[key]
            if rng.start <= -(10 ** 8):
                raise ValueError(
                    f"代次 {key} 没有授权锚点给出有限偏移域；"
                    f"请提供 offset_box 或改用同代次查询")
            offset_ranges.append(rng)

    event_items = list(problem.events.values())
    residual_ranges = [range(-e.error, e.error + 1) for e in event_items]

    for offset_values in itertools.product(*offset_ranges):
        offsets_list = [
            {"terminal": term, "generation": gen, "generation_key": key,
             "offset": value}
            for (term, gen, key), value in zip(
                problem.generation_nodes(), offset_values)
        ]
        offset_map = {item["generation_key"]: item["offset"] for item in offsets_list}
        for residuals in itertools.product(*residual_ranges):
            true_times: dict[str, int] = {}
            for event, residual in zip(event_items, residuals):
                off = offset_map[problem.gen_key(event.terminal, event.generation)]
                true_times[event.id] = event.tick + off + residual
            assignment = {"true_times": true_times,
                          "generation_offsets": offsets_list}
            if only_valid:
                result = check_assignment(problem, assignment)
                if not result["ok"]:
                    continue
                assignment["_check"] = result
            yield assignment


def brute_force_bounds(problem: Problem,
                      offset_box: dict[str, tuple[int, int]] | None = None
                      ) -> dict[str, Any]:
    """枚举并计算每个查询的真实 min/max 及达到极值的完整赋值。"""
    stats = {"enumerated_candidates": 0, "feasible_assignments": 0}
    bounds: dict[str, dict[str, Any]] = {
        q.id: {"min_delta": None, "max_delta": None,
               "min_assignment": None, "max_assignment": None,
               "attainable_deltas": set()}
        for q in problem.queries
    }

    for assignment in iter_assignments(problem, offset_box=offset_box,
                                      only_valid=False):
        stats["enumerated_candidates"] += 1
        result = check_assignment(problem, assignment)
        if not result["ok"]:
            continue
        stats["feasible_assignments"] += 1
        times = assignment["true_times"]
        for query in problem.queries:
            delta = times[query.b] - times[query.a]
            entry = bounds[query.id]
            entry["attainable_deltas"].add(delta)
            if entry["min_delta"] is None or delta < entry["min_delta"]:
                entry["min_delta"] = delta
                entry["min_assignment"] = _public_assignment(assignment)
            if entry["max_delta"] is None or delta > entry["max_delta"]:
                entry["max_delta"] = delta
                entry["max_assignment"] = _public_assignment(assignment)

    for entry in bounds.values():
        entry["attainable_deltas"] = sorted(entry["attainable_deltas"])
    return {"stats": stats, "queries": bounds}


def _public_assignment(assignment: dict[str, Any]) -> dict[str, Any]:
    return {"true_times": dict(assignment["true_times"]),
            "generation_offsets": [dict(item) for item in assignment["generation_offsets"]]}
