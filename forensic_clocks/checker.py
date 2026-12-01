"""端点赋值的独立复核函数。

``check_assignment`` 不依赖求解器的图结构，直接按原始输入条件逐项重算：

1. 每个事件的本地刻度 + 代次偏移 + 允许误差；
2. 每条**授权**锚点给出的代次偏移区间；
3. 每张关联票的间隔（无向 ``min_gap <= |Tb-Ta| <= max_gap`` 或有符号区间）；
4. 赋值完整性与整数性。

被降级锚点不构成约束，只在 ``diagnostics`` 中报告其与赋值的吻合情况。
"""

from __future__ import annotations

from typing import Any

from .model import Problem, _is_int


def normalize_offsets(assignment: dict[str, Any]) -> dict[str, int]:
    """把两种偏移写法统一为 ``"终端|代次字符串" -> int``。

    支持::

        {"generation_offsets": {"T1|1": 3, "T2|1": 0}}
        {"generation_offsets": [{"terminal": "T1", "generation": 1, "offset": 3}]}
    """
    raw = assignment.get("generation_offsets", {})
    offsets: dict[str, int] = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            if not _is_int(value):
                raise ValueError(f"代次偏移 {key!r} 必须是整数，得到 {value!r}")
            offsets[str(key)] = value
    elif isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                raise ValueError(f"generation_offsets 列表条目必须是对象: {item!r}")
            terminal = item.get("terminal")
            generation = item.get("generation")
            value = item.get("offset")
            if terminal is None or generation is None or value is None:
                raise ValueError(f"代次偏移条目缺少 terminal/generation/offset: {item!r}")
            if not _is_int(value):
                raise ValueError(f"代次偏移 {terminal}|{generation} 必须是整数")
            offsets[f"{terminal}|{generation}"] = value
    else:
        raise ValueError("generation_offsets 必须是对象或列表")
    return offsets


def normalize_true_times(assignment: dict[str, Any]) -> dict[str, int]:
    raw = assignment.get("true_times", {})
    if not isinstance(raw, dict):
        raise ValueError("true_times 必须是事件 id -> 整数 的对象")
    times: dict[str, int] = {}
    for eid, value in raw.items():
        if not _is_int(value):
            raise ValueError(f"事件 {eid} 的真实时刻必须是整数，得到 {value!r}")
        times[eid] = value
    return times


def check_assignment(problem: Problem, assignment: dict[str, Any]) -> dict[str, Any]:
    """重算赋值是否满足全部**生效中的原始条件**。

    返回::

        {
          "ok": bool,
          "violations": [ {code, constraint, ref, message, ...} ],
          "diagnostics": [ ... 降级锚点等非约束信息 ... ],
          "deltas": {query_id: T_b - T_a},
        }
    """
    violations: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []

    try:
        offsets = normalize_offsets(assignment)
        times = normalize_true_times(assignment)
    except ValueError as exc:
        return {"ok": False,
                "violations": [{"code": "bad_assignment", "constraint": "assignment",
                                "ref": None, "message": str(exc)}],
                "diagnostics": [], "deltas": {}}

    def offset_of(terminal: str, generation: Any) -> int | None:
        return offsets.get(f"{terminal}|{generation}")

    # 1) 事件观测条件 -----------------------------------------------------
    for event in problem.events.values():
        if event.id not in times:
            violations.append({
                "code": "missing_true_time", "constraint": "event",
                "ref": event.id,
                "message": f"事件 {event.id} 缺少真实时刻赋值"})
            continue
        true_time = times[event.id]
        off = offset_of(event.terminal, event.generation)
        if off is None:
            violations.append({
                "code": "missing_offset", "constraint": "event",
                "ref": event.id,
                "message": (f"事件 {event.id} 所属代次 "
                            f"{event.terminal}|{event.generation} 缺少偏移赋值")})
            continue
        deviation = true_time - (event.tick + off)
        if abs(deviation) > event.error:
            violations.append({
                "code": "event_error_exceeded", "constraint": "event",
                "ref": event.id,
                "message": (f"事件 {event.id} 真实时刻 {true_time} 与 "
                            f"刻度 {event.tick}+偏移 {off} 的差为 {deviation}，"
                            f"超过允许误差 ±{event.error}"),
                "true_time": true_time, "tick": event.tick, "offset": off,
                "deviation": deviation, "error": event.error})

    # 2) 授权锚点：约束本代偏移 -------------------------------------------
    for anchor in problem.anchors:
        lo, hi = anchor.offset_interval()
        off = offset_of(anchor.terminal, anchor.generation)
        if off is None:
            violations.append({
                "code": "missing_offset", "constraint": "authorized_anchor",
                "ref": anchor.id,
                "message": (f"授权锚点 {anchor.id} 所属代次 "
                            f"{anchor.terminal}|{anchor.generation} 缺少偏移赋值")})
            continue
        if not (lo <= off <= hi):
            violations.append({
                "code": "anchor_offset_violated", "constraint": "authorized_anchor",
                "ref": anchor.id,
                "message": (f"授权锚点 {anchor.id} 要求代次偏移 ∈ [{lo}, {hi}]，"
                            f"赋值为 {off}"),
                "offset": off, "offset_min": lo, "offset_max": hi})

    # 3) 关联票 -----------------------------------------------------------
    for ticket in problem.tickets:
        if ticket.a not in times or ticket.b not in times:
            violations.append({
                "code": "missing_true_time", "constraint": "ticket",
                "ref": ticket.id,
                "message": f"关联票 {ticket.id} 两端事件缺少真实时刻赋值"})
            continue
        ta, tb = times[ticket.a], times[ticket.b]
        delta = tb - ta
        if ticket.signed:
            assert ticket.delta_min is not None and ticket.delta_max is not None
            if not (ticket.delta_min <= delta <= ticket.delta_max):
                violations.append({
                    "code": "ticket_delta_violated", "constraint": "ticket",
                    "ref": ticket.id,
                    "message": (f"关联票 {ticket.id} 要求 T_{ticket.b}-T_{ticket.a} "
                                f"∈ [{ticket.delta_min}, {ticket.delta_max}]，"
                                f"实际为 {delta}"),
                    "delta": delta,
                    "delta_min": ticket.delta_min, "delta_max": ticket.delta_max})
        else:
            gap = abs(delta)
            assert ticket.min_gap is not None and ticket.max_gap is not None
            if not (ticket.min_gap <= gap <= ticket.max_gap):
                violations.append({
                    "code": "ticket_gap_violated", "constraint": "ticket",
                    "ref": ticket.id,
                    "message": (f"关联票 {ticket.id} 要求 "
                                f"{ticket.min_gap} ≤ |T_{ticket.b}-T_{ticket.a}| "
                                f"≤ {ticket.max_gap}，实际间隔为 {gap} "
                                f"(有符号时差 {delta})"),
                    "gap": gap, "delta": delta,
                    "min_gap": ticket.min_gap, "max_gap": ticket.max_gap})

    # 4) 降级锚点：只做诊断，不计入 ok ------------------------------------
    for anchor in problem.degraded_anchors:
        lo, hi = anchor.offset_interval()
        off = offset_of(anchor.terminal, anchor.generation)
        satisfied = off is not None and lo <= off <= hi
        diagnostics.append({
            "kind": "degraded_anchor", "ref": anchor.id,
            "terminal": anchor.terminal, "generation": anchor.generation,
            "required_offset_interval": [lo, hi],
            "assigned_offset": off,
            "satisfied": satisfied,
            "note": ("降级锚点不参与求解与可行性判定，仅在此报告；"
                     + ("赋值恰好与其相容。" if satisfied
                        else "赋值与该降级锚点不相容（它本就被排除在约束之外）。"))})

    deltas = {q.id: (times[q.b] - times[q.a]
                     if q.a in times and q.b in times else None)
              for q in problem.queries}

    return {"ok": not violations, "violations": violations,
            "diagnostics": diagnostics, "deltas": deltas}
