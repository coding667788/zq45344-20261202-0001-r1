"""跨终端取证时钟联合上下界求解包。

模型（全部变量为整数刻度）：

* 每个观测事件 ``e`` 属于终端 ``t_e`` 的启动代次 ``g_e``，提供本地刻度
  ``L_e`` 与允许误差 ``eps_e >= 0``。该代次有一个（待求的）代次偏移
  ``O_{t,g}``，事件真实时刻 ``T_e`` 满足::

      |T_e - (L_e + O_{t_e,g_e})| <= eps_e

* 授权锚点给出其所属代次偏移的可信区间 ``[lo, hi]``（可直接给
  ``offset_min/offset_max``，或由 ``tick + true_time + error`` 推导）。
  被降级锚点不参与求解，只进入诊断。

* 关联票约束两个事件真实时刻的间隔。默认是无向间隔
  ``min_gap <= |T_b - T_a| <= max_gap``，求解时枚举两种排序分支；
  也支持有符号区间 ``delta_min <= T_b - T_a <= delta_max``。

* 查询 ``q=(a,b)`` 的时差定义为 ``Delta = T_b - T_a``，求其在全部
  联合可行赋值上的最小/最大整数。

所有条件都是差分约束 ``x_v - x_u <= w``，因此每个排序分支对应一个
差分约束系统，极值等于约束图上的最短路径，端点赋值由最短路势函数
（外加等值约束）构造。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# 题目声明的输入规模上限（求解器本身不受此限，仅用于报告/校验）。
SCALE_LIMITS = {
    "terminals": 3,
    "events": 9,
    "constraints": 12,  # 授权锚点 + 关联票（降级锚点不计入求解约束）
    "queries": 6,
}


class ProblemError(ValueError):
    """输入结构或取值不合法。"""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_int(obj: dict[str, Any], key: str, *, default: Any = None,
                 required: bool = False) -> int | None:
    if key not in obj or obj[key] is None:
        if required:
            raise ProblemError(f"缺少必填整数字段 {key!r}: {obj!r}")
        return default
    value = obj[key]
    if not _is_int(value):
        raise ProblemError(f"字段 {key!r} 必须是整数，得到 {value!r}")
    return value


def _require_str(obj: dict[str, Any], key: str, *, required: bool = True) -> str | None:
    value = obj.get(key)
    if value is None or (isinstance(value, str) and value == ""):
        if required:
            raise ProblemError(f"缺少必填字符串字段 {key!r}: {obj!r}")
        return None
    if not isinstance(value, str):
        raise ProblemError(f"字段 {key!r} 必须是字符串，得到 {value!r}")
    return value


@dataclass(frozen=True)
class Event:
    id: str
    terminal: str
    generation: Any
    tick: int
    error: int


@dataclass(frozen=True)
class Anchor:
    id: str
    terminal: str
    generation: Any
    status: str  # "authorized" | "degraded"
    offset_min: int | None = None
    offset_max: int | None = None
    tick: int | None = None
    true_time: int | None = None
    error: int = 0
    raw: dict[str, Any] = field(default_factory=dict, compare=False)

    def offset_interval(self) -> tuple[int, int]:
        """返回该锚点对代次偏移给出的整数区间 [lo, hi]。"""
        if self.offset_min is not None and self.offset_max is not None:
            lo, hi = self.offset_min, self.offset_max
        elif self.offset_min is not None or self.offset_max is not None:
            raise ProblemError(
                f"锚点 {self.id} 的 offset_min/offset_max 必须同时给出")
        elif self.true_time is not None and self.tick is not None:
            lo = self.true_time - self.error - self.tick
            hi = self.true_time + self.error - self.tick
        elif self.raw.get("offset") is not None:
            value = self.raw["offset"]
            if not _is_int(value):
                raise ProblemError(f"锚点 {self.id} 的 offset 必须是整数")
            lo = hi = value
        else:
            raise ProblemError(
                f"锚点 {self.id} 必须给出 offset_min/offset_max，"
                f"或 tick+true_time(+error)，或单个 offset")
        if lo > hi:
            raise ProblemError(f"锚点 {self.id} 的偏移区间下界 {lo} > 上界 {hi}")
        return lo, hi


@dataclass(frozen=True)
class Ticket:
    id: str
    a: str
    b: str
    # 无向间隔模式
    min_gap: int | None = None
    max_gap: int | None = None
    # 有符号模式：Delta = T_b - T_a ∈ [delta_min, delta_max]
    delta_min: int | None = None
    delta_max: int | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False)

    @property
    def signed(self) -> bool:
        return self.delta_min is not None or self.delta_max is not None

    def validate(self) -> None:
        if self.signed:
            if self.delta_min is None or self.delta_max is None:
                raise ProblemError(
                    f"关联票 {self.id} 的 delta_min/delta_max 必须同时给出")
            if self.delta_min > self.delta_max:
                raise ProblemError(
                    f"关联票 {self.id} 的有符号区间下界大于上界")
        else:
            if self.min_gap is None or self.max_gap is None:
                raise ProblemError(
                    f"关联票 {self.id} 必须给出 min_gap/max_gap "
                    f"或 delta_min/delta_max")
            if self.min_gap < 0:
                raise ProblemError(f"关联票 {self.id} 的 min_gap 不能为负")
            if self.min_gap > self.max_gap:
                raise ProblemError(
                    f"关联票 {self.id} 的 min_gap={self.min_gap} > "
                    f"max_gap={self.max_gap}")


@dataclass(frozen=True)
class Query:
    id: str
    a: str
    b: str


@dataclass
class Problem:
    terminals: list[str]
    events: dict[str, Event]
    anchors: list[Anchor]            # 全部为 authorized
    degraded_anchors: list[Anchor]
    tickets: list[Ticket]
    queries: list[Query]
    raw: dict[str, Any]

    def gen_key(self, terminal: str, generation: Any) -> str:
        return f"{terminal}|{generation}"

    def generation_nodes(self) -> list[tuple[str, Any, str]]:
        """所有出现过的 (terminal, generation 原值, 内部键)，去重保序。"""
        seen: dict[str, tuple[str, Any]] = {}
        for event in self.events.values():
            key = self.gen_key(event.terminal, event.generation)
            seen.setdefault(key, (event.terminal, event.generation))
        for anchor in self.anchors + self.degraded_anchors:
            key = self.gen_key(anchor.terminal, anchor.generation)
            seen.setdefault(key, (anchor.terminal, anchor.generation))
        return [(term, gen, key) for key, (term, gen) in seen.items()]

    def active_constraint_count(self) -> int:
        return len(self.anchors) + len(self.tickets)


def _parse_anchor(obj: dict[str, Any], default_status: str) -> Anchor:
    anchor_id = _require_str(obj, "id")
    terminal = _require_str(obj, "terminal")
    if "generation" not in obj or obj["generation"] is None:
        raise ProblemError(f"锚点 {anchor_id} 缺少 generation")
    generation = obj["generation"]
    if not isinstance(generation, (int, str)) or isinstance(generation, bool):
        raise ProblemError(f"锚点 {anchor_id} 的 generation 必须是整数或字符串")
    status = obj.get("status", default_status)
    if status not in ("authorized", "degraded"):
        raise ProblemError(
            f"锚点 {anchor_id} 的 status 必须是 authorized/degraded，得到 {status!r}")
    error = _require_int(obj, "error", default=0)
    assert error is not None
    if error < 0:
        raise ProblemError(f"锚点 {anchor_id} 的 error 不能为负")
    return Anchor(
        id=anchor_id, terminal=terminal, generation=generation, status=status,
        offset_min=_require_int(obj, "offset_min", required=False),
        offset_max=_require_int(obj, "offset_max", required=False),
        tick=_require_int(obj, "tick", required=False),
        true_time=_require_int(obj, "true_time", required=False),
        error=error, raw=obj,
    )


def problem_from_dict(data: dict[str, Any]) -> Problem:
    if not isinstance(data, dict):
        raise ProblemError("问题输入必须是 JSON 对象")

    terminals: list[str] = []
    term_field = data.get("terminals", [])
    if not isinstance(term_field, list):
        raise ProblemError("terminals 必须是列表")
    for item in term_field:
        if isinstance(item, str):
            terminals.append(item)
        elif isinstance(item, dict):
            tid = _require_str(item, "id")
            terminals.append(tid)
        else:
            raise ProblemError(f"terminals 条目必须是字符串或 {{id}} 对象: {item!r}")

    events: dict[str, Event] = {}
    for obj in data.get("events", []):
        if not isinstance(obj, dict):
            raise ProblemError(f"events 条目必须是对象: {obj!r}")
        eid = _require_str(obj, "id")
        if eid in events:
            raise ProblemError(f"事件 id 重复: {eid}")
        terminal = _require_str(obj, "terminal")
        if "generation" not in obj or obj["generation"] is None:
            raise ProblemError(f"事件 {eid} 缺少 generation")
        generation = obj["generation"]
        if not isinstance(generation, (int, str)) or isinstance(generation, bool):
            raise ProblemError(f"事件 {eid} 的 generation 必须是整数或字符串")
        tick = _require_int(obj, "tick", required=True)
        error = _require_int(obj, "error", default=0)
        assert error is not None
        if error < 0:
            raise ProblemError(f"事件 {eid} 的 error 不能为负")
        events[eid] = Event(id=eid, terminal=terminal, generation=generation,
                            tick=tick, error=error)

    if terminals:
        declared = set(terminals)
        for event in events.values():
            if event.terminal not in declared:
                raise ProblemError(
                    f"事件 {event.id} 的终端 {event.terminal!r} 不在 terminals 声明中")

    anchors: list[Anchor] = []
    degraded: list[Anchor] = []
    for obj in data.get("anchors", []):
        anchor = _parse_anchor(obj, "authorized")
        # 构造时即验证区间可解析、有序。
        anchor.offset_interval()
        (degraded if anchor.status == "degraded" else anchors).append(anchor)
    for obj in data.get("degraded_anchors", []):
        anchor = _parse_anchor(obj, "degraded")
        anchor.offset_interval()
        degraded.append(anchor)

    anchor_ids = {a.id for a in anchors} | {a.id for a in degraded}
    if len(anchor_ids) != len(anchors) + len(degraded):
        raise ProblemError("锚点 id 重复（anchors 与 degraded_anchors 之间也不能重复）")

    tickets: list[Ticket] = []
    ticket_ids: set[str] = set()
    for obj in data.get("tickets", []):
        if not isinstance(obj, dict):
            raise ProblemError(f"tickets 条目必须是对象: {obj!r}")
        tid = _require_str(obj, "id")
        if tid in ticket_ids:
            raise ProblemError(f"关联票 id 重复: {tid}")
        ticket_ids.add(tid)
        a = obj.get("a", obj.get("from"))
        b = obj.get("b", obj.get("to"))
        if not isinstance(a, str) or not isinstance(b, str):
            raise ProblemError(f"关联票 {tid} 必须给出字符串字段 a/b")
        ticket = Ticket(
            id=tid, a=a, b=b,
            min_gap=_require_int(obj, "min_gap", required=False),
            max_gap=_require_int(obj, "max_gap", required=False),
            delta_min=_require_int(obj, "delta_min", required=False),
            delta_max=_require_int(obj, "delta_max", required=False),
            raw=obj,
        )
        ticket.validate()
        if a not in events:
            raise ProblemError(f"关联票 {tid} 引用了不存在的事件 {a!r}")
        if b not in events:
            raise ProblemError(f"关联票 {tid} 引用了不存在的事件 {b!r}")
        tickets.append(ticket)

    queries: list[Query] = []
    query_ids: set[str] = set()
    for obj in data.get("queries", []):
        if not isinstance(obj, dict):
            raise ProblemError(f"queries 条目必须是对象: {obj!r}")
        qid = _require_str(obj, "id")
        if qid in query_ids:
            raise ProblemError(f"查询 id 重复: {qid}")
        query_ids.add(qid)
        a = obj.get("a", obj.get("from"))
        b = obj.get("b", obj.get("to"))
        if not isinstance(a, str) or not isinstance(b, str):
            raise ProblemError(f"查询 {qid} 必须给出字符串字段 a/b")
        if a not in events:
            raise ProblemError(f"查询 {qid} 引用了不存在的事件 {a!r}")
        if b not in events:
            raise ProblemError(f"查询 {qid} 引用了不存在的事件 {b!r}")
        queries.append(Query(id=qid, a=a, b=b))

    if not events:
        raise ProblemError("输入至少需要一个事件")

    return Problem(terminals=terminals or sorted({e.terminal for e in events.values()}),
                    events=events, anchors=anchors, degraded_anchors=degraded,
                    tickets=tickets, queries=queries, raw=data)


def load_problem(path: str | Path) -> Problem:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProblemError(f"无法读取输入文件 {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProblemError(f"JSON 解析失败 ({path}): {exc}") from exc
    return problem_from_dict(data)
