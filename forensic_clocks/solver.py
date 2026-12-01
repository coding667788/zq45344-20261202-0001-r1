"""联合上下界求解核心。

算法
----
对每张**无向间隔**关联票枚举两种排序分支（``2^K``，K≤12 → ≤4096）；
有符号票只有一个分支。每个分支把全部原条件写成差分约束图::

    x_v - x_u <= w  对应有向边 u -> v，权 w。

* 事件 ``e=(t,g,L,eps)`` 与代次偏移节点 ``O_{t,g}`` 之间有一对边：
  ``O -> T_e`` 权 ``L+eps``（T_e ≤ L+O+eps），
  ``T_e -> O`` 权 ``eps-L``（T_e ≥ L+O-eps）。
* 授权锚点把偏移区间 ``[lo,hi]`` 挂到绝对零点节点 ``Z``：
  ``Z -> O`` 权 ``hi``，``O -> Z`` 权 ``-lo``。
* 票的每个分支把区间写成一对反向边。

分支可行当且仅当图中无负环（Bellman-Ford/Floyd-Warshall）。查询
``Delta = T_b - T_a`` 的上界是最短路 ``dist(a,b)``，下界是
``-dist(b,a)``；不可达即对应方向无界。全局极值是各可行分支极值的
min/max 并集。端点赋值通过追加等值约束 ``T_b-T_a=目标值`` 后取
Bellman-Ford 势函数得到，必为整数且满足全部原条件。
"""

from __future__ import annotations

import itertools
import math
from dataclasses import dataclass, field
from typing import Any

from .checker import check_assignment
from .model import Problem

Z_NODE = "Z"
T_PREFIX = "T::"
O_PREFIX = "O::"

INF = math.inf


# ---------------------------------------------------------------------------
# 图与边
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Edge:
    u: str
    v: str
    w: int
    kind: str          # event | anchor | ticket | endpoint_equality
    ref: str           # 原始约束 id
    role: str          # 边的语义角色
    description: str   # 该原始条件的中文说明


@dataclass
class Graph:
    nodes: list[str]
    edges: list[Edge]
    labels: dict[str, str] = field(default_factory=dict)

    def index(self) -> dict[str, int]:
        return {n: i for i, n in enumerate(self.nodes)}


def t_node(event_id: str) -> str:
    return f"{T_PREFIX}{event_id}"


def o_node(terminal: str, generation: Any) -> str:
    return f"{O_PREFIX}{terminal}|{generation}"


def _var_label(node: str, problem: Problem) -> str:
    if node == Z_NODE:
        return "Z(绝对零点=0)"
    if node.startswith(T_PREFIX):
        eid = node[len(T_PREFIX):]
        event = problem.events[eid]
        return f"T_{eid}(刻度{event.tick},终端{event.terminal}/代次{event.generation})"
    if node.startswith(O_PREFIX):
        key = node[len(O_PREFIX):]
        for term, gen, gkey in problem.generation_nodes():
            if f"{term}|{gen}" == key:
                return f"O_{term}|{gen}(代次偏移)"
        return f"O_{key}"
    return node


def build_graph(problem: Problem, orientation: dict[str, str] | None = None) -> Graph:
    """按给定票分支构造差分约束图。

    ``orientation``: 无向票 id -> ``"+"``（T_b 不早于 T_a）或 ``"-"``。
    """
    orientation = orientation or {}
    nodes: list[str] = [Z_NODE]
    labels: dict[str, str] = {Z_NODE: _var_label(Z_NODE, problem)}
    edges: list[Edge] = []

    for event in problem.events.values():
        tn = t_node(event.id)
        on = o_node(event.terminal, event.generation)
        if tn not in nodes:
            nodes.append(tn)
            labels[tn] = _var_label(tn, problem)
        if on not in nodes:
            nodes.append(on)
            labels[on] = _var_label(on, problem)
        edges.append(Edge(
            on, tn, event.tick + event.error, "event", event.id,
            "truth_upper",
            f"事件 {event.id}：真实时刻 ≤ 本地刻度 {event.tick} + "
            f"代次偏移 + 允许误差 {event.error}"))
        edges.append(Edge(
            tn, on, event.error - event.tick, "event", event.id,
            "truth_lower",
            f"事件 {event.id}：真实时刻 ≥ 本地刻度 {event.tick} + "
            f"代次偏移 − 允许误差 {event.error}"))

    for anchor in problem.anchors:
        on = o_node(anchor.terminal, anchor.generation)
        if on not in nodes:
            nodes.append(on)
            labels[on] = _var_label(on, problem)
        lo, hi = anchor.offset_interval()
        edges.append(Edge(
            Z_NODE, on, hi, "anchor", anchor.id, "offset_upper",
            f"授权锚点 {anchor.id}：代次偏移 ≤ {hi}（可信区间 [{lo}, {hi}]）"))
        edges.append(Edge(
            on, Z_NODE, -lo, "anchor", anchor.id, "offset_lower",
            f"授权锚点 {anchor.id}：代次偏移 ≥ {lo}（可信区间 [{lo}, {hi}]）"))

    for ticket in problem.tickets:
        ta, tb = t_node(ticket.a), t_node(ticket.b)
        if ticket.signed:
            assert ticket.delta_min is not None and ticket.delta_max is not None
            edges.append(Edge(
                ta, tb, ticket.delta_max, "ticket", ticket.id, "signed_high",
                f"关联票 {ticket.id}：{ticket.delta_min} ≤ T_{ticket.b}-T_{ticket.a} "
                f"≤ {ticket.delta_max}（有符号）"))
            edges.append(Edge(
                tb, ta, -ticket.delta_min, "ticket", ticket.id, "signed_low",
                f"关联票 {ticket.id}：T_{ticket.b}-T_{ticket.a} ≥ "
                f"{ticket.delta_min}（有符号下界）"))
            continue

        assert ticket.min_gap is not None and ticket.max_gap is not None
        sign = orientation.get(ticket.id, "+")
        if sign == "+":
            # min_gap <= T_b - T_a <= max_gap
            edges.append(Edge(
                ta, tb, ticket.max_gap, "ticket", ticket.id, "gap_plus_high",
                f"关联票 {ticket.id}（分支+：{ticket.b} 晚于 {ticket.a}）："
                f"T_{ticket.b}-T_{ticket.a} ≤ {ticket.max_gap}"))
            edges.append(Edge(
                tb, ta, -ticket.min_gap, "ticket", ticket.id, "gap_plus_low",
                f"关联票 {ticket.id}（分支+）：T_{ticket.b}-T_{ticket.a} ≥ "
                f"{ticket.min_gap}"))
        else:
            # min_gap <= T_a - T_b <= max_gap
            edges.append(Edge(
                tb, ta, ticket.max_gap, "ticket", ticket.id, "gap_minus_high",
                f"关联票 {ticket.id}（分支-：{ticket.a} 晚于 {ticket.b}）："
                f"T_{ticket.a}-T_{ticket.b} ≤ {ticket.max_gap}"))
            edges.append(Edge(
                ta, tb, -ticket.min_gap, "ticket", ticket.id, "gap_minus_low",
                f"关联票 {ticket.id}（分支-）：T_{ticket.a}-T_{ticket.b} ≥ "
                f"{ticket.min_gap}"))

    return Graph(nodes=nodes, edges=edges, labels=labels)


# ---------------------------------------------------------------------------
# Bellman-Ford：负环提取与势函数赋值
# ---------------------------------------------------------------------------

def extract_negative_cycle(edges: list[Edge], nodes: list[str]) -> list[Edge] | None:
    """若存在负环，返回构成该环的边序列（带原始约束出处）；否则 None。"""
    dist: dict[str, int] = {n: 0 for n in nodes}  # 等价于超级源 0 边
    pred: dict[str, tuple[str, Edge]] = {}
    trigger: tuple[str, Edge] | None = None

    for _ in range(len(nodes)):
        relaxed = False
        trigger = None
        for edge in edges:
            nd = dist[edge.u] + edge.w
            if nd < dist[edge.v]:
                dist[edge.v] = nd
                pred[edge.v] = (edge.u, edge)
                relaxed = True
                trigger = (edge.v, edge)
        if not relaxed:
            return None

    if trigger is None:
        return None

    # 沿前驱指针找重复节点，取出负环边。
    start = trigger[0]
    order: list[str] = []
    position: dict[str, int] = {}
    cur = start
    while cur not in position:
        position[cur] = len(order)
        order.append(cur)
        parent = pred.get(cur)
        if parent is None:
            return None
        cur = parent[0]

    cycle_nodes = order[position[cur]:]
    cycle_edges: list[Edge] = []
    for node in cycle_nodes:
        parent = pred.get(node)
        if parent is None:
            return None
        cycle_edges.append(parent[1])
    if len(cycle_edges) < 2 or sum(e.w for e in cycle_edges) >= 0:
        return None
    return cycle_edges


def shortest_negative_cycle(edges: list[Edge], nodes: list[str],
                            *, budget: int = 300_000) -> list[Edge] | None:
    """枚举简单有向环，返回边数最少（并列取权和最小）的负环。

    诊断需要“最短的违反约束链”。图规模很小（≤19 节点、≤约 42 边）且
    约束边成对出现，简单环数量有限；用“起点为环中最小节点”的规范化 DFS
    去重。探索预算耗尽时回退到 Bellman-Ford 提取的负环。
    """
    index = {n: i for i, n in enumerate(nodes)}
    adjacency: dict[str, list[Edge]] = {n: [] for n in nodes}
    for edge in edges:
        adjacency.setdefault(edge.u, []).append(edge)

    best: list[Edge] | None = None
    best_key: tuple[int, int] | None = None
    explored = 0

    def consider(cycle: list[Edge]) -> None:
        nonlocal best, best_key
        total = sum(e.w for e in cycle)
        if total >= 0:
            return
        key = (len(cycle), total)
        if best_key is None or key < best_key:
            best_key = key
            best = list(cycle)

    class _BudgetExceeded(Exception):
        pass

    for start in nodes:
        start_index = index[start]
        visited = {start}
        path: list[Edge] = []

        def dfs(cur: str) -> None:
            nonlocal explored
            if best is not None and len(path) >= len(best):
                return  # 从此处闭合只会得到更长的环
            for edge in adjacency.get(cur, ()):
                explored += 1
                if explored > budget:
                    raise _BudgetExceeded()
                if edge.v == start:
                    consider(path + [edge])
                elif edge.v not in visited and index[edge.v] >= start_index:
                    visited.add(edge.v)
                    path.append(edge)
                    dfs(edge.v)
                    path.pop()
                    visited.remove(edge.v)

        try:
            dfs(start)
        except _BudgetExceeded:
            return extract_negative_cycle(edges, nodes)

    return best if best is not None else extract_negative_cycle(edges, nodes)


def floyd_distances(graph: Graph) -> tuple[list[list[float]], dict[str, int]]:
    """全源最短路；调用方需先确认无负环（对角元 < 0 即负环）。"""
    idx = graph.index()
    n = len(graph.nodes)
    dist: list[list[float]] = [[INF] * n for _ in range(n)]
    for i in range(n):
        dist[i][i] = 0
    for edge in graph.edges:
        iu, iv = idx[edge.u], idx[edge.v]
        if edge.w < dist[iu][iv]:
            dist[iu][iv] = edge.w
    for k in range(n):
        dk = dist[k]
        for i in range(n):
            di = dist[i]
            dik = di[k]
            if dik == INF:
                continue
            for j in range(n):
                dkj = dk[j]
                if dkj == INF:
                    continue
                candidate = dik + dkj
                if candidate < di[j]:
                    di[j] = candidate
    return dist, idx


def weak_components(nodes: list[str], edges: list[Edge]) -> list[set[str]]:
    adjacency: dict[str, set[str]] = {n: set() for n in nodes}
    for edge in edges:
        adjacency.setdefault(edge.u, set()).add(edge.v)
        adjacency.setdefault(edge.v, set()).add(edge.u)
    seen: set[str] = set()
    components: list[set[str]] = []
    for node in nodes:
        if node in seen:
            continue
        stack = [node]
        comp: set[str] = set()
        while stack:
            cur = stack.pop()
            if cur in comp:
                continue
            comp.add(cur)
            for nxt in adjacency.get(cur, ()):
                if nxt not in comp:
                    stack.append(nxt)
        seen |= comp
        components.append(comp)
    return components


def feasible_potentials(graph: Graph) -> dict[str, int]:
    """求一组满足全部差分约束的整数势函数，并把绝对零点 Z 固定为 0。

    先以超级源（到所有节点权 0）跑 Bellman-Ford，再按弱连通分量整体平移：
    含 Z 的分量平移到 ``x_Z=0``；其余分量平移到根节点为 0（平移不改变
    分量内部的任何时差约束）。
    """
    nodes = graph.nodes
    dist: dict[str, int] = {n: 0 for n in nodes}
    for _ in range(len(nodes) - 1):
        changed = False
        for edge in graph.edges:
            candidate = dist[edge.u] + edge.w
            if candidate < dist[edge.v]:
                dist[edge.v] = candidate
                changed = True
        if not changed:
            break

    assignment = dict(dist)
    for comp in weak_components(nodes, graph.edges):
        if Z_NODE in comp:
            shift = -dist[Z_NODE]
        else:
            root = next(iter(comp))
            shift = -dist[root]
        for node in comp:
            assignment[node] = dist[node] + shift
    return assignment


def assignment_from_potentials(problem: Problem,
                               potentials: dict[str, int]) -> dict[str, Any]:
    true_times = {eid: potentials[t_node(eid)] for eid in problem.events}
    offsets = [
        {"terminal": term, "generation": gen,
         "generation_key": key, "offset": potentials[o_node(term, gen)]}
        for term, gen, key in problem.generation_nodes()
    ]
    return {"true_times": true_times, "generation_offsets": offsets}


# ---------------------------------------------------------------------------
# 约束链渲染
# ---------------------------------------------------------------------------

def chain_to_dict(cycle_edges: list[Edge], graph: Graph,
                  orientation: dict[str, str]) -> dict[str, Any]:
    links = []
    for step, edge in enumerate(cycle_edges, start=1):
        links.append({
            "step": step,
            "kind": edge.kind,
            "constraint_ref": edge.ref,
            "role": edge.role,
            "description": edge.description,
            "from_node": edge.u, "to_node": edge.v,
            "bound_weight": edge.w,
            "inequality": f"{graph.labels.get(edge.v, edge.v)} − "
                          f"{graph.labels.get(edge.u, edge.u)} ≤ {edge.w}",
        })
    total = sum(e.w for e in cycle_edges)
    orient_text = "; ".join(
        f"票 {tid} 取分支 {sign}" for tid, sign in sorted(orientation.items())) \
        or "无票分支（空枚举）"
    rendered_lines = [f"违反约束链（{orient_text}）："]
    for link in links:
        rendered_lines.append(
            f"  {link['step']:>2}. [{link['kind']}:{link['constraint_ref']} · "
            f"{link['role']}] {link['inequality']}")
    rendered_lines.append(
        f"  沿环把各不等式相加，左端变量全部 telescoping 为 0，"
        f"右端之和 = {total}；可行性要求 0 ≤ {total}，"
        f"但 {total} < 0，故该约束链矛盾。")
    return {
        "orientation": dict(sorted(orientation.items())),
        "orientation_text": orient_text,
        "total_weight": total,
        "links": links,
        "rendered": "\n".join(rendered_lines),
        "signature": tuple(sorted((e.kind, e.ref, e.role) for e in cycle_edges)),
    }


# ---------------------------------------------------------------------------
# 排序分类
# ---------------------------------------------------------------------------

def classify_range(min_value: int | None, max_value: int | None) -> dict[str, str]:
    """min/max 为 None 表示对应方向无界（min=None 即 -∞，max=None 即 +∞）。"""
    if min_value is None and max_value is None:
        return {"code": "unbounded_both",
                "ordering": "两端无界，排序不受限",
                "summary": "最小端为 -∞、最大端为 +∞"}
    if min_value is None:
        return {"code": "lower_unbounded",
                "ordering": "下端无界",
                "summary": "时差可趋向 -∞（T_b 可远早于 T_a）"}
    if max_value is None:
        return {"code": "upper_unbounded",
                "ordering": "上端无界",
                "summary": "时差可趋向 +∞（T_b 可远晚于 T_a）"}
    if min_value == 0 and max_value == 0:
        return {"code": "simultaneous",
                "ordering": "同时（时差恒为 0）",
                "summary": "范围全为零：两事件真实时刻相同"}
    if min_value < 0 < max_value:
        return {"code": "both_orderings",
                "ordering": "两种排序都可达",
                "summary": f"范围 [{min_value}, {max_value}] 横跨正负："
                           f"T_b 可早于也可晚于 T_a"}
    if max_value <= 0:
        extra = "（0 可达，存在同时端点）" if max_value == 0 else ""
        return {"code": "b_before_or_simultaneous",
                "ordering": f"T_{'b'} 不晚于 T_{'a'}{extra}",
                "summary": f"时差恒 ≤ {max_value}：查询中第二个事件不晚于第一个"}
    # min_value >= 0
    extra = "（0 可达，存在同时端点）" if min_value == 0 else ""
    return {"code": "a_before_or_simultaneous",
            "ordering": f"T_b 不早于 T_a{extra}",
            "summary": f"时差恒 ≥ {min_value}：查询中第二个事件不早于第一个"}


# ---------------------------------------------------------------------------
# 端点构造
# ---------------------------------------------------------------------------

def make_endpoint(problem: Problem, orientation: dict[str, str],
                  query_id: str, side: str, target: int) -> dict[str, Any]:
    """构造满足 ``T_b - T_a = target`` 的完整整数赋值并独立复核。"""
    query = next(q for q in problem.queries if q.id == query_id)
    graph = build_graph(problem, orientation)
    ta, tb = t_node(query.a), t_node(query.b)
    graph.edges.append(Edge(
        ta, tb, target, "endpoint_equality", query.id, "eq_delta",
        f"端点等值约束：T_{query.b}-T_{query.a} = {target}（{side} 端点）"))
    graph.edges.append(Edge(
        tb, ta, -target, "endpoint_equality", query.id, "eq_delta_reverse",
        f"端点等值约束反向边：T_{query.a}-T_{query.b} = {-target}"))

    cycle = extract_negative_cycle(graph.edges, graph.nodes)
    if cycle is not None:  # 理论上不会发生：target 本身就是最短路界
        chain = chain_to_dict(cycle, graph, orientation)
        raise RuntimeError(f"端点 {query_id}/{side} 等值系统仍含负环: {chain['rendered']}")

    potentials = feasible_potentials(graph)
    assignment = assignment_from_potentials(problem, potentials)
    check = check_assignment(problem, assignment)
    actual = assignment["true_times"][query.b] - assignment["true_times"][query.a]
    if actual != target:
        raise RuntimeError(
            f"端点构造失败：目标 Δ={target}，势函数赋值 Δ={actual}，"
            f"check_ok={check['ok']}")
    if not check["ok"]:
        raise RuntimeError(f"端点赋值未通过原条件复核: {check['violations']}")

    return {
        "side": side,
        "claimed_delta": target,
        "actual_delta": actual,
        "branch_orientation": dict(sorted(orientation.items())),
        "assignment": assignment,
        "check": check,
    }


def shifted_witness(problem: Problem, base_orientation: dict[str, str],
                    query_id: str, shift: int) -> dict[str, Any]:
    """把查询 b 侧所在弱连通分量整体平移 ``shift``，构造无界性见证。"""
    query = next(q for q in problem.queries if q.id == query_id)
    graph = build_graph(problem, base_orientation)
    potentials = feasible_potentials(graph)
    base_assignment = assignment_from_potentials(problem, potentials)
    comps = weak_components(graph.nodes, graph.edges)
    tb = t_node(query.b)
    comp_b = next(c for c in comps if tb in c)

    shifted = {
        "true_times": dict(base_assignment["true_times"]),
        "generation_offsets": [dict(item) for item in base_assignment["generation_offsets"]],
    }
    t_nodes_in_comp = {n[len(T_PREFIX):] for n in comp_b if n.startswith(T_PREFIX)}
    o_keys_in_comp = {n[len(O_PREFIX):] for n in comp_b if n.startswith(O_PREFIX)}
    for eid in t_nodes_in_comp:
        shifted["true_times"][eid] += shift
    for item in shifted["generation_offsets"]:
        if item["generation_key"] in o_keys_in_comp:
            item["offset"] += shift
    check = check_assignment(problem, shifted)
    delta = shifted["true_times"][query.b] - shifted["true_times"][query.a]
    return {"shift": shift, "delta": delta, "check_ok": check["ok"],
            "violations": check["violations"], "assignment": shifted}


# ---------------------------------------------------------------------------
# 主求解
# ---------------------------------------------------------------------------

def solve(problem: Problem) -> dict[str, Any]:
    absolute_tickets = [t for t in problem.tickets if not t.signed]
    orientation_count = 2 ** len(absolute_tickets)

    report: dict[str, Any] = {
        "status": "feasible",
        "scale": {
            "terminals": len(problem.terminals),
            "events": len(problem.events),
            "authorized_anchors": len(problem.anchors),
            "degraded_anchors": len(problem.degraded_anchors),
            "tickets": len(problem.tickets),
            "constraints_active": problem.active_constraint_count(),
            "queries": len(problem.queries),
            "orientation_branches": orientation_count,
        },
        "diagnostics": {
            "degraded_anchors": [
                {"id": a.id, "terminal": a.terminal, "generation": a.generation,
                 "offset_interval": list(a.offset_interval()),
                 "note": "降级锚点被排除在求解约束之外，仅出现在诊断中"}
                for a in problem.degraded_anchors],
        },
        "orientations": [],
        "queries": [],
        "violated_chain": None,
        "contradictions": [],
    }

    # 每个查询的跨分支聚合状态。
    agg: dict[str, dict[str, Any]] = {
        q.id: {"min": INF, "max": -INF,
               "min_branch": None, "max_branch": None,
               "branch_bounds": []}
        for q in problem.queries
    }
    chains_by_signature: dict[tuple, dict[str, Any]] = {}
    feasible_branches = 0
    first_feasible_orientation: dict[str, str] | None = None

    signs_choices = list(itertools.product(("+", "-"), repeat=len(absolute_tickets)))
    for branch_index, signs in enumerate(signs_choices):
        orientation = {t.id: s for t, s in zip(absolute_tickets, signs)}
        code = ";".join(f"{t.id}:{orientation[t.id]}"
                        for t in absolute_tickets) or "(empty)"
        graph = build_graph(problem, orientation)
        # 先用廉价的 Bellman-Ford 判定可行性；只有矛盾分支才进一步枚举
        # 最短负环，得到最简洁的违反约束链。
        cycle_edges = extract_negative_cycle(graph.edges, graph.nodes)
        if cycle_edges is not None:
            cycle_edges = (shortest_negative_cycle(graph.edges, graph.nodes)
                           or cycle_edges)
        if cycle_edges is not None:
            chain = chain_to_dict(cycle_edges, graph, orientation)
            sig = chain["signature"]
            if sig not in chains_by_signature:
                chains_by_signature[sig] = chain
                chains_by_signature[sig]["orientation_count"] = 1
                chains_by_signature[sig]["first_orientation_text"] = chain["orientation_text"]
            else:
                chains_by_signature[sig]["orientation_count"] += 1
            report["orientations"].append(
                {"index": branch_index, "code": code, "feasible": False,
                 "chain_signature": list(sig)})
            continue

        feasible_branches += 1
        if first_feasible_orientation is None:
            first_feasible_orientation = orientation
        dist, idx = floyd_distances(graph)
        report["orientations"].append(
            {"index": branch_index, "code": code, "feasible": True})

        for query in problem.queries:
            ta = idx[t_node(query.a)]
            tb = idx[t_node(query.b)]
            upper = dist[ta][tb]          # 上界 T_b - T_a
            reverse_upper = dist[tb][ta]  # 上界 T_a - T_b
            branch_min = None if reverse_upper == INF else int(-reverse_upper)
            branch_max = None if upper == INF else int(upper)
            state = agg[query.id]
            state["branch_bounds"].append(
                {"branch_index": branch_index, "code": code,
                 "min_delta": branch_min, "max_delta": branch_max})
            if branch_min is None:
                if state["min"] != -INF:
                    state["min"] = -INF
                    state["min_branch"] = (branch_index, orientation)
            elif state["min"] == -INF or branch_min < state["min"]:
                state["min"] = branch_min
                state["min_branch"] = (branch_index, orientation)
            if branch_max is None:
                if state["max"] != INF:
                    state["max"] = INF
                    state["max_branch"] = (branch_index, orientation)
            elif state["max"] == INF or branch_max > state["max"]:
                state["max"] = branch_max
                state["max_branch"] = (branch_index, orientation)

    report["scale"]["feasible_orientation_branches"] = feasible_branches

    # 全部排序分支都矛盾 → 输入矛盾，给出最短的违反约束链。
    if feasible_branches == 0:
        chains = sorted(chains_by_signature.values(),
                        key=lambda c: (len(c["links"]), c["total_weight"]))
        report["status"] = "contradictory"
        report["violated_chain"] = chains[0] if chains else None
        report["contradictions"] = chains[:10]
        report["contradiction_summary"] = {
            "orientation_branches": orientation_count,
            "distinct_chains": len(chains),
            "message": "所有票排序分支均不存在可行赋值；以下为最短的违反约束链。"}
        return report

    # 组装每个查询的结论与端点。
    for query in problem.queries:
        state = agg[query.id]
        min_value = None if state["min"] == -INF else int(state["min"])
        max_value = None if state["max"] == INF else int(state["max"])
        classification = classify_range(min_value, max_value)

        qreport: dict[str, Any] = {
            "id": query.id,
            "a": query.a, "b": query.b,
            "delta_definition": f"Delta = T_{query.b} - T_{query.a}",
            "min_delta": min_value,
            "max_delta": max_value,
            "min_unbounded": min_value is None,
            "max_unbounded": max_value is None,
            **classification,
            "branch_bounds": state["branch_bounds"],
            "min_endpoint": None,
            "max_endpoint": None,
            "unbounded_evidence": None,
        }

        if min_value is not None and state["min_branch"] is not None:
            _, orientation = state["min_branch"]
            qreport["min_endpoint"] = make_endpoint(
                problem, orientation, query.id, "min", min_value)
        if max_value is not None and state["max_branch"] is not None:
            _, orientation = state["max_branch"]
            qreport["max_endpoint"] = make_endpoint(
                problem, orientation, query.id, "max", max_value)

        # 无界方向的结构原因 + 平移见证。
        if min_value is None or max_value is None:
            reason = _unbounded_reason(problem, query, first_feasible_orientation)
            witnesses = []
            if first_feasible_orientation is not None:
                for shift in (-100000, 0, 100000):
                    witness = shifted_witness(
                        problem, first_feasible_orientation, query.id, shift)
                    witnesses.append({
                        "shift": shift, "delta": witness["delta"],
                        "check_ok": witness["check_ok"]})
            qreport["unbounded_evidence"] = {"reason": reason, "witnesses": witnesses}

        report["queries"].append(qreport)

    return report


def _unbounded_reason(problem: Problem, query: Any,
                     orientation: dict[str, str] | None) -> str:
    graph = build_graph(problem, orientation or {})
    comps = weak_components(graph.nodes, graph.edges)
    ta, tb = t_node(query.a), t_node(query.b)
    comp_a = next(c for c in comps if ta in c)
    comp_b = next(c for c in comps if tb in c)
    if comp_a == comp_b:
        return ("查询两端在约束图中连通，理论上不应无界；请检查分支聚合逻辑。")

    def side_desc(comp: set[str]) -> str:
        event_ids = sorted(n[len(T_PREFIX):] for n in comp if n.startswith(T_PREFIX))
        gen_keys = sorted(n[len(O_PREFIX):] for n in comp if n.startswith(O_PREFIX))
        anchored_gens = {f"{a.terminal}|{a.generation}" for a in problem.anchors}
        unanchored = [g for g in gen_keys if g not in anchored_gens]
        return (f"事件 {event_ids}、代次 {gen_keys}（其中无授权锚点的代次："
                f"{unanchored or '无'}）")

    return (
        f"查询两端分属两个互不连通的约束分量：{side_desc(comp_a)} ‖ "
        f"{side_desc(comp_b)}。不存在由事件误差关联、授权锚点或关联票组成的"
        f"约束链把两侧的真实时刻耦合起来；缺少可信锚点（或跨侧关联票）的分量"
        f"其代次偏移可整体加任意整数 k，使 Delta=T_{query.b}-T_{query.a} "
        f"随之平移，因此对应方向无界。")


# ---------------------------------------------------------------------------
# 便捷入口
# ---------------------------------------------------------------------------

def solve_dict(data: dict[str, Any]) -> dict[str, Any]:
    from .model import problem_from_dict
    return solve(problem_from_dict(data))
