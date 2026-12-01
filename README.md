# 跨终端取证时钟的联合上下界

给定一组终端的**本地刻度、启动代次、各观测允许误差**，以及约束本代偏移的
**授权锚点**（被降级锚点只进诊断）和限定两观测真实时刻间隔的**关联票**，
对指定事件对计算真实时差 `Δ = T_b − T_a` 可达到的**最小/最大整数**，并为每个
可达端点给出完整赋值（全部代次偏移与全部真实事件时刻），用独立检查函数重算
全部原条件。矛盾时给出违反的约束链；缺可信锚点导致无界时标明方向并给平移见证。

纯 Python 标准库实现（Python ≥ 3.10），无第三方依赖。

## 目录

```
forensic_clocks/
  model.py      # 输入 schema、解析与校验（Problem/Event/Anchor/Ticket/Query）
  checker.py     # check_assignment：按原始条件逐项独立复核任意完整赋值
  solver.py      # 差分约束图、票分支枚举、最短路极值、负环约束链、端点构造、无界分析
  oracle.py      # 有限刻度夹具的暴力枚举预言机（逐赋值过 checker）
  cli.py         # 命令行：solve / check / enumerate
scripts/run_demo.py  # 求解全部夹具 + 4 事件夹具枚举交叉验证 + 端点复核，产出 output/
tests/test_forensic_clocks.py  # 27 个 unittest（含题目要求的全部场景与最大规模性能）
fixtures/        # four_event / shared_generation / empty_anchor / equality_boundary / contradiction
output/          # 运行 demo 后生成的 JSON 报告与枚举结果
```

## 输入格式（JSON）

```json
{
  "terminals": [{"id": "T1"}, {"id": "T2"}],
  "events": [
    {"id": "e1", "terminal": "T1", "generation": 1, "tick": 10, "error": 2}
  ],
  "anchors": [
    {"id": "a1", "terminal": "T1", "generation": 1,
     "tick": 0, "true_time": 2, "error": 1}
  ],
  "degraded_anchors": [
    {"id": "d1", "terminal": "T1", "generation": 1,
     "tick": 0, "true_time": 99, "error": 0, "status": "degraded"}
  ],
  "tickets": [
    {"id": "k1", "a": "e1", "b": "e2", "min_gap": 3, "max_gap": 8}
  ],
  "queries": [{"id": "q1", "a": "e1", "b": "e2"}]
}
```

语义约定（所有量均为整数刻度）：

- 事件 `e=(t,g,L,ε)` 与代次偏移 `O_{t,g}` 满足
  `|T_e − (L_e + O_{t,g})| ≤ ε_e`。同一 `(终端, 代次)` 的事件共享同一个偏移，
  因此同代次查询中偏移精确抵消——这正是“联合求解而非两条误差区间相减”的关键。
- 授权锚点约束其所属代次的偏移区间，两种等价写法：
  - 直接给 `"offset_min": lo, "offset_max": hi`（或单个 `"offset": v`）；
  - 给权威观测 `"tick": L, "true_time": A, "error": α`，推导
    `O ∈ [A−α−L, A+α−L]`。
  同一代次的多条授权锚点取区间交集（图中为多条边，最短路自动取最紧界）。
- 关联票默认是**无向间隔** `min_gap ≤ |T_b − T_a| ≤ max_gap`
  （`0 ≤ min ≤ max`）。求解时枚举两种排序分支；也支持有符号票
  `"delta_min": d0, "delta_max": d1`，即 `d0 ≤ T_b−T_a ≤ d1`。
- `degraded_anchors`（或 `anchors` 中 `"status":"degraded"`）不参与求解，
  只在报告 `diagnostics` 与端点 `check.diagnostics` 中评估吻合情况。
- 查询时差统一定义为 `Δ = T_{query.b} − T_{query.a}`。

规模上限（3 终端 / 9 事件 / 12 约束 / 6 查询）下最多 `2^12 = 4096` 个票分支，
求解器按此设计；测试中包含一个 12 票、4096 分支的最大规模用例（约 5 s）。

## 算法

1. 每个票排序分支把全部条件写成差分约束图 `x_v − x_u ≤ w`（边 `u→v` 权 `w`）：
   - 事件：`O→T_e` 权 `L+ε`；`T_e→O` 权 `ε−L`；
   - 锚点：`Z→O` 权 `hi`；`O→Z` 权 `−lo`（`Z` 是固定为 0 的绝对零点）；
   - 票分支：区间两端各一条反向边。
2. Bellman-Ford 判定分支可行性（负环即矛盾）；矛盾分支用规范化简单环 DFS
   找**边数最少的负环**作为“违反约束链”，每条边带原始约束出处与中文不等式。
3. 可行分支用 Floyd-Warshall 全源最短路：`Δ` 的上界是 `dist(a,b)`，
   下界是 `−dist(b,a)`；不可达表示对应方向无界。全局 min/max 是所有可行
   分支极值的并集取极值。
4. 端点赋值：对达到极值的分支追加等值约束 `T_b−T_a = 目标整数`，
   取 Bellman-Ford 势函数（按弱连通分量平移并把 `Z` 固定为 0），
   得到整数完整赋值；随后调用 `check_assignment` 独立复核，
   并断言重算时差等于端点值。
5. 无界：若查询两端不在同一约束连通分量，输出方向标志、结构原因
   （哪些代次缺授权锚点/无票链桥接）与整体平移见证
   （把 b 侧分量平移 `±100000`，赋值仍过检查且 Δ 同步变化）。
6. 排序分类：`[0,0] → simultaneous`；`min<0<max → both_orderings`；
   其余为单向排序（含 0 可达的同时端点说明）；含 `None` 端时标无界方向。

## 检查函数

```python
from forensic_clocks import load_problem, solve, check_assignment

problem = load_problem("fixtures/four_event.json")
report = solve(problem)
endpoint = report["queries"][0]["min_endpoint"]
result = check_assignment(problem, endpoint["assignment"])
assert result["ok"] and result["violations"] == []
```

`check_assignment(problem, assignment)` 不依赖图结构，逐项重算：
事件误差、每条授权锚点偏移区间、每张票间隔/有符号区间、赋值完整性与整数性；
降级锚点只进 `diagnostics`。赋值中 `generation_offsets` 接受
`[{"terminal","generation","offset"}]` 或 `{"T1|1": 3}` 两种形式。
返回 `{"ok", "violations": [{code, constraint, ref, message, ...}],
"diagnostics": [...], "deltas": {query_id: Δ}}`。

命令行复核任意赋值文件：

```powershell
python -B -m forensic_clocks.cli check fixtures/four_event.json output/endpoint_q1_min.json
```

## 运行

```powershell
# 全部测试（27 个）
python -B -m unittest discover -s tests -v

# 端到端演示：求解全部夹具 + 4 事件枚举交叉验证，产物写入 output/
python -B scripts/run_demo.py

# 单个夹具求解（-o 写 JSON 报告并打印中文摘要；矛盾时退出码 3）
python -B -m forensic_clocks.cli solve fixtures/four_event.json -o output/four_event_report.json

# 暴力枚举某个有限夹具
python -B -m forensic_clocks.cli enumerate fixtures/four_event.json
```

## 验证结果（本次运行实测）

**4 事件有限刻度夹具**（`fixtures/four_event.json`）：枚举全部
3375 个候选整数赋值（3 个锚点偏移域 3×5×3，4 个事件残差域 5×3×5×1），
其中 1547 个满足全部原条件。图求解器与暴力枚举对 4 个查询的 min/max
**完全一致**，8 个极值端点（求解器与枚举器各一套）全部通过 `check_assignment`：

| 查询 | 时差定义 | min | max | 排序分类 | 枚举可达时差 |
|---|---|---:|---:|---|---|
| q1_e1e2 (e1→e2，同 T1/代次1) | T_e2−T_e1 | **3** | **8** | e2 不早于 e1（k1 把原始下界 2 收到 3） | 3..8 |
| q2_e2e3 (e2→e3，跨终端) | T_e3−T_e2 | **4** | **9** | e3 不早于 e2（k2 收窄） | 4..9 |
| q3_e3e4 (e3→e4，跨代次) | T_e4−T_e3 | **−15** | **−10** | e4 不晚于 e3（k3 反向分支） | −15..−10 |
| q4_e1e4 (e1→e4，跨全链) | T_e4−T_e1 | **−4** | **4** | **两种排序都可达** | −4..4 |

8 个票分支中只有 `k1:+ k2:+ k3:-` 一个组合可行；其余 7 个分支的负环链
均被提取。最小端点示例（q1 min=3）完整赋值：
`T_e1=14, T_e2=17, T_e3=21, T_e4=11`；
`O_T1|1=2, O_T2|1=3, O_T2|2=6`。该赋值同时落在 k1 下界 3、k2 下界 4、
k3 间隔下界 10、锚点 a3 下界 6 与 e1/e2 误差极值上，`check_assignment` 零违例；
降级锚点 d1 要求 `O_T1|1=99`，与解不相容但仅出现在诊断中。

**其余规定场景**（均有对应夹具与测试）：

- `shared_generation.json`：刻度差/误差同构的两对事件，共享代次查询
  `shared_generation = [1, 7]`（宽度 6，偏移抵消的解析结果
  `(104−100) ± (2+1)`）；跨代次且各有 ±5 锚点的对照查询
  `cross_generation_anchored = [−9, 17]`（宽度 26）——共享代际显著收窄。
- `empty_anchor.json`：零授权锚点。同代次 `same_gen_finite = [0, 4]` 仍有限；
  无链跨分量查询 `free_cross_unbounded` 两端均 `±∞`，报告原因并给出
  平移 `±100000` 见证（Δ 相差 200000 且复核全 ok）；有票连接的
  `ticketed_cross_finite = [−15, 15]`（精确间隔 [5,15] 的两个排序分支）。
- `equality_boundary.json`：`min=max=5` 精确票使跨代次查询端点为 `−5/+5`
  （两种排序）；同刻度同代次零误差 + `[0,0]` 票使 `simul_zero=[0,0]`
  分类为同时。测试另覆盖同代次精确票强制单一排序、误差边界
  （票 [5,5] 与残差极值同时取到）等相等边界。
- `contradiction.json`：两条授权锚点对 `O_T1|1` 给出不相交区间
  `[0,2]` 与 `[5,7]`，最短违反链为两条边的负环
  `Z→O 权 2`（au_ok 上界）+ `O→Z 权 −5`（au_bad 下界），
  权和 `−3 < 0`，渲染为“沿链相加得 0 ≤ −3”的矛盾链；另有不可行票
  [100,120] 与同代次刻度差恒 2 形成的 3 边链。纯票矛盾用例
  （同代次零误差刻度差 1、票 [10,20]）两个分支均不可行，链中同时点名
  票与事件。

**测试**：`python -B -m unittest discover -s tests` → `Ran 27 tests ... OK`
（约 6 s；其中最大规模 4096 分支用例约 5 s）。`scripts/run_demo.py`
退出码 0，枚举交叉验证全部 `match=True`，所有端点复核通过。

## 报告字段速览

`solve()` 返回（CLI 写出的 JSON 同构）：

- `status`: `"feasible"` / `"contradictory"`；
- `scale`: 各类输入计数与 `orientation_branches` / `feasible_orientation_branches`；
- `diagnostics.degraded_anchors`: 降级锚点及其区间（不参与求解）；
- `orientations`: 每个票分支是否可行及（矛盾时）链签名；
- `queries[]`: `id/a/b`、`min_delta/max_delta`（`null` 表示该方向无穷）、
  `min_unbounded/max_unbounded`、`code/ordering/summary`、
  `branch_bounds`（各分支极值，可看无向票造成的并集结构）、
  `min_endpoint/max_endpoint`（`claimed_delta/actual_delta/
  branch_orientation/assignment/check`）、
  `unbounded_evidence.reason/witnesses`；
- 矛盾时：`violated_chain`（最短链，含 `links[].inequality` 与
  `rendered`）、`contradictions`（去重后的链列表）、`contradiction_summary`。
