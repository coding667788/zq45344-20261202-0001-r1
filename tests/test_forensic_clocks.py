"""forensic_clocks 测试套件。

覆盖任务要求：
* 4 事件小有限刻度夹具：暴力枚举全部整数赋值，与差分约束求解器逐查询比对；
* 共享代际让差值收窄（并对照跨代次宽锚点）；
* 空锚：同代次有限、跨分量无界（方向 + 平移见证）、票连接后有限；
* 相等边界：min=max 票、零间隔同时、误差/间隔边界紧可达；
* 矛盾输入：最短违反约束链（锚点冲突 / 票不可行）；
* check_assignment 对端点的复核与对篡改的检出；
* CLI 冒烟与最大规模（3 终端 / 9 事件 / 12 票 / 6 查询，2^12 分支）性能。
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from forensic_clocks import cli  # noqa: E402
from forensic_clocks.checker import check_assignment  # noqa: E402
from forensic_clocks.model import ProblemError, problem_from_dict, load_problem  # noqa: E402
from forensic_clocks.oracle import brute_force_bounds  # noqa: E402
from forensic_clocks.solver import shifted_witness, solve  # noqa: E402

FIXTURES = ROOT / "fixtures"


def load_fixture(name: str):
    return load_problem(FIXTURES / name)


def endpoint_assignment(report: dict, query_id: str, side: str) -> dict:
    q = next(q for q in report["queries"] if q["id"] == query_id)
    return q[f"{side}_endpoint"]["assignment"]


class FourEventFixtureEnumerationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.problem = load_fixture("four_event.json")
        cls.report = solve(cls.problem)
        cls.oracle = brute_force_bounds(cls.problem)

    def test_fixture_shape(self) -> None:
        self.assertEqual(len(self.problem.events), 4)
        self.assertEqual(len(self.problem.anchors), 3)
        self.assertEqual(len(self.problem.degraded_anchors), 1)
        self.assertEqual(len(self.problem.tickets), 3)
        self.assertEqual(len(self.problem.queries), 4)
        self.assertEqual(self.report["scale"]["orientation_branches"], 8)
        self.assertEqual(self.report["scale"]["feasible_orientation_branches"], 1)

    def test_solver_matches_exhaustive_enumeration(self) -> None:
        stats = self.oracle["stats"]
        self.assertEqual(stats["enumerated_candidates"], 3 * 5 * 5 * 3 * 3 * 5 * 1)
        self.assertGreater(stats["feasible_assignments"], 0)
        for q in self.report["queries"]:
            enum = self.oracle["queries"][q["id"]]
            self.assertEqual(q["min_delta"], enum["min_delta"],
                             msg=f"{q['id']} 下界与枚举不符")
            self.assertEqual(q["max_delta"], enum["max_delta"],
                             msg=f"{q['id']} 上界与枚举不符")
            # 枚举得到的可达时差集合必须落在求解器 [min,max] 内，且端点值在集合中。
            attainable = enum["attainable_deltas"]
            self.assertIn(q["min_delta"], attainable)
            self.assertIn(q["max_delta"], attainable)
            self.assertTrue(all(q["min_delta"] <= d <= q["max_delta"]
                                for d in attainable))

    def test_hand_derived_bounds_and_ordering(self) -> None:
        by_id = {q["id"]: q for q in self.report["queries"]}
        self.assertEqual((by_id["q1_e1e2"]["min_delta"],
                          by_id["q1_e1e2"]["max_delta"]), (3, 8))
        self.assertEqual(by_id["q1_e1e2"]["code"], "a_before_or_simultaneous")
        self.assertEqual((by_id["q2_e2e3"]["min_delta"],
                          by_id["q2_e2e3"]["max_delta"]), (4, 9))
        self.assertEqual((by_id["q3_e3e4"]["min_delta"],
                          by_id["q3_e3e4"]["max_delta"]), (-15, -10))
        self.assertEqual(by_id["q3_e3e4"]["code"],
                         "b_before_or_simultaneous")
        self.assertEqual((by_id["q4_e1e4"]["min_delta"],
                          by_id["q4_e1e4"]["max_delta"]), (-4, 4))
        self.assertEqual(by_id["q4_e1e4"]["code"], "both_orderings")

    def test_every_endpoint_is_complete_and_passes_checker(self) -> None:
        for q in self.report["queries"]:
            for side in ("min", "max"):
                endpoint = q[f"{side}_endpoint"]
                self.assertIsNotNone(endpoint)
                assignment = endpoint["assignment"]
                # 完整赋值：9 个变量节点对应的全部 4 个真实时刻 + 3 个代次偏移。
                self.assertEqual(set(assignment["true_times"]),
                                 {eid for eid in self.problem.events})
                offset_keys = {f"{o['terminal']}|{o['generation']}"
                               for o in assignment["generation_offsets"]}
                self.assertEqual(offset_keys, {"T1|1", "T2|1", "T2|2"})
                # 端点声称的时差与赋值重算一致。
                self.assertEqual(endpoint["actual_delta"],
                                 endpoint["claimed_delta"])
                self.assertEqual(endpoint["actual_delta"],
                                 q[f"{side}_delta"])
                # 检查函数独立重算全部原条件。
                recheck = check_assignment(self.problem, assignment)
                self.assertTrue(recheck["ok"],
                                msg=f"{q['id']}/{side} 复核失败: "
                                    f"{recheck['violations']}")
                self.assertTrue(endpoint["check"]["ok"])
                # 枚举预言机保存的极值赋值也必须通过同一检查函数。
                oracle_assignment = self.oracle["queries"][q["id"]][
                    f"{side}_assignment"]
                self.assertTrue(
                    check_assignment(self.problem, oracle_assignment)["ok"])

    def test_degraded_anchor_only_in_diagnostics(self) -> None:
        diag_ids = [d["id"] for d in self.report["diagnostics"]["degraded_anchors"]]
        self.assertEqual(diag_ids, ["d1"])
        q1 = next(q for q in self.report["queries"] if q["id"] == "q1_e1e2")
        endpoint_check = q1["min_endpoint"]["check"]
        degraded_diag = [d for d in endpoint_check["diagnostics"]
                         if d["kind"] == "degraded_anchor"]
        self.assertEqual(len(degraded_diag), 1)
        self.assertEqual(degraded_diag[0]["ref"], "d1")
        self.assertFalse(degraded_diag[0]["satisfied"])  # d1 要求 O=99，与解不符
        self.assertTrue(endpoint_check["ok"])  # 降级锚点不影响可行性

    def test_report_is_json_serializable(self) -> None:
        text = json.dumps(self.report, ensure_ascii=False)
        self.assertIn("violated", text)  # 字段存在
        again = json.loads(text)
        self.assertEqual(again["status"], "feasible")


class SharedGenerationNarrowingTests(unittest.TestCase):
    def test_fixture_shared_vs_cross(self) -> None:
        problem = load_fixture("shared_generation.json")
        report = solve(problem)
        by_id = {q["id"]: q for q in report["queries"]}
        shared = by_id["shared_generation"]
        cross = by_id["cross_generation_anchored"]
        # 同代次：Delta = (104-100) + u_s2 - u_s1，u_s2∈[-1,1], u_s1∈[-2,2]
        self.assertEqual((shared["min_delta"], shared["max_delta"]), (1, 7))
        self.assertEqual(shared["code"], "a_before_or_simultaneous")
        # 跨代次且各有 ±5 锚点偏移：4 + (O2-O1) + 残差 → [-9, 17]
        self.assertEqual((cross["min_delta"], cross["max_delta"]), (-9, 17))
        self.assertEqual(cross["code"], "both_orderings")
        # 同样的刻度差与误差结构，仅因共享代次（偏移抵消）区间宽度从 26 收窄到 6。
        self.assertEqual(shared["max_delta"] - shared["min_delta"], 6)
        self.assertEqual(cross["max_delta"] - cross["min_delta"], 26)
        self.assertLess(shared["max_delta"] - shared["min_delta"],
                        cross["max_delta"] - cross["min_delta"])
        # 暴力枚举：T2 两代有有限锚点域；T1 代次无锚点，但共享代次查询中
        # 偏移精确抵消，把它固定为 0 即可完整枚举残差自由度。
        enum = brute_force_bounds(
            problem, offset_box={"T1|1": (0, 0)})
        for q in report["queries"]:
            e = enum["queries"][q["id"]]
            self.assertEqual((q["min_delta"], q["max_delta"]),
                             (e["min_delta"], e["max_delta"]))
        for q in report["queries"]:
            for side in ("min_endpoint", "max_endpoint"):
                ep = q[side]
                self.assertTrue(check_assignment(problem, ep["assignment"])["ok"])

    def test_shared_generation_formula_zero_error(self) -> None:
        data = {
            "terminals": ["T1"],
            "events": [
                {"id": "a", "terminal": "T1", "generation": 7, "tick": 3, "error": 0},
                {"id": "b", "terminal": "T1", "generation": 7, "tick": 11, "error": 0},
            ],
            "anchors": [], "tickets": [],
            "queries": [{"id": "q", "a": "a", "b": "b"}],
        }
        report = solve(problem_from_dict(data))
        q = report["queries"][0]
        self.assertEqual((q["min_delta"], q["max_delta"]), (8, 8))
        self.assertEqual(q["code"], "a_before_or_simultaneous")
        assignment = q["min_endpoint"]["assignment"]
        # 偏移任意但在时差中精确抵消。
        self.assertEqual(assignment["true_times"]["b"]
                         - assignment["true_times"]["a"], 8)


class EmptyAnchorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.problem = load_fixture("empty_anchor.json")
        cls.report = solve(cls.problem)
        cls.by_id = {q["id"]: q for q in cls.report["queries"]}

    def test_same_generation_still_finite(self) -> None:
        q = self.by_id["same_gen_finite"]
        self.assertEqual((q["min_delta"], q["max_delta"]), (0, 4))
        self.assertFalse(q["min_unbounded"] or q["max_unbounded"])
        self.assertEqual(q["code"], "a_before_or_simultaneous")
        self.assertTrue(q["min_endpoint"]["check"]["ok"])

    def test_disconnected_cross_query_both_ends_unbounded(self) -> None:
        q = self.by_id["free_cross_unbounded"]
        self.assertIsNone(q["min_delta"])
        self.assertIsNone(q["max_delta"])
        self.assertTrue(q["min_unbounded"] and q["max_unbounded"])
        self.assertEqual(q["code"], "unbounded_both")
        self.assertIsNone(q["min_endpoint"])
        self.assertIsNone(q["max_endpoint"])
        self.assertIn("互不连通", q["unbounded_evidence"]["reason"])
        self.assertIn("无授权锚点", q["unbounded_evidence"]["reason"])
        # 平移见证：±100000 的分量平移使 Δ 同步移动，且赋值始终满足原条件。
        witnesses = q["unbounded_evidence"]["witnesses"]
        deltas = {w["shift"]: w["delta"] for w in witnesses}
        self.assertTrue(all(w["check_ok"] for w in witnesses))
        self.assertEqual(deltas[100000] - deltas[-100000], 200000)
        witness_pos = shifted_witness(self.problem, {"tk1": "+"},
                                      "free_cross_unbounded", 12345)
        self.assertTrue(witness_pos["check_ok"])
        self.assertEqual(witness_pos["delta"], deltas[0] + 12345)

    def test_ticket_links_unanchored_generations_finite(self) -> None:
        q = self.by_id["ticketed_cross_finite"]
        self.assertEqual((q["min_delta"], q["max_delta"]), (-15, 15))
        self.assertEqual(q["code"], "both_orderings")
        self.assertEqual(q["min_endpoint"]["branch_orientation"], {"tk1": "-"})
        self.assertEqual(q["max_endpoint"]["branch_orientation"], {"tk1": "+"})
        for side in ("min_endpoint", "max_endpoint"):
            ep = q[side]
            self.assertTrue(check_assignment(self.problem, ep["assignment"])["ok"])
            # 端点正好落在票的等号边界。
            self.assertEqual(abs(ep["actual_delta"]), 15)

    def test_degraded_anchor_present_but_ignored(self) -> None:
        report_json = json.dumps(self.report, ensure_ascii=False)
        self.assertIn("dg1", report_json)
        q = self.by_id["ticketed_cross_finite"]
        diags = q["max_endpoint"]["check"]["diagnostics"]
        dg = [d for d in diags if d["ref"] == "dg1"][0]
        self.assertEqual(dg["required_offset_interval"], [990, 990])
        self.assertFalse(dg["satisfied"])
        self.assertTrue(q["max_endpoint"]["check"]["ok"])


class EqualityBoundaryTests(unittest.TestCase):
    def test_exact_gap_and_zero_simultaneous_fixture(self) -> None:
        problem = load_fixture("equality_boundary.json")
        report = solve(problem)
        by_id = {q["id"]: q for q in report["queries"]}
        simul = by_id["simul_zero"]
        self.assertEqual((simul["min_delta"], simul["max_delta"]), (0, 0))
        self.assertEqual(simul["code"], "simultaneous")
        exact = by_id["exact_gap_pair"]
        self.assertEqual((exact["min_delta"], exact["max_delta"]), (-5, 5))
        self.assertEqual(exact["code"], "both_orderings")
        self.assertEqual(exact["min_endpoint"]["actual_delta"], -5)
        self.assertEqual(exact["max_endpoint"]["actual_delta"], 5)
        for q in report["queries"]:
            for side in ("min_endpoint", "max_endpoint"):
                ep = q[side]
                if ep:
                    self.assertTrue(check_assignment(problem, ep["assignment"])["ok"])

    def test_exact_same_generation_gap_forces_single_order(self) -> None:
        data = {
            "terminals": ["T1"],
            "events": [
                {"id": "a", "terminal": "T1", "generation": 1, "tick": 0, "error": 0},
                {"id": "b", "terminal": "T1", "generation": 1, "tick": 5, "error": 0},
            ],
            "anchors": [],
            "tickets": [{"id": "eq", "a": "a", "b": "b",
                         "min_gap": 5, "max_gap": 5}],
            "queries": [{"id": "q", "a": "a", "b": "b"}],
        }
        report = solve(problem_from_dict(data))
        self.assertEqual(report["scale"]["feasible_orientation_branches"], 1)
        q = report["queries"][0]
        self.assertEqual((q["min_delta"], q["max_delta"]), (5, 5))
        self.assertEqual(q["code"], "a_before_or_simultaneous")
        self.assertEqual(q["min_endpoint"]["branch_orientation"], {"eq": "+"})

    def test_tight_error_boundary_is_attainable(self) -> None:
        # 同代次：Δ = 3 + u_b - u_a，u_a∈[-1,1]、u_b∈[-1,1] → [1,5]；
        # 票 [5,5] 只允许上界端点，且需要 u_b=+1、u_a=-1 同时取到。
        data = {
            "terminals": ["T1"],
            "events": [
                {"id": "a", "terminal": "T1", "generation": 1, "tick": 0, "error": 1},
                {"id": "b", "terminal": "T1", "generation": 1, "tick": 3, "error": 1},
            ],
            "anchors": [],
            "tickets": [{"id": "tight", "a": "a", "b": "b",
                         "min_gap": 5, "max_gap": 5}],
            "queries": [{"id": "q", "a": "a", "b": "b"}],
        }
        problem = problem_from_dict(data)
        report = solve(problem)
        q = report["queries"][0]
        self.assertEqual((q["min_delta"], q["max_delta"]), (5, 5))
        assignment = q["min_endpoint"]["assignment"]
        self.assertEqual(assignment["true_times"]["b"]
                         - assignment["true_times"]["a"], 5)
        self.assertTrue(check_assignment(problem, assignment)["ok"])


class ContradictionTests(unittest.TestCase):
    def test_anchor_clash_chain(self) -> None:
        problem = load_fixture("contradiction.json")
        report = solve(problem)
        self.assertEqual(report["status"], "contradictory")
        chain = report["violated_chain"]
        self.assertIsNotNone(chain)
        refs = [(link["kind"], link["constraint_ref"]) for link in chain["links"]]
        self.assertIn(("anchor", "au_ok"), refs)
        self.assertIn(("anchor", "au_bad"), refs)
        self.assertLess(chain["total_weight"], 0)
        self.assertIn("矛盾", chain["rendered"])
        self.assertEqual(report["queries"], [])
        self.assertGreaterEqual(len(report["contradictions"]), 1)
        # 检查函数对任意赋值都会抓住锚点冲突。
        assignment = {
            "true_times": {"c1": 10, "c2": 12},
            "generation_offsets": [
                {"terminal": "T1", "generation": 1, "offset": 0}],
        }
        result = check_assignment(problem, assignment)
        self.assertFalse(result["ok"])
        codes = {v["code"] for v in result["violations"]}
        self.assertIn("anchor_offset_violated", codes)

    def test_impossible_ticket_chain_names_ticket_and_events(self) -> None:
        data = {
            "terminals": ["T1"],
            "events": [
                {"id": "a", "terminal": "T1", "generation": 1, "tick": 0, "error": 0},
                {"id": "b", "terminal": "T1", "generation": 1, "tick": 1, "error": 0},
            ],
            "anchors": [],
            "tickets": [{"id": "big", "a": "a", "b": "b",
                         "min_gap": 10, "max_gap": 20}],
            "queries": [{"id": "q", "a": "a", "b": "b"}],
        }
        problem = problem_from_dict(data)
        report = solve(problem)
        self.assertEqual(report["status"], "contradictory")
        chain = report["violated_chain"]
        ref_ids = {link["constraint_ref"] for link in chain["links"]}
        self.assertIn("big", ref_ids)
        self.assertTrue({"a", "b"} & ref_ids)
        # 链上权和确实为负，且每条边权之和与报告一致。
        self.assertEqual(chain["total_weight"],
                         sum(link["bound_weight"] for link in chain["links"]))
        self.assertLess(chain["total_weight"], 0)
        # 两个排序分支都不可行。
        self.assertEqual(report["scale"]["orientation_branches"], 2)
        self.assertEqual(report["scale"]["feasible_orientation_branches"], 0)

    def test_bad_input_raises(self) -> None:
        with self.assertRaises(ProblemError):
            problem_from_dict({"events": [{"id": "e1", "terminal": "T"}]})  # 缺 generation/tick
        with self.assertRaises(ProblemError):
            problem_from_dict({
                "terminals": ["T1"],
                "events": [{"id": "e1", "terminal": "T1", "generation": 1,
                            "tick": 0, "error": -1}],
            })
        with self.assertRaises(ProblemError):
            problem_from_dict({
                "events": [{"id": "e1", "terminal": "T1", "generation": 1,
                            "tick": 0, "error": 0}],
                "tickets": [{"id": "k", "a": "e1", "b": "ghost",
                             "min_gap": 1, "max_gap": 2}],
            })


class CheckerMutationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.problem = load_fixture("four_event.json")
        cls.report = solve(cls.problem)
        cls.assignment = endpoint_assignment(cls.report, "q1_e1e2", "min")

    def test_clean_endpoint_passes(self) -> None:
        result = check_assignment(self.problem, self.assignment)
        self.assertTrue(result["ok"], result["violations"])
        self.assertEqual(result["deltas"]["q1_e1e2"], 3)

    def test_mutation_event_time_detected(self) -> None:
        mutated = json.loads(json.dumps(self.assignment))
        mutated["true_times"]["e1"] += 50
        result = check_assignment(self.problem, mutated)
        self.assertFalse(result["ok"])
        codes = {v["code"] for v in result["violations"]}
        self.assertTrue({"event_error_exceeded", "ticket_gap_violated"} & codes)

    def test_mutation_offset_anchor_detected(self) -> None:
        mutated = json.loads(json.dumps(self.assignment))
        for item in mutated["generation_offsets"]:
            if item["terminal"] == "T1" and item["generation"] == 1:
                item["offset"] += 50
        result = check_assignment(self.problem, mutated)
        self.assertFalse(result["ok"])
        codes = {v["code"] for v in result["violations"]}
        self.assertIn("anchor_offset_violated", codes)
        # 事件条件也会因偏移被改而越界（e1/e2 同代次）。
        self.assertIn("event_error_exceeded", codes)

    def test_mutation_ticket_gap_detected(self) -> None:
        mutated = json.loads(json.dumps(self.assignment))
        mutated["true_times"]["e2"] += 100
        result = check_assignment(self.problem, mutated)
        self.assertFalse(result["ok"])
        ticket_violations = [v for v in result["violations"]
                             if v["code"] == "ticket_gap_violated"]
        self.assertTrue(ticket_violations)
        self.assertIn("k1", {v["ref"] for v in ticket_violations})

    def test_missing_and_non_integer_detected(self) -> None:
        bad = {"true_times": {"e1": 1}, "generation_offsets": []}
        result = check_assignment(self.problem, bad)
        self.assertFalse(result["ok"])
        self.assertTrue(any(v["code"] == "missing_true_time"
                             for v in result["violations"]))
        non_int = json.loads(json.dumps(self.assignment))
        non_int["true_times"]["e1"] = 1.5
        # 检查函数不抛异常，而是以 bad_assignment 违例返回。
        result = check_assignment(self.problem, non_int)
        self.assertFalse(result["ok"])
        self.assertIn("bad_assignment",
                      {v["code"] for v in result["violations"]})

    def test_dict_form_offsets_accepted(self) -> None:
        assignment = {
            "true_times": dict(self.assignment["true_times"]),
            "generation_offsets": {
                f"{o['terminal']}|{o['generation']}": o["offset"]
                for o in self.assignment["generation_offsets"]},
        }
        self.assertTrue(check_assignment(self.problem, assignment)["ok"])


class CLISmokeTests(unittest.TestCase):
    def test_solve_and_check_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_report = Path(tmp) / "report.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["solve", str(FIXTURES / "equality_boundary.json"),
                               "-o", str(out_report)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_report.exists())
            report = json.loads(out_report.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "feasible")

            assignment_path = Path(tmp) / "endpoint.json"
            endpoint = report["queries"][0]["min_endpoint"] or report["queries"][1]["min_endpoint"]
            assignment_path.write_text(
                json.dumps(endpoint["assignment"], ensure_ascii=False),
                encoding="utf-8")
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc_check = cli.main(["check",
                                     str(FIXTURES / "equality_boundary.json"),
                                     str(assignment_path)])
            self.assertEqual(rc_check, 0, msg=buf2.getvalue())

            bad_path = Path(tmp) / "bad.json"
            bad = json.loads(assignment_path.read_text(encoding="utf-8"))
            bad["true_times"]["z1"] += 999
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            buf3 = io.StringIO()
            with contextlib.redirect_stdout(buf3):
                rc_bad = cli.main(["check",
                                   str(FIXTURES / "equality_boundary.json"),
                                   str(bad_path)])
            self.assertEqual(rc_bad, 4)

    def test_contradiction_cli_exit_code(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["solve", str(FIXTURES / "contradiction.json")])
        self.assertEqual(rc, 3)


class MaxScalePerformanceTests(unittest.TestCase):
    def test_max_scale_12_tickets_4096_branches(self) -> None:
        events = []
        for ti in range(3):
            for j in range(3):
                events.append({"id": f"e{ti}{j}", "terminal": f"T{ti}",
                               "generation": 1, "tick": j, "error": 1})
        data = {
            "terminals": [{"id": f"T{ti}"} for ti in range(3)],
            "events": events,
            "anchors": [{"id": f"a{ti}", "terminal": f"T{ti}",
                         "generation": 1, "offset_min": -100,
                         "offset_max": 100} for ti in range(3)],
            "tickets": [],
            "queries": [],
        }
        pairs = [("e00", "e01"), ("e01", "e02"), ("e02", "e10"),
                 ("e10", "e11"), ("e11", "e12"), ("e12", "e20"),
                 ("e20", "e21"), ("e21", "e22"), ("e22", "e00"),
                 ("e00", "e12"), ("e10", "e22"), ("e02", "e20")]
        for i, (a, b) in enumerate(pairs):
            data["tickets"].append({"id": f"k{i}", "a": a, "b": b,
                                    "min_gap": 0, "max_gap": 10 ** 6})
        q_pairs = [("e00", "e22"), ("e11", "e20"), ("e02", "e12"),
                   ("e01", "e21"), ("e10", "e02"), ("e22", "e00")]
        for i, (a, b) in enumerate(q_pairs):
            data["queries"].append({"id": f"q{i}", "a": a, "b": b})

        problem = problem_from_dict(data)
        start = time.perf_counter()
        report = solve(problem)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 60.0, msg=f"求解耗时 {elapsed:.1f}s")
        self.assertEqual(report["scale"]["orientation_branches"], 4096)
        # 报告必须可序列化（端点赋值含全部变量）。
        json.dumps(report, ensure_ascii=False)
        if report["status"] == "feasible":
            self.assertEqual(len(report["queries"]), 6)
            for q in report["queries"]:
                for side in ("min_endpoint", "max_endpoint"):
                    ep = q[side]
                    if ep is not None:
                        self.assertTrue(ep["check"]["ok"],
                                       msg=f"{q['id']}/{side}: {ep['check']['violations']}")
        print(f"\n[max-scale] 4096 分支求解耗时 {elapsed:.2f}s，"
              f"状态 {report['status']}，可行分支 "
              f"{report['scale'].get('feasible_orientation_branches')}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
