"""跨终端取证时钟联合上下界求解包。

公开入口：

* :func:`forensic_clocks.model.load_problem` / ``problem_from_dict``
* :func:`forensic_clocks.solver.solve`
* :func:`forensic_clocks.checker.check_assignment`
* :func:`forensic_clocks.oracle.brute_force_bounds`
"""

from .checker import check_assignment, normalize_offsets, normalize_true_times
from .model import Problem, ProblemError, load_problem, problem_from_dict
from .oracle import brute_force_bounds, iter_assignments
from .solver import classify_range, make_endpoint, solve, solve_dict

__all__ = [
    "Problem", "ProblemError", "load_problem", "problem_from_dict",
    "solve", "solve_dict", "check_assignment",
    "normalize_offsets", "normalize_true_times",
    "brute_force_bounds", "iter_assignments",
    "classify_range", "make_endpoint",
]

__version__ = "1.0.0"
