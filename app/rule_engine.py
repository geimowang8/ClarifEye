"""Simple yet extensible risk rule engine for ClarifEye MVP."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import ast
import json
from typing import Any


@dataclass(frozen=True)
class RuleResult:
    rule_name: str
    risk_level: str
    reason: str
    advice: list[str]
    score_impact: int


@dataclass(frozen=True)
class AnalysisResult:
    category: str
    risk_level: str
    risk_score: int
    matched_rules: list[RuleResult]
    skipped_rules: dict[str, str]
    recommended_actions: list[str]


RISK_PRIORITY = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "extreme": 3,
}


class SafeExpressionEvaluator(ast.NodeVisitor):
    """Evaluate restricted boolean expressions against a signal dictionary."""

    ALLOWED_BOOL_OPS = (ast.And, ast.Or)
    ALLOWED_CMP_OPS = (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn)

    def __init__(self, context: dict[str, Any]):
        self.context = context

    def evaluate(self, expr: str) -> bool:
        tree = ast.parse(expr, mode="eval")
        return bool(self.visit(tree.body))

    def visit_Name(self, node: ast.Name) -> Any:  # noqa: N802
        if node.id in self.context:
            return self.context[node.id]
        if node.id == "true":
            return True
        if node.id == "false":
            return False
        raise ValueError(f"Unknown variable in expression: {node.id}")

    def visit_Constant(self, node: ast.Constant) -> Any:  # noqa: N802
        return node.value

    def visit_List(self, node: ast.List) -> list[Any]:  # noqa: N802
        return [self.visit(elt) for elt in node.elts]

    def visit_Tuple(self, node: ast.Tuple) -> tuple[Any, ...]:  # noqa: N802
        return tuple(self.visit(elt) for elt in node.elts)

    def visit_BoolOp(self, node: ast.BoolOp) -> bool:  # noqa: N802
        if not isinstance(node.op, self.ALLOWED_BOOL_OPS):
            raise ValueError("Unsupported boolean operation")

        values = [bool(self.visit(value)) for value in node.values]
        if isinstance(node.op, ast.And):
            return all(values)
        return any(values)

    def visit_Compare(self, node: ast.Compare) -> bool:  # noqa: N802
        left = self.visit(node.left)
        for op, comp in zip(node.ops, node.comparators, strict=True):
            if not isinstance(op, self.ALLOWED_CMP_OPS):
                raise ValueError("Unsupported comparison operator")

            right = self.visit(comp)
            if isinstance(op, ast.Eq):
                passed = left == right
            elif isinstance(op, ast.NotEq):
                passed = left != right
            elif isinstance(op, ast.Lt):
                passed = left < right
            elif isinstance(op, ast.LtE):
                passed = left <= right
            elif isinstance(op, ast.Gt):
                passed = left > right
            elif isinstance(op, ast.GtE):
                passed = left >= right
            elif isinstance(op, ast.In):
                passed = left in right
            else:  # ast.NotIn
                passed = left not in right

            if not passed:
                return False
            left = right
        return True

    def generic_visit(self, node: ast.AST) -> Any:
        raise ValueError(f"Unsupported expression node: {type(node).__name__}")


class RuleEngine:
    def __init__(self, rules: dict[str, Any]):
        self.rules = rules

    @classmethod
    def from_file(cls, path: str | Path) -> "RuleEngine":
        rules = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(rules)

    @staticmethod
    def _score_to_level(score: int) -> str:
        if score >= 75:
            return "extreme"
        if score >= 50:
            return "high"
        if score >= 25:
            return "medium"
        return "low"

    @staticmethod
    def _deduplicate_actions(matches: list[RuleResult]) -> list[str]:
        ordered: dict[str, None] = {}
        for match in matches:
            for advice in match.advice:
                ordered.setdefault(advice, None)
        return list(ordered.keys())

    def analyze(self, category: str, signals: dict[str, Any]) -> AnalysisResult:
        category_rules = self.rules.get("categories", {}).get(category, {})
        evaluator = SafeExpressionEvaluator(signals)

        matches: list[RuleResult] = []
        skipped_rules: dict[str, str] = {}

        for rule_name, rule in category_rules.items():
            expressions: list[str] = rule.get("if", [])
            if not expressions:
                skipped_rules[rule_name] = "no expressions configured"
                continue

            try:
                is_match = all(evaluator.evaluate(expr) for expr in expressions)
            except ValueError as exc:
                skipped_rules[rule_name] = str(exc)
                continue

            if is_match:
                matches.append(
                    RuleResult(
                        rule_name=rule_name,
                        risk_level=rule["risk_level"],
                        reason=rule["reason"],
                        advice=rule["advice"],
                        score_impact=int(rule.get("score_impact", 0)),
                    )
                )

        risk_score = min(100, max(0, sum(match.score_impact for match in matches)))
        level_from_score = self._score_to_level(risk_score)

        if matches:
            level_from_priority = max(matches, key=lambda m: RISK_PRIORITY[m.risk_level]).risk_level
            risk_level = level_from_priority if RISK_PRIORITY[level_from_priority] >= RISK_PRIORITY[level_from_score] else level_from_score
        else:
            risk_level = "low"

        return AnalysisResult(
            category=category,
            risk_level=risk_level,
            risk_score=risk_score,
            matched_rules=matches,
            skipped_rules=skipped_rules,
            recommended_actions=self._deduplicate_actions(matches),
        )
