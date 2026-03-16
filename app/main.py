from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app.rule_engine import RuleEngine


RULES_PATH = Path(__file__).resolve().parent.parent / "docs" / "risk_rules_example.json"
engine = RuleEngine.from_file(RULES_PATH)

app = FastAPI(title="ClarifEye Risk API", version="0.2.0")


class AnalyzeRequest(BaseModel):
    category: str = Field(..., description="food | kitchenware | consumer_goods")
    signals: dict = Field(default_factory=dict, description="Extracted visual/OCR signals")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/categories")
def list_categories() -> dict[str, list[str]]:
    return {"categories": list(engine.rules.get("categories", {}).keys())}


@app.post("/analyze")
def analyze(payload: AnalyzeRequest) -> dict:
    if payload.category not in engine.rules.get("categories", {}):
        raise HTTPException(status_code=400, detail="Unsupported category")

    result = engine.analyze(payload.category, payload.signals)
    return {
        "category": result.category,
        "risk_level": result.risk_level,
        "risk_score": result.risk_score,
        "matched_rules": [
            {
                "rule_name": match.rule_name,
                "risk_level": match.risk_level,
                "score_impact": match.score_impact,
                "reason": match.reason,
                "advice": match.advice,
            }
            for match in result.matched_rules
        ],
        "recommended_actions": result.recommended_actions,
        "diagnostics": {
            "skipped_rules": result.skipped_rules,
        },
    }
