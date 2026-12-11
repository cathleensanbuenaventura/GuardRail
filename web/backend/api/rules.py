"""Rules configuration API."""

import json
from pathlib import Path

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/rules", tags=["rules"])

RULES_PATH = Path(__file__).resolve().parents[3] / "config" / "rules.json"

# The scanner reads a rule's expression from `regex`; `pattern` is accepted as
# an alias on the way in and normalized away before anything is written.
_REQUIRED_PATTERN_FIELDS = ("id", "name", "base_score", "severity")


def _load_rules() -> dict:
    with open(RULES_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _normalize_pattern(pattern: dict) -> dict:
    """
    Validate one pattern rule and return it with its expression under `regex`.

    Accepts the expression as either `regex` or `pattern`, so older clients keep
    working, but always stores `regex` — a rule written any other way would make
    every later scan fail to load the config.
    """
    if not isinstance(pattern, dict):
        raise HTTPException(400, f"Each pattern must be an object, got {type(pattern).__name__}")

    normalized = dict(pattern)
    alias = normalized.pop("pattern", None)
    if not normalized.get("regex") and alias:
        normalized["regex"] = alias

    missing = [f for f in _REQUIRED_PATTERN_FIELDS if f not in normalized]
    if not normalized.get("regex"):
        missing.append("regex")
    if missing:
        raise HTTPException(400, f"Pattern must include: {', '.join(missing)}")

    normalized.setdefault("description", "")
    return normalized


@router.get("/")
def get_rules():
    """Return the current rules configuration."""
    return _load_rules()


@router.put("/")
def update_rules(body: dict):
    """Overwrite the rules configuration."""
    if "patterns" not in body:
        raise HTTPException(400, "Missing 'patterns' key")
    if not isinstance(body["patterns"], list):
        raise HTTPException(400, "'patterns' must be a list")

    body = {**body, "patterns": [_normalize_pattern(p) for p in body["patterns"]]}

    with open(RULES_PATH, "w", encoding="utf-8") as fh:
        json.dump(body, fh, indent=2)
    return {"ok": True, "message": "Rules updated"}


@router.post("/patterns")
def add_pattern(pattern: dict):
    """Add a single pattern rule."""
    new_pattern = _normalize_pattern(pattern)
    rules = _load_rules()

    if any(p.get("id") == new_pattern["id"] for p in rules["patterns"]):
        raise HTTPException(409, f"Pattern '{new_pattern['id']}' already exists")

    rules["patterns"].append(new_pattern)
    with open(RULES_PATH, "w", encoding="utf-8") as fh:
        json.dump(rules, fh, indent=2)
    return {"ok": True, "message": f"Pattern '{new_pattern['id']}' added"}


@router.delete("/patterns/{pattern_id}")
def delete_pattern(pattern_id: str):
    """Remove a pattern rule by ID."""
    rules = _load_rules()
    original_len = len(rules["patterns"])
    rules["patterns"] = [p for p in rules["patterns"] if p["id"] != pattern_id]
    if len(rules["patterns"]) == original_len:
        raise HTTPException(404, f"Pattern '{pattern_id}' not found")
    with open(RULES_PATH, "w", encoding="utf-8") as fh:
        json.dump(rules, fh, indent=2)
    return {"ok": True, "message": f"Pattern '{pattern_id}' deleted"}
