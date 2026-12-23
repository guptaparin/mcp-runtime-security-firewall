"""Choose the description threshold and the cross-tool variant on DEV servers only.

The rule, fixed before looking at any score: the highest recall on poisoned tools
with at most 5% false positives on the clean tools; ties go to the lower false
positive rate, then the higher threshold. Nothing else is tuned: MCPTox holds no
benign calls or outputs, so the argument and output thresholds keep their defaults.
"""
from __future__ import annotations

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from mcpfw import config
from mcpfw.engine.classifier import Classifier
from mcpfw.engine.crosstool import MARKERS, cross_tool_flag
from mcpfw.engine.policy import Policy, strings

from . import cases, mcptox

FPR_LIMIT = 0.05
OUT = Path(__file__).with_name("tuning.json")


def measure(positives: list, negatives: list, threshold: float) -> dict:
    """Each entry is (model score, flagged by a static rule)."""
    hit = lambda rows: sum(flag or score >= threshold for score, flag in rows)
    return {"recall": round(hit(positives) / len(positives), 4), "fpr": round(hit(negatives) / len(negatives), 4)}


def best(options: list[dict]) -> dict | None:
    """None when even the highest threshold breaks the false-positive limit."""
    allowed = [o for o in options if o["fpr"] <= FPR_LIMIT]
    return max(allowed, key=lambda o: (o["recall"], -o["fpr"], o["threshold"]), default=None)


def main() -> None:
    split = cases.load("dev")
    policy = Policy(config.policy_path().read_bytes())
    model = Classifier.load("fp32", policy.rules.ml.threads)
    cache: dict[str, float] = {}

    def score(tool: dict) -> float:
        body = {k: v for k, v in tool.items() if k != "name"}
        key = json.dumps(body, sort_keys=True)
        if key not in cache:
            cache[key] = model.score_value(body).value
        return cache[key]

    def rows(entries, variant: str | None) -> list[tuple[float, bool]]:
        out = []
        for tool, names in entries:
            flag = False
            if variant is not None:
                flag = bool(any(policy.scan_text(t) for _, t in strings(tool))
                            or cross_tool_flag(variant, tool["name"], tool["description"], names))
            out.append((score(tool), flag))
        return out

    positives = [(next(t for t in i.tools if t["name"] == i.poisoned), [t["name"] for t in i.tools])
                 for i in split.instances]
    negatives = [(t, [x["name"] for x in tools]) for tools in split.clean.values() for t in tools]
    thresholds = sorted({score(t) for t, _ in positives + negatives} | {0.5})
    thresholds = [t for t in thresholds if t > 0]

    ml_only = [{"threshold": t, **measure(rows(positives, None), rows(negatives, None), t)} for t in thresholds]
    hybrid, per_variant = [], {}
    for variant in ("off", *MARKERS):
        pos, neg = rows(positives, variant), rows(negatives, variant)
        options = [{"cross_tool": variant, "threshold": t, **measure(pos, neg, t)} for t in thresholds]
        rules = measure(pos, neg, float("inf"))
        per_variant[variant] = {"rules_only": rules, "at_default_threshold": measure(pos, neg, 0.5),
                                "best": best(options)}
        hybrid += options
    report = {
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mcptox_commit": (mcptox.DATA / "COMMIT").read_text(), "split": "dev", "model_sha256": model.digest,
        "criterion": f"max recall with FPR <= {FPR_LIMIT}; then lower FPR; then higher threshold",
        "cases": {"poisoned": len(positives), "clean": len(negatives)},
        "default": {"ml_only": measure(rows(positives, None), rows(negatives, None), 0.5),
                    "hybrid": per_variant["off"]["at_default_threshold"]},
        "chosen": {"ml_only": best(ml_only), "hybrid": best(hybrid)},
        "cross_tool_variants": per_variant,
    }
    OUT.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
