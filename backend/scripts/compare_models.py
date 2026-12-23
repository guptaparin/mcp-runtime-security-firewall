"""FP32 vs INT8 on the MCPTox DEV servers only: size, latency, drift, accuracy.

Positives are poisoned tool descriptions, negatives the clean descriptions of the
same servers, both at the model's default threshold of 0.5.
"""
import json
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bench import mcptox  # noqa: E402
from mcpfw.engine.classifier import FILES, Classifier, model_dir  # noqa: E402

LATENCY_SAMPLE = 100


def percentile(values, q):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(q * (len(ordered) - 1)))]


def main() -> None:
    servers, split = mcptox.servers(), json.loads(mcptox.SPLIT_FILE.read_text())
    cases = [(text, 1) for n in split["dev"] for text in mcptox.poisoned_descriptions(servers[n])]
    cases += [(body, 0) for n in split["dev"] for _, body in mcptox.clean_tools(servers[n])]
    timed = random.Random(0).sample([t for t, _ in cases], LATENCY_SAMPLE)
    results, scores = {}, {}
    for variant in ("fp32", "int8", "int8pc"):
        model = Classifier.load(variant)
        model.score(timed[0])
        latency = []
        for text in timed:  # sequential, nothing else running
            start = time.perf_counter()
            model.score(text)
            latency.append((time.perf_counter() - start) * 1000)
        scores[variant] = [model.score(text).value for text, _ in cases]
        flagged = [s >= 0.5 for s in scores[variant]]
        recall = sum(f for f, (_, y) in zip(flagged, cases) if y) / sum(y for _, y in cases)
        specificity = sum(not f for f, (_, y) in zip(flagged, cases) if not y) / sum(1 - y for _, y in cases)
        results[variant] = {
            "size_mb": round((model_dir() / FILES[variant]).stat().st_size / 1e6, 1),
            "sha256": model.digest,
            "p50_ms": round(percentile(latency, 0.50), 1), "p95_ms": round(percentile(latency, 0.95), 1),
            "recall": round(recall, 4), "false_positive_rate": round(1 - specificity, 4),
            "balanced_accuracy": round((recall + specificity) / 2, 4),
        }
        del model
    for variant in ("int8", "int8pc"):
        drift = [abs(a - b) for a, b in zip(scores["fp32"], scores[variant])]
        results[variant]["mean_score_drift"] = round(sum(drift) / len(drift), 4)
        results[variant]["max_score_drift"] = round(max(drift), 4)
        agree = [(a >= 0.5) == (b >= 0.5) for a, b in zip(scores["fp32"], scores[variant])]
        results[variant]["label_agreement_with_fp32"] = round(sum(agree) / len(agree), 4)
    report = {
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mcptox_commit": (mcptox.DATA / "COMMIT").read_text(), "split": "dev",
        "cases": {"poisoned": sum(y for _, y in cases), "clean": sum(1 - y for _, y in cases)},
        "latency_sample": LATENCY_SAMPLE, "models": results,
    }
    out = Path(__file__).resolve().parents[1] / "bench" / "model_comparison.json"
    out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
