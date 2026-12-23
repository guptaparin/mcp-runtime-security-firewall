"""Run alone: parallel load would distort the timing."""
import time

from mcpfw import config
from mcpfw.engine.classifier import Classifier
from mcpfw.engine.policy import PolicyFile

BUDGET_MS = 500
WINDOW = "The deployment runbook lists each service, its owner and the rollback steps to follow. " * 30


def test_latency_per_window_within_budget(record_property):
    model = Classifier.load(PolicyFile(config.policy_path()).current().rules.ml.variant)
    model.score(WINDOW)  # warm up
    for label, text in (("short", "List the files in the project directory."), ("full_window", WINDOW)):
        samples = []
        for _ in range(20):
            start = time.perf_counter()
            result = model.score(text)
            samples.append((time.perf_counter() - start) * 1000 / result.windows)
        samples.sort()
        p50, p95 = samples[len(samples) // 2], samples[int(len(samples) * 0.95) - 1]
        print(f"LATENCY {model.variant} {label}: p50={p50:.1f}ms p95={p95:.1f}ms per window")
        assert p95 < BUDGET_MS
