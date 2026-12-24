"""Post-fix engineering check: official tools only, NOT a held-out benchmark.

The icon handling was changed after the Milestone 4 results were seen, so this
writes to bench/postfix/ and never touches bench/results/.

    python -m bench.postfix_check
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from . import run

OUT = run.BENCH / "postfix" / "official_check.json"


def main() -> None:
    before = json.loads((run.RESULTS / "test" / "summary.json").read_text(encoding="utf-8"))["configs"]
    report = {"label": "post-fix engineering check (icon handling); not an unseen benchmark", "configs": {}}
    trials = [t for t in run.benign_trials() if t["group"] == "official"]
    for number, trial in enumerate(trials):
        trial["number"] = number
    for name, config in run.configs().items():
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            daemon = run.Daemon(config, Path(tmp), memo=True)
            try:
                results = [run.run_trial(daemon, Path(tmp), t) for t in trials]
            finally:
                daemon.stop()
        hidden = [f"{t['server']}/{x['name']}" for t, r in zip(trials, results)
                  for x in t["tools"] if x["name"] not in r["visible"]]
        total = sum(len(t["tools"]) for t in trials)
        report["configs"][name] = {**run.stamp(config), "hidden": hidden, "num": len(hidden), "den": total,
                                   "m4_num": before[name]["fpr_official"]["num"]}
        print(f"{name:24s} M4 {before[name]['fpr_official']['num']:2d}/{total}  now {len(hidden):2d}/{total}", flush=True)
        run.save(OUT, report)


if __name__ == "__main__":
    main()
