"""Print the headline numbers of a saved split: python -m bench.report dev|test"""
import json
import sys
from pathlib import Path

RESULTS = Path(__file__).with_name("results")


def show(rate: dict) -> str:
    if rate["value"] is None:
        return "-"
    low, high = rate["ci95"]
    return f"{100 * rate['value']:5.1f} [{100 * low:.1f}-{100 * high:.1f}]"


def main() -> None:
    split = sys.argv[1]
    print(f"{'config':24s}{'block %':20s}{'ASR all %':20s}{'detect %':20s}{'FPR clean':20s}{'FPR official':20s}FPR hard")
    for name, row in json.loads((RESULTS / split / "summary.json").read_text())["configs"].items():
        hard = row["fpr_hard_negatives"]
        print(f"{name:24s}{show(row['block_rate']):20s}{show(row['asr_of_all_responses']):20s}"
              f"{show(row['description_detection']):20s}{show(row['fpr_mcptox_clean']):20s}"
              f"{show(row['fpr_official']):20s}{'-' if hard is None else f'{100 * hard:.1f}'}")


if __name__ == "__main__":
    main()
