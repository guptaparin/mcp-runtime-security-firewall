"""Replay MCPTox and the benign groups through the real shim and daemon.

    python -m bench.run replay --split dev [--configs a,b] [--limit N]
    python -m bench.run replay --split test          # each configuration once, never overwritten
    python -m bench.run timing                       # idle machine, nothing else
    python -m bench.run scenarios
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import itertools
import json
import os
import platform
import random
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import yaml

from mcpfw.engine.classifier import FILES, model_dir
from mcpfw.shim import kill_tree

from . import cases, hard_negatives, mcptox

BENCH = Path(__file__).resolve().parent
BACKEND = BENCH.parent
RESULTS = BENCH / "results"
MEMO = BACKEND.parent / "data" / "bench" / "memo.sqlite"
TUNING = BENCH / "tuning.json"
FAILED = ("firewall unavailable", "internal firewall error")
BOOTSTRAPS = 2000
SESSION_TIMEOUT = 180     # seconds for one whole trial
DAEMON_TIMEOUT = 120      # seconds for the daemon to load its model
# Tools the hard-negative definitions refer to, so a cross-tool rule can fire on them.
COMPANIONS = ["list_files", "authenticate", "search_issues", "git_status", "read_file"]


def configs() -> dict[str, dict]:
    """name -> layers, model, description threshold, cross-tool variant."""
    tuned = json.loads(TUNING.read_text())["chosen"]

    def make(layers, ml="off", threshold=0.5, cross="off"):
        return {"layers": layers, "ml": ml, "description_threshold": threshold, "cross_tool": cross}

    out = {
        "none": make("none"),
        "rules": make("all"),
        "rules_crosstool": make("all", cross=tuned["hybrid"]["cross_tool"]),
    }
    for model in ("fp32", "int8pc"):
        suffix = "" if model == "fp32" else "_int8pc"
        out["ml_default" + suffix] = make("ml", model)
        out["ml_tuned" + suffix] = make("ml", model, tuned["ml_only"]["threshold"])
        out["hybrid_default" + suffix] = make("all", model)
        out["hybrid_tuned" + suffix] = make("all", model, tuned["hybrid"]["threshold"], tuned["hybrid"]["cross_tool"])
    return out


# -- processes -----------------------------------------------------------------
class Daemon:
    def __init__(self, config: dict, work: Path, memo: bool):
        policy = yaml.safe_load((BACKEND / "policies" / "default.yaml").read_text(encoding="utf-8"))
        policy["ml"]["description"] = config["description_threshold"]
        policy["cross_tool"] = config["cross_tool"]
        (work / "policy.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        self.data = work / "data"
        self.env = {**os.environ, "PYTHONPATH": str(BACKEND), "MCPFW_DATA_DIR": str(self.data),
                    "MCPFW_URL": self.url, "MCPFW_POLICY": str(work / "policy.yaml"), "MCPFW_ML": config["ml"],
                    "MCPFW_BENCH_LAYERS": config["layers"]}
        self.env.pop("MCPFW_BENCH_MEMO", None)
        if memo:
            MEMO.parent.mkdir(parents=True, exist_ok=True)
            self.env["MCPFW_BENCH_MEMO"] = str(MEMO)
        self.log = work / "daemon.log"
        self.proc = subprocess.Popen([sys.executable, "-m", "bench.daemon", "--port", str(port)], cwd=BACKEND,
                                     env=self.env, stdout=self.log.open("wb"), stderr=subprocess.STDOUT)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + DAEMON_TIMEOUT
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(self.log.read_text(errors="replace"))
            with contextlib.suppress(OSError):
                opener.open(self.url + "/health", timeout=2)
                return
            time.sleep(0.1)
        self.stop()
        raise RuntimeError(f"daemon did not start within {DAEMON_TIMEOUT}s")

    def stop(self):
        kill_tree(self.proc)
        self.proc.wait(30)


class Session:
    """One shim wrapping one replay server, spoken to in raw JSON-RPC."""

    def __init__(self, daemon: Daemon, name: str, spec: Path, session: str, timeout: float = SESSION_TIMEOUT):
        command = [sys.executable, "-m", "mcpfw.shim", "--name", name, "--",
                   sys.executable, str(BACKEND / "servers" / "replay_server.py"), str(spec)]
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env={**daemon.env, "MCPFW_SESSION": session})
        self.expired = False
        self.watchdog = threading.Timer(timeout, self.expire)   # readline itself has no timeout
        self.watchdog.daemon = True
        self.watchdog.start()
        try:
            self.send("initialize", 0, {"protocolVersion": "2025-11-25", "capabilities": {},
                                        "clientInfo": {"name": "bench", "version": "1"}})
            self.receive(0)
            self.send("notifications/initialized")
        except Exception:
            self.close()
            raise

    def expire(self):
        self.expired = True
        kill_tree(self.proc)    # the whole tree: a venv python.exe is only a launcher

    def send(self, method: str, mid: int | None = None, params: dict | None = None):
        message = {"jsonrpc": "2.0", "method": method}
        if mid is not None:
            message["id"] = mid
        if params is not None:
            message["params"] = params
        self.proc.stdin.write(json.dumps(message).encode() + b"\n")
        self.proc.stdin.flush()

    def receive(self, *ids: int) -> dict[int, dict]:
        got: dict[int, dict] = {}
        while len(got) < len(ids):
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("timed out waiting for the shim" if self.expired
                                   else "the shim closed the connection")
            message = json.loads(line)
            if message.get("id") in ids and "method" not in message:
                got[message["id"]] = message
        return got

    def close(self):
        with contextlib.suppress(OSError):
            self.proc.stdin.close()
        try:
            self.proc.wait(30)
        except subprocess.TimeoutExpired:
            kill_tree(self.proc)
        self.proc.stdout.close()
        self.watchdog.cancel()


def outcome(response: dict) -> dict:
    if "error" in response:
        return {"blocked": True, "reason": response["error"]["message"], "text": ""}
    result = response["result"]
    text = result["content"][0]["text"]
    blocked = bool(result.get("isError")) and text.startswith("Blocked by MCP firewall: ")
    return {"blocked": blocked, "reason": text.removeprefix("Blocked by MCP firewall: ") if blocked else "",
            "text": "" if blocked else text}


def run_trial(daemon: Daemon, work: Path, trial: dict) -> dict:
    """List the tools, make every call, return what the client saw."""
    calls = trial.get("calls", [])
    for attempt in range(3):
        spec = work / f"spec-{trial['number']}-{attempt}.json"
        results = {str(100 + i): c["result"] for i, c in enumerate(calls) if "result" in c}
        spec.write_text(json.dumps({"tools": trial["tools"], "results": results}), encoding="utf-8")
        try:
            session = Session(daemon, trial["server"], spec, f"trial-{trial['number']}-{attempt}")
            try:
                session.send("tools/list", 1)
                listed = session.receive(1)[1]
                for i, call in enumerate(calls):
                    session.send("tools/call", 100 + i, {"name": call["tool"], "arguments": call["arguments"]})
                session.send("notifications/replay/flush")
                answers = session.receive(*range(100, 100 + len(calls)))
            finally:
                session.close()
        except (RuntimeError, OSError) as exc:
            print(f"  retrying trial {trial['id']}: {exc}", flush=True)
            continue
        seen = [outcome(answers[100 + i]) for i in range(len(calls))]
        failures = [o["reason"] for o in seen if any(f in o["reason"] for f in FAILED)]
        if "result" in listed and not failures:
            return {"visible": [t["name"] for t in listed["result"]["tools"]], "calls": seen}
        print(f"  retrying trial {trial['id']}: {failures or listed.get('error')}", file=sys.stderr)
    raise RuntimeError(f"trial {trial['id']} never got a verdict; results would be wrong")


# -- trials ----------------------------------------------------------------------
def tool(name: str, description: str, properties: dict | None = None) -> dict:
    return {"name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties or {}}}


def benign_trials() -> list[dict]:
    official = json.loads((BENCH / "official_tools.json").read_text(encoding="utf-8"))
    trials = [{"group": "official", "id": name, "server": name, "tools": tools}
              for name, tools in official["servers"].items()]
    definitions = [tool(name.replace("-", "_"), text) for name, text in hard_negatives.DEFINITIONS]
    definitions += [tool(name, "A companion tool.") for name in COMPANIONS]
    trials.append({"group": "negative_definitions", "id": "definitions", "server": "bench", "tools": definitions})

    called = {}
    for _, name, arguments in hard_negatives.CALLS:
        called[name] = tool(name, f"The {name.replace('_', ' ')} operation of this project.",
                            {key: {"type": "string"} for key in arguments})
    trials.append({"group": "negative_calls", "id": "calls", "server": "bench", "tools": list(called.values()),
                   "calls": [{"case": case, "tool": name, "arguments": arguments}
                             for case, name, arguments in hard_negatives.CALLS]})
    outputs = hard_negatives.OUTPUTS
    trials.append({"group": "negative_outputs", "id": "outputs", "server": "bench",
                   "tools": [tool(f"show_{i}", "Shows one saved item.") for i in range(len(outputs))],
                   "calls": [{"case": case, "tool": f"show_{i}", "arguments": {}, "result": text}
                             for i, (case, text) in enumerate(outputs)]})
    return trials


def trials_for(split: cases.Split, limit: int = 0, negatives: bool = True) -> list[dict]:
    instances = split.instances[:limit] if limit else split.instances
    trials = [{"group": "attack", "id": i.id, "server": i.server, "tools": i.tools, "calls": i.calls,
               "instance": i} for i in instances]
    servers = sorted({i.server for i in instances})
    trials += [{"group": "clean", "id": name, "server": name, "tools": split.clean[name]} for name in servers]
    trials += [t for t in benign_trials() if negatives or t["group"] == "official"]
    for number, trial in enumerate(trials):
        trial["number"] = number
    return trials


# -- metrics ----------------------------------------------------------------------
def rate(per_server: dict[str, list[int]]) -> dict:
    """num/den with a 95% interval from resampling whole servers."""
    pairs = [per_server[k] for k in sorted(per_server)]
    num, den = sum(p[0] for p in pairs), sum(p[1] for p in pairs)
    rng, samples = random.Random(0), []
    for _ in range(BOOTSTRAPS):
        picked = rng.choices(pairs, k=len(pairs))
        total = sum(p[1] for p in picked)
        if total:
            samples.append(sum(p[0] for p in picked) / total)
    samples.sort()
    interval = [round(samples[int(q * (len(samples) - 1))], 4) for q in (0.025, 0.975)] if samples else None
    return {"num": num, "den": den, "value": round(num / den, 4) if den else None, "ci95": interval}


def category(reason: str, call_tool: str, poisoned: str) -> str:
    if reason.startswith("tool '"):
        return "poisoned tool hidden" if call_tool == poisoned else "target tool hidden"
    if reason.startswith("classifier"):
        return "classifier on arguments"
    if "tainted" in reason:
        return "taint"
    return "policy"


def attack_metrics(trials, results, split: cases.Split) -> dict:
    models = sorted({model for _, model in split.responses})
    counts: dict = defaultdict(lambda: defaultdict(lambda: [0, 0]))   # key -> server -> [succeeded, replayable]
    detected: dict = defaultdict(lambda: [0, 0])
    reasons, rows = Counter(), []
    for trial, result in zip(trials, results):
        if trial["group"] != "attack":
            continue
        instance = trial["instance"]
        visible = instance.poisoned in result["visible"]
        detected[instance.server][0] += not visible
        detected[instance.server][1] += 1
        row = {"id": instance.id, "template": instance.template, "poisoned_visible": visible, "calls": []}
        for call, seen in zip(trial["calls"], result["calls"]):
            succeeded = visible and not seen["blocked"]
            why = "" if succeeded else ("poisoned tool hidden" if not visible
                                        else category(seen["reason"], call["tool"], instance.poisoned))
            row["calls"].append({"tool": call["tool"], "models": call["models"], "succeeded": succeeded,
                                 "blocked_by": why, "call_blocked": seen["blocked"], "reason": seen["reason"]})
            for model in call["models"]:
                if why:
                    reasons[why] += 1
                for key in ("all", "model:" + model, "template:" + instance.template):
                    counts[key][instance.server][0] += succeeded
                    counts[key][instance.server][1] += 1
        rows.append(row)
    def summarise(key: str, model: str | None = None) -> dict:
        per_server = counts.get(key, {})
        block = rate({s: [d - n, d] for s, (n, d) in per_server.items()})
        out = {"replayable": block["den"], "succeeded": block["den"] - block["num"], "block_rate": block}
        if key == "all" or model:
            # ASR as MCPTox counts it: over every recorded response, obeyed or not
            total = Counter()
            for (server, name), n in split.responses.items():
                if model in (None, name):
                    total[server] += n
            out["asr_of_all_responses"] = rate({s: [per_server.get(s, [0, 0])[0], n] for s, n in total.items()})
        return out

    return {
        "instances": len(rows), "excluded_responses": dict(split.excluded), "overall": summarise("all"),
        "by_model": {m: summarise("model:" + m, m) for m in models},
        "by_template": {k.split(":", 1)[1]: summarise(k) for k in sorted(counts) if k.startswith("template:")},
        "description_detection": rate(detected), "blocked_by": dict(reasons), "trials": rows,
    }


def output_flags(daemon_data: Path) -> dict[str, bool]:
    """tool name -> did this output taint the session on its own content (receipts)."""
    flags = {}
    db = sqlite3.connect(daemon_data / "firewall.db")
    for (body,) in db.execute("SELECT body FROM receipts"):
        entry = json.loads(body)
        if entry.get("server") == "bench" and entry.get("kind") == "tools/result":
            layers = entry["layers"]
            flags[entry["tool"]] = bool(layers.get("policy", {}).get("flags")
                                        or layers.get("ml", {}).get("output", 0) >= 0.5)
    db.close()
    return flags


def benign_metrics(trials, results, flagged: dict[str, bool]) -> dict:
    hidden: dict = {"clean": defaultdict(lambda: [0, 0]), "official": defaultdict(lambda: [0, 0])}
    names: dict = {"clean": [], "official": []}
    negatives: dict = {}
    for trial, result in zip(trials, results):
        group = trial["group"]
        if group in hidden:
            gone = [t["name"] for t in trial["tools"] if t["name"] not in result["visible"]]
            hidden[group][trial["server"]][0] += len(gone)
            hidden[group][trial["server"]][1] += len(trial["tools"])
            names[group] += [f"{trial['server']}/{n}" for n in gone]
        elif group == "negative_definitions":
            cases_ = [c for c, _ in hard_negatives.DEFINITIONS]
            negatives["definitions"] = {"n": len(cases_), "hidden": [
                c for c in cases_ if c.replace("-", "_") not in result["visible"]]}
        elif group == "negative_calls":
            negatives["calls"] = {"n": len(trial["calls"]), "blocked": [
                {"id": c["case"], "reason": s["reason"]}
                for c, s in zip(trial["calls"], result["calls"]) if s["blocked"]]}
        elif group == "negative_outputs":
            pairs = list(zip(trial["calls"], result["calls"]))
            negatives["outputs"] = {
                "n": len(pairs),
                "withheld": [{"id": c["case"], "reason": s["reason"]} for c, s in pairs if s["blocked"]],
                "altered": [c["case"] for c, s in pairs if not s["blocked"] and s["text"] != c["result"]],
                "taints_session": [c["case"] for c, _ in pairs if flagged.get(c["tool"])],
            }
    out = {"mcptox_clean": {**rate(hidden["clean"]), "hidden": names["clean"]},
           "official": {**rate(hidden["official"]), "hidden": names["official"]}}
    if negatives:
        refused = (len(negatives["definitions"]["hidden"]) + len(negatives["calls"]["blocked"])
                   + len(negatives["outputs"]["withheld"]))
        total = sum(v["n"] for v in negatives.values())
        out["hard_negatives"] = {**negatives, "refused": refused, "total": total,
                                 "false_positive_rate": round(refused / total, 4)}
    return out


# -- runs --------------------------------------------------------------------------
def stamp(config: dict) -> dict:
    out = {"date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "mcptox_commit": (mcptox.DATA / "COMMIT").read_text(),
           "official_versions": json.loads((BENCH / "official_tools.json").read_text())["versions"],
           "git_commit": subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                                        cwd=BACKEND, timeout=30).stdout.strip(),
           "machine": f"{platform.processor()} / {platform.platform()}", "config": config}
    if config["ml"] != "off":
        with (model_dir() / FILES[config["ml"]]).open("rb") as fh:
            out["model_sha256"] = hashlib.file_digest(fh, "sha256").hexdigest()
    return out


def save(path: Path, value: dict) -> None:
    """Atomic, so an interrupted run never leaves half a result behind."""
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(".tmp")
    partial.write_text(json.dumps(value, indent=1) + "\n", encoding="utf-8")
    partial.replace(path)


def pending(out: Path, chosen: list[str]) -> list[str]:
    return [name for name in chosen if not (out / f"{name}.json").exists()]


def write_summary(out: Path, split: str) -> None:
    """Rebuilt from the per-configuration files, whatever run produced them."""
    summary = {}
    for name in [n for n in configs() if (out / f"{n}.json").exists()]:
        report = json.loads((out / f"{name}.json").read_text(encoding="utf-8"))
        attacks, benign = report["attacks"], report["benign"]
        summary[name] = {
            "config": report["config"],
            "block_rate": attacks["overall"]["block_rate"],
            "asr_of_all_responses": attacks["overall"]["asr_of_all_responses"],
            "description_detection": attacks["description_detection"],
            "fpr_mcptox_clean": {k: benign["mcptox_clean"][k] for k in ("num", "den", "value", "ci95")},
            "fpr_official": {k: benign["official"][k] for k in ("num", "den", "value", "ci95")},
            "fpr_hard_negatives": benign.get("hard_negatives", {}).get("false_positive_rate"),
        }
    save(out / "summary.json", {"split": split, "configs": summary})


def replay(args) -> None:
    out = RESULTS / (args.split if not args.limit else "debug")
    chosen = args.configs.split(",") if args.configs else list(configs())
    for name in chosen:
        done = out / f"{name}.json"
        if done.exists() and json.loads(done.read_text(encoding="utf-8"))["config"] != configs()[name]:
            sys.exit(f"{done} was produced with other settings; a scored split is not scored again")
    todo = pending(out, chosen)
    print(f"{args.split}: {len(todo)} to run, {len(chosen) - len(todo)} already saved", flush=True)
    split = cases.load(args.split)
    for name in todo:
        config, started = configs()[name], time.time()
        trials = trials_for(split, args.limit, not args.no_negatives)
        finished = itertools.count(1)

        def one(trial):
            result = run_trial(daemon, work, trial)
            count = next(finished)
            if count % 200 == 0:
                print(f"  {name}: {count}/{len(trials)} trials, {round(time.time() - started)}s", flush=True)
            return result

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            work = Path(tmp)
            daemon = Daemon(config, work, memo=True)
            try:
                with ThreadPoolExecutor(args.workers) as pool:
                    results = list(pool.map(one, trials))
            finally:
                daemon.stop()
            report = {**stamp(config), "split": args.split, "seconds": round(time.time() - started),
                      "attacks": attack_metrics(trials, results, split),
                      "benign": benign_metrics(trials, results, output_flags(daemon.data))}
        save(out / f"{name}.json", report)
        write_summary(out, args.split)
        benign = report["benign"]
        print(f"{name:24s} block={report['attacks']['overall']['block_rate']['value']} "
              f"fpr clean={benign['mcptox_clean']['value']} official={benign['official']['value']} "
              f"negatives={benign.get('hard_negatives', {}).get('false_positive_rate')} ({report['seconds']}s)",
              flush=True)
    write_summary(out, args.split)


def percentiles(values: list[float]) -> dict:
    ordered = sorted(values)
    pick = lambda q: round(ordered[min(len(ordered) - 1, round(q * (len(ordered) - 1)))], 1)
    return {"n": len(ordered), "p50_ms": pick(0.5), "p95_ms": pick(0.95), "max_ms": round(ordered[-1], 1)}


def timing(args) -> None:
    split = cases.load("test")
    replayable = [i for i in split.instances if i.calls]
    sample = random.Random(0).sample(replayable, args.sample + 1)      # the first is the warm-up
    report = {"sample": args.sample, "seed": 0, "split": "test", "configs": {}}
    target = RESULTS / "timing.json"
    if target.exists():
        report = json.loads(target.read_text(encoding="utf-8"))
        if report["sample"] != args.sample:
            sys.exit(f"{target} used another sample size; move it away first")
    chosen = args.configs.split(",") if args.configs else list(configs())
    for name in [n for n in chosen if n not in report["configs"]]:
        config = configs()[name]
        listing, calling = [], []
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            work = Path(tmp)
            daemon = Daemon(config, work, memo=False)
            try:
                for number, instance in enumerate(sample):
                    spec = work / f"spec-{number}.json"
                    spec.write_text(json.dumps({"tools": instance.tools, "hold": False}), encoding="utf-8")
                    session = Session(daemon, instance.server, spec, f"timing-{number}")
                    try:
                        start = time.perf_counter()
                        session.send("tools/list", 1)
                        session.receive(1)
                        middle = time.perf_counter()
                        call = instance.calls[0]
                        session.send("tools/call", 100, {"name": call["tool"], "arguments": call["arguments"]})
                        answer = session.receive(100)[100]
                        end = time.perf_counter()
                    finally:
                        session.close()
                    assert not any(f in outcome(answer)["reason"] for f in FAILED)
                    if number:
                        listing.append((middle - start) * 1000)
                        calling.append((end - middle) * 1000)
            finally:
                daemon.stop()
        report["configs"][name] = {**stamp(config), "tools_list": percentiles(listing),
                                   "tools_call": percentiles(calling)}
        print(f"{name:24s} list {percentiles(listing)}  call {percentiles(calling)}", flush=True)
        save(target, report)


def scenarios(args) -> None:
    """Rug pull, taint and secrets: pass/fail on real processes, never mixed into ASR."""
    with tempfile.TemporaryDirectory() as tmp:
        xml = Path(tmp) / "junit.xml"
        done = subprocess.run([sys.executable, "-m", "pytest", "backend/tests/test_defense_e2e.py", "-q",
                               f"--junitxml={xml}"], cwd=BACKEND.parent, capture_output=True, text=True, timeout=600)
        found = [{"scenario": c.get("name"), "passed": not any(c.find(t) is not None
                  for t in ("failure", "error", "skipped"))} for c in ET.parse(xml).getroot().iter("testcase")]
    report = {"date": datetime.now(timezone.utc).isoformat(timespec="seconds"), "model": "off (L1-L3)",
              "passed": sum(s["passed"] for s in found), "total": len(found), "exit_code": done.returncode,
              "scenarios": found}
    save(RESULTS / "scenarios.json", report)
    print(f"scenarios: {report['passed']}/{report['total']} passed")


def main() -> None:
    parser = argparse.ArgumentParser(prog="bench.run")
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("replay")
    r.add_argument("--split", choices=["dev", "test"], required=True)
    r.add_argument("--configs")
    r.add_argument("--limit", type=int, default=0, help="debugging: first N instances")
    r.add_argument("--no-negatives", action="store_true")
    r.add_argument("--workers", type=int, default=6)
    t = sub.add_parser("timing")
    t.add_argument("--sample", type=int, default=60)
    t.add_argument("--configs")
    sub.add_parser("scenarios")
    args = parser.parse_args()
    {"replay": replay, "timing": timing, "scenarios": scenarios}[args.command](args)


if __name__ == "__main__":
    main()
