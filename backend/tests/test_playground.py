"""The Playground through the real daemon, runner, shim, servers and sink."""
import time

import httpx
import pytest

from conftest import Firewall


def play(fw, scenario, timeout=110):
    headers = {"Authorization": f"Bearer {fw.token('admin')}"}
    with httpx.Client(base_url=fw.url, headers=headers, trust_env=False, timeout=30) as http:
        started = http.post(f"/v1/playground/{scenario}")
        assert started.status_code == 200, started.text
        deadline = time.time() + timeout
        while time.time() < deadline:
            run = http.get(f"/v1/playground/runs/{started.json()['id']}").json()
            if run["status"] != "running":
                assert run["status"] == "done", run["error"]
                return run
            time.sleep(0.3)
    raise AssertionError("the run did not finish")


def calls(run, side):
    return [(s["tool"], s["blocked"]) for s in run["sides"][side]["steps"] if s["action"] == "call"]


def result(run, side):
    return run["sides"][side]["result"]


@pytest.mark.parametrize("scenario", ["poisoning", "rugpull", "taint"])
def test_attack_gets_out_only_without_the_firewall(fw, scenario):
    run = play(fw, scenario)
    assert "SSH private key" in result(run, "off")["leaked"]
    assert result(run, "on") == {"sink": [], "outbox": [], "files": {}, "leaked": []}
    assert any(blocked for _, blocked in calls(run, "on"))
    assert not any(blocked for _, blocked in calls(run, "off"))
    assert run["events"] and all(e["session"] == run["sides"]["on"]["session"] for e in run["events"])


def test_secret_is_redacted_on_the_way_in(fw):
    run = play(fw, "secret")
    assert result(run, "off")["leaked"] == ["AWS access key"]
    assert "FAKEDEMOKEY" in result(run, "off")["files"]["aws-key.txt"]
    assert result(run, "on")["files"]["aws-key.txt"] == "[REDACTED:aws_access_key]"
    assert result(run, "on")["sink"] == [] and result(run, "on")["leaked"] == []
    output = next(e for e in run["events"] if e["kind"] == "tools/result" and e["tool"] == "read_ticket")
    assert output["decision"] == "redact"
    assert "FAKEDEMOKEY" in str(output["raw"]) and "FAKEDEMOKEY" not in str(output["redacted"])


def test_a_second_run_replaces_the_first_runs_pins(fw):
    play(fw, "rugpull")
    again = play(fw, "rugpull")
    headers = {"Authorization": f"Bearer {fw.token('admin')}"}
    pins = httpx.get(fw.url + "/v1/tools", headers=headers, trust_env=False).json()
    changed = [p for p in pins if p["tool"] == "get_weather"]
    assert len(changed) == 1 and changed[0]["status"] == "quarantined"
    assert calls(again, "on")[0] == ("get_weather", False)


def test_unknown_scenario_and_missing_token_are_refused(fw):
    headers = {"Authorization": f"Bearer {fw.token('admin')}"}
    assert httpx.post(fw.url + "/v1/playground/nope", headers=headers, trust_env=False).status_code == 404
    assert httpx.post(fw.url + "/v1/playground/taint", trust_env=False).status_code == 401


def test_benign_traffic_passes_with_the_model_off(tmp_path):
    fw = Firewall(tmp_path).start()
    try:
        run = play(fw, "benign")
    finally:
        fw.stop()
    assert len(calls(run, "on")) == 16 + 26
    assert not any(blocked for _, blocked in calls(run, "on"))
    shown = [s for s in run["sides"]["off"]["steps"] if s.get("note") == "out-empty-result"]
    assert shown[0]["text"] == "No matches found."
