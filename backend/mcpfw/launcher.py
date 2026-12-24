"""One command for the daemon and the console: python -m mcpfw.launcher [--build]

Run it through start.ps1 or start.sh. Ctrl+C stops both.
"""
from __future__ import annotations

import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from urllib.parse import urlsplit

import psutil

from . import config
from .shim import kill_tree

FRONTEND = config.REPO_ROOT / "frontend"
CONSOLE_PORTS = (3000, 3100, *range(3101, 3121))
START_TIMEOUT = 120   # the daemon loads a 750 MB model first
STOP_TIMEOUT = 5


def port_in_use(port: int) -> bool:
    for host in ("127.0.0.1", "::1"):
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            pass
    try:
        with socket.socket() as probe:
            if os.name != "nt":   # a port in TIME_WAIT is free to a server
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", port))
    except OSError:
        return True
    return False


def pick_port(candidates=CONSOLE_PORTS) -> int:
    for port in candidates:
        if not port_in_use(port):
            return port
    raise SystemExit(f"no free port for the console among {candidates[0]}-{candidates[-1]}")


def wait_for(url: str, process: subprocess.Popen, what: str, hint: str = "") -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise SystemExit(f"the {what} exited with code {process.returncode}. {hint}")
        try:
            opener.open(url, timeout=2).close()
            return
        except OSError:
            time.sleep(0.2)
    raise SystemExit(f"the {what} did not answer at {url} within {START_TIMEOUT}s. {hint}")


def stop(process: subprocess.Popen) -> None:
    """Ask first, then kill the whole tree (a venv python is only a launcher)."""
    if process.poll() is not None:
        return
    if os.name != "nt":
        process.terminate()   # on Windows Ctrl+C already reached every process in the console
    try:
        process.wait(STOP_TIMEOUT)
        return
    except subprocess.TimeoutExpired:
        pass
    kill_tree(process)
    try:
        process.wait(STOP_TIMEOUT)
    except (subprocess.TimeoutExpired, psutil.Error):
        print(f"process {process.pid} did not stop", file=sys.stderr)


def build_console(npm: str, env: dict, rebuild: bool) -> None:
    if not (FRONTEND / "node_modules").is_dir():
        print("Installing console dependencies (first run, needs the network) ...", flush=True)
        subprocess.run([npm, "ci"], cwd=FRONTEND, env=env, check=True)
    if rebuild or not (FRONTEND / ".next" / "BUILD_ID").exists():
        print("Building the console ...", flush=True)
        subprocess.run([npm, "run", "build"], cwd=FRONTEND, env=env, check=True)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="start", description="Start the firewall daemon and the console.")
    parser.add_argument("--build", action="store_true", help="rebuild the console first (after pulling changes)")
    args = parser.parse_args(argv)

    node, npm = shutil.which("node"), shutil.which("npm")
    if not node or not npm:
        raise SystemExit("Node.js 22 or newer is needed for the console: https://nodejs.org")
    daemon_url = config.daemon_url()
    daemon_port = urlsplit(daemon_url).port or 8765
    if port_in_use(daemon_port):
        raise SystemExit(f"port {daemon_port} is already in use, probably by a running 'mcpfw daemon'. Stop it first.")
    env = {**os.environ, "MCPFW_DATA_DIR": str(config.data_dir()), "MCPFW_URL": daemon_url,
           "NEXT_TELEMETRY_DISABLED": "1"}

    def interrupt(*_):
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGBREAK", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), interrupt)

    started: list[subprocess.Popen] = []
    try:
        build_console(npm, env, args.build)

        print("Starting the daemon (loading the model) ...", flush=True)
        daemon = subprocess.Popen([sys.executable, "-m", "mcpfw.cli", "daemon", "--port", str(daemon_port)], env=env)
        started.append(daemon)
        wait_for(daemon_url + "/health", daemon, "daemon",
                 "If the model is missing, run backend/scripts/fetch_model.py, or set MCPFW_ML=off for rules only.")

        port = pick_port()
        if port != CONSOLE_PORTS[0]:
            print(f"Port {CONSOLE_PORTS[0]} is in use; using {port}.", flush=True)
        next_bin = FRONTEND / "node_modules" / "next" / "dist" / "bin" / "next"
        console = subprocess.Popen([node, str(next_bin), "start", "-H", "127.0.0.1", "-p", str(port)],
                                   cwd=FRONTEND, env=env)
        started.append(console)
        url = f"http://127.0.0.1:{port}"
        wait_for(url, console, "console", "Try again with --build.")
        print(f"\n  Console: {url}\n  Daemon:  {daemon_url}\n  Press Ctrl+C to stop both.\n", flush=True)

        while all(p.poll() is None for p in started):
            time.sleep(0.5)
        raise SystemExit("the daemon or the console stopped unexpectedly")
    except KeyboardInterrupt:
        print("\nStopping ...", flush=True)
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)   # a second Ctrl+C must not leave orphans
        for process in reversed(started):
            stop(process)
        if started:
            print("Stopped.", flush=True)


if __name__ == "__main__":
    main()
