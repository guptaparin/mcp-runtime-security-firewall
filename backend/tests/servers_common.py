import subprocess
import sys


def cli(fw, *args):
    done = subprocess.run([sys.executable, "-m", "mcpfw.cli", *args], env=fw.env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return done
