import os
import subprocess
import sys

from conftest import BACKEND


def test_shims_of_one_client_share_a_session():
    env = {k: v for k, v in os.environ.items() if k != "MCPFW_SESSION"}
    env["PYTHONPATH"] = str(BACKEND)
    code = "from mcpfw.session import session_id; print(session_id())"
    ids = [subprocess.check_output([sys.executable, "-c", code], env=env, text=True).strip() for _ in range(2)]
    assert ids[0] == ids[1]
    assert ids[0].split("-")[0] == str(os.getpid())
