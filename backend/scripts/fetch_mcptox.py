"""Setup only: download MCPTox (CC BY 4.0) at a pinned commit into data/mcptox."""
import io
import tarfile
from pathlib import Path

import httpx

COMMIT = "630121b3275f74cc72d000a7a056e4d3c68648ef"
URL = f"https://codeload.github.com/zhiqiangwang4/MCPTox-Benchmark/tar.gz/{COMMIT}"
TARGET = Path(__file__).resolve().parents[2] / "data" / "mcptox"


def main() -> None:
    TARGET.mkdir(parents=True, exist_ok=True)
    body = httpx.get(URL, follow_redirects=True, timeout=120).raise_for_status().content
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
        for member in tar.getmembers():
            member.name = member.name.split("/", 1)[-1]  # drop the repo-sha folder
            if member.isfile():
                tar.extract(member, TARGET, filter="data")
    (TARGET / "COMMIT").write_text(COMMIT)
    print(f"ok: {TARGET} ({sum(1 for p in TARGET.rglob('*') if p.is_file())} files)")


if __name__ == "__main__":
    main()
