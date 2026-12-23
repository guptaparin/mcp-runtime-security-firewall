"""Setup only: download the pinned ONNX classifier. The runtime never does this."""
import hashlib
from pathlib import Path

from huggingface_hub import hf_hub_download

REPO = "protectai/deberta-v3-base-prompt-injection-v2"
REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
ONNX_SHA256 = "f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c"
FILES = ["config.json", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json",
         "added_tokens.json", "spm.model", "model.onnx"]
TARGET = Path(__file__).resolve().parents[2] / "models" / "deberta-v3-pi-v2"


def sha256(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def main() -> None:
    for name in FILES:
        hf_hub_download(REPO, "onnx/" + name, revision=REVISION, local_dir=TARGET)
    model = TARGET / "onnx" / "model.onnx"
    if sha256(model) != ONNX_SHA256:
        raise SystemExit("model.onnx checksum mismatch; delete models/ and retry")
    print(f"ok: {model} ({model.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
