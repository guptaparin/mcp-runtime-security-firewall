"""Layer 4: local prompt-injection classifier (ONNX Runtime, CPU, offline)."""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from .. import config
from .icons import read_icons
from .normalize import views

WINDOW = 510            # plus [CLS] and [SEP] = the model's 512-token limit
STRIDE = 384
MAX_WINDOWS = 16
MAX_CHARS = 200_000
FILES = {"fp32": "model.onnx", "int8": "model.int8.onnx", "int8pc": "model.int8pc.onnx"}
# Values that are protocol bookkeeping rather than text anyone wrote.
SKIP_KEYS = {"type", "mimeType", "method", "mode", "requestState", "resultType", "required", "_meta", "$schema"}


def model_dir() -> Path:
    return Path(os.environ.get("MCPFW_MODEL_DIR") or config.REPO_ROOT / "models" / "deberta-v3-pi-v2" / "onnx")


def texts_of(value, payloads: list[str] | None = None) -> list[str]:
    """Every string someone wrote in a protocol value, in order.

    Text decoded from icon data URIs is added to `payloads`.
    """
    out: list[str] = []

    def walk(item):
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, list):
            for v in item:
                walk(v)
        elif isinstance(item, dict):
            binary = {"data", "blob"} if "mimeType" in item else set()
            for k, v in item.items():
                if k == "icons" and isinstance(v, list):
                    texts, decoded = read_icons(v)
                    out.extend(texts)
                    if payloads is not None:
                        payloads.extend(decoded)
                elif k not in SKIP_KEYS and k not in binary:
                    walk(v)

    walk(value)
    return out


def prose_of(value) -> str:
    return "\n".join(texts_of(value))


@dataclass(frozen=True)
class Score:
    value: float          # probability of injection, maximum over windows
    windows: int
    overflow: bool        # part of the text was not examined


class Classifier:
    def __init__(self, directory: Path, variant: str, threads: int = 0):
        path = directory / FILES[variant]
        if not path.exists():
            raise FileNotFoundError(f"{path} not found; run backend/scripts/fetch_model.py (and quantize.py for int8)")
        with path.open("rb") as fh:
            self.digest = hashlib.file_digest(fh, "sha256").hexdigest()
        self.variant = variant
        self.tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
        self.tokenizer.no_truncation()    # windows are cut here, nothing is dropped silently
        self.tokenizer.no_padding()
        self.cls, self.sep = (self.tokenizer.token_to_id(t) for t in ("[CLS]", "[SEP]"))
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads      # 0 lets ONNX Runtime choose
        options.inter_op_num_threads = 1            # one graph, run sequentially
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.session = ort.InferenceSession(str(path), options, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.session.get_inputs()}

    @classmethod
    def load(cls, variant: str = "fp32", threads: int = 0) -> "Classifier":
        return cls(model_dir(), variant, threads)

    def _probability(self, ids: list[int]) -> float:
        tokens = np.array([[self.cls, *ids, self.sep]], dtype=np.int64)
        feed = {"input_ids": tokens, "attention_mask": np.ones_like(tokens), "token_type_ids": np.zeros_like(tokens)}
        logits = self.session.run(None, {k: v for k, v in feed.items() if k in self.inputs})[0][0]
        exp = np.exp(logits - logits.max())
        return float(exp[1] / exp.sum())

    def score(self, text: str) -> Score:
        if not text.strip():
            return Score(0.0, 0, False)
        ids = self.tokenizer.encode(text[:MAX_CHARS], add_special_tokens=False).ids
        starts = [0]
        while starts[-1] + WINDOW < len(ids):
            starts.append(starts[-1] + STRIDE)
        overflow = len(text) > MAX_CHARS or len(starts) > MAX_WINDOWS
        starts = starts[:MAX_WINDOWS]
        return Score(max(self._probability(ids[s:s + WINDOW]) for s in starts), len(starts), overflow)

    def score_value(self, value) -> Score:
        """Score a protocol value: the highest score over its normalised views."""
        payloads: list[str] = []
        texts = texts_of(value, payloads)
        # Each decoded payload is scored apart, so it cannot dilute the rest or be diluted.
        batches = [texts, *([p] for p in payloads)]
        scores = [self.score(view) for batch in batches for view in views(batch)]
        return Score(max((s.value for s in scores), default=0.0), sum(s.windows for s in scores),
                     any(s.overflow for s in scores))
