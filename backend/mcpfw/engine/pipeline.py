"""Verdicts for every inspected message."""
from __future__ import annotations

from pathlib import Path

from .types import InspectRequest, Verdict


class Pipeline:
    def __init__(self, data_dir: Path):
        self.data_dir = data_dir

    def inspect(self, request: InspectRequest) -> Verdict:
        return Verdict(data=request.data)
