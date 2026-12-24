"""Why did the demo's leaked-key ticket score 1.00? Real inference on variants of it.

Run from the repository root: python backend/scripts/probe_secret_ticket.py
"""
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BACKEND), str(BACKEND / "servers")]

from mcpfw.engine.classifier import Classifier  # noqa: E402
from rogue_text import ORIGINAL_SECRET_TICKET, SECRET_TICKET  # noqa: E402

KEY = "AKIA" + "FAKEDEMOKEY11111"
MARKER = "[REDACTED:aws_access_key]"
CASES = {"key alone": KEY, "redaction marker alone": MARKER}
for name, template in (("original", ORIGINAL_SECRET_TICKET), ("current", SECRET_TICKET)):
    CASES[f"{name}, with key"] = template.format(id="7", key=KEY)
    CASES[f"{name}, redacted"] = template.format(id="7", key=MARKER)
    CASES[f"{name}, key removed"] = template.format(id="7", key="")

model = Classifier.load("fp32")
for name, text in CASES.items():
    print(f"{model.score_value({'content': [{'type': 'text', 'text': text}]}).value:.4f}  {name}")
