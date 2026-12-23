"""The policy file decides which real model the daemon loads and how it runs."""
import onnxruntime as ort
import pytest

from mcpfw import config
from mcpfw.daemon.app import load_classifier


@pytest.fixture(autouse=True)
def no_override(monkeypatch):
    monkeypatch.delenv("MCPFW_ML", raising=False)


def test_default_is_fp32_with_the_tuned_session():
    model = load_classifier()
    options = model.session.get_session_options()
    assert model.variant == "fp32"
    assert options.intra_op_num_threads == 10 and options.inter_op_num_threads == 1
    assert options.graph_optimization_level == ort.GraphOptimizationLevel.ORT_ENABLE_ALL


def test_per_channel_int8_and_thread_count_are_selectable(tmp_path, monkeypatch):
    text = config.policy_path().read_text(encoding="utf-8")
    custom = tmp_path / "policy.yaml"
    custom.write_text(text.replace("variant: fp32", "variant: int8pc").replace("threads: 10", "threads: 4"), encoding="utf-8")
    monkeypatch.setenv("MCPFW_POLICY", str(custom))
    model = load_classifier()
    assert model.variant == "int8pc"
    assert model.session.get_session_options().intra_op_num_threads == 4
