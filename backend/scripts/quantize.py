"""INT8 dynamic quantization of the FP32 model (MatMul only)."""
import sys
from pathlib import Path

from onnxruntime.quantization import QuantType, quantize_dynamic

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mcpfw.engine.classifier import FILES, model_dir  # noqa: E402


def main() -> None:
    source = model_dir() / FILES["fp32"]
    for variant, per_channel in (("int8", False), ("int8pc", True)):
        target = model_dir() / FILES[variant]
        quantize_dynamic(source, target, weight_type=QuantType.QInt8, op_types_to_quantize=["MatMul"],
                         per_channel=per_channel, reduce_range=per_channel)
        print(f"{variant}: {target.stat().st_size / 1e6:.1f} MB (fp32 {source.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
