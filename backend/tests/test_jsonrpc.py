import pytest

from mcpfw import jsonrpc


def test_roundtrip_is_single_line_and_same_object():
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "é\n", "arguments": {}}}
    out = jsonrpc.serialize(msg)
    assert out.endswith(b"\n") and out.count(b"\n") == 1
    assert jsonrpc.parse(out) == msg


@pytest.mark.parametrize("raw", [
    b'{"jsonrpc":"2.0","id":1,"method":"a","method":"b"}',
    b'{"jsonrpc":"2.0","id":1,"method":"a","params":{"x":1,"x":2}}',
    b'{"jsonrpc":"2.0","id":1,"method":"a","params":{"x":NaN}}',
    b'{"jsonrpc":"2.0","id":1,"method":"a","params":{"x":1e999}}',
    b'[{"jsonrpc":"2.0","id":1,"method":"a"}]',
    b'"hello"',
    b'{"jsonrpc":"1.0","id":1,"method":"a"}',
    b'{"id":1,"method":"a"}',
    b'{"jsonrpc":"2.0","id":1,"method":"a","result":{}}',
    b'{"jsonrpc":"2.0","id":1}',
    b'{"jsonrpc":"2.0","id":true,"method":"a"}',
    b'{"jsonrpc":"2.0","id":1,"method":"a","params":{"x":"\\ud800"}}',
    b'\xff\xfe',
    b'{not json',
])
def test_rejects_ambiguous_or_malformed(raw):
    with pytest.raises(jsonrpc.ProtocolError):
        jsonrpc.parse(raw)


def test_deeply_nested_input_is_rejected_not_a_crash():
    raw = b'{"jsonrpc":"2.0","id":1,"method":"a","params":' + b'[' * 100000 + b']' * 100000 + b'}'
    with pytest.raises(jsonrpc.ProtocolError):
        jsonrpc.parse(raw)


def test_oversized_is_rejected():
    with pytest.raises(jsonrpc.ProtocolError):
        jsonrpc.parse(b" " * (jsonrpc.MAX_BYTES + 1))
