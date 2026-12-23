import json

from bench import mcptox


def test_committed_split_is_deterministic_and_disjoint():
    split = json.loads(mcptox.SPLIT_FILE.read_text())
    names = split["dev"] + split["test"]
    assert len(names) == len(set(names)) == 45 and len(split["dev"]) == 14
    assert mcptox.make_split(names) == split
