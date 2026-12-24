"""Port selection for the one-command launcher, against real sockets."""
import socket

import pytest

from mcpfw import launcher


def listen(family=socket.AF_INET, host="127.0.0.1"):
    server = socket.socket(family, socket.SOCK_STREAM)
    server.bind((host, 0))
    server.listen()
    return server, server.getsockname()[1]


@pytest.mark.parametrize("family, host", [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET, "0.0.0.0"),
                                          (socket.AF_INET6, "::")])
def test_a_listener_on_any_address_counts_as_in_use(family, host):
    server, port = listen(family, host)
    with server:
        assert launcher.port_in_use(port)
    assert not launcher.port_in_use(port)


def test_the_next_candidate_is_used_when_the_first_is_taken():
    taken, busy = listen()
    free_socket, free = listen()
    free_socket.close()
    with taken:
        assert launcher.pick_port([busy, free]) == free


def test_no_free_candidate_is_an_error():
    taken, busy = listen()
    with taken, pytest.raises(SystemExit):
        launcher.pick_port([busy])


def test_the_console_prefers_3000_then_3100():
    assert list(launcher.CONSOLE_PORTS[:2]) == [3000, 3100]
