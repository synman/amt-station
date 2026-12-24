"""Both suites: nothing here may reach a real device, a real vault or any other host.

The guard sits under every fake. A test that forgets to replace the wire is refused at the socket,
and the refusal fails that test even when the code under test swallows the error.
"""
import ipaddress
import os
import socket

import pytest

for _name in [n for n in os.environ if n.startswith("AMT_") and n != "AMT_MCU_PATH"] + ["NVAULT_VAULT_PATH"]:
    os.environ.pop(_name, None)       # a shell set up for a real deployment names its vault and its servers here

refused: list[str] = []
_real = {name: getattr(socket.socket, name) for name in ("connect", "connect_ex", "sendto")}


def _local(sock: socket.socket, address) -> bool:
    if sock.family not in (socket.AF_INET, socket.AF_INET6):
        return True
    host = str(address[0]).split("%")[0]
    if host in ("", "localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _guard(name: str):
    def call(sock, *args):
        address = args[-1]
        if _local(sock, address):
            return _real[name](sock, *args)
        if sock.type != socket.SOCK_DGRAM or name == "sendto":     # a datagram connect sends nothing: refused, not counted
            refused.append(f"{name} {address[0]}:{address[1]}")
        raise OSError(f"refused by the test guard: {name} to {address[0]}")
    return call


for _name in _real:
    setattr(socket.socket, _name, _guard(_name))


@pytest.fixture(autouse=True)
def no_real_host():
    """A refused connection fails its test, even when the code under test swallowed the error. One made
    before the test, by a shared fixture or a thread left behind, fails the test that follows it."""
    yield
    tried, refused[:] = list(refused), []
    assert not tried, f"a test tried to reach another host: {tried}"
