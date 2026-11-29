import pytest

from helpers import keypair, load_module


@pytest.fixture
def server():
    """Fresh server module (clean clients/registry/mailbox) per test."""
    return load_module("server.py", "server_under_test", ["server.py"])


@pytest.fixture
def make_client(tmp_path, monkeypatch):
    """Factory for fresh client modules. Key/trust/group files go to tmp_path."""
    monkeypatch.chdir(tmp_path)

    def _make(name="alice"):
        mod = load_module("client.py", f"client_{name}", ["client.py", name])
        # exit_chat() calls os._exit(), which would kill pytest.
        mod.exit_calls = []
        mod.exit_chat = lambda: mod.exit_calls.append(True)
        return mod

    return _make


@pytest.fixture
def client(make_client):
    return make_client("alice")


@pytest.fixture
def bob_keys():
    return keypair()