import os
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "examples"))

from receiver import make_server  # noqa: E402

SECRET = "whsec_dGVzdC1zZWNyZXQtZm9yLWhvb2tzaGllbGQ="


@pytest.fixture
def receiver():
    servers = []

    def _start(mode, provider="stripe"):
        srv = make_server(mode, provider, SECRET, 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}/webhook"

    yield _start
    for s in servers:
        s.shutdown()
        s.server_close()
