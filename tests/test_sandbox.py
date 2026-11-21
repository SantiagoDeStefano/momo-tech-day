import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sandbox"))
import app as sandbox  # noqa: E402


def test_ssrf_guard_refuses_private_targets():
    c = TestClient(sandbox.app)
    for u in ("http://127.0.0.1:8000/", "http://localhost/", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"):
        assert c.post("/fetch", json={"url": u}).status_code == 422


def test_html_scan_detects_credential_fields():
    s = sandbox._Scan()
    s.feed('<title>Xac thuc VCB</title><form><input type="password"><input name="otp_code"></form>')
    assert s.title == "Xac thuc VCB" and s.password and s.otp and s.forms == 1
