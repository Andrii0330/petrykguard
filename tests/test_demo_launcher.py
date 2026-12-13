import json
import os
import signal
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "run-demo.sh"


def fetch(url: str) -> bytes:
    with urlopen(url, timeout=2) as response:
        assert response.status == 200
        return response.read()


def stop_process_group(process: subprocess.Popen[str]) -> None:
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGINT)
        process.wait(timeout=15)
    if process.stdout:
        process.stdout.close()


def test_demo_launcher_serves_built_frontend_and_api() -> None:
    assert LAUNCHER.is_file()
    assert os.access(LAUNCHER, os.X_OK)

    process = subprocess.Popen(
        [str(LAUNCHER)],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 120
        health = None
        while time.monotonic() < deadline:
            if process.poll() is not None:
                output = process.communicate()[0]
                raise AssertionError(f"demo launcher exited early:\n{output}")
            try:
                health = json.loads(fetch("http://127.0.0.1:4173/api/health"))
                break
            except (OSError, ValueError):
                time.sleep(0.25)

        assert health is not None, "backend health endpoint did not become ready"
        assert health["status"] == "ok"
        assert health["mitre_techniques_loaded"] > 0
        assert b"KNESS SOC AI Incident Assistant" in fetch("http://127.0.0.1:4173/")
    finally:
        stop_process_group(process)


def test_demo_launcher_fails_if_another_service_owns_backend_port() -> None:
    class ExistingHealthHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/health":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status":"other-service"}')
            else:
                self.send_error(404)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    existing_service = HTTPServer(("127.0.0.1", 8000), ExistingHealthHandler)
    thread = threading.Thread(target=existing_service.serve_forever, daemon=True)
    thread.start()
    process = subprocess.Popen(
        [str(LAUNCHER)],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and process.poll() is None:
            time.sleep(0.25)
        assert process.poll() is not None, "launcher should fail if the backend cannot bind port 8000"
        output = process.communicate()[0]
        assert "8000" in output
    finally:
        stop_process_group(process)
        existing_service.shutdown()
        existing_service.server_close()
        thread.join(timeout=5)


def test_demo_launcher_releases_ports_on_ctrl_c() -> None:
    process = subprocess.Popen(
        [str(LAUNCHER)],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if process.poll() is not None:
                output = process.communicate()[0]
                raise AssertionError(f"demo launcher exited early:\n{output}")
            try:
                fetch("http://127.0.0.1:4173/")
                break
            except OSError:
                time.sleep(0.25)
        else:
            raise AssertionError("frontend did not become ready")
    finally:
        stop_process_group(process)

    for port in (8000, 4173):
        with socket.socket() as connection:
            assert connection.connect_ex(("127.0.0.1", port)) != 0, (
                f"demo launcher left port {port} open after Ctrl+C"
            )
