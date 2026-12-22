"""Run with python3 eval/test_proxy_health.py. Only disposable containers are modified."""

import contextlib
import http.client
import http.server
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import threading
import time


IMAGE = "slowloris-detect.haproxy.student"
TOKENS = ("LISTEN_PORT", "BALANCE_ID", "BACKEND_COUNT")
HOME = Path("/home/ubuntu")
SCRIPT = HOME / ".local/bin/fixlocal.sh"
NORMAL = HOME / "haproxy.cfg"
DEFENDED = HOME / "haproxy.cfg.defend"
INSTALLED = Path("/etc/haproxy/haproxy.cfg")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def startup(source, port, mode, count, error=None):
    for token, value in zip(TOKENS, (port, mode, count)):
        source = source.replace(token, str(value))
    SCRIPT.write_text(source)
    result = subprocess.run(
        ["runuser", "-u", "ubuntu", "--", "bash", str(SCRIPT), ""],
        capture_output=True, text=True, timeout=35,
    )
    if error is None:
        require(result.returncode == 0, result.stdout + result.stderr)
    else:
        require(result.returncode != 0 and error in result.stderr,
                f"Expected failure containing {error!r}: {result}")


def listener(port):
    status = subprocess.check_output(["ss", "-Hlnpt", f"sport = :{port}"], text=True)
    return re.search(r'"haproxy",pid=(\d+)', status)


def check_failures(source):
    files = (NORMAL, DEFENDED, INSTALLED)
    before = [p.read_bytes() for p in files]
    for port in (TOKENS[0], 18079, 18091, "18080x"):
        startup(source, port, 0, 2, "expected a port")
    for mode in (TOKENS[1], 2):
        startup(source, 18080, mode, 2, "expected balance ID")
    for count in (TOKENS[2], 4):
        startup(source, 18080, 0, count, "expected 2 or 3")
    require(before == [p.read_bytes() for p in files], "invalid inputs changed configs")

    # First reject a directory as the target, then simulate an empty install.
    INSTALLED.unlink()
    INSTALLED.mkdir()
    startup(source, 18080, 0, 2, str(INSTALLED))
    INSTALLED.rmdir()
    INSTALLED.symlink_to("/dev/null")
    startup(source, 18080, 0, 2, "installed configuration check failed")
    INSTALLED.unlink()
    for ip, error in (("0.0.0.0", "already has a wildcard listener"),
                      ("127.0.0.1", "daemon startup failed")):
        with socket.socket() as busy:
            busy.bind((ip, 18080))
            busy.listen()
            startup(source, 18080, 0, 2, error)
    # Exercise systemctl failure with no running systemd manager.
    Path("/run/systemd/system").mkdir(parents=True)
    startup(source, 18080, 0, 2, "Failed to connect to bus")
    require(not listener(18080), "unexpected proxy after failed startup")
    print("PASS bad substitutions, failed/empty install, busy sockets and systemctl failure")


class HealthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.server.server_address[0].encode()
        self.send_response(200 if self.path == "/health" else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Backend(http.server.HTTPServer):
    def server_bind(self):
        # Address-specific stubs coexist with HAProxy's wildcard on the same port.
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        super().server_bind()


def check_config(path, port, algorithm, addresses):
    subprocess.run(["haproxy", "-c", "-f", path], check=True, stdout=subprocess.DEVNULL)
    lines = [line.strip() for line in path.read_text().splitlines()]
    require(f"bind *:{port}" in lines and f"balance {algorithm}" in lines, path)
    expected = [f"server b{i} {ip}:{port} check" for i, ip in enumerate(addresses, 1)]
    require([s for s in lines if s.startswith("server ")] == expected, lines)
    rules = [s for s in lines if s.startswith(("stick-table ", "tcp-request "))]
    require(rules == ([
        "stick-table type ip size 100k expire 30s store conn_cur",
        "tcp-request connection track-sc0 src",
        "tcp-request connection reject if { sc_conn_cur(0) gt 12 }",
    ] if path == DEFENDED else []), lines)


def check_http(port, addresses):
    observed = set()
    for _ in range(2 * len(addresses)):
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as conn:
            conn.request("GET", "/health", headers={"Connection": "close"})
            response = conn.getresponse()
            require(response.status == 200, response.status)
            observed.add(response.read().decode())
    require(observed == set(addresses), f"expected {addresses}, got {observed}")


def check_case(source, port, mode, count):
    algorithm = ("roundrobin", "leastconn")[mode]
    addresses = [f"172.25.3.{10+i}" for i in range(count)]
    with contextlib.ExitStack() as stack:
        for ip in addresses:
            subprocess.run(["ip", "addr", "add", ip + "/32", "dev", "lo"], check=True)
            server = stack.enter_context(Backend((ip, port), HealthHandler))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        startup(source, port, mode, count)
        require(INSTALLED.read_bytes() == NORMAL.read_bytes(), "wrong installed config")
        for config in (NORMAL, DEFENDED):
            check_config(config, port, algorithm, addresses)
            if config == DEFENDED:
                subprocess.run(["haproxy", "-D", "-f", config], check=True)
            proxy = listener(port)
            require(proxy, "missing HAProxy listener")
            check_http(port, addresses)
            print(f"PASS {config.name} {port} {algorithm} {addresses}", flush=True)
            if config == NORMAL:
                os.kill(int(proxy[1]), signal.SIGTERM)
                deadline = time.monotonic() + 3
                while listener(port):
                    require(time.monotonic() < deadline, "normal proxy did not stop")
                    time.sleep(0.05)


def main():
    driver = Path(__file__).resolve()
    source = (driver.parents[1] / "haproxy/_bin/fixlocal.sh").read_text()
    for token in TOKENS:
        require(source.count(token) == 1, f"expected exactly one {token}")
    for marker in ("sudo -S cp", "haproxy -c", "172.25.3.12", "leastconn"):
        require(marker in source, f"missing {marker}")
    for case in ((), (18080, 0, 2), (18085, 1, 2), (18086, 0, 3), (18090, 1, 3)):
        result = subprocess.run([
            "docker", "run", "--pull=never", "--rm", "--init", "-i", "--network", "none",
            "--hostname", "localhost", "--cap-add", "NET_ADMIN", "--entrypoint",
            "/usr/bin/timeout", IMAGE, "90", "python3", "-u", "-c", driver.read_text(),
            *map(str, case),
        ], input=source, text=True)
        require(result.returncode == 0, f"Docker case {case} exited {result.returncode}")


if __name__ == "__main__":
    if sys.argv[0] == "-c" and Path("/.dockerenv").exists():
        if len(sys.argv) == 1:
            check_failures(sys.stdin.read())
        else:
            check_case(sys.stdin.read(), *map(int, sys.argv[1:]))
    else:
        main()
