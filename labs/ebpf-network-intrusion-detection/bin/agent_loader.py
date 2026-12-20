"""Locate service A, check its existing attachments and compile its detector."""
import fcntl
import json
import socket
import subprocess
from contextlib import contextmanager
from ipaddress import IPv4Address
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def service_cgroup():
    """Only attach to this container's running service A, never its parent."""
    unit = "service-a.service"
    pid = int(run("systemctl", "show", unit, "-p", "MainPID", "--value"))
    path = run("systemctl", "show", unit, "-p", "ControlGroup", "--value")
    if (pid <= 0 or not path.endswith("/system.slice/" + unit) or
            not path.startswith("/") or ".." in Path(path).parts):
        raise RuntimeError("Expected a running service-a.service in system.slice")
    membership = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    if f"0::{path}" not in membership:
        raise RuntimeError("Service PID does not belong to the reported cgroup on v2")

    # Hybrid systems mount v2 under unified. Only the mount point can vary.
    root = Path("/sys/fs/cgroup")
    for mount in (root, root / "unified"):
        group = mount / path.lstrip("/")
        if not group.is_dir() or run("stat", "-fc", "%T", group) != "cgroup2fs":
            continue
        if str(pid) not in (group / "cgroup.procs").read_text().splitlines():
            raise RuntimeError("Service PID missing from the v2 cgroup.procs file")
        return group
    raise RuntimeError(f"No cgroup v2 directory found for {path}")


def socket_programs(group):
    rows = json.loads(run("bpftool", "-j", "cgroup", "show", group, "effective") or "[]")
    return [p["id"] for p in rows if p["attach_type"] == "cgroup_sock_ops"]


@contextmanager
def exclusive_observer():
    """Prevent two agents from racing to attach to the same service."""
    with open("/run/service-a-observer.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another service A observer is already running") from None
        yield


def compile_detector(obj, lb, start_ns, bucket_ms, tolerance):
    """Build the SOCK_OPS program with the same clock origin as the agent audit."""
    run("clang", "-O2", "-g", "-target", "bpf", "-I/usr/include/x86_64-linux-gnu",
        f"-DLB_IPV4={int(IPv4Address(lb))}U", f"-DIPV4_FAMILY={int(socket.AF_INET)}",
        f"-DSTART_NS={start_ns}ULL", f"-DBUCKET_NS={bucket_ms * 1_000_000}ULL",
        f"-DTOLERANCE={tolerance}U",
        "-c", Path(__file__).with_name("count_sockops.c"), "-o", obj)
