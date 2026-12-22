#!/usr/bin/env python3
"""Host acceptance test for the four-role foundation; requires Docker access."""
import fcntl
import json
import subprocess
import time
from datetime import datetime, timezone

ROLES = ("attacker", "client", "monitor", "webserver")


def run(*args, check=True):
    return subprocess.run(args, text=True, capture_output=True,
                          check=check, timeout=120)


def command(container, *args, check=True):
    return run("docker", "exec", container, *args, check=check)


def wait_service(container, name):
    for _ in range(40):
        result = command(container, "systemctl", "is-active", name, check=False)
        if result.returncode == 0:
            return
        time.sleep(1)
    raise AssertionError(f"{container}: {name} did not become active")


def main():
    experiment_lock = open("/tmp/synflood-full-evaluation.lock", "w")
    try:
        fcntl.flock(experiment_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another lab experiment/evaluation is active; wait for it to finish.")
    names = run("docker", "ps", "--format", "{{.Names}}").stdout.splitlines()
    containers = {}
    for role in ROLES:
        matches = [name for name in names
                   if name.startswith(f"synflood-detection.{role}.student")]
        assert len(matches) == 1, (role, matches)
        containers[role] = matches[0]

    report = {"time_utc": datetime.now(timezone.utc).isoformat(),
              "containers": containers, "checks": {}}
    expected = {
        "attacker": {"10.77.1.10"},
        "client": {"10.77.1.20"},
        "monitor": {"10.77.1.1", "10.77.2.1"},
        "webserver": {"10.77.2.10"},
    }
    for role, container in containers.items():
        wait_service(container, "synflood-network")
        info = json.loads(run("docker", "inspect", container).stdout)[0]
        addresses = {net["IPAddress"] for net in
                     info["NetworkSettings"]["Networks"].values()}
        assert addresses == expected[role], (role, addresses)
        for family in ("-4", "-6"):
            routes = command(container, "ip", family, "route", "show", "default").stdout
            assert not routes.strip(), (role, family, routes)
        report["checks"][f"{role}_addresses_and_no_default"] = True

    config = json.loads(command(containers["monitor"], "cat", "/etc/synflood-lab.json").stdout)
    port = int(config["port"])
    report["instance_config"] = config
    for role in ROLES:
        assert json.loads(command(containers[role], "cat", "/etc/synflood-lab.json").stdout) == config
    client = containers["client"]
    monitor = containers["monitor"]
    server = containers["webserver"]
    wait_service(server, "synflood-web")
    route = command(client, "ip", "route", "get", "10.77.2.10").stdout
    assert "via 10.77.1.1" in route, route
    reverse = command(server, "ip", "route", "get", "10.77.1.20").stdout
    assert "via 10.77.2.1" in reverse, reverse

    def counters():
        rules = command(monitor, "iptables", "-L", "SYNFLOOD-FORWARD",
                        "-n", "-v", "-x").stdout.splitlines()
        return [int(line.split()[0]) for line in rules
                if len(line.split()) > 2 and line.split()[2] == "ACCEPT"]

    before = counters()
    assert len(before) == 2, before
    output = command(client, "python3", "/home/ubuntu/.local/bin/check-http.py")
    report["checks"]["concurrent_http"] = json.loads(output.stdout)
    after = counters()
    assert all(new > old for old, new in zip(before, after)), (before, after)
    report["checks"]["monitor_counters"] = {"before": before, "after": after}

    attacker_body = json.loads(command(containers["attacker"], "curl",
        "--noproxy", "*", "--fail", "--max-time", "3", "-s",
        f"http://10.77.2.10:{port}/health").stdout)
    assert attacker_body["peer"] == "10.77.1.10", attacker_body
    report["checks"]["attacker_benign_reachability"] = True

    # A fresh connection must fail with monitor forwarding disabled.
    # Always restore the original state, including on test failures.
    previous = command(monitor, "sysctl", "-n", "net.ipv4.ip_forward").stdout.strip()
    assert previous == "1", previous
    try:
        command(monitor, "sysctl", "-qw", "net.ipv4.ip_forward=0")
        blocked = command(client, "curl", "--noproxy", "*", "--fail",
                          "--max-time", "2", "-s", f"http://10.77.2.10:{port}/health",
                          check=False)
        assert blocked.returncode != 0, "HTTP bypassed the monitor"
    finally:
        command(monitor, "sysctl", "-qw", f"net.ipv4.ip_forward={previous}")
    command(client, "python3", "/home/ubuntu/.local/bin/check-http.py")
    report["checks"]["monitor_required_and_recovery"] = True
    report["checks"]["service_unprivileged"] = (
        command(server, "systemctl", "show", "synflood-web",
                "--property=User", "--value").stdout.strip() == "ubuntu")
    assert report["checks"]["service_unprivileged"]
    report["status"] = "passed"
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

