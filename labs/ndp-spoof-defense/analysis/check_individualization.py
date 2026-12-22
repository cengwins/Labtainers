#!/usr/bin/env python3
"""Live checks: native Labtainers per-student IPv6 configuration is consistent."""
import ipaddress
import json
import subprocess
import sys

LAB = "ndp-spoof-defense"
TARGET = "NDP_SLOT"


def docker(role, *command):
    result = subprocess.run(["docker", "exec", "-u", "0", f"{LAB}.{role}.student", *command],
                            text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{role}: {' '.join(command)}: {result.stderr.strip()}")
    return result.stdout.strip()


def main():
    policy = json.loads(docker("switch", "cat", "/etc/ndp-guard/policy.json"))
    target = ipaddress.IPv6Address(policy["bindings"][0]["target_ipv6"])
    network = ipaddress.IPv6Network(f"{target}/64", strict=False)
    assert int(target) & 0xffff == 0x20, f"Unexpected server IID: {target}"
    assert target.exploded.split(":")[1].isdigit(), f"Expected seeded numeric hextet: {target}"
    expected = {"client1": 0x10, "client2": 0x11, "server": 0x20, "attacker": 0x30}
    for role, suffix in expected.items():
        addr = network.network_address + suffix
        output = docker(role, "ip", "-6", "addr", "show", "dev", "eth0")
        assert str(addr) in output, f"{role} missing {addr} in {output}"
        service = docker(role, "systemctl", "is-active", "ndp-ipv6.service")
        assert service == "active", f"{role}: {service}"
        print(f"PASS {role}: {addr} ({service})")
    bind = docker("server", "systemctl", "is-active", "ndp-http.service")
    assert bind == "active", "HTTP service not active"
    for role in ("client1", "client2"):
        status = docker(role, "curl", "-6", "--noproxy", "*", "--max-time", "5",
                        "-sS", "-o", "/dev/null", "-w", "%{http_code}", f"http://[{target}]:8080/")
        assert status == "200", f"{role}: unexpected HTTP code {status}"
        print(f"PASS {role}: HTTP {status} from {target}")
    for role, cmd in (("client1", ["grep", "-F", TARGET, "/usr/local/bin/ndp-measure"]),
                      ("client2", ["grep", "-F", TARGET, "/usr/local/bin/ndp-measure"]),
                      ("attacker", ["grep", "-F", TARGET, "/usr/local/bin/ndp-attack"])):
        result = subprocess.run(["docker", "exec", f"{LAB}.{role}.student", *cmd], capture_output=True)
        assert result.returncode == 1, f"{role}: parameter token remains unresolved"
    print(f"PASS individualized subnet {network}; policy/clients/server/attacker agree")

if __name__ == "__main__":
    try:
        main()
    except (AssertionError, OSError, KeyError, ValueError, RuntimeError) as exc:
        print(f"FAIL individualization: {exc}", file=sys.stderr)
        sys.exit(1)
