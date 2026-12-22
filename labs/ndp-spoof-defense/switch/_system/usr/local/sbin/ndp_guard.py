
#!/usr/bin/env python3
"""Policy-driven IPv6 Neighbor Advertisement guard."""

import argparse
import ipaddress
import json
import subprocess
import sys
from pathlib import Path

POLICY_PATH = Path("/etc/ndp-guard/policy.json")
TABLE = "ndp_guard"


def command(args, input_text=None, required=True):
    result = subprocess.run(
        args,
        input=input_text,
        text=True,
        capture_output=True
    )
    if required and result.returncode != 0:
        raise RuntimeError(
            f"{' '.join(args)} failed: {result.stderr.strip()}"
        )
    return result


def parse_policy(data):
    if data.get("unknown_target") != "allow":
        raise ValueError("Unsupported unknown_target policy")

    raw_bindings = data.get("bindings")
    if not isinstance(raw_bindings, list) or not raw_bindings:
        raise ValueError("Policy needs at least one binding")

    bindings = []
    seen = set()

    for entry in raw_bindings:
        target = str(ipaddress.IPv6Address(entry["target_ipv6"]))
        port_ip = str(ipaddress.IPv4Address(entry["switch_port_ipv4"]))

        if target in seen:
            raise ValueError(f"Duplicate protected target: {target}")

        seen.add(target)
        bindings.append((target, port_ip))

    raw_retired = data.get("retired_targets", [])
    if not isinstance(raw_retired, list):
        raise ValueError("retired_targets must be a list")

    retired = []
    retired_seen = set()
    for value in raw_retired:
        target = str(ipaddress.IPv6Address(value))
        if target in seen:
            raise ValueError(f"Retired target is also active: {target}")
        if target in retired_seen:
            raise ValueError(f"Duplicate retired target: {target}")
        retired_seen.add(target)
        retired.append(target)

    return bindings, retired


def render_rules(bindings, mode, retired=()):
    lines = [
        f"table bridge {TABLE} {{",
        "  chain forward {",
        "    type filter hook forward priority 0; policy accept;"
    ]

    verdict = "drop" if mode == "enforce" else "accept"
    prefix = "NDP_DROP " if mode == "enforce" else "NDP_DETECT "

    for target in retired:
        match = (
            f"icmpv6 type nd-neighbor-advert "
            f"@th,64,128 0x{int(ipaddress.IPv6Address(target)):032x}"
        )
        lines.append(
            f'    {match} counter log prefix "NDP_RETIRED " {verdict}'
        )

    for target, interface in bindings:
        match = (
            f"icmpv6 type nd-neighbor-advert "
            f"@th,64,128 0x{int(ipaddress.IPv6Address(target)):032x}"
        )

        lines.append(
            f'    {match} iifname != "{interface}" '
            f'counter log prefix "{prefix}" {verdict}'
        )
        lines.append(
            f'    {match} iifname "{interface}" counter accept'
        )

    lines.append(
        "    icmpv6 type nd-neighbor-advert counter accept"
    )

    lines += ["  }", "}"]
    return "\n".join(lines) + "\n"


def apply_policy(policy, mode):
    if mode not in ("detect", "enforce"):
        raise ValueError("Unsupported active mode")

    bindings, retired = parse_policy(policy)
    interfaces = json.loads(command(["ip", "-j", "-4", "addr", "show"]).stdout)
    address_map = {}

    for interface in interfaces:
        name = interface["ifname"].split("@")[0]
        for addr in interface.get("addr_info", []):
            if addr.get("family") == "inet":
                address_map.setdefault(addr["local"], []).append(name)

    resolved = []
    for target, port_ip in bindings:
        matches = address_map.get(port_ip, [])
        if len(matches) != 1:
            raise ValueError(
                f"Expected one interface for {port_ip}, found {matches}"
            )
        resolved.append((target, matches[0]))

    for target, interface in resolved:
        print(f"Protected: {target} via {interface}", flush=True)
    for target in retired:
        print(f"Retired: {target} (no trusted port)", flush=True)

    rules = render_rules(resolved, mode, retired)
    if command(
        ["nft", "list", "table", "bridge", TABLE],
        required=False
    ).returncode == 0:
        rules = f"delete table bridge {TABLE}\n" + rules

    command(["nft", "-c", "-f", "-"], input_text=rules)
    command(["nft", "-f", "-"], input_text=rules)
    print(f"NDP guard mode: {mode}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "mode",
        choices=["off", "detect", "enforce", "status"]
    )
    args = parser.parse_args()

    try:
        if args.mode == "status":
            print(
                command(
                    ["nft", "list", "table", "bridge", TABLE],
                    required=False
                ).stdout or "No guard table installed"
            )
        elif args.mode == "off":
            if command(
                ["nft", "list", "table", "bridge", TABLE],
                required=False
            ).returncode == 0:
                command(["nft", "delete", "table", "bridge", TABLE])
            print("NDP guard disabled")
        else:
            apply_policy(json.loads(POLICY_PATH.read_text()), args.mode)
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
