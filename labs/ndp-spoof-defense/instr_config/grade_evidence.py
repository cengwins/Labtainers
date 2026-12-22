#!/usr/bin/env python3
"""Native Labtainers evidence verifier, including switch-observed ICMPv6 packets."""
import argparse
import csv
import ipaddress
import json
from pathlib import Path
import re
import struct
import sys

MAC = re.compile(r"\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\Z", re.I)
SEND = re.compile(r"\bNA sent\s+\d+/\d+\b")
MAC_IN_LOG = re.compile(r"(?:Advertised MAC|Forged MAC):\s*((?:[0-9a-f]{2}:){5}[0-9a-f]{2})", re.I)
TARGET_IN_LOG = re.compile(r"Target IPv6 identity:\s*(\S+)")


def read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def protected_target(root, scenario):
    policy = json.loads(read(root / scenario / "policy.json"))
    targets = policy["bindings"]
    if len(targets) != 1:
        raise ValueError("The reference lab requires exactly one protected identity")
    return ipaddress.IPv6Address(targets[0]["target_ipv6"])


def attack_log(root, scenario):
    log = read(root / scenario / "attack.log")
    mac_match = MAC_IN_LOG.search(log)
    target_match = TARGET_IN_LOG.search(log)
    if not mac_match or not target_match:
        raise ValueError("Missing attacker MAC or target in transmission log")
    logged_target = ipaddress.IPv6Address(target_match.group(1))
    if logged_target != protected_target(root, scenario):
        raise ValueError("Attack claimed a different target from the configured protected identity")
    return mac_match.group(1).lower(), len(SEND.findall(log))


def pcap_frames(path):
    """Read standard Ethernet libpcap files; independent of Scapy in the grader."""
    with path.open("rb") as f:
        magic = f.read(4)
        endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                  b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
        if not endian:
            raise ValueError(f"{path}: unsupported PCAP magic")
        header = f.read(20)
        if len(header) != 20:
            raise ValueError("Truncated PCAP header")
        _major, _minor, _zone, _sig, _snaplen, linktype = struct.unpack(endian + "HHiIII", header)
        if linktype != 1:
            raise ValueError(f"Expected Ethernet DLT_EN10MB, received {linktype}")
        while True:
            ph = f.read(16)
            if not ph:
                break
            if len(ph) != 16:
                raise ValueError("Truncated PCAP packet header")
            _sec, _subsec, caplen, _origlen = struct.unpack(endian + "IIII", ph)
            if caplen > 65535:
                raise ValueError("Unexpectedly large captured frame")
            packet = f.read(caplen)
            if len(packet) != caplen:
                raise ValueError("Truncated PCAP frame")
            yield packet


def valid_na(frame, target, advertised_mac):
    """Validate actual Ethernet / IPv6 / ICMPv6 NA / destination-link option."""
    if len(frame) < 14 + 40 + 32:
        return False
    ethertype = int.from_bytes(frame[12:14], "big")
    pos = 14
    if ethertype == 0x8100 and len(frame) >= 18:  # optional 802.1Q tag
        ethertype = int.from_bytes(frame[16:18], "big")
        pos = 18
    if ethertype != 0x86DD or len(frame) < pos + 72:
        return False
    ip = frame[pos:pos+40]
    if ip[0] >> 4 != 6 or ip[6] != 58 or ip[7] != 255:
        return False
    if ipaddress.IPv6Address(ip[8:24]) != target:
        return False
    payload_len = int.from_bytes(ip[4:6], "big")
    if payload_len < 32 or len(frame) < pos + 40 + payload_len:
        return False
    na = frame[pos+40:pos+40+payload_len]
    if na[0] != 136 or na[1] != 0:
        return False
    flags = int.from_bytes(na[4:8], "big")
    # R=0, S=0, O=1.
    if flags & 0xE0000000 != 0x20000000:
        return False
    if ipaddress.IPv6Address(na[8:24]) != target:
        return False
    claimed = bytes(int(x,16) for x in advertised_mac.split(":"))
    if frame[6:12] != claimed:
        return False
    # Destination Link-Layer Address option, type 2 length 1, MAC bytes.
    i = 24
    while i + 2 <= len(na):
        opt_type, opt_len = na[i], na[i+1] * 8
        if not opt_len or i + opt_len > len(na):
            return False
        if opt_type == 2 and opt_len == 8 and na[i+2:i+8] == claimed:
            return True
        i += opt_len
    return False


def attack(root, scenario):
    mac, logged = attack_log(root, scenario)
    if not MAC.fullmatch(mac) or logged < 1:
        raise ValueError(f"{scenario}: no forged NA transmissions logged")
    target = protected_target(root, scenario)
    captured = sum(valid_na(frame, target, mac) for frame in pcap_frames(root / scenario / "ingress.pcap"))
    if captured < 1:
        raise ValueError(f"{scenario}: no correctly formed forged NA observed on attacker switch port")
    return mac, logged, captured


def samples(root, scenario, client):
    with (root / scenario / (client + ".csv")).open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if len(rows) < 10:
        raise ValueError(f"{scenario}/{client}: fewer than 10 measurements")
    fields = ("client", "result", "http_code", "neighbor_mac")
    if any(r.get("client") != client or any(k not in r for k in fields) for r in rows):
        raise ValueError(f"{scenario}/{client}: invalid CSV")
    return rows


def all_ok(rows):
    return all(r["result"] == "OK" and r["http_code"] == "200" for r in rows)


def was_poisoned(rows, mac):
    return any(r["neighbor_mac"].lower() == mac for r in rows)


def counter(root, scenario, ingress, prefix=None, verdict=None):
    text = read(root / scenario / "firewall.txt")
    for line in text.splitlines():
        if "icmpv6 type nd-neighbor-advert" not in line:
            continue
        if ingress == "unauthorized" and 'iifname !=' not in line:
            continue
        if ingress == "authorized" and not re.search(r'\biifname\s+"[^"]+"', line):
            continue
        if prefix and f'log prefix "{prefix}"' not in line:
            continue
        if verdict and not line.strip().endswith(verdict):
            continue
        result = re.search(r'\bcounter packets\s+(\d+)\b', line)
        if result:
            return int(result.group(1))
    return 0


def attack_generated(root):
    _, _, received = attack(root, "targeted")
    return received >= 1


def poisoning(root):
    mac, _, received = attack(root, "targeted")
    victim = samples(root, "targeted", "client1")
    control = samples(root, "targeted", "client2")
    return (received > 0 and was_poisoned(victim, mac)
            and any(r["result"] != "OK" for r in victim)
            and all_ok(control) and not was_poisoned(control, mac))


def detection(root):
    mac, _, received = attack(root, "detect")
    victim = samples(root, "detect", "client1")
    control = samples(root, "detect", "client2")
    return (counter(root, "detect", "unauthorized", "NDP_DETECT ", "accept") >= received
            and was_poisoned(victim, mac)
            and any(r["result"] != "OK" for r in victim)
            and all_ok(control))


def prevention(root):
    mac, _, received = attack(root, "defended")
    victim = samples(root, "defended", "client1")
    control = samples(root, "defended", "client2")
    return (counter(root, "defended", "unauthorized", "NDP_DROP ", "drop") >= received
            and counter(root, "defended", "authorized", verdict="accept") >= 1
            and all_ok(victim) and all_ok(control)
            and not was_poisoned(victim, mac) and not was_poisoned(control, mac))


def mac_change(root):
    folder = root / "mac-change"
    old = read(folder / "old_mac.txt").strip().lower()
    new = read(folder / "new_mac.txt").strip().lower()
    if not MAC.fullmatch(old) or not MAC.fullmatch(new) or old == new:
        return False
    c1 = samples(root, "mac-change", "client1")
    c2 = samples(root, "mac-change", "client2")
    return (all_ok(c1) and all_ok(c2)
            and all(r["neighbor_mac"].lower() == new for r in c1 + c2)
            and counter(root, "mac-change", "authorized", verdict="accept") >= 1
            and counter(root, "mac-change", "unauthorized", "NDP_DROP ", "drop") == 0)

CHECKS = (
    ("ATTACK_GENERATED", attack_generated),
    ("POISONING_DEMONSTRATED", poisoning),
    ("DETECTION_DEMONSTRATED", detection),
    ("PREVENTION_DEMONSTRATED", prevention),
    ("MAC_CHANGE_PRESERVED", mac_change),
)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, default=Path("ndp-evidence"))
    parser.add_argument("--output", type=Path, default=Path(".local/result/ndp_grade.txt"))
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    for name, check in CHECKS:
        try:
            passed = bool(check(args.evidence))
        except (OSError, KeyError, ValueError, TypeError, IndexError) as ex:
            passed = False
            print(f"{name}: {ex}", file=sys.stderr)
        lines.append(f"{'PASS' if passed else 'FAIL'} {name}")
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))

if __name__ == "__main__":
    main()
