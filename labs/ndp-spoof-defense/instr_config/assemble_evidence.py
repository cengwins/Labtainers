#!/usr/bin/env python3
"""Assemble cross-container student artifacts for instructor-side Labtainers grading.

Labtainers collects each container's home into a *separate* archive.  We grade
observations from independent endpoints instead of copying precomputed evidence.
"""
import argparse
from pathlib import Path
import shutil

LAB = "ndp-spoof-defense"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--student-dir", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    sources = {
        "client1": args.student_dir / f"{LAB}.client1.student" / "ndp-evidence",
        "client2": args.student_dir / f"{LAB}.client2.student" / "ndp-evidence",
        "attacker": args.student_dir / f"{LAB}.attacker.student" / "ndp-evidence",
        "switch": args.student_dir / f"{LAB}.switch.student" / "ndp-evidence",
        "server": args.student_dir / f"{LAB}.server.student" / "ndp-evidence",
    }
    args.out.mkdir(parents=True, exist_ok=True)
    spec = {
        "targeted": {"client1": ["client1.csv"], "client2": ["client2.csv"],
                     "attacker": ["attack.log"], "switch": ["ingress.pcap", "firewall.txt", "policy.json"]},
        "detect": {"client1": ["client1.csv"], "client2": ["client2.csv"],
                   "attacker": ["attack.log"], "switch": ["ingress.pcap", "firewall.txt", "policy.json"]},
        "defended": {"client1": ["client1.csv"], "client2": ["client2.csv"],
                     "attacker": ["attack.log"], "switch": ["ingress.pcap", "firewall.txt", "policy.json"]},
        "mac-change": {"client1": ["client1.csv"], "client2": ["client2.csv"],
                       "server": ["old_mac.txt", "new_mac.txt"],
                       "switch": ["firewall.txt", "policy.json"]},
    }
    for scenario, containers in spec.items():
        dest = args.out / scenario
        dest.mkdir(exist_ok=True)
        for container, filenames in containers.items():
            for name in filenames:
                original = sources[container] / scenario / name
                if original.is_file():
                    shutil.copyfile(original, dest / name)
                    print(f"OK {scenario}/{name} <- {container}")
                else:
                    print(f"MISSING {scenario}/{name} <- {container}")

if __name__ == "__main__":
    main()
