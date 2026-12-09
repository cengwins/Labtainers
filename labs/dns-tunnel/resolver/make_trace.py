#!/usr/bin/env python3
"""Write a labeled synthetic BIND query log for offline detector exercises."""

import argparse
import csv
import random
import string
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

BENIGN_CLIENT = "192.168.50.11"
CASE_CLIENT = "192.168.50.10"
DEFAULT_SEED = 519
SCENARIOS = ("baseline", "mixed", "txt", "sparse", "benign-stress")
HERE = Path(__file__).resolve().parent
EPOCH = datetime(2026, 1, 1)
ALPHABET = string.ascii_lowercase + string.digits
BENIGN_NAMES = (
    ("www.example.com", "A"), ("mail.example.com", "A"),
    ("example.com", "TXT"), ("selector._domainkey.example.com", "TXT"),
    ("www.example.net", "A"), ("www.example.org", "A"),
    ("4.3.2.1.dnsbl.example.org", "TXT"),
)


@dataclass(frozen=True)
class Observation:
    seconds: float
    client: str
    domain: str
    name: str
    qtype: str
    label: str

    @property
    def time(self):
        return EPOCH + timedelta(seconds=self.seconds)


def observations(scenario, seed, domain):
    rng = random.Random(seed)
    events = []
    for index in range(120):
        name, qtype = rng.choice(BENIGN_NAMES)
        if index % 6 == 0:
            label = "".join(rng.choices("0123456789abcdef", k=32))
            name, qtype = label + ".cdn.example.net", "A"
        parent = ".".join(name.split(".")[-2:])
        events.append(Observation(index * 2, BENIGN_CLIENT, parent, name, qtype, "benign"))

    if scenario == "benign-stress":
        for index in range(45):
            label = "".join(rng.choices("0123456789abcdef", k=40))
            name = label + ".edge.example.net"
            events.append(Observation(40.5 + index, BENIGN_CLIENT, "example.net", name, "A", "benign"))
    elif scenario in ("mixed", "txt", "sparse"):
        count, interval = (12, 18) if scenario == "sparse" else (40, 1)
        qtype = "TXT" if scenario == "txt" else "A"
        for index in range(count):
            label = "".join(rng.choices(ALPHABET, k=48))
            events.append(Observation(20.5 + index * interval, CASE_CLIENT, domain,
                                      label + "." + domain, qtype, "synthetic_signal"))
    return sorted(events, key=lambda event: event.seconds)


def write_trace(output, events):
    output.mkdir(parents=True, exist_ok=True)
    with (output / "queries.txt").open("w") as log, (output / "truth.csv").open("w", newline="") as truth:
        writer = csv.writer(truth)
        writer.writerow(("utc", "seconds", "client", "domain", "qname", "qtype", "label"))
        for event in events:
            stamp = event.time.strftime("%d-%b-%Y %H:%M:%S.%f")[:-3]
            utc = event.time.isoformat(timespec="milliseconds") + "Z"
            log.write(f"{stamp} client @0x1 {event.client}#53000 ({event.name}): "
                      f"query: {event.name} IN {event.qtype} + (192.168.50.2)\n")
            writer.writerow((utc, event.seconds, event.client, event.domain,
                             event.name, event.qtype, event.label))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=SCENARIOS, default="mixed")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("choose a new output directory")
    domain = (HERE / ".zone-assignment").read_text().strip().lower()
    write_trace(args.output, observations(args.scenario, args.seed, domain))
    print(f"Wrote {args.output / 'queries.txt'} and {args.output / 'truth.csv'}")


if __name__ == "__main__":
    main()
