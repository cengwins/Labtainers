#!/usr/bin/python3
"""Read the shared, Labtainers-parameterized endpoint and workload seed."""
import json
from pathlib import Path

CONFIG = Path("/etc/synflood-lab.json")


def load_config(path=CONFIG):
    config = json.loads(Path(path).read_text())
    port, seed = int(config["port"]), int(config["workload_seed"])
    if not 8000 <= port <= 8099 or not 10000 <= seed <= 99999:
        raise ValueError("Unparameterized or out-of-range lab configuration")
    return {"port": port, "workload_seed": seed}

