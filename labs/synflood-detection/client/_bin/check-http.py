#!/usr/bin/python3
"""Check the fixed local target; never generates attack traffic."""
import sys
from pathlib import Path as _ConfigPath
sys.path.insert(0, str(_ConfigPath(__file__).resolve().parents[2] / "bin"))
from lab_config import load_config

import concurrent.futures
import json
import time
import urllib.request

URL = "http://10.77.2.10:8080/health"


def request(_):
    # Explicitly bypass any proxy inherited from the host environment.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(URL, timeout=3) as response:
        body = json.load(response)
        assert response.status == 200, response.status
        assert body["service"] == "synflood-lab", body
        assert body["status"] == "ok", body
        assert body["peer"] == "10.77.1.20", body
        return body


if __name__ == "__main__":
    URL = "http://10.77.2.10:%d/health" % load_config()["port"]
    for attempt in range(30):
        try:
            request(0)
            break
        except (OSError, ValueError):
            if attempt == 29:
                raise
            time.sleep(1)
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(request, range(20)))
    print(json.dumps({"requests": len(results), "successful": len(results),
                      "concurrency": 5, "target": URL}, indent=2))
