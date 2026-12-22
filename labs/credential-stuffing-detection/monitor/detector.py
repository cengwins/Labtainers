"""
detector.py - alert-only credential stuffing detection.

Two comparable policies over the same event stream:

  - "naive_ip"      - denyhost-style baseline: per-source failure ratio
                       alone. No account awareness.
  - "account_aware" - per-account source fan-out (distinct IPs hitting one
                       account) is the ONLY hard gate. Simulation showed a
                       lone legitimate user can never exceed fanout=1, so
                       this alone gives zero false positives; it also showed
                       that gating on credential-pair novelty AND fanout
                       together under-detects the classic case where an
                       attacker replays one exact known-correct password
                       (same cred_id every time -> novelty stays at 1 despite
                       real, distributed targeting). Novelty and fail ratio
                       are still computed and reported for severity scoring,
                       just not required to fire.
  - "global"        - service-wide failure ratio, as an early coarse signal.

detector.py never reads record["source_label"] (ground truth, analyze.py
only). It never blocks anything: it only appends alerts to alerts.log.
mitigate.py is the separate decide/act stage.

Run with: python detector.py
"""

import json
import os
import time
from collections import defaultdict, deque

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "attempts.log")
ALERTS_FILE = os.path.join(BASE_DIR, "alerts.log")

POLL_INTERVAL = 1.0

# --- global policy ---
GLOBAL_WINDOW_SECONDS = 20
GLOBAL_MIN_ATTEMPTS = 10
GLOBAL_FAIL_RATIO_THRESHOLD = 0.5

# --- naive_ip policy (tuned via simulation) ---
IP_WINDOW_SECONDS = 20
IP_MIN_ATTEMPTS = 6
IP_FAIL_RATIO_THRESHOLD = 0.85

# --- account_aware policy (tuned via simulation) ---
ACCOUNT_WINDOW_SECONDS = 400    # must cover the full concurrent campaign span
                                 # (staggered starts within START_SPREAD + each
                                 # source's own slow run) so an account's distinct
                                 # sources are all live together. A spread slower
                                 # than this window is a blind spot for
                                 # sliding-window detection, period.
ACCOUNT_MIN_ATTEMPTS = 3        # keep consistent with the fan-out gate: one
                                 # attempt per distinct source clears this as
                                 # soon as the fan-out gate is met (robust even
                                 # when the attacker's per-account cap is 1)
ACCOUNT_MIN_SOURCE_FANOUT = 3   # the only hard gate. A lone legitimate user is
                                 # always fan-out 1, so 3 distinct sources on one
                                 # account is unambiguously distributed; firing
                                 # at 3 (not 4) catches each account early,
                                 # before mitigation blocks its sprayers.

ALERT_COOLDOWN_SECONDS = 15


def _live(events):
    return [e for e in events if not e[-1]]


class GlobalWindow:
    def __init__(self):
        self.events = deque()

    def add(self, ts, success, blocked):
        self.events.append((ts, success, blocked))

    def trim(self, now):
        while self.events and now - self.events[0][0] > GLOBAL_WINDOW_SECONDS:
            self.events.popleft()

    def total(self):
        return len(_live(self.events))

    def fail_ratio(self):
        live = _live(self.events)
        if not live:
            return 0.0
        fails = sum(1 for _, success, _ in live if not success)
        return fails / len(live)


class IPWindow:
    def __init__(self):
        self.events = deque()

    def add(self, ts, username, success, blocked):
        self.events.append((ts, username, success, blocked))

    def trim(self, now):
        while self.events and now - self.events[0][0] > IP_WINDOW_SECONDS:
            self.events.popleft()

    def total(self):
        return len(_live(self.events))

    def fail_ratio(self):
        live = _live(self.events)
        if not live:
            return 0.0
        fails = sum(1 for _, _, success, _ in live if not success)
        return fails / len(live)

    def distinct_usernames(self):
        return len({u for _, u, _, _ in _live(self.events)})


class AccountWindow:
    def __init__(self):
        self.events = deque()

    def add(self, ts, ip, cred_id, success, blocked):
        self.events.append((ts, ip, cred_id, success, blocked))

    def trim(self, now):
        while self.events and now - self.events[0][0] > ACCOUNT_WINDOW_SECONDS:
            self.events.popleft()

    def total(self):
        return len(_live(self.events))

    def ip_set(self):
        return {ip for _, ip, _, _, _ in _live(self.events)}

    def distinct_ips(self):
        return len(self.ip_set())

    def distinct_cred_ids(self):
        return len({c for _, _, c, _, _ in _live(self.events)})

    def fail_ratio(self):
        live = _live(self.events)
        if not live:
            return 0.0
        fails = sum(1 for *_, success, _ in live if not success)
        return fails / len(live)


def follow(path):
    while not os.path.exists(path):
        time.sleep(POLL_INTERVAL)
    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(POLL_INTERVAL)
                continue
            yield line


def write_alert(policy, entity, reason, features):
    record = {
        "ts": time.time(),
        "policy": policy,
        "entity": entity,
        "reason": reason,
        "features": features,
    }
    with open(ALERTS_FILE, "a") as f:
        f.write(json.dumps(record) + "\n")
    print("[detector:{}] ALERT {}: {} {}".format(policy, entity, reason, features))


def run_detector():
    globalw = GlobalWindow()
    ip_windows = defaultdict(IPWindow)
    account_windows = defaultdict(AccountWindow)
    last_alert = {}

    print("[detector] watching {}, writing alerts to {}".format(LOG_FILE, ALERTS_FILE))
    print(("[detector] global: window={}s " "fail_ratio>={} (min {})").format(GLOBAL_WINDOW_SECONDS, GLOBAL_FAIL_RATIO_THRESHOLD, GLOBAL_MIN_ATTEMPTS))
    print(("[detector] naive_ip: window={}s " "fail_ratio>={} (min {})").format(IP_WINDOW_SECONDS, IP_FAIL_RATIO_THRESHOLD, IP_MIN_ATTEMPTS))
    print(("[detector] account_aware: window={}s " "source_fanout>={} (min {})").format(ACCOUNT_WINDOW_SECONDS, ACCOUNT_MIN_SOURCE_FANOUT, ACCOUNT_MIN_ATTEMPTS))

    for line in follow(LOG_FILE):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        ip = record["ip"]
        username = record["username"]
        success = record["success"]
        blocked = record.get("blocked", False)
        cred_id = record.get("cred_id")
        now = record["ts"]

        def can_alert(policy, entity):
            key = (policy, entity)
            if now - last_alert.get(key, 0) < ALERT_COOLDOWN_SECONDS:
                return False
            last_alert[key] = now
            return True

        globalw.add(now, success, blocked)
        globalw.trim(now)
        if (globalw.total() >= GLOBAL_MIN_ATTEMPTS
                and globalw.fail_ratio() >= GLOBAL_FAIL_RATIO_THRESHOLD
                and can_alert("global", "service")):
            write_alert("global", "service", "service-wide failure ratio elevated", {
                "fail_ratio": round(globalw.fail_ratio(), 2),
                "total_attempts": globalw.total(),
                "window_s": GLOBAL_WINDOW_SECONDS,
            })

        ipw = ip_windows[ip]
        ipw.add(now, username, success, blocked)
        ipw.trim(now)
        if (ipw.total() >= IP_MIN_ATTEMPTS
                and ipw.fail_ratio() >= IP_FAIL_RATIO_THRESHOLD
                and can_alert("naive_ip", ip)):
            write_alert("naive_ip", ip, "per-source failure ratio over threshold", {
                "fail_ratio": round(ipw.fail_ratio(), 2),
                "total_attempts": ipw.total(),
                "distinct_accounts_per_source": ipw.distinct_usernames(),
                "window_s": IP_WINDOW_SECONDS,
            })

        if cred_id is not None:
            accw = account_windows[username]
            accw.add(now, ip, cred_id, success, blocked)
            accw.trim(now)
            if (accw.total() >= ACCOUNT_MIN_ATTEMPTS
                    and accw.distinct_ips() >= ACCOUNT_MIN_SOURCE_FANOUT
                    and can_alert("account_aware", username)):
                write_alert("account_aware", username, "account targeted from many sources", {
                    "source_fanout": accw.distinct_ips(),
                    "source_ips": sorted(accw.ip_set())[:50],  # for mitigate.py to act on
                    "credential_novelty": accw.distinct_cred_ids(),   # reported only
                    "fail_ratio": round(accw.fail_ratio(), 2),        # reported only
                    "total_attempts": accw.total(),
                    "window_s": ACCOUNT_WINDOW_SECONDS,
                })


if __name__ == "__main__":
    run_detector()