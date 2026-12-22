"""
detector.py - alert-only credential stuffing detection.

====================================================================
 YOUR TASK
====================================================================
This detector reads the stream of login attempts (attempts.log) and
raises alerts (to alerts.log). It runs three policies over the same
event stream:

  - "global"    - service-wide failure ratio. IMPLEMENTED for you.
  - "naive_ip"  - the classic per-source policy: alert on a single source
                  IP whose failure ratio over a short window is high.
                  IMPLEMENTED for you, as a worked example of the pattern.
                  You will observe that this policy FAILS to catch the
                  distributed attack in this lab.
  - "account_aware" - *** THIS IS THE PART YOU IMPLEMENT ***
                  Detect credential stuffing that is spread thin across
                  many source IPs, by watching each targeted ACCOUNT
                  instead of each source. See the two TODO blocks below:
                  one in the AccountWindow class, one in the main loop.

Rules you must not break:
  * Never read record["source_label"]. That field is ground truth for
    scoring only (analyze.py); a detector that peeked at it would be
    cheating, because a real detector has no such oracle.
  * This script only raises alerts. It never blocks anyone - mitigate.py
    is the separate decide/act stage that reacts to your alerts.

Run with: python3 detector.py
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
ACCOUNT_WINDOW_SECONDS = 400    # covers the concurrent campaign span (see monitor/detector.py)
                                 # a spread slower than this window is a blind
                                 # spot for sliding-window detection, period
ACCOUNT_MIN_ATTEMPTS = 5
ACCOUNT_MIN_SOURCE_FANOUT = 4   # the only hard gate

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
        # TODO (student): return the SET of distinct source IPs among the live
        # events in this account's window. Each event is a tuple
        # (ts, ip, cred_id, success, blocked); use the _live() helper to skip
        # events that were auto-rejected while blocked. (Compare IPWindow /
        # GlobalWindow above for the comprehension style.)
        raise NotImplementedError("account_aware: implement AccountWindow.ip_set()")

    def distinct_ips(self):
        # TODO (student): how many DISTINCT source IPs have hit this account in
        # the window? (Hint: it follows directly from ip_set().)
        raise NotImplementedError("account_aware: implement AccountWindow.distinct_ips()")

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
            # ========================================================
            #  TODO (student): raise the "account_aware" alert.
            # ========================================================
            # Using accw (this account's sliding window), raise an alert when
            # BOTH conditions hold:
            #     accw.total()       >= ACCOUNT_MIN_ATTEMPTS
            #     accw.distinct_ips()>= ACCOUNT_MIN_SOURCE_FANOUT
            # Guard it with  can_alert("account_aware", username)  so you don't
            # spam one alert per request (see the naive_ip block above for the
            # exact pattern), then call:
            #
            #   write_alert("account_aware", username,
            #               "account targeted from many sources", {
            #                   "source_fanout": accw.distinct_ips(),
            #                   "source_ips": sorted(accw.ip_set())[:50],
            #                   "total_attempts": accw.total(),
            #                   "window_s": ACCOUNT_WINDOW_SECONDS,
            #               })
            #
            # The "source_ips" list is REQUIRED: mitigate.py reads it to know
            # which IPs to block. You may add extra context fields if you like.
            pass


if __name__ == "__main__":
    run_detector()