"""
mitigate.py - the decide/act stage. Reads alerts.log (never attempts.log
directly - it has no business re-deriving features, that's detector.py's
job) and turns alerts into temporary entries in blocklist.json, which is now
{ip: expires_at_unix_ts} rather than a flat list, so blocks expire instead
of being permanent.

Severity/duration logic:
  - naive_ip alerts: block the single implicated IP. Duration escalates
    (doubles, capped) on repeated alerts for the same IP within its current
    block window - a sustained attacker gets a longer timeout each time,
    a one-off burst gets a short one.
  - account_aware alerts: block an IP from the alert's source_ips list only
    once that IP has been implicated in ACCOUNT_SOURCE_MIN_ACCOUNTS distinct
    accounts' fan-outs. A credential-stuffing source sprays many accounts, so
    it crosses that bar quickly; a legitimate user touches only their own
    account, so they never do -- this is what keeps a legit user who shares a
    targeted account's fan-out from being swept into a block (availability).
    Base duration scales with how strong the secondary signals are
    (credential_novelty, fail_ratio) even though those aren't required to
    trigger the alert in the first place.

Every action (block, extend, skip-already-blocked) is also appended to
mitigate_actions.log so analyze.py can reconstruct what was blocked, when,
for how long, and - cross-referenced against source_label - whether any
benign IPs were ever caught up in a block.

Run with: python mitigate.py
"""

import json
import os
import time
from threading import Lock

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ALERTS_FILE = os.path.join(BASE_DIR, "alerts.log")
BLOCKLIST_FILE = os.path.join(BASE_DIR, "blocklist.json")
ACTIONS_FILE = os.path.join(BASE_DIR, "mitigate_actions.log")

POLL_INTERVAL = 1.0

# --- naive_ip mitigation ---
IP_BASE_BLOCK_SECONDS = 60
IP_BLOCK_ESCALATION_FACTOR = 2.0
IP_MAX_BLOCK_SECONDS = 1800

# --- account_aware mitigation ---
# A source IP is blocked only once it appears in the fan-out of at least this
# many distinct accounts (credential stuffing sprays many; a real user touches
# only their own, so legit owners who share a targeted account's fan-out are
# spared). Raise it if legitimate users in your population use multiple accounts.
ACCOUNT_SOURCE_MIN_ACCOUNTS = 2
ACCOUNT_BASE_BLOCK_SECONDS = 300
ACCOUNT_NOVELTY_BONUS_SECONDS = 300   # added if credential_novelty looks spray-like
ACCOUNT_RATIO_BONUS_SECONDS = 300     # added if fail_ratio is high
ACCOUNT_NOVELTY_BONUS_THRESHOLD = 3
ACCOUNT_RATIO_BONUS_THRESHOLD = 0.5
ACCOUNT_MAX_BLOCK_SECONDS = 3600

blocklist_lock = Lock()


def load_blocklist():
    if not os.path.exists(BLOCKLIST_FILE):
        return {}
    try:
        with open(BLOCKLIST_FILE, "r") as f:
            data = json.load(f)
        # tolerate the old flat-list format from the original detector.py
        if isinstance(data, list):
            return {ip: time.time() + IP_BASE_BLOCK_SECONDS for ip in data}
        return data
    except (json.JSONDecodeError, FileNotFoundError):
        return {}


def save_blocklist(blocked):
    tmp_path = BLOCKLIST_FILE + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(blocked, f)
    os.replace(tmp_path, BLOCKLIST_FILE)  # atomic, so app.py never reads a half-written file


def prune_expired(blocked, now):
    expired = [ip for ip, exp in blocked.items() if exp <= now]
    for ip in expired:
        del blocked[ip]
    return expired


def write_action(action, ip, reason, duration_s, policy):
    record = {
        "ts": time.time(),
        "action": action,     # "block" | "extend" | "unblock_expired"
        "ip": ip,
        "reason": reason,
        "duration_s": duration_s,
        "policy": policy,
    }
    with open(ACTIONS_FILE, "a") as f:
        f.write(json.dumps(record) + "\n")
    print("[mitigate] {} {} ({}): {} for {}s".format(action, ip, policy, reason, duration_s))


def block_ip(blocked, ip, duration_s, reason, policy, strikes):
    now = time.time()
    new_expiry = now + duration_s
    was_blocked = ip in blocked and blocked[ip] > now
    # extend rather than shorten, in case another policy already gave it a
    # longer block
    blocked[ip] = max(blocked.get(ip, 0), new_expiry)
    write_action("extend" if was_blocked else "block", ip, reason, duration_s, policy)
    strikes[(policy, ip)] = strikes.get((policy, ip), 0) + 1


def account_aware_duration(features):
    duration = ACCOUNT_BASE_BLOCK_SECONDS
    if features.get("credential_novelty", 0) >= ACCOUNT_NOVELTY_BONUS_THRESHOLD:
        duration += ACCOUNT_NOVELTY_BONUS_SECONDS
    if features.get("fail_ratio", 0) >= ACCOUNT_RATIO_BONUS_THRESHOLD:
        duration += ACCOUNT_RATIO_BONUS_SECONDS
    return min(duration, ACCOUNT_MAX_BLOCK_SECONDS)


def follow(path):
    while not os.path.exists(path):
        time.sleep(POLL_INTERVAL)
    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(POLL_INTERVAL)
                yield None  # lets the main loop prune expired entries even when idle
                continue
            yield line


def run_mitigate():
    blocked = load_blocklist()
    strikes = {}  # (policy, ip) -> alert count, for escalating naive_ip durations
    ip_accounts = {}  # ip -> set of accounts it has been implicated in (account_aware)

    print("[mitigate] watching {}, writing blocklist to {}".format(ALERTS_FILE, BLOCKLIST_FILE))

    last_prune = 0
    for line in follow(ALERTS_FILE):
        now = time.time()
        if now - last_prune > 5:
            expired = prune_expired(blocked, now)
            if expired:
                save_blocklist(blocked)
                for ip in expired:
                    write_action("unblock_expired", ip, "block duration elapsed", 0, "-")
            last_prune = now

        if line is None:
            continue

        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue

        policy = alert["policy"]
        features = alert.get("features", {})

        if policy == "naive_ip":
            ip = alert["entity"]
            n = strikes.get((policy, ip), 0)
            duration = min(IP_BASE_BLOCK_SECONDS * (IP_BLOCK_ESCALATION_FACTOR ** n),
                           IP_MAX_BLOCK_SECONDS)
            block_ip(blocked, ip, duration, "naive_ip: sustained per-source failure ratio",
                      policy, strikes)
            save_blocklist(blocked)

        elif policy == "account_aware":
            duration = account_aware_duration(features)
            account = alert["entity"]
            for ip in features.get("source_ips", []):
                seen = ip_accounts.setdefault(ip, set())
                seen.add(account)
                # Only block a source that sprays MULTIPLE accounts. A legit user
                # touches just their own account, so they never cross this bar and
                # are spared even when they share a targeted account's fan-out.
                if len(seen) >= ACCOUNT_SOURCE_MIN_ACCOUNTS:
                    block_ip(blocked, ip, duration,
                              ("account_aware: source sprays {} accounts " "(latest {})").format(len(seen), account),
                              policy, strikes)
            save_blocklist(blocked)

        # "global" alerts are informational only here - they don't name a
        # specific IP to act on, so there's nothing for mitigate.py to block.
        # A real deployment might use a "global" alert to tighten thresholds
        # or page someone; out of scope for this lab.


if __name__ == "__main__":
    run_mitigate()