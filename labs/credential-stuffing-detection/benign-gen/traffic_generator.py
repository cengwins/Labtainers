"""
traffic_generator.py - realistic legitimate login traffic (Labtainers port).

Same behavioural model as the standalone version (diurnal volume via an
hour-of-day weight table, human think-time, occasional self-corrected typos
and genuine multi-guess "forgot password" episodes). Changes for the lab:

  * No `requests` dependency - plain http.client.
  * Each simulated user sends from its OWN real source IP. The benign
    container owns one address per account (172.20.0.30.., added in
    student_startup.sh) and binds each user's requests to one. This keeps
    every legitimate user at source-fanout = 1, which is exactly why the
    account_aware detector never false-positives on them.
    Env: TARGET_HOST, TARGET_PORT, SRC_IPS (comma list), BIND_SOURCE=1.
    Standalone (no env) it fakes per-user IPs via X-Forwarded-For.
"""

import http.client
import json
import os
import random
import sys
import threading
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(BASE_DIR, "accounts.json")

TARGET_HOST = os.environ.get("TARGET_HOST", "127.0.0.1")
TARGET_PORT = int(os.environ.get("TARGET_PORT", "5000"))
BIND_SOURCE = os.environ.get("BIND_SOURCE", "0") == "1"

# --- tunables -----------------------------------------------------------
SECONDS_PER_SIM_HOUR = 25
SIM_DURATION_SECONDS = 24 * SECONDS_PER_SIM_HOUR   # 600s: one full compressed day
START_SIM_HOUR = 8
BASE_LOGINS_PER_USER_PER_DAY = 16
TYPO_PROBABILITY = 0.08
FORGOT_PASSWORD_PROBABILITY = 0.03
FORGOT_PASSWORD_MAX_GUESSES = 3
FORGOT_PASSWORD_GIVES_UP_PROB = 0.25

HOURLY_WEIGHTS = [
    0.05, 0.03, 0.02, 0.02, 0.03, 0.08,
    0.25, 0.60, 0.90, 1.00, 0.95, 0.90,
    0.85, 0.80, 0.95, 1.00, 0.90, 0.70,
    0.55, 0.40, 0.30, 0.20, 0.12, 0.08,
]
# --------------------------------------------------------------------------


def load_accounts():
    if not os.path.exists(ACCOUNTS_FILE):
        sys.exit("[traffic] missing {}".format(ACCOUNTS_FILE))
    with open(ACCOUNTS_FILE, "r") as f:
        data = json.load(f)
    accounts = data.get("accounts", [])
    if not accounts:
        sys.exit("[traffic] {} has no accounts to simulate".format(ACCOUNTS_FILE))
    return accounts


def source_ips(n):
    """One real source IP per user. Lab sets SRC_IPS; standalone fakes them."""
    env = os.environ.get("SRC_IPS", "").strip()
    if env:
        return [ip.strip() for ip in env.split(",") if ip.strip()]
    return ["192.168.1.{}".format(i + 1) for i in range(n)]


def sim_hour(elapsed_seconds):
    return int((START_SIM_HOUR + elapsed_seconds / SECONDS_PER_SIM_HOUR) % 24)


def typo(password):
    if not password:
        return password
    i = random.randrange(len(password))
    chars = list(password)
    chars[i] = random.choice("abcdefghijklmnopqrstuvwxyz0123456789")
    return "".join(chars)


def plausible_wrong_guess(correct_password):
    if random.random() < 0.5:
        return typo(correct_password)
    return correct_password[:-1] if len(correct_password) > 1 else correct_password + "!"


def do_login(username, password, ip):
    headers = {"Content-Type": "application/json", "X-Sim-Source": "benign"}
    if BIND_SOURCE:
        conn = http.client.HTTPConnection(
            TARGET_HOST, TARGET_PORT, timeout=2, source_address=(ip, 0)
        )
    else:
        conn = http.client.HTTPConnection(TARGET_HOST, TARGET_PORT, timeout=2)
        headers["X-Forwarded-For"] = ip
    try:
        body = json.dumps({"username": username, "password": password})
        conn.request("POST", "/login", body=body, headers=headers)
        resp = conn.getresponse()
        resp.read()
    except OSError as e:
        print("[traffic] request failed for {}: {}".format(username, e))
    finally:
        conn.close()


def user_session(username, correct_password, home_ip, stop_at):
    base_interval = SIM_DURATION_SECONDS / BASE_LOGINS_PER_USER_PER_DAY

    while time.time() < stop_at:
        elapsed = time.time() - (stop_at - SIM_DURATION_SECONDS)
        weight = HOURLY_WEIGHTS[sim_hour(elapsed)]
        weight = max(weight, 0.01)

        wait = random.expovariate(1.0 / (base_interval / weight))
        time.sleep(min(wait, max(stop_at - time.time(), 0)))

        if time.time() >= stop_at:
            break

        roll = random.random()
        if roll < FORGOT_PASSWORD_PROBABILITY:
            remembered = random.random() > FORGOT_PASSWORD_GIVES_UP_PROB
            guesses = random.randint(1, FORGOT_PASSWORD_MAX_GUESSES)
            for _ in range(guesses):
                do_login(username, plausible_wrong_guess(correct_password), home_ip)
                time.sleep(random.uniform(1, 3))
            if remembered:
                do_login(username, correct_password, home_ip)
        elif roll < FORGOT_PASSWORD_PROBABILITY + TYPO_PROBABILITY:
            do_login(username, typo(correct_password), home_ip)
            time.sleep(random.uniform(0.5, 1.5))
            do_login(username, correct_password, home_ip)
        else:
            do_login(username, correct_password, home_ip)


def run_traffic():
    accounts = load_accounts()
    ips = source_ips(len(accounts))
    print("[traffic] target {}:{}, bind_source={}".format(TARGET_HOST, TARGET_PORT, BIND_SOURCE))
    print(("[traffic] {} accounts, running {}s " "from simulated hour {}:00").format(len(accounts), SIM_DURATION_SECONDS, START_SIM_HOUR))

    stop_at = time.time() + SIM_DURATION_SECONDS
    threads = []
    for i, entry in enumerate(accounts):
        home_ip = ips[i % len(ips)]
        t = threading.Thread(
            target=user_session,
            args=(entry["username"], entry["password"], home_ip, stop_at),
            daemon=True,
        )
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    print("[traffic] done")


if __name__ == "__main__":
    run_traffic()
