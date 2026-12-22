#!/usr/bin/env python3
"""Benign traffic generator with concurrent fast and honest-slow clients.

Two populations against the victim:
  * fast clients  -- ordinary complete requests, served immediately;
  * slow clients  -- legitimate clients that send a COMPLETE request slowly
                     (blank line included), imitating a weak/high-latency link.

A short timed phase runs both populations concurrently so that honest-slow
holds several sockets at once -- which is what forces the detector to use a
concurrency threshold above the honest-slow pool rather than "any slow flow".

Phases: baseline | during | after
"""

from __future__ import print_function

import os
import socket
import sys
import threading
import time

TARGET_HOST = "172.25.0.VICTIMHOST"
TARGET_PORT = LISTEN_PORT
LOG_TAG = LOGSTEM

PHASE_SECONDS = 30
FAST_WORKERS = 3
# Six concurrent honest-slow clients. Their requests stay incomplete for
# about 7.5s (five gaps) before the blank line is sent.
SLOW_WORKERS = 6
SLOW_GAP_SECONDS = 1.5
CONNECT_TIMEOUT = 3
RECV_TIMEOUT_FAST = 5
RECV_TIMEOUT_SLOW = 20
AVAIL_THRESHOLD = 60.0
# A verdict is emitted only after enough finished attempts to mean something.
# Fewer than this is INSUFFICIENT, which does not satisfy the graded markers.
MIN_FAST_SAMPLES = 10
MIN_SLOW_SAMPLES = 6

LOG_PATHS = (
    os.path.expanduser("~/benign.log"),
    os.path.expanduser("~/benign_%s.log" % LOG_TAG),
)

_lock = threading.Lock()
_stats = {
    "fast_ok": 0, "fast_fail": 0,
    "slow_ok": 0, "slow_fail": 0,
}
_stop = threading.Event()


def log(msg):
    line = "%s BENIGN %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line, flush=True)
    for path in LOG_PATHS:
        with open(path, "a") as fh:
            fh.write(line + "\n")


def _bump(key):
    with _lock:
        _stats[key] += 1


def fast_once():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(RECV_TIMEOUT_FAST)
    try:
        s.settimeout(CONNECT_TIMEOUT)
        s.connect((TARGET_HOST, TARGET_PORT))
        s.settimeout(RECV_TIMEOUT_FAST)
        req = ("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
               % TARGET_HOST)
        s.sendall(req.encode())
        resp = s.recv(64)
        ok = resp.startswith(b"HTTP/1.") and b" 2" in resp[:15]
        _bump("fast_ok" if ok else "fast_fail")
        return ok
    except socket.error:
        _bump("fast_fail")
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def slow_once():
    """Honest-slow: COMPLETE request sent line-by-line with short gaps."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(CONNECT_TIMEOUT)
        s.connect((TARGET_HOST, TARGET_PORT))
        s.settimeout(RECV_TIMEOUT_SLOW)
        # Five header lines, then the blank line. The blank line is its own
        # segment so a detector that does not reassemble TCP will miss it.
        headers = (
            b"GET / HTTP/1.1\r\n",
            b"Host: %s\r\n" % TARGET_HOST.encode(),
            b"User-Agent: honest-slow\r\n",
            b"Accept: */*\r\n",
            b"Connection: close\r\n",
        )
        for line in headers:
            if _stop.is_set():
                return False
            s.sendall(line)
            time.sleep(SLOW_GAP_SECONDS)
        if _stop.is_set():
            return False
        s.sendall(b"\r\n")
        resp = s.recv(64)
        ok = resp.startswith(b"HTTP/1.") and b" 2" in resp[:15]
        _bump("slow_ok" if ok else "slow_fail")
        return ok
    except socket.error:
        _bump("slow_fail")
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def _worker(kind):
    while not _stop.is_set():
        if kind == "fast":
            fast_once()
        else:
            slow_once()
        # Brief pause so we do not spin the CPU when the server rejects.
        time.sleep(0.05 if kind == "fast" else 0.2)


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else "baseline"
    if phase not in ("baseline", "during", "after"):
        raise SystemExit("expected baseline, during or after")
    if phase == "baseline":
        # A fresh baseline starts a new attempt. The stem identifies the
        # lab instance, so it alone cannot disambiguate repeated attempts.
        for path in LOG_PATHS:
            with open(path, "w"):
                pass
    for k in _stats:
        _stats[k] = 0
    _stop.clear()

    log("start phase=%s target=%s:%d fast_workers=%d slow_workers=%d seconds=%d"
        % (phase, TARGET_HOST, TARGET_PORT, FAST_WORKERS, SLOW_WORKERS,
           PHASE_SECONDS))

    threads = []
    for _ in range(FAST_WORKERS):
        t = threading.Thread(target=_worker, args=("fast",))
        t.daemon = True
        t.start()
        threads.append(t)
    for _ in range(SLOW_WORKERS):
        t = threading.Thread(target=_worker, args=("slow",))
        t.daemon = True
        t.start()
        threads.append(t)

    time.sleep(PHASE_SECONDS)
    _stop.set()
    for t in threads:
        t.join(timeout=RECV_TIMEOUT_SLOW + 2)

    fast_total = _stats["fast_ok"] + _stats["fast_fail"]
    slow_total = _stats["slow_ok"] + _stats["slow_fail"]
    fast_rate = (100.0 * _stats["fast_ok"] / fast_total) if fast_total else 0.0
    slow_rate = (100.0 * _stats["slow_ok"] / slow_total) if slow_total else 0.0
    overall = (100.0 * (_stats["fast_ok"] + _stats["slow_ok"])
               / (fast_total + slow_total)) if (fast_total + slow_total) else 0.0
    verdict, fast_verdict, slow_verdict = phase_verdicts(
        _stats["fast_ok"], fast_total, _stats["slow_ok"], slow_total)

    log("done phase=%s fast_success_rate=%.1f%% (%d/%d) "
        "slow_success_rate=%.1f%% (%d/%d) overall=%.1f%% stem=%s"
        % (phase, fast_rate, _stats["fast_ok"], fast_total,
           slow_rate, _stats["slow_ok"], slow_total, overall, LOG_TAG))
    # Contiguous markers for automated grading (CONTAINS-friendly).
    log("RESULT phase=%s verdict=%s" % (phase, verdict))
    log("RESULT phase=%s fast_verdict=%s" % (phase, fast_verdict))
    log("RESULT phase=%s slow_verdict=%s" % (phase, slow_verdict))


def phase_verdicts(fast_ok, fast_total, slow_ok, slow_total):
    """Return overall, fast, and slow verdicts.

    INSUFFICIENT means the sample is too small to grade. The overall verdict
    uses the combined success rate. The per-class verdicts are graded separately.
    """
    def one(ok, total, minimum):
        if total < minimum:
            return "INSUFFICIENT"
        rate = (100.0 * ok / total) if total else 0.0
        return "OK" if rate >= AVAIL_THRESHOLD else "DEGRADED"

    fast_verdict = one(fast_ok, fast_total, MIN_FAST_SAMPLES)
    slow_verdict = one(slow_ok, slow_total, MIN_SLOW_SAMPLES)
    if fast_verdict == "INSUFFICIENT" or slow_verdict == "INSUFFICIENT":
        return "INSUFFICIENT", fast_verdict, slow_verdict
    combined = fast_total + slow_total
    overall_rate = (100.0 * (fast_ok + slow_ok) / combined) if combined else 0.0
    overall = "OK" if overall_rate >= AVAIL_THRESHOLD else "DEGRADED"
    return overall, fast_verdict, slow_verdict


if __name__ == "__main__":
    main()
