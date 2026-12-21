#!/usr/bin/env python3
"""
detector.py -- server-side DHCP starvation detector for the dhcp-starvation lab.

Runs on the DHCP server.  Follows the dnsmasq transaction log and, over a
sliding time window, computes behavioural features and scores them against a
threshold.  When the score crosses the threshold it writes an alert; on
benign traffic it stays silent.

    sudo python3 detector.py                      # follow the live log, alert on starvation
    sudo python3 detector.py --verbose            # also print per-window feature lines
    sudo python3 detector.py --csv windows.csv    # also write one row per window (live or replay)
    sudo python3 detector.py --once FILE          # offline SLIDING replay of a saved log
    sudo python3 detector.py --once FILE --csv out.csv   # replay + per-window CSV for scoring

Behavioural features only -- the detector never looks at the MAC OUI/prefix
(02:aa vs 02:bb), hostnames, or any other ground-truth label.  Those exist
only for scoring the detector (TP/FP/TN/FN) outside this program.  The
signals here are exactly the starvation signature:

    req_rate      client requests (DISCOVER+REQUEST) per window
    unique_chaddr distinct client hardware addresses in the window
    new_chaddr    chaddrs never seen in any previous window
    entropy       Shannon entropy (bits) of the chaddr distribution
    pool_util     fraction of the address pool currently leased

Each feature that exceeds its threshold contributes one point; an alert is
raised when the score reaches --score (default 3 of 5).  The three count
thresholds (rate, unique, new) are NOT preset: the student chooses them in
detector.conf after observing the benign baseline and the attack.  Until a
threshold is set it stays effectively infinite, so that feature never fires
and the detector is silent out of the box -- tuning it is the lab task.  The
entropy and pool-utilisation thresholds are fixed, and all are overridable on
the command line.

Offline replay (--once) is a FAITHFUL sliding replay, not a single verdict:
it parses the real dnsmasq timestamp on each line, advances a synthetic clock
by --tick, and scores every window across the whole log -- exactly as the live
detector would have.  Pool utilisation is reconstructed over time from the
DHCPACK/DHCPRELEASE lines in the log, so all five features stay meaningful
and the score stays out of 5, identical to the live path.  With --csv this
produces the per-window time series the experimental evaluation scores.
"""
import argparse
import datetime
import math
import os
import re
import sys
import time
from collections import deque

DEFAULT_LOG = "/var/log/dnsmasq.log"
DEFAULT_LEASES = "/var/lib/misc/dnsmasq.leases"
DEFAULT_ALERTLOG = "/var/log/detector_alerts.log"

# A client request carries a chaddr we care about: DISCOVER and REQUEST are
# the client->server messages.  OFFER/ACK are server->client and are ignored
# for the request features (ACK/RELEASE are used only to track the lease pool).
REQ_RE = re.compile(r"DHCP(DISCOVER|REQUEST)\(")
ACK_RE = re.compile(r"DHCPACK\(")
REL_RE = re.compile(r"DHCPRELEASE\(")
MAC_RE = re.compile(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})")
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# dnsmasq (file logging) prefixes each line with a syslog-style local timestamp
# with no year, e.g. "Dec 20 00:21:33 dnsmasq-dhcp[123]: ...".  The day may be
# space-padded ("Dec  5 ...").
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}
TS_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")


def lab_defaults():
    """Read per-student parameter values that fixlocal.sh wrote into a
    `lab_defaults` file beside this script.  Returns {} when absent, so the
    built-in defaults still apply when run outside the parameterized lab."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab_defaults")
    d = {}
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    d[k.strip()] = v.strip()
    except OSError:
        pass
    return d


def _int(d, key, fallback):
    try:
        return int(d[key])
    except (KeyError, ValueError):
        return fallback


# The three count thresholds are student-tuned (see detector.conf).  An unset
# threshold is treated as UNSET (effectively infinite) so its feature never
# fires and the detector stays silent until the student configures it.
UNSET = 10**9


def student_config():
    """Read the student-tuned count thresholds from `detector.conf` beside this
    script.  Blank or missing values are omitted (left unset)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "detector.conf")
    d = {}
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    v = v.strip()
                    if v != "":
                        d[k.strip()] = v
    except OSError:
        pass
    return d


def _thr_text(v):
    """Human-readable threshold for --help: 'unset' when effectively infinite."""
    return "unset" if v >= UNSET else str(v)


def shannon_entropy(counts):
    """Shannon entropy in bits of a frequency distribution."""
    total = sum(counts)
    if total <= 0:
        return 0.0
    h = 0.0
    for c in counts:
        if c > 0:
            p = c / total
            h -= p * math.log2(p)
    return h


def lease_count(path):
    try:
        with open(path) as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def parse_event(line):
    """Return the client chaddr for a DISCOVER/REQUEST line, else None."""
    if not REQ_RE.search(line):
        return None
    m = MAC_RE.search(line.lower())
    return m.group(1) if m else None


def parse_time(line, year=None):
    """Parse the dnsmasq syslog-style timestamp at the start of a log line into
    a POSIX timestamp (local time).  The log has no year, so assume the current
    one unless told otherwise.  Returns None if the line has no timestamp."""
    m = TS_RE.match(line)
    if not m:
        return None
    mon = _MONTHS.get(m.group(1))
    if mon is None:
        return None
    if year is None:
        year = time.localtime().tm_year
    try:
        dt = datetime.datetime(year, mon, int(m.group(2)),
                               int(m.group(3)), int(m.group(4)), int(m.group(5)))
        return dt.timestamp()
    except ValueError:
        return None


class Detector:
    def __init__(self, args):
        self.a = args
        self.events = deque()          # (arrival_time, chaddr)
        self.seen = set()              # every chaddr observed so far (for new_chaddr)
        self.alerting = False          # edge-trigger so each episode logs once
        self.first_alert_t = None
        self.csv_fh = open(args.csv, "w") if getattr(args, "csv", None) else None
        self.csv_header = False

    def close(self):
        if self.csv_fh:
            self.csv_fh.close()
            self.csv_fh = None

    def score_window(self, now, leased):
        """Evict events older than the window, then compute the five behavioural
        features for the window ending at `now` given `leased` active leases.
        Updates the seen-set (after computing new_chaddr).  Returns a feature
        dict.  Shared by the live and replay paths so scoring is identical."""
        horizon = now - self.a.window
        while self.events and self.events[0][0] < horizon:
            self.events.popleft()

        chaddrs = [c for _, c in self.events]
        req_rate = len(chaddrs)
        counts = {}
        for c in chaddrs:
            counts[c] = counts.get(c, 0) + 1
        unique = len(counts)
        new = sum(1 for c in counts if c not in self.seen)
        entropy = shannon_entropy(list(counts.values()))
        pool_util = leased / self.a.pool_size if self.a.pool_size else 0.0

        score = 0
        reasons = []
        if req_rate >= self.a.min_rate:
            score += 1; reasons.append("rate=%d" % req_rate)
        if unique >= self.a.min_unique:
            score += 1; reasons.append("unique=%d" % unique)
        if new >= self.a.min_new:
            score += 1; reasons.append("new=%d" % new)
        if entropy >= self.a.min_entropy:
            score += 1; reasons.append("H=%.2f" % entropy)
        if pool_util >= self.a.min_util:
            score += 1; reasons.append("util=%.2f" % pool_util)

        # Mark these chaddrs seen only AFTER computing new_chaddr for the window.
        self.seen.update(counts.keys())

        return {"req_rate": req_rate, "unique": unique, "new": new,
                "entropy": entropy, "pool_util": pool_util, "leased": leased,
                "score": score, "reasons": reasons}

    def handle(self, now, f):
        """Report one scored window: optional verbose line, optional CSV row,
        and edge-triggered ALERT/CLEARED transitions."""
        feat = ("rate=%d unique=%d new=%d H=%.2f util=%.2f -> score=%d/5"
                % (f["req_rate"], f["unique"], f["new"], f["entropy"],
                   f["pool_util"], f["score"]))
        if self.a.verbose:
            print("%s %s" % (time.strftime("%H:%M:%S", time.localtime(now)), feat),
                  flush=True)
        self.emit_csv(now, f)

        if f["score"] >= self.a.score:
            if not self.alerting:
                self.alerting = True
                self.first_alert_t = now
                self.log("%s ALERT possible DHCP starvation: score=%d/5 [%s] %s"
                         % (ts(now), f["score"], ",".join(f["reasons"]), feat))
        else:
            if self.alerting:
                self.alerting = False
                self.log("%s CLEARED after %.0fs (%s)"
                         % (ts(now), now - self.first_alert_t, feat))

    def evaluate(self, now):
        """Live path: score the current window using the on-disk lease file."""
        f = self.score_window(now, lease_count(self.a.leases))
        self.handle(now, f)

    def emit_csv(self, now, f):
        if not self.csv_fh:
            return
        if not self.csv_header:
            self.csv_fh.write("time,epoch,req_rate,unique,new,entropy,"
                              "pool_util,leased,score,alert\n")
            self.csv_header = True
        alert = 1 if f["score"] >= self.a.score else 0
        self.csv_fh.write("%s,%.3f,%d,%d,%d,%.4f,%.4f,%d,%d,%d\n" % (
            time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now)), now,
            f["req_rate"], f["unique"], f["new"], f["entropy"],
            f["pool_util"], f["leased"], f["score"], alert))
        self.csv_fh.flush()

    def log(self, msg):
        print(msg, flush=True)
        try:
            with open(self.a.alert_log, "a") as fh:
                fh.write(msg + "\n")
        except OSError as e:
            print("WARN cannot write alert log: %s" % e, flush=True)

    def run_follow(self):
        # Follow the log like `tail -f`, starting at its current end.
        path = self.a.log
        while not os.path.exists(path):
            time.sleep(0.5)
        fh = open(path)
        fh.seek(0, os.SEEK_END)
        last_eval = time.time()
        print("detector following %s (window=%ss, score>=%d/5)"
              % (path, self.a.window, self.a.score), flush=True)
        while True:
            line = fh.readline()
            if line:
                chaddr = parse_event(line)
                if chaddr:
                    self.events.append((time.time(), chaddr))
            else:
                time.sleep(0.2)
            now = time.time()
            if now - last_eval >= self.a.tick:
                self.evaluate(now)
                last_eval = now

    def run_replay(self, path):
        """Offline: faithful sliding replay of a saved dnsmasq log.

        Parses the real per-line timestamp, then steps a synthetic clock from
        the first to the last event in --tick increments, scoring the window at
        each tick exactly as the live detector would.  Pool utilisation is
        reconstructed over time from DHCPACK (lease granted) and DHCPRELEASE
        (lease freed) lines.  Emits per-window output via --verbose and/or
        --csv, plus a one-line summary.  Returns a process exit code."""
        requests = []            # (t, chaddr)  -- DISCOVER/REQUEST
        leases = []              # (t, +1/0, ip) -- ACK adds, RELEASE removes
        try:
            fh = open(path)
        except OSError as e:
            print("cannot open %s: %s" % (path, e), file=sys.stderr)
            return 1
        with fh:
            for line in fh:
                t = parse_time(line)
                if t is None:
                    continue
                chaddr = parse_event(line)
                if chaddr is not None:
                    requests.append((t, chaddr))
                elif ACK_RE.search(line):
                    m = IP_RE.search(line)
                    if m:
                        leases.append((t, 1, m.group(1)))
                elif REL_RE.search(line):
                    m = IP_RE.search(line)
                    if m:
                        leases.append((t, 0, m.group(1)))

        if not requests and not leases:
            print("replay: no timestamped DHCP events found in %s" % path)
            return 0

        requests.sort()
        leases.sort()
        all_t = [t for t, _ in requests] + [t for t, _, _ in leases]
        t0, t_end = min(all_t), max(all_t)

        leased = set()
        ri = li = 0
        n_win = n_alert = 0
        first_alert = None
        now = t0
        # Run one window past the last event so a trailing episode can CLEAR.
        while now <= t_end + self.a.window:
            while ri < len(requests) and requests[ri][0] <= now:
                self.events.append(requests[ri])
                ri += 1
            while li < len(leases) and leases[li][0] <= now:
                _, op, ip = leases[li]
                if op:
                    leased.add(ip)
                else:
                    leased.discard(ip)
                li += 1
            f = self.score_window(now, len(leased))
            self.handle(now, f)
            n_win += 1
            if f["score"] >= self.a.score:
                n_alert += 1
                if first_alert is None:
                    first_alert = now
            now += self.a.tick

        fa = ts(first_alert) if first_alert is not None else "none"
        print("replay: %d windows over %.0fs, %d alerting (score>=%d/5); "
              "first alert: %s" % (n_win, t_end - t0, n_alert, self.a.score, fa),
              flush=True)
        return 0


def ts(now):
    """Human-readable local timestamp for a POSIX time (live or replayed)."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))


def main():
    # Defaults come from the per-student parameters (fixlocal.sh -> lab_defaults)
    # when present, so the detector adapts to ANY instance; explicit flags still
    # override, and the hardcoded fallbacks apply outside the parameterized lab.
    D = lab_defaults()
    pool_size = _int(D, "POOL_SIZE", 50)
    # The three count thresholds are the student's to tune in detector.conf
    # (the lab task).  Unset -> UNSET (infinite), so the feature never fires and
    # the detector stays silent until the student configures it.
    C = student_config()
    min_rate = _int(C, "MIN_RATE", UNSET)
    min_unique = _int(C, "MIN_UNIQUE", UNSET)
    min_new = _int(C, "MIN_NEW", UNSET)

    p = argparse.ArgumentParser(description="Server-side DHCP starvation detector")
    p.add_argument("--log", default=DEFAULT_LOG, help="dnsmasq log to follow")
    p.add_argument("--leases", default=DEFAULT_LEASES, help="dnsmasq lease file")
    p.add_argument("--alert-log", default=DEFAULT_ALERTLOG, help="where alerts are written")
    p.add_argument("--once", metavar="FILE", help="sliding replay of a saved log, then exit")
    p.add_argument("--csv", metavar="FILE", help="write one row per window (features+verdict)")
    p.add_argument("--window", type=float, default=10.0, help="sliding window seconds (default 10)")
    p.add_argument("--tick", type=float, default=2.0, help="evaluation interval seconds (default 2)")
    p.add_argument("--pool-size", type=int, default=pool_size, help="DHCP pool size (default %d)" % pool_size)
    # Per-window count thresholds: student-tuned in detector.conf (unset until then).
    p.add_argument("--min-rate", type=int, default=min_rate, help="req/window to flag rate (detector.conf: %s)" % _thr_text(min_rate))
    p.add_argument("--min-unique", type=int, default=min_unique, help="unique chaddrs to flag (detector.conf: %s)" % _thr_text(min_unique))
    p.add_argument("--min-new", type=int, default=min_new, help="new chaddrs to flag (detector.conf: %s)" % _thr_text(min_new))
    p.add_argument("--min-entropy", type=float, default=4.0, help="entropy bits to flag (default 4.0)")
    p.add_argument("--min-util", type=float, default=0.8, help="pool utilisation to flag (default 0.8)")
    p.add_argument("--score", type=int, default=3, help="points (of 5) to raise an alert (default 3)")
    p.add_argument("--verbose", action="store_true", help="print every window's features")
    args = p.parse_args()

    # Ensure the alert log exists so automated assessment can always collect it
    # (it stays empty until an alert fires).
    try:
        open(args.alert_log, "a").close()
    except OSError:
        pass

    det = Detector(args)
    try:
        if args.once:
            return det.run_replay(args.once)
        det.run_follow()
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        det.close()


if __name__ == "__main__":
    sys.exit(main())
