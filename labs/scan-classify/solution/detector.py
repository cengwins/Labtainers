#!/usr/bin/env python3
"""
detector.py - port-scan detector and classifier for the scan-classify lab.

REFERENCE SOLUTION (instructor copy).  The student copy in the monitor's home
directory has the three functions marked "TODO" left empty.

The detector watches the traffic mirrored by the gateway and, for every source
IP, keeps the TCP connection attempts (SYN probes) it made recently.  Within a
sliding time window it measures

  * for every destination host: how many different ports were tried
  * for every destination port: how many different hosts were tried
  * which share of the attempts failed (no SYN/ACK came back)

and labels a source as

  VERTICAL    many ports on one host
  HORIZONTAL  one port on many hosts
  MIXED       many ports on several hosts

Alerts are printed and appended to an alert log, one line each:

  ALERT <time> <TYPE> src=<ip> dst=<ip|*> port=<port|*> n=<count>

Usage:
  sudo python3 detector.py                      # live, on the mirrored traffic
  python3 detector.py --pcap offline/traffic.pcap   # offline, prints OFFLINE_SCANNERS=<n>
"""
import argparse
import collections
import os
import subprocess
import sys
import time

# ---------------------------------------------------------------------------
# Tunable parameters (can also be changed on the command line)
# ---------------------------------------------------------------------------
WINDOW = 30.0        # seconds of history used for a decision
V_THRESH = 15        # distinct ports on ONE host  -> vertical evidence
H_THRESH = 10        # distinct hosts on ONE port  -> horizontal evidence
FAIL_RATIO = 0.6     # minimum share of failed attempts for a scan
LONG_WINDOW = 300.0  # second, longer window against slow scans (0 = off)

SYN, RST, ACK = 0x02, 0x04, 0x10


def _home():
    """Home of the lab user, also when started with sudo."""
    user = os.environ.get("SUDO_USER")
    if user:
        import pwd
        return pwd.getpwnam(user).pw_dir
    return os.path.expanduser("~")


HOME = _home()


class WindowStats:
    """What one source did inside one time window."""

    def __init__(self):
        self.ports_per_host = {}   # dst ip   -> set of ports tried on it
        self.hosts_per_port = {}   # dst port -> set of hosts tried on it
        self.total = 0             # number of probes in the window
        self.failed = 0            # probes that never got a SYN/ACK
        self.fail_ratio = 0.0


# ===========================================================================
# Student part 1: summarise the probes of one source
# ===========================================================================
def build_stats(probes, answered):
    """
    probes   : list of (ts, dst, port) -- connection attempts (SYNs) made by
               one source inside the current window
    answered : set of (dst, port) pairs for which a SYN/ACK was seen, i.e. the
               connection attempt succeeded
    Return a filled WindowStats object.
    """
    st = WindowStats()
    for _ts, dst, port in probes:
        st.ports_per_host.setdefault(dst, set()).add(port)
        st.hosts_per_port.setdefault(port, set()).add(dst)
        st.total += 1
        if (dst, port) not in answered:
            st.failed += 1
    # Student part 2: the failure ratio
    st.fail_ratio = fail_ratio(st.failed, st.total)
    return st


# ===========================================================================
# Student part 2: failure ratio
# ===========================================================================
def fail_ratio(failed, total):
    """Share of failed attempts, between 0.0 and 1.0 (0.0 when total is 0)."""
    if total == 0:
        return 0.0
    return failed / float(total)


# ===========================================================================
# Student part 3: classification
# ===========================================================================
def classify(st, v_thresh, h_thresh, min_fail):
    """
    Decide whether the window statistics show a scan, and of which shape.
    Return a list of alerts, each a tuple (TYPE, dst, port, n):
        ("VERTICAL",   "<dst ip>", "*",      <number of ports>)
        ("HORIZONTAL", "*",        <port>,   <number of hosts>)
        ("MIXED",      "*",        "*",      <number of probes>)
    Return [] for normal traffic.
    """
    # Normal clients mostly succeed; scans mostly hit closed ports / dead hosts.
    if st.fail_ratio < min_fail:
        return []
    v_hosts = [(dst, len(p)) for dst, p in st.ports_per_host.items() if len(p) >= v_thresh]
    h_ports = [(port, len(h)) for port, h in st.hosts_per_port.items() if len(h) >= h_thresh]

    # Many ports on several hosts is a mixed scan.  Vertical evidence on one
    # host and horizontal evidence on a port are reported separately: they are
    # usually two scans that happen to fall into the same window.
    if len(v_hosts) >= 2:
        return [("MIXED", "*", "*", st.total)]
    alerts = [("VERTICAL", dst, "*", n) for dst, n in v_hosts]
    alerts += [("HORIZONTAL", "*", port, n) for port, n in h_ports]
    return alerts


# ===========================================================================
# Framework part (given to students): state keeping, capture, alert output
# ===========================================================================
class Detector:
    def __init__(self, args, alert_path):
        self.a = args
        self.alert_path = alert_path
        self.probes = collections.defaultdict(collections.deque)  # src -> deque[(ts,dst,port)]
        self.answered = collections.defaultdict(set)              # src -> {(dst,port)}
        self.answer_ts = {}                                        # (src,dst,port) -> ts
        self.last_eval = {}
        self.last_seen = {}
        self.alerted = collections.defaultdict(set)                # src -> {alert keys}
        self.first_probe = {}                                      # src -> ts of episode start
        self.alerts = []
        self.horizon = max(args.window, args.long_window)
        self.nprobes = 0
        self.last_prune = 0.0
        self.last_flush = 0.0
        self.dirty = set()

    # --- packet input -----------------------------------------------------
    def packet(self, ts, src, dst, sport, dport, flags):
        if self.dirty and ts - self.last_flush >= 1.0:
            self.flush(ts)
        if flags & SYN and not flags & ACK:
            self._probe(ts, src, dst, dport)
        elif flags & SYN and flags & ACK:
            # answer from dst(src of this packet) to the prober (dst of this packet)
            self.answered[dst].add((src, sport))
            self.answer_ts[(dst, src, sport)] = ts

    def _probe(self, ts, src, dst, port):
        self.nprobes += 1
        last = self.last_seen.get(src)
        if last is None or ts - last > self.a.window:
            # the source was quiet for a whole window: a new episode starts
            self.alerted[src].clear()
            self.first_probe[src] = ts
        self.last_seen[src] = ts
        q = self.probes[src]
        q.append((ts, dst, port))
        while q and q[0][0] < ts - self.horizon:
            q.popleft()
        self.dirty.add(src)
        if ts - self.last_eval.get(src, 0) >= 1.0:
            self.last_eval[src] = ts
            self.dirty.discard(src)
            self.evaluate(src, ts)
        if ts - self.last_prune > 60:
            self.prune(ts)

    def flush(self, now):
        """Evaluate sources that sent probes since their last evaluation."""
        self.last_flush = now
        for src in list(self.dirty):
            if src in self.probes and self.probes[src]:
                self.last_eval[src] = now
                self.evaluate(src, now)
        self.dirty.clear()

    def prune(self, now):
        self.last_prune = now
        old = [k for k, t in self.answer_ts.items() if t < now - self.horizon]
        for k in old:
            del self.answer_ts[k]
            self.answered[k[0]].discard((k[1], k[2]))
        for src in [s for s, q in self.probes.items() if not q or q[-1][0] < now - self.horizon]:
            del self.probes[src]

    # --- decision ---------------------------------------------------------
    def evaluate(self, src, now):
        q = self.probes[src]
        windows = [self.a.window]
        if self.a.long_window and self.a.long_window > self.a.window:
            windows.append(self.a.long_window)
        start = self.first_probe.get(src, 0)   # never look back past the episode start
        for w in windows:
            recent = [p for p in q if p[0] >= max(now - w, start)]
            st = build_stats(recent, self.answered[src])
            if st is None:
                continue
            for typ, dst, port, n in classify(st, self.a.vthresh, self.a.hthresh, self.a.fail):
                key = (typ, dst, port)
                if key in self.alerted[src]:
                    continue
                self.alerted[src].add(key)
                self.emit(now, typ, src, dst, port, n)

    def emit(self, ts, typ, src, dst, port, n):
        tstr = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts))
        line = "ALERT %s %s src=%s dst=%s port=%s n=%d" % (tstr, typ, src, dst, port, n)
        delay = ts - self.first_probe.get(src, ts)
        self.alerts.append((ts, typ, src, dst, port, n, delay))
        print(line, flush=True)
        with open(self.alert_path, "a") as f:
            f.write(line + "\n")
        if os.environ.get("SUDO_UID"):  # keep the log owned by the lab user
            os.chown(self.alert_path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))


def mirror_iface():
    """Interface that holds the monitor address 10.0.0.2."""
    out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if parts[3].startswith("10.0.0.2/"):
            return parts[1]
    return None


BPF = "tcp and (tcp[tcpflags] & (tcp-syn) != 0)"


def run_live(det, iface):
    from scapy.all import sniff, IP, TCP  # noqa
    print("detector: live capture on %s, window=%.0fs long_window=%.0fs V=%d H=%d fail>=%.2f"
          % (iface, det.a.window, det.a.long_window, det.a.vthresh, det.a.hthresh, det.a.fail), flush=True)
    print("detector: alerts are appended to %s  (Ctrl-C to stop)" % det.alert_path, flush=True)

    def cb(pkt):
        if IP in pkt and TCP in pkt:
            ip, tcp = pkt[IP], pkt[TCP]
            det.packet(float(pkt.time), ip.src, ip.dst, tcp.sport, tcp.dport, int(tcp.flags))

    try:
        try:
            sniff(iface=iface, filter=BPF, prn=cb, store=False)
        except Exception as e:  # e.g. no tcpdump to compile the BPF filter
            if isinstance(e, KeyboardInterrupt):
                raise
            print("detector: kernel filter unavailable (%s), filtering in Python" % e, flush=True)
            sniff(iface=iface, prn=cb, store=False)
    except KeyboardInterrupt:
        pass
    print("detector: stopped after %d probes, %d alerts" % (det.nprobes, len(det.alerts)))


def run_pcap(det, path):
    from scapy.all import PcapReader, IP, TCP  # noqa
    n, last = 0, 0.0
    with PcapReader(path) as rd:
        for pkt in rd:
            if IP in pkt and TCP in pkt:
                ip, tcp = pkt[IP], pkt[TCP]
                det.packet(float(pkt.time), ip.src, ip.dst, tcp.sport, tcp.dport, int(tcp.flags))
                n += 1
                last = float(pkt.time)
    if n:
        det.flush(last + 1.0)
    scanners = sorted({a[2] for a in det.alerts})
    print("detector: read %d TCP packets from %s" % (n, path))
    for s in scanners:
        types = sorted({a[1] for a in det.alerts if a[2] == s})
        print("SCANNER %s %s" % (s, ",".join(types)))
    print("OFFLINE_SCANNERS=%d" % len(scanners), flush=True)


def main():
    ap = argparse.ArgumentParser(description="Port-scan detector / classifier (scan-classify lab)")
    ap.add_argument("--pcap", help="analyse a capture file instead of live traffic")
    ap.add_argument("--iface", help="capture interface (default: the one holding 10.0.0.2)")
    ap.add_argument("--alerts", help="alert log (default ~/alerts.log, or ~/offline_alerts.log with --pcap)")
    ap.add_argument("--window", type=float, default=WINDOW)
    ap.add_argument("--long-window", type=float, default=LONG_WINDOW)
    ap.add_argument("--vthresh", type=int, default=V_THRESH)
    ap.add_argument("--hthresh", type=int, default=H_THRESH)
    ap.add_argument("--fail", type=float, default=FAIL_RATIO)
    args = ap.parse_args()

    if args.pcap:
        alerts = args.alerts or os.path.join(HOME, "offline_alerts.log")
        run_pcap(Detector(args, alerts), args.pcap)
    else:
        iface = args.iface or mirror_iface()
        if not iface:
            sys.exit("cannot find the mirror interface (10.0.0.2); use --iface")
        alerts = args.alerts or os.path.join(HOME, "alerts.log")
        run_live(Detector(args, alerts), iface)


if __name__ == "__main__":
    main()
