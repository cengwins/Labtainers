#!/usr/bin/env python3
"""
mqtt_ids.py  --  stateful, protocol-aware MQTT intrusion detector.

Runs on the IDS host, which receives a mirror of the whole IoT LAN through the
Labtainers network tap. It parses MQTT 3.1.1 control packets straight off the
wire (no broker cooperation, no off-the-shelf IDS), keeps per-connection and
per-ClientId state, and raises timestamped alerts for five behaviours that
legitimate operators and devices do not exhibit:

  R1  scope abuse        SUBSCRIBE to '#' or '$SYS/#'      -> recon/eavesdrop
  R2  command injection  PUBLISH to a *.../cmd topic from a client whose
                         ClientId is not the authorized operator dashboard
  R3  ClientId collision same ClientId connecting from a second source IP, or
                         rapid reconnect churn                -> session takeover
  R4  rate anomaly       per-source MQTT packet rate over the configured
                         sliding-window threshold              -> flooding DoS
  R5  protocol anomaly   malformed / reserved / oversized MQTT packets

Design note: the only configuration is *behavioural* (an operator ClientId
prefix, a command-topic suffix and a rate threshold). No source IP is
hard-coded, so the detector keeps working under the lab's per-student
randomization of the attacker and operator addresses.

Input modes (every packet is timestamped with its own capture time, so the
rate/churn windows and detection delay are the same live or offline):
  mqtt_ids.py --follow <path>   live: stream a growing pcap / FIFO fed from the
                                Labtainers tap (/taps/*.pcap, see lab/run_ids.sh)
  mqtt_ids.py --pcap <file>     offline: one-shot replay of a static capture
  mqtt_ids.py                   sniff tcp/1883 on the first local interface

Student-written for CENG519 term project.
"""
import os
import sys
import time
import struct
import collections

from scapy.all import sniff, PcapReader, TCP, IP, Raw

LAB = "/home/ubuntu/lab"
ALERTS = "/var/labresult/ids_alerts.log"
EVENTS = "/home/ubuntu/ids_events.log"   # every parsed MQTT packet (ground use)


def read_conf(path):
    d = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    d[k.strip()] = v.strip()
    except FileNotFoundError:
        pass
    return d


CONF = read_conf(os.path.join(LAB, "ids.conf"))
RATE_THRESH = int(CONF.get("RATE_THRESH", "60"))      # packets / second / src
OP_PREFIX = CONF.get("OPERATOR_CID_PREFIX", "op-dashboard")
CMD_SUFFIX = CONF.get("COMMAND_SUFFIX", "/cmd")
WINDOW = 1.0            # sliding window (s) for the rate rule
CHURN_WINDOW = 10.0     # window for reconnect-churn detection
CHURN_LIMIT = 4         # CONNECTs with same ClientId within CHURN_WINDOW
DEDUP = 4.0             # seconds to suppress duplicate (rule, src) alerts

PKT_NAMES = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK",
             8: "SUBSCRIBE", 9: "SUBACK", 12: "PINGREQ", 13: "PINGRESP",
             14: "DISCONNECT"}

# ---- state -----------------------------------------------------------------
conn_cid = {}                                   # (ip,sport) -> clientid
cid_owner = {}                                  # clientid -> (ip, last_ts)
cid_home = {}                                   # clientid -> first ip seen
cid_connects = collections.defaultdict(list)    # clientid -> [ts,...]
recon_srcs = set()                              # srcs that already did R1
rate_hist = collections.defaultdict(collections.deque)  # ip -> deque[ts]
last_alert = {}                                 # (rule,src) -> ts
alert_counts = collections.defaultdict(int)     # rule -> count


def _ev(msg):
    with open(EVENTS, "a") as f:
        f.write("%.3f %s\n" % (time.time(), msg))


def alert(rule, src, cid, detail, now):
    key = (rule, src)
    if now - last_alert.get(key, 0) < DEDUP:
        return
    last_alert[key] = now
    alert_counts[rule] += 1
    ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now))
    line = "%s %.3f RULE=%s SRC=%s CID=%s DETAIL=%s" % (
        ts, now, rule, src, cid or "-", detail)
    with open(ALERTS, "a") as f:
        f.write(line + "\n")
    print("[ALERT] " + line)


# ---- MQTT parsing ----------------------------------------------------------
def decode_remlen(buf, i):
    """Return (remaining_length, new_index) or (None, None) if incomplete."""
    mult = 1
    val = 0
    for _ in range(4):
        if i >= len(buf):
            return None, None
        b = buf[i]
        i += 1
        val += (b & 0x7F) * mult
        if not (b & 0x80):
            return val, i
        mult *= 128
    return None, None


def parse_packets(payload, src, sport, dst, dport, now):
    """Walk one TCP payload that may hold several MQTT control packets."""
    i = 0
    n = len(payload)
    to_broker = (dport == 1883)
    while i < n:
        b0 = payload[i]
        ptype = (b0 >> 4) & 0x0F
        flags = b0 & 0x0F
        remlen, j = decode_remlen(payload, i + 1)
        if remlen is None:
            return
        body = payload[j:j + remlen]
        end = j + remlen
        # ---- R5 protocol anomaly ----
        if ptype == 0 or ptype == 15:
            alert("R5", src, conn_cid.get((src, sport)),
                  "reserved/invalid packet type %d" % ptype, now)
        elif len(body) < remlen:
            alert("R5", src, conn_cid.get((src, sport)),
                  "truncated/oversized packet type=%d claims=%d got=%d" %
                  (ptype, remlen, len(body)), now)

        name = PKT_NAMES.get(ptype, "T%d" % ptype)
        _ev("%s src=%s:%d dst=%s:%d len=%d" % (name, src, sport, dst, dport, remlen))

        # ---- rate accounting (client->broker packets) ----
        if to_broker:
            dq = rate_hist[src]
            dq.append(now)
            while dq and now - dq[0] > WINDOW:
                dq.popleft()
            if len(dq) > RATE_THRESH:
                alert("R4", src, conn_cid.get((src, sport)),
                      "rate %d pkt/%.0fs > threshold %d (flooding)" %
                      (len(dq), WINDOW, RATE_THRESH), now)

        try:
            if ptype == 1 and to_broker:        # CONNECT
                _handle_connect(body, src, sport, now)
            elif ptype == 8 and to_broker:      # SUBSCRIBE
                _handle_subscribe(body, src, sport, now)
            elif ptype == 3 and to_broker:      # PUBLISH (from a client)
                _handle_publish(body, flags, src, sport, now)
        except (struct.error, IndexError):
            alert("R5", src, conn_cid.get((src, sport)),
                  "malformed %s body" % name, now)

        if remlen == 0:
            i = j
        else:
            i = end


def _get_str(body, i):
    (ln,) = struct.unpack_from("!H", body, i)
    i += 2
    s = body[i:i + ln].decode(errors="replace")
    return s, i + ln


def _handle_connect(body, src, sport, now):
    # variable header: protocol name, level, flags, keepalive
    name, i = _get_str(body, 0)
    i += 1          # protocol level
    i += 1          # connect flags
    i += 2          # keepalive
    cid, i = _get_str(body, i)
    conn_cid[(src, sport)] = cid
    _ev("CONNECT clientid=%s src=%s" % (cid, src))
    # ---- R3 ClientId collision / churn ----
    # The device that first used a ClientId reconnecting after being evicted
    # is the victim reclaiming its session, not a second takeover.
    home = cid_home.setdefault(cid, src)
    prev = cid_owner.get(cid)
    if prev and prev[0] != src and src != home and (now - prev[1]) < 60:
        alert("R3", src, cid,
              "ClientId '%s' now from %s, was active from %s (takeover)" %
              (cid, src, prev[0]), now)
    cid_owner[cid] = (src, now)
    hist = cid_connects[cid]
    hist.append(now)
    while hist and now - hist[0] > CHURN_WINDOW:
        hist.pop(0)
    if len(hist) >= CHURN_LIMIT and src != home:
        alert("R3", src, cid,
              "ClientId '%s' reconnect churn: %d connects/%.0fs" %
              (cid, len(hist), CHURN_WINDOW), now)


def _handle_subscribe(body, src, sport, now):
    i = 2           # packet identifier
    cid = conn_cid.get((src, sport))
    while i < len(body):
        topic, i = _get_str(body, i)
        i += 1      # requested QoS
        if topic == "#" or topic.startswith("$SYS") or topic in ("+/#", "#/#") \
                or topic.startswith("#"):
            recon_srcs.add(src)
            alert("R1", src, cid,
                  "scope-abusing SUBSCRIBE '%s' (recon/eavesdrop)" % topic, now)


def _handle_publish(body, flags, src, sport, now):
    topic, i = _get_str(body, 0)
    qos = (flags >> 1) & 0x03
    cid = conn_cid.get((src, sport))
    if topic.endswith(CMD_SUFFIX):
        authorized = bool(cid) and cid.startswith(OP_PREFIX)
        if not authorized:
            conf = "high" if src in recon_srcs else "medium"
            alert("R2", src, cid,
                  "unauthorized PUBLISH to command topic '%s' "
                  "(cid=%s, confidence=%s)" % (topic, cid or "none", conf), now)


# ---- capture ---------------------------------------------------------------
def handle(pkt):
    if not (pkt.haslayer(TCP) and pkt.haslayer(IP) and pkt.haslayer(Raw)):
        return
    ip = pkt[IP]
    tcp = pkt[TCP]
    payload = bytes(pkt[Raw].load)
    if not payload:
        return
    now = float(pkt.time)
    parse_packets(payload, ip.src, tcp.sport, ip.dst, tcp.dport, now)


def replay(path):
    """One-shot replay of a static capture, streamed packet by packet."""
    with open(path, "rb") as f:
        for pkt in PcapReader(f):
            handle(pkt)


def follow(path):
    """Process a pcap that is still being written (growing file or FIFO)."""
    # PcapReader gets an open file object: given a path, some scapy versions
    # probe it for gzip and reopen it, which loses bytes on a FIFO.
    f = open(path, "rb")
    reader = PcapReader(f)
    seekable = f.seekable()
    while True:
        pos = f.tell() if seekable else None
        try:
            pkt = next(reader)
        except (StopIteration, EOFError):
            if seekable:
                f.seek(pos)         # drop a half-written record, re-read it
            time.sleep(0.3)
            continue
        handle(pkt)
        sys.stdout.flush()


def pick_iface():
    for line in os.popen("ip -o -4 addr show").read().splitlines():
        f = line.split()
        if len(f) >= 2 and f[1] != "lo":
            return f[1]
    return "eth0"


def main():
    open(ALERTS, "w").close()
    open(EVENTS, "w").close()
    if "--pcap" in sys.argv:
        pcap = sys.argv[sys.argv.index("--pcap") + 1]
        print("IDS offline: replaying %s (thresh=%d)" % (pcap, RATE_THRESH))
        replay(pcap)
    elif "--follow" in sys.argv:
        path = sys.argv[sys.argv.index("--follow") + 1]
        print("IDS live on tap capture %s: thresh=%d op_prefix=%s cmd_suffix=%s"
              % (path, RATE_THRESH, OP_PREFIX, CMD_SUFFIX))
        sys.stdout.flush()
        follow(path)
    else:
        iface = pick_iface()
        print("IDS live on %s: thresh=%d op_prefix=%s cmd_suffix=%s" %
              (iface, RATE_THRESH, OP_PREFIX, CMD_SUFFIX))
        sniff(iface=iface, filter="tcp port 1883", prn=handle, store=False)
    print("alert summary:", dict(alert_counts))


if __name__ == "__main__":
    main()
