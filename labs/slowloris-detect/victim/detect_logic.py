"""Pure connection-state logic for the Slowloris detector.

Kept free of Scapy so it can be unit-tested on any host. detector.py feeds
packets in and applies the labels this module returns.

A request is complete only when the reassembled header buffer contains the
blank line (CRLF CRLF). That sequence is often split across TCP packets for
the honest-slow client, so per-packet search is not enough.
"""


class FlowTable(object):
    def __init__(self, buf_limit=8192):
        self.buf_limit = buf_limit
        # (src, sport) -> {"buf": bytes, "start": float, "complete": bool}
        self.flows = {}
        # src -> how many requests from this source have completed
        self.completed = {}

    def on_packet(self, src, sport, payload, flags, now):
        key = (src, sport)
        if flags & 0x02:  # SYN: new connection (may also carry data)
            self.flows[key] = {
            "buf": b"", "start": now, "complete": False, "bytes": 0, "seeded": False}
        flow = self.flows.get(key)
        if flow is None:
            flow = {
                "buf": b"", "start": now, "complete": False, "bytes": 0, "seeded": False}
            self.flows[key] = flow
        if payload and not flow["complete"]:
            flow["bytes"] = flow.get("bytes", 0) + len(payload)
            buf = flow["buf"] + payload
            if len(buf) > self.buf_limit:
                buf = buf[-self.buf_limit:]
            flow["buf"] = buf
            if b"\r\n\r\n" in buf:
                flow["complete"] = True
                self.completed[src] = self.completed.get(src, 0) + 1
        if flags & 0x01 or flags & 0x04:  # FIN or RST
            self.flows.pop(key, None)

    def aged_incomplete(self, now, slow_seconds):
        """Return (counts, oldest_start, mean_byte_rate).

        mean_byte_rate is bytes/second averaged over aged incomplete flows.
        A Slowloris drip stays far below a source that is shoving bytes.
        """
        counts = {}
        oldest = {}
        rate_sum = {}
        for (src, _sport), flow in self.flows.items():
            if flow["complete"]:
                continue
            age = now - flow["start"]
            if age < slow_seconds:
                continue
            counts[src] = counts.get(src, 0) + 1
            prev = oldest.get(src)
            if prev is None or flow["start"] < prev:
                oldest[src] = flow["start"]
            rate_sum[src] = rate_sum.get(src, 0.0) + (flow.get("bytes", 0) / age)
        rates = {}
        for src, total in rate_sum.items():
            rates[src] = total / counts[src]
        return counts, oldest, rates

    def origin_for(self, src):
        """observed if every aged flow was sniffed; seeded if any was pre-existing."""
        saw = False
        seeded = False
        for (one, _sport), flow in self.flows.items():
            if one != src or flow.get("complete"):
                continue
            saw = True
            if flow.get("seeded"):
                seeded = True
        if not saw:
            return "unknown"
        return "seeded" if seeded else "observed"


def classify(aged_incomplete, completed, conc_threshold,
             byte_rates=None, max_byte_rate=None):
    """Return {src: 'DETECTED'|'BENIGN'} for sources we can judge.

    DETECTED requires many connections incomplete past slow_seconds. When
    byte_rates and max_byte_rate are given, those connections must also be
    slow (mean bytes/second at or below max_byte_rate). A fast incomplete
    flood is not Slowloris. Otherwise a source that has finished at least
    one request is BENIGN. Silence returns nothing.
    """
    labels = {}
    sources = set(aged_incomplete) | set(completed)
    check_rate = byte_rates is not None and max_byte_rate is not None
    for src in sources:
        aged = aged_incomplete.get(src, 0)
        done = completed.get(src, 0)
        slow_enough = True
        if check_rate:
            slow_enough = byte_rates.get(src, 0.0) <= max_byte_rate
        if aged >= conc_threshold and slow_enough:
            labels[src] = "DETECTED"
        elif done >= 1:
            labels[src] = "BENIGN"
    return labels
