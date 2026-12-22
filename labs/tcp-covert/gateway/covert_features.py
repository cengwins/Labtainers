#!/usr/bin/env python3
"""
covert_features.py  --  feature extraction + decision logic for the detector
                        (student component, self-contained module)

Kept deliberately separate from the packet-capture layer (detector.py): this
module only ever sees a parsed TCP header dict, so the same feature/decision
code could sit on top of a libpcap sniffer, an NFQUEUE, or an offline PCAP
reader without changing.  The rule set is deterministic and auditable; the very
same features could later feed a statistical classifier without changing this
interface.

Conformance facts the detector relies on (RFC 9293):
  * When the URG control flag is 0, the urgent pointer field is not significant
    and conforming senders set it to 0.  => urg_ptr != 0 while URG == 0 is anomalous.
  * The four bits following the data-offset field are reserved and MUST be sent
    as 0.                                 => reserved != 0 is anomalous.

An unmodified kernel stack (the benign host) never violates either rule, so for
benign traffic every feature below is 0/False.
"""


def extract(tcp):
    """Return a feature dict for one parsed TCP header."""
    urg_flag = tcp.get('flag_urg', 0)
    urg_ptr = tcp.get('urg_ptr', 0)
    reserved = tcp.get('reserved', 0)
    return {
        'urg_flag': urg_flag,
        'urg_ptr': urg_ptr,
        'reserved': reserved,
        # non-conformant urgent pointer (covers the urgptr and urgptr8 channels)
        'urg_anomaly': 1 if (urg_flag == 0 and urg_ptr != 0) else 0,
        # non-zero reserved bits (covers the reserved4 channel)
        'reserved_anomaly': 1 if reserved != 0 else 0,
    }


# Map a feature name the config can request to its key in the feature dict.
FEATURE_KEYS = {
    'urg': 'urg_anomaly',
    'reserved': 'reserved_anomaly',
}


class Decision:
    """Per-connection sliding-window counter of anomalous segments.

    The detector is BLIND: it does not know which field (if any) the attacker
    chose, so by default it watches every anomaly feature at once.  A connection
    is flagged once its anomalous-segment count within `window` seconds reaches
    `threshold`."""

    def __init__(self, features, threshold, window):
        self.keys = [FEATURE_KEYS[f] for f in features if f in FEATURE_KEYS]
        self.threshold = threshold
        self.window = window

    def is_anomalous(self, feats):
        return any(feats[k] for k in self.keys)

    def which(self, feats):
        hit = [name for name, k in FEATURE_KEYS.items()
               if k in self.keys and feats[k]]
        return ','.join(hit) if hit else '-'
