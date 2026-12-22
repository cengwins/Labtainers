#!/usr/bin/env python3

def extract(tcp):
    urg_flag = tcp.get('flag_urg', 0)
    urg_ptr = tcp.get('urg_ptr', 0)
    reserved = tcp.get('reserved', 0)
    return {
        'urg_flag': urg_flag,
        'urg_ptr': urg_ptr,
        'reserved': reserved,
        'urg_anomaly': 1 if (urg_flag == 0 and urg_ptr != 0) else 0,
        'reserved_anomaly': 1 if reserved != 0 else 0,
    }


# Map a feature name the config can request to its key in the feature dict.
FEATURE_KEYS = {
    'urg': 'urg_anomaly',
    'reserved': 'reserved_anomaly',
}


class Decision:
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
