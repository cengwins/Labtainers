"""Compare three rules on recorded intervals."""
import json
from pathlib import Path
from urllib.request import urlopen
port = int(Path('/etc/review-port').read_text())
with urlopen('http://10.93.52.10:%d/intervals.json' % port, timeout=5) as response:
    rows = json.load(response)
if len(rows) != 5170:
    raise ValueError("Incomplete archive")
for title, cutoff, check in [('Baseline',200,False), ('Lower threshold',50,False), ('Handshake',50,True)]:
    counts = dict(TP=0,FN=0,FP=0,TN=0)
    for starts, completed, resets, label in rows:
        unresolved = starts - completed - resets
        alert = starts >= cutoff and (not check or 2 * unresolved >= starts)
        counts[('T' if alert == label else 'F') + ('P' if alert else 'N')] += 1
    print(title, counts)
