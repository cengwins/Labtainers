# Detector evaluation

Run `python3 labs/dns-tunnel/eval/evaluate.py /path/to/new-output` from the repository. The script uses Python 3.8+ and the standard library. It invokes the checked-in detector in batch mode. Every input is a text log generated offline.

Five scenarios use seeds 519–523. They cover the ordinary baseline, mixed A observations, mixed TXT observations, sparse observations, and benign stress. Every run produces BIND-formatted observations, query-level ground truth, and detector logs. The checked-in `results/` directory contains pooled and per-run CSVs plus the fixture and ground truth for the first mixed run.

At query level, a Method A prediction is positive if the event's timestamp, client, QNAME, and type appear in the flags log. At episode level, one unit is a client and parent domain over an entire fixture. Method A predicts a positive episode if it flags any query in that episode. Method B predicts a positive episode if it emits any window alert for the episode. Repeated alerts count once. The episode is a reporting unit. It is distinct from the moving 60-second window that Method B uses to make decisions.

The summary pools confusion counts across repeats before calculating precision, recall, F1, and false-positive rate. Empty cells indicate an undefined metric or an unavailable delay. Delay is the difference in seconds of trace time from the first positive record to the first positive window alert. Detected positive episodes contribute to the mean and sample standard deviation.

The live policy demonstration uses a dedicated A record and an ordinary control. The offline study measures detector classification and timing.
