# tcp-covert — TCP Header-Field Covert Channel: Detection and Mitigation

A Labtainers laboratory in which a compromised internal host exfiltrates a secret
through a TCP **storage covert channel** (data hidden in normally-unused header
fields), and a gateway detector separates the covert flow from concurrent benign
web traffic and blocks it.

## Topology
```
  INTERNAL 172.25.10.0/24                     EXTERNAL 203.0.113.0/24
  attacker .x   ─┐                                 ┌─  target .y
                 ├─ gateway .10/.10 (router+IDS) ─┤   (web + receiver)
  benign   .30  ─┘                                 └─
```
- **attacker** — `covert_send.py`: raw-socket sender; hides the secret in a TCP
  header field, one chunk per segment.
- **benign** — `benign_traffic.py`: ordinary HTTP client (unmodified stack); the
  legitimate baseline the detector must not flag.
- **gateway** — `detector.py` + `covert_features.py`: router that inspects every
  outbound segment, flags per-connection header-field non-conformance, and (with
  `--mitigate`) installs an iptables drop rule.
- **target** — `webserver.py` + `covert_recv.py`: serves the benign page and
  reconstructs the secret from the attacker's segments.

## Quick start
```
labtainer tcp-covert           # build + launch
gateway>  ./test_covert.py      # offline self-check
gateway>  sudo ./detector.py --mitigate
attacker> sudo ./covert_send.py     # exfiltrate; detected; then blocked
gateway>  ./analyze.py          # precision / recall / F1 / detection delay
gateway>  ./sweep_eval.py       # accuracy vs. attack rate
stoplab tcp-covert              # collect artifacts for grading
```

## What is implemented by the authors
`covert_channel.py` (frame + CRC + field table), `tcpkit.py` (IPv4/TCP build &
parse, no scapy), `covert_send.py`, `covert_recv.py`, `detector.py`,
`covert_features.py`, `benign_traffic.py`, `webserver.py`, `analyze.py`,
`sweep_eval.py`, `test_covert.py`, and all lab/assessment configuration. Only the
Python standard library is used.

## Automated assessment (4 objectives)
secret delivered · benign unaffected · attack detected (and benign not flagged) ·
attack mitigated. See `instr_config/` and `docs/instructor-guide.pdf`.

## Individualization
Per-instance secret, covert port, covert field, and detector threshold
(`config/parameter.config`); the attacker and receiver always agree on port and
field while the detector is never told either.

## Documentation
- `docs/tcp-covert.pdf` — student lab manual
- `docs/instructor-guide.pdf` — architecture, reference solution, assessment, troubleshooting
- `docs/technical-report.pdf` — the technical report
Build them with `make -C docs`.
