# tcp-covert — TCP Window LSB Covert Channel: Detection, RL, and Mitigation

A Labtainers laboratory in which a compromised internal host exfiltrates a secret
through a protocol-conformant TCP **window-size LSB storage covert channel**
(`win_lsb4`, `win_lsb2`, `win_lsb1` with keyed whitening and no marker bit), and
a gateway detector separates the covert flow from concurrent benign web traffic
using sliding-window statistical features or a trained RL policy, then blocks it.

## Topology
```
  INTERNAL 172.25.10.0/24                     EXTERNAL 203.0.113.0/24
  attacker .x   ─┐                                 ┌─  target .y
                 ├─ gateway .10/.10 (router+IDS) ─┤   (web + receiver)
  benign   .30  ─┘                                 └─
```
- **attacker** — `covert_send.py`: raw-socket sender completing a real 3-way TCP
  handshake and hiding key-whitened secret bits in the LSBs of the TCP `window`
  field.
- **benign** — `benign_traffic.py`: multi-worker HTTP/1.1 client (unmodified
  stack) generating persistent keep-alive browsing, chunked downloads, multi-KB
  `POST /upload` streams, and short API polls.
- **gateway** — `detector.py` + `covert_features.py` + `rl_env.py`: router that
  extracts per-connection statistical window features, benchmarks baseline
  scoring against **Linear Q** and **DQN** (`--benchmark`), runs either trained
  policy live (`--policy`), and (with `--mitigate`) installs and verifies an
  iptables drop rule.
- **target** — `webserver.py` + `covert_recv.py`: serves the benign page,
  accepts the covert TCP handshake, and passively decodes the whitened window
  LSBs across candidate periods.

## Quick start
```
labtainer tcp-covert           # build + launch
gateway>  ./test_covert.py      # offline self-check (channel, detector, RL env)
gateway>  ./rl_env.py --benchmark       # benchmark Stat vs Linear Q vs DQN
gateway>  sudo ./detector.py --mitigate
gateway>  sudo ./detector.py --mitigate --policy experiments/dqn_policy.json
attacker> sudo ./covert_send.py     # exfiltrate; detected; then blocked
gateway>  ./analyze.py          # precision / recall / F1 / detection delay
gateway>  ./sweep_eval.py       # accuracy vs. attack rate (stat or --policy)
stoplab tcp-covert              # collect artifacts for grading
```

## What is implemented by the authors
`covert_channel.py` (CRC-16 frame + keyed `win_lsb` fields + period scan),
`tcpkit.py` (IPv4/TCP build & parse, no scapy), `covert_send.py`,
`covert_recv.py`, `detector.py`, `covert_features.py`, `rl_env.py`
(Gymnasium-style `CovertChannelEnv` + stdlib `LinearQAgent`),
`benign_traffic.py`, `webserver.py`, `analyze.py`, `sweep_eval.py`,
`test_covert.py`, and all lab/assessment configuration. Only the Python standard
library is used.

## Automated assessment (4 objectives)
secret delivered · benign unaffected · attack detected (and benign observed
clean) · attack mitigated (drop rule installed and follow-up attempt blocked).
See `instr_config/` and `docs/instructor-guide.pdf`.

## Individualization
Per-instance secret, covert port, `win_lsb` bit-width (`win_lsb4`/`win_lsb2`/`win_lsb1`),
shared whitening key (`channel_key`), attacker/target IP octets, and detector
score threshold (`config/parameter.config`); the attacker and receiver share the
port, field, and key while the detector is blind to all three.

## Documentation
- `docs/tcp-covert.pdf` — student lab manual
- `docs/instructor-guide.pdf` — architecture, reference solution, assessment, troubleshooting
- `docs/technical-report.pdf` — the technical report
Build them with `make -C docs`.
