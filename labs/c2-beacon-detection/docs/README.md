# c2-beacon-detection

A Labtainers exercise on **detecting and mitigating command-and-control (C2)
beaconing through network traffic timing analysis**: no payload signatures
and no IP reputation. Students observe benign and simulated C2 traffic on a
passive tap, detect the beacon with an inter-arrival-time detector, tune it
on a labelled, per-student scenario, report the incident, and block the C2
channel at the gateway without breaking legitimate traffic.

| Document | Audience |
|---|---|
| [c2-beacon-detection.pdf](c2-beacon-detection.pdf) (source: `c2-beacon-detection.tex`, build with `make`) | students: background, topology, tasks, questions. Shown to students at lab start via `read_first.txt` |
| [instructor-guide.md](instructor-guide.md) | instructors: threat model, reference solution, grading, expected results, troubleshooting |
| [../evaluation/RESULTS.md](../evaluation/RESULTS.md) | experimental evaluation (offline sweeps and live run) |

## Quick start

```
cd $LABTAINER_DIR/scripts/labtainer-student
rebuild c2-beacon-detection        # designers; students use: labtainer c2-beacon-detection
```

No manual configuration is needed. The server starts its services from
`rc.local`, the tap starts automatically, and all per-student values are set
by `config/parameter.config`.

## Topology

| Container | Network(s) | Address | Role |
|---|---|---|---|
| infected | INTERNAL (tapped) | 10.77.10.x | compromised host, `beacon.py` |
| benign | INTERNAL (tapped) | 10.77.10.y | browsing + periodic update agent, `benign.py` |
| gateway | INTERNAL / EXTERNAL | 10.77.10.1 / 10.77.20.1 | router + iptables mitigation |
| server | EXTERNAL | 10.77.20.z | web :80, update service, C2 endpoint (`server.py`) |
| tap | INTERNAL | - | mirrors INTERNAL to the monitor |
| monitor | TAP_LAN | 10.77.30.2 | analysis: `extract_flows.py`, `detect.py`, `evaluate.py`, `submit_incident.py` |

x, y, z, the C2 and update ports, the beacon and update intervals, and the
evaluation scenario are individualized per student.

## Layout

```
config/          start.config, parameter.config (individualization), about/keywords
dockerfiles/     one Dockerfile per container
infected/        beacon.py, _bin/prestop (C2 reachability check)
benign/          benign.py, _bin/prestop (legitimate traffic check)
gateway/         defend.sh, reset_defense.sh, _system/etc/rc.local, _bin/prestop
server/          server.py, _system/etc/rc.local
monitor/         extract_flows.py, detect.py, evaluate.py, submit_incident.py, approved_services.txt
instr_config/    results.config, goals.config (automated assessment)
evaluation/      experiment scripts and results
docs/            this file, student manual (LaTeX/PDF, read_first.txt), instructor guide
```
