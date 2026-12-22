# Reproducibility record

The offline checks in `verify_local.sh`, `labtainer_grade_check.py`, and
`verify_package.py` do not replace a Linux Labtainers run. That run is now
recorded below.

## Status

| Check | Result |
| --- | --- |
| Detector, analysis, control, and grading fixtures | Passed locally. See `verify_local.sh`. |
| 1,000 framework-derived seeds | Passed. Inclusive maxima match the guides; host bands are disjoint; all four proxy settings occur. |
| Clean Git-visible package rebuild | `verify_package.py` passed after installing `eval/requirements.txt`. |
| Image rebuild, macOS | 16 December 2026, GNU tar 1.35. Base image `labtainers/labtainer.network2`. |
| Image rebuild, Linux | 22 December 2026, Ubuntu 24.04.5 LTS, Docker 29.1.3, `rebuild.py -L -f -b slowloris-detect`. No macOS wrappers. |
| Lab start and student sequence, Linux | Eight containers started. Victim and HAProxy listened on 18086. HAProxy used roundrobin and three backends. |
| `checkwork`, Linux | 22 December 2026, seed `linux-check@example.com`. Five yes grades under the current hook. Logs: `eval/saved/labtainer-2026-12-22-linux/`. |
| `checkwork`, earlier macOS run | 16 December 2026, seed `student@example.com`. Five yes under the marker set then in use. Logs: `eval/saved/labtainer-2026-12-16/`. |
| HAProxy startup | Linux lab start wrote a numeric bind and listened. Earlier local health cases remain in `eval/PROXY_HEALTH.md`. |

## What the Linux graded run recorded

Seed `linux-check@example.com`. Victim 172.25.0.31:18086, N=79, drip 10 s,
concurrency threshold 14, slow age 2 s.

| Phase | Fast | Honest-slow |
| --- | --- | --- |
| Baseline | 1638/1638 | 18/18 |
| During, before the detector | 0/18 | 0/6 |
| After | 1745/1745 | 18/18 |

Detection delay 2.0 s, `origin=seeded`, `detection_within_window=yes`.
Benign source labeled and not detected. `MITIGATION_VERIFIED`.
Analyzer: TP=1 FP=0 TN=1 FN=0, FPR 0/1.

The host had no desktop session. Labtainers was started with a
`gnome-terminal` stub, and the student commands were issued with
`docker exec`. That is a headless execution of the same container
commands, not a GUI walkthrough.

The 16 December macOS bundle remains in `eval/saved/labtainer-2026-12-16/`.
The 8 December bundle remains in `eval/saved/labtainer-2026-12-08/`.
Do not cite the 8 December after-phase of 12/18 as the current grade.

## Commands used on the Linux host

From `scripts/labtainer-student`:

```bash
rebuild -f slowloris-detect
labtainer slowloris-detect
```

Then the order in `docs/demo-script.md`, then `checkwork`.
