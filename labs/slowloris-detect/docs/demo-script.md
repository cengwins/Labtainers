# Live demonstration script (about 8 minutes)

Run this on the course Linux host after `rebuild -f slowloris-detect`.
If that host is unavailable, use the offline walkthrough at the end and say
that it is a saved run, not a live one.

| Clock | Who | Action | Expected evidence |
| --- | --- | --- | --- |
| 0:00 | Halil | `labtainer slowloris-detect` on the host | Four graded terminals plus the extension hosts |
| 0:45 | Halil | On benign-gen, `python3 ~/clients.py baseline` | `verdict=OK` for fast and slow |
| 1:30 | Halil | On the victim, `ss -lntp` | Listen port is the student port, not assumed 80 |
| 1:45 | Halil | On attacker, `python3 ~/slowloris.py` | `SLOWLORIS start` and a small byte count |
| 2:15 | Halil | On benign-gen, `python3 ~/clients.py during` before any detector | `verdict=DEGRADED` |
| 3:00 | Halil | On the victim, `sudo python3 ~/detector.py` | `role=attacker` detected, `role=benign` labeled, then `MITIGATION_VERIFIED` |
| 4:00 | Halil | On benign-gen, `python3 ~/clients.py after`, after the listener is back | Both class verdicts `OK`. The 16 December run was 18/18. Say if this run is above 60 percent but below the baseline |
| 5:00 | Halil | Copy the two logs to the monitor and run `analyze.py` | Confusion counts. Missing detector log must print unknown |
| 6:00 | Halil | On the host, `checkwork`, then `stoplab` | Five goals. Do not run these inside a container |

Recovery if a command fails:

- No listener: on the victim, `apache2ctl restart`. Do not wait on a bare `systemctl restart`.
- Detector sees nothing: confirm it is running on the victim, as root, after the attack has opened sockets.
- During-phase stays healthy: confirm the detector was not started first. Stop it, disable the timeout, and repeat the during-phase.
- HAProxy is optional and not part of the five goals. Skip it if the core path is behind schedule.

## Offline walkthrough

Use `eval/saved/labtainer-2026-12-16/` and the two figures in `docs/figures/`.
State the date, the seed `student@example.com`, and that detection delay is
4.0 seconds from the seed timestamp. State that both classes returned to
100 percent on that graded run. If you show the 8 December logs, say that
honest-slow recovery was 12/18, which passes and is not full restoration.
Do not present the Docker sweep as a delay curve.
