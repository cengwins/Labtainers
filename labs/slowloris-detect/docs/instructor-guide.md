# Instructor / Solution Guide — slowloris-detect

Author: Halil Hilmi Çakanel.

## 1. Architecture

Graded hosts share one LAN. The proxy and backends are the extension:

| Host | Addresses | Role |
|------|-----------|------|
| victim | 172.25.0.VICTIMHOST | Apache prefork and the on-host detector |
| attacker | 172.25.0.ATTACKERHOST | Custom `slowloris.py` |
| benign-gen | 172.25.0.BENIGNHOST | Concurrent fast + honest-slow clients |
| monitor | 172.25.0.MONITORHOST | Analysis host (`analyze.py`) |

All four share `SLNET` 172.25.0.0/24, which is the proposal's single LAN.
The detector runs on the victim and sniffs that host's own NIC. That is the
proposal's on-host agent: a Docker bridge does not copy unicast to the
monitor. When the attacker is flagged, the agent applies `mod_reqtimeout`
and the per-IP cap itself. Measure the during-phase before starting it.
Octets, port, connection count, drip, ramp, detector defaults, log stem,
HAProxy algorithm, and backend count (2 or 3) come from `parameter.config`.

## 2. Threat model

- **Protected system:** HTTP availability of the prefork victim.
- **Attacker:** one on-path client; can open many connections and control
  request completeness/timing; no spoofing, no root on victim.
- **Objective:** exhaust workers so legitimate requests fail, at low bandwidth.
- **Defender visibility:** connection concurrency, header-phase duration,
  completion (presence of `CRLFCRLF`). Not intent.
- **Violated property:** availability.

## 3. Expected attack behavior

The historical records show low transfer volume and incomplete requests.
Established socket counts and occupied workers are different measurements.
During the disruption, the availability log should report
`verdict=DEGRADED` (overall success &lt; 60%).

## 4. Reference solution

### 4.1 Measure concurrency

`detector.py` prints `MEASURE` lines. Honest-slow (`SLOW_WORKERS = 6` in
`clients.py`) keeps about six connections incomplete for ~7.5 seconds, because
the blank line is sent only after five 1.5 s gaps. The attacker keeps every
socket incomplete. A correct `slow_seconds` is shorter than 7.5 s (so the
benign count is visible) and a correct `conc_threshold` sits strictly above
that benign count and at or below the attacker's aged count.

### 4.2 `~/detector.conf` on the victim

```
conc_threshold=12
slow_seconds=3
max_byte_rate=40
```

`N` is drawn as an integer from 30 through 90 inclusive. Labtainers adds one
to the configured upper field before the draw, so `parameter.config` lists
89 to obtain that inclusive maximum. The draw is not restricted to
multiples of 5. The drip spans 10–20 s, the ramp gap spans 1–4 s, and the
listen port is 18080–18090. Host octets use disjoint bands so the helper's
+1 case cannot collide across roles. The grader matches `role=attacker`
and `role=benign`, not the IP. The shipped defaults are also drawn per
student (`CONC_LIMIT` 8–20, `SLOW_LIMIT` 2–4, `RATE_LIMIT` 30–80). A
complete `detector.conf` overrides them. The ranges leave room above six
honest-slow workers, but individual timings vary.
Examples of failure modes:

- `conc_threshold=4` and `slow_seconds=3` — the benign aged count is about
  6, so `role=benign` is DETECTED (false positive).
- `conc_threshold=100` — the attacker is never flagged.
- `slow_seconds=30` — honest clients finish first, so a low concurrency
  threshold does not false-positive. Detection of the attacker then waits
  30 s and can miss a short measurement window. Grading still fails if the
  attacker line never appears.

### 4.3 Student command sequence

The detector applies mitigation as soon as it flags the attacker. The
during-phase measurement has to finish before the detector starts.

1. benign-gen: `python3 ~/clients.py baseline`
2. attacker: `python3 ~/slowloris.py`
3. benign-gen: `python3 ~/clients.py during`
4. victim: write `detector.conf` if the shipped defaults are wrong, then
   `sudo python3 ~/detector.py` (this also enables the defense)
5. benign-gen: `python3 ~/clients.py after` once verification succeeds and Apache is listening.
6. monitor: `python3 ~/analyze.py --benign ~/benign.log --detector ~/detector.summary`
   after those logs are copied onto the monitor
7. Host: `checkwork`, then `stoplab`.

### 4.4 Automatic mitigation in `victim/detector.py`

- `RequestReadTimeout header=12-25,MinRate=1` — initial budget is longer than
  the ~7.5 s honest header, and the hard cap still closes a request that
  never sends the blank line. MinRate is 1 so a slow but finishing client is
  not cut for low byte rate.
- `connlimit-above 12` — above peak benign concurrency (6 slow + 3 fast) and
  below `MaxRequestWorkers` (28). After the cap, 16 workers remain, which is
  enough for the honest pool. Smallest attack `N` is 30, so the uncapped
  attack can still fill all 28 workers.

## 5. Automated assessment

Labtainers runs `instr_config/pregrade.sh` on the extracted submission.
For the victim container it creates `assessment.txt` before the result
parser runs. The latest baseline starts a one-hour attempt. A new baseline
clears old availability records; a detector restart clears its summary and
verification marker. The hook compares timestamps across the containers,
so their clocks must agree. File stems identify instances, not retries.

| Result tag | Source |
|------------|--------|
| `_attack_started` | Current start in `slowloris.log`, matching target between baseline and during |
| `_detector_started` | Current `detector.summary` starts after the during measurement, same target |
| `_benign_labelled` | `BENIGN role=benign` |
| `_flagged_benign` | `DETECTED SLOWLORIS role=benign` |
| `_baseline_ok` | Both classes healthy, matching counts and verdicts in `benign.log` |
| `_during_degraded` | Combined success below 60%; at least 10 fast and 6 slow attempts |
| `_mitigation_verified` | Current verified marker in both `mitigation.log` and the timed summary |
| `_recovered` | Both after rates at least 60%, measured after verification |
| `_detection_window` | Attacker decision with recorded origin, delay at most 60 s and window flag on the same line |

Goals:

1. `attack_effective` — baseline healthy, current start, during degraded; no recovery required
2. `detector_fires` — attacker DETECTED **and** benign BENIGN
3. `low_false_positives` — benign labelled and not DETECTED
4. `mitigation_restores` — after fast OK, after slow OK, mitigation verified, phases in order
5. `custom_code_executed` — start markers

Silence does not pass: without an explicit BENIGN label, goals 2 and 3 fail.
Use a fresh instance for a new attempt. Restarting the detector alone
does not restore the initial server configuration. The full transcript
stays in `detector.log`. Verification failures are logged and eligible for
retry after 15 s if the condition persists.

Header completion is reassembled across packets. Honest-slow sends the blank
line in its own segment; a detector that only inspects one packet never marks
those requests complete and will false-positive on the benign source.

## 6. Expected experimental results

`eval/results_docker.csv` holds a Docker run against real prefork Apache.
`eval/simulate.py` is only a model. On 16 December, `checkwork` collected
`~/labtainer_xfer/slowloris-detect/student_at_example.com.slowloris-detect.lab`
and marked all five goals then in use yes. The logs are in
`eval/saved/labtainer-2026-12-16/`.

Cite `eval/results_docker.csv`, `eval/results_fp.csv`,
`eval/results_haproxy.csv`, `eval/results_haproxy_detector.csv`, and that
saved directory. The 8 December directory is the earlier partial recovery,
graded under `MITIGATION_ON`. The 22 December Docker file has during-phase
zeros and a seeded delay of 3.9 or 4.0 s on every row. Recovery counts from
that Docker process were not retained. The earlier Docker CSV is kept as
`eval/results_docker_retained_before_delay_sweep.csv`.

The 16 December logs, seed `student@example.com`: baseline 1664/1664 and
18/18, during 0/18 and 0/6, after 1407/1407 and 18/18. The 4.0 s delay is
from the detector's seed timestamp, with `detection_within_window=yes`.
The attacker log falls from 42 open sockets to 12 after the cap. The host
was macOS with Docker Desktop. A Linux course VM has not run this lab; see
`eval/VERIFY_LINUX.md`. The 8 December after-phase was 12/18 (66.7 percent).
That passes 60 percent and is not full recovery. The 16 December summary
gives TP=1, FP=0, TN=1, FN=0; precision, recall and F1 are 1.00. The
false-positive rate was 0/1 benign source, not 0/18 requests. Unknown
or empty evidence does not support a rate. The revised grader passed an
offline replay, not a fresh end-to-end course run.
`eval/results_fp.csv` records four Docker conditions on one benign
address: correct threshold with honest-slow only (not flagged), mixed
attack (attacker detected in 4.0 s, benign not flagged), threshold 4
(benign flagged), and age 12 s (attacker detected in 12.0 s).
`eval/results_haproxy_detector.csv` records a later backend-detector run:
both backends flagged `172.25.3.1` in 4.0 s, verified mitigation, and
accepted 10/10 probes with 13 busy workers each. The original three-row
HAProxy table is unchanged.

## 7. Known limitations

- Prefork-specific; event/worker MPMs and reverse proxies behave differently.
- One attacker IP; distributed Slowloris is out of scope for the core lab.
- Cleartext HTTP only (no TLS).
- One switched LAN. The sensor is on the victim because the bridge does not
  copy unicast to the monitor.
- Optional HAProxy extension (see `extension/`) is not required for grading.

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| No route to victim | hosts are not on SLNET | all graded hosts share 172.25.0.0/24; no extra route |
| Detector sees nothing | started on the monitor, or not root | `sudo python3 ~/detector.py` on the victim; it sniffs the NIC that owns the victim address and seeds `/proc/net/tcp` |
| `NUM_CONNECTIONS` NameError | parameterization did not run | rebuild; confirm `parameter.config` |
| `15 = 15` SyntaxError | token equaled variable name | tokens are `NUM_CONNECTIONS` / `DRIP_INTERVAL` only on RHS |
| Apache not listening | prefork/fixlocal failed | `apache2ctl restart` (a bare `systemctl restart apache2` can hang without systemd) |
| Honest-slow dies after mitigate | MinRate too high | use shipped `mitigate_on.sh` (MinRate=1) |
| `checkwork` false positive goal fails | threshold ≤ ~8 | raise `conc_threshold` |
| Permission on detector.log | root-owned file | `fixlocal` chowns it; or `sudo chown ubuntu` |

## 9. Parameterization

`parameter.config` randomizes attack `NUM_CONNECTIONS` from 30 through 90
(configured upper field 89; no step of 5), `DRIP_INTERVAL` from 10 through
20, host octets in disjoint bands, the listen port, and the shipped detector
defaults. Students may override those defaults in `detector.conf`.
`MITIGATION_VERIFIED` is written only after reqtimeout and the connlimit
rule are both observed and the listener is reachable. For this framework
version the configured upper field is one less than the desired inclusive
limit. The enum pairs `0 : 0` and `2 : 2` therefore yield balance IDs 0 or
1 and backend counts 2 or 3 respectively.
