# eastwest-anomaly

East-west (internal) traffic anomaly detection lab for CENG519 Network Security
(METU, 2026-27 Fall).

An office LAN (user workstations + IT admin) and a three-tier server side
(web / app / db) sit behind one router. A hidden tap mirrors every internal LAN
to a sensor that reconstructs connection flows and raises anomaly alerts. The lab
shows an attacker moving sideways **between workstations** and **between servers**,
how the sensor detects it from connection metadata alone against a learned
baseline of benign traffic, and how isolating the compromised host stops it.

## Containers
- `ws1`, `ws2`, `admin` — office LAN (10.1.1.0/24)
- `web` — web tier (10.2.1.0/24), compromised foothold
- `app` — app tier (10.2.2.0/24), SSH + database client
- `db`  — database tier (10.2.3.0/24), holds the records table
- `router` — forwards between the LANs, applies baseline segmentation, runs the responder
- `sensor` — receives the mirrored traffic and runs the detector
- `tap` — hidden span port (mirrors all internal LANs to the sensor)

## Build and run
    rebuild eastwest-anomaly

Each ordinary host runs a benign traffic generator, so the sensor can learn a
normal baseline during the first few minutes before any attack.

## Scenario A — user-to-user (from ws1)
    attack.sh            # scan the office LAN -> spray staff@ws2 -> read ws2's secret file

## Scenario B — server-to-server (from web)
    attack.sh            # scan the server nets -> spray appsvc@app -> read db through app

Both scripts accept a rate argument: `attack.sh fast` (default) or `attack.sh slow`.

## Detection and analysis (from sensor)
    flowbuilder.py       # view the reconstructed east-west connection flows
    detector.py          # raise SCAN / SSH_BRUTEFORCE / NEW_ADMIN_SSH with per-host scores
    analyze.py --truth attack_truth.log   # precision/recall/F1 and detection delay

Edit `~/allowlist.txt` to silence the admin workstation's benign monitoring sweep.

## Defense (from router)
    responder.py 10.2.1.11      # isolate the compromised web host
    responder.py -u 10.2.1.11   # restore it
