# Code Guide: tls-revocation-anomaly (Milestone 3)

This guide explains every file in the lab: its purpose, when it runs, its inputs and outputs, and the
main functions. It also gives the exact list of files and folders to commit to git.

Conventions used throughout:
- **Container folder:** each top-level folder (`tls-client`, `net-gateway`, ...) is copied into that container.
  Its files appear directly in the container's home folder (`/home/ubuntu`). Files named `_bin/` and `_system/`
  are special (see section 2).
- **Placeholder:** `@@NAME@@` in a `lab_params.txt` file is replaced by Labtainers at lab start.
- **Results folder:** `~/results` (tls-client) and `~/alerts` (revocation-ids). These are created at run time.

---

## 1. Run order

1. **Build (`rebuild`):** each `dockerfiles/*.student` builds one container image.
2. **Start (`labtainer -r`):** Labtainers replaces the placeholders, using `config/parameter.config`. Then each
   container's `_bin/fixlocal.sh` runs as `ubuntu` and starts that container's services.
3. **Experiments (by hand):** `traffic_generator.py` and `experiment_runner.py` (tls-client) make connections.
   `attack_mode.sh` (net-gateway) switches the attack. `revocation_ids.py` (revocation-ids) receives events.
4. **Evaluation:** `analyze.py` (revocation-ids) computes the metrics.
5. **Assessment:** Labtainers reads `instr_config/results.config` and `goals.config`.

---

## 2. Special folders

| Folder | Meaning |
|---|---|
| `_bin/fixlocal.sh` | Startup hook for the container. Labtainers copies it to `~/.local/bin` and runs it as `ubuntu` at start. |
| `_system/` | Files for the system (root) side of the container. Only `net-gateway/_system/etc/rc.local` is used. |
| `dockerfiles/` | Image build recipes (one per container). Read by `rebuild`. |
| `config/` | Lab-wide settings and the parameter definitions. Read by Labtainers. |
| `instr_config/` | Automated assessment (goals and results). Read by Labtainers. |
| `docs/` | Documentation for students and reviewers. Not run. |

---

## 3. Keys and certificates

**There are no `.key`, `.crt`, or `.pem` files in the repository.** This is intentional.

At lab start, `ca_bootstrap.sh` (ocsp-server) creates:
- the lab CA key and certificate, in `~/pki/ca/` (ocsp-server only),
- the legitimate and rogue server certificates and keys, in `~/pki/leaf/`,
- the CRL, in `~/pki/ca/crl.pem`.

It copies the public material to `~/pki/export/`, where the other containers download it:
- `ca.crt` (the trust anchor), `crl.pem`, `legit.crt`, `legit.key`, `rogue.crt`, `rogue.key`.

The other containers store the downloaded files in `~/certs/`. Nothing in this lab needs to be committed as
key material. Do not add any of these files to git.

---

## 4. Top-level configuration

### `config/start.config`
Labtainers topology. Declares:
- two networks: `CLIENT_NET` (172.20.10.0/24) and `SERVICE_NET` (172.20.20.0/24);
- six containers, with their IP addresses and default gateways;
- `TERMINALS 0` for the services, which have no terminal window.

Edit only if the topology changes (it affects IP addresses used by every script).

### `config/parameter.config`
Per-student individualization. Each non-comment line has this form:
```
name : RAND_REPLACE : container:/path/in/container : TOKEN : lower : upper
```
At lab start, Labtainers replaces `TOKEN` in that file with a random integer. Five lines are defined:
`serial_base`, `ocsp_timeout`, `cache_ttl`, `crl_delay`, `ids_repeat`. Labtainers draws a value from
`lower` to `upper + 1` (see `docs/MILESTONE3.md`, section 6).

### `config/about.txt`
Short lab description, shown in Labtainers' lab list.

### `config/keywords.txt`
Search keywords for `labtainer -h`.

---

## 5. Documentation

### `docs/read_first.txt`
Run guide shown to the student. Covers the build, the start, the experiment steps 1–9 with expected output,
the assessment, and the known limitations.

### `docs/MILESTONE3.md`
The Milestone 3 documentation: architecture, attack, benign traffic, detection and defense design,
parameterization, automated assessment, methodology, results, limitations, and reproduction.

### `docs/CODE_GUIDE.md`
This file.

---

## 6. Build recipes: `dockerfiles/`

Six files named `Dockerfile.tls-revocation-anomaly.<container>.student`. Each one follows the same template:

1. Start from the Labtainers base image (`labtainer.network`).
2. Run `apt-get` to install the packages the container needs.
3. Copy the container's system files (`_system/`) to `/`.
4. Create the `ubuntu` user, set its password, and add it to `sudo`.
5. Copy the container's home files (`home.tar`) into `/home/ubuntu`.
6. Start `/sbin/init` as root.

| File | Packages installed | Why |
|---|---|---|
| `...ocsp-server.student` | python3, openssl, iproute2 | CA, OCSP responder, and the Python HTTP server |
| `...crl-server.student` | python3, iproute2 | CRL publisher |
| `...https-server.student` | python3, openssl, curl, iproute2 | HTTPS servers |
| `...tls-client.student` | python3, openssl, curl, iproute2 | Client, experiments, and benign traffic |
| `...net-gateway.student` | python3, iptables, iproute2 | Attack switch |
| `...revocation-ids.student` | python3, openssl, curl, iproute2 | Detector and analysis |

---

## 7. Assessment: `instr_config/`

### `instr_config/results.config`
Each line defines one named result:
```
name = container:file-in-home : CONTAINS : text
```
A result is True when the file contains the text. The files read are:
- `tls-client:results/outcomes.log` (one line per connection, written by `experiment_runner.py`),
- `revocation-ids:alerts/alerts.jsonl` (alerts, written by `revocation_ids.py`),
- `revocation-ids:results/metrics.json` (metrics, written by `analyze.py`).

Results: `_atk_soft_accept`, `_atk_hard_reject`, `_atk_val_reject`, `_ben_ok`, `_crl_blocked_listed`,
`_cache_used`, `_ids_r1`, `_ids_r5`, `_metrics`. Names starting with `_` are intermediate results.

### `instr_config/goals.config`
Five goals, each a boolean expression of results:
- `attack_demonstrated` = `_atk_soft_accept`
- `defense_verified` = `_atk_hard_reject and _atk_val_reject and _ben_ok`
- `anomaly_detected` = `_ids_r1 or _ids_r5`
- `cache_fallback` = `_crl_blocked_listed and _cache_used`
- `evaluation_completed` = `_metrics`

### `instr_config/pregrade.sh`
Pre-grading hook. It does nothing in this lab (the grader's default processing is enough).

---

## 8. ocsp-server (lab CA and OCSP)

### `ocsp-server/ca_bootstrap.sh`
Creates the CA and the certificates. Steps:
1. Reads `SERIAL_BASE` from `~/lab_params.txt`. Stops with an error if it is not a hex number
   (for example, if the placeholder was not replaced).
2. Writes `openssl.cnf` with the CA settings and the certificate extensions (OCSP and CRL URLs, subject alternative name).
3. Creates the CA (`openssl req -x509`), the legitimate certificate (serial `SERIAL_BASE`) and the rogue
   certificate (serial `SERIAL_BASE + 1`), through `openssl ca`.
4. Revokes the rogue certificate (reason keyCompromise). Writes the time to `~/logs/ca_events.log`.
5. Generates the CRL (`openssl ca -gencrl`). Writes the time to `~/logs/ca_events.log`.
6. Copies the public files to `~/pki/export/`.

It does nothing if `~/pki/ca/ca.crt` already exists.

### `ocsp-server/start_ocsp.sh`
Runs `ca_bootstrap.sh`, then:
- serves `~/pki/export/` over HTTP on TCP 8080 (`python3 -m http.server`);
- runs the OCSP responder on TCP 8888 (`openssl ocsp`), signing responses with the CA.

### `ocsp-server/lab_params.txt`
Contains `SERIAL_BASE=<placeholder>`. Replaced at start with a hex number.

### `ocsp-server/_bin/fixlocal.sh`
Startup hook. Runs `start_ocsp.sh` in the background.

---

## 9. crl-server (CRL distribution)

### `crl-server/crl_publisher.py`
Keeps the CRL server's copy current, and logs the exposure window.
- Fetches `crl.pem` from the CA host (`LAB_CRL_SOURCE`, default `http://172.20.20.20:8080/crl.pem`) every 5 seconds.
- A new CRL (different bytes) waits `CRL_PUBLISH_DELAY` seconds before it is published.
- The publication is atomic (write a temporary file, then rename it).
- Reads `lastUpdate` from the CRL (`openssl crl -lastupdate`) and logs
  `PUBLISHED lastupdate=... published=... exposure_s=... delay_s=...` to `~/logs/crl_publisher.log`.
- Serves `~/crl-www/` over HTTP on TCP 8000 (threaded).

Functions: `load_delay()` (reads `CRL_PUBLISH_DELAY` and stops with an error if it is not a number),
`publisher()` (the fetch and publish loop), `crl_last_update()`, `iso()`, `log()`.

### `crl-server/lab_params.txt`
Contains `CRL_PUBLISH_DELAY=<placeholder>`.

### `crl-server/_bin/fixlocal.sh`
Startup hook. Runs `crl_publisher.py` in the background.

---

## 10. https-server (legitimate and rogue HTTPS)

### `https-server/https_server.py`
- Downloads `ca.crt`, `legit.crt`, `legit.key`, `rogue.crt`, `rogue.key` from the CA host into `~/certs/`.
- Starts two TLS listeners: port 4433 with the legitimate certificate, and port 4444 with the rogue certificate.
- Each response is `shop.lab.test served by legit` or `... by rogue`. The client reads this to label the
  connection for evaluation.
- Logs each request to `~/logs/https_server.log`.

Classes: `ThreadedHTTPServer` (one thread per connection), `Page` (the request handler).
Functions: `wait_for_material()` (retries until the CA host is ready), `serve()` (one listener), `main()`.

### `https-server/_bin/fixlocal.sh`
Startup hook. Runs `https_server.py` in the background.

---

## 11. net-gateway (attacker switch)

### `net-gateway/attack_mode.sh`
The attacker's control script. Run inside `net-gateway`.

| Command | What it does | Condition label |
|---|---|---|
| `on` | Redirects client HTTPS 172.20.20.10:4433 to port 4444, and drops client OCSP to 172.20.20.20:8888 | `ocsp-down` |
| `on-crl` | As `on`, and also drops client CRL to 172.20.20.30:8000 | `crl-blocked` |
| `off` | Removes all rules tagged `tls-revocation-lab` | |
| `status` | Lists the tagged rules | |

Each change writes a UTC line to `~/logs/attack_ground_truth.log`.
The rules match only traffic from the client interface, so the detector's own traffic is not affected.
Functions: `add_redirect`, `del_redirect`, `add_drop`, `del_drop`, `remove_all`.

### `net-gateway/_system/etc/rc.local`
Runs as root at boot. Enables IP forwarding (`net.ipv4.ip_forward=1`) and sets the FORWARD policy to ACCEPT,
so the gateway routes between the two networks. This must be root, which is why it is not in the user hook.

### `net-gateway/_bin/fixlocal.sh`
Startup hook. Does nothing, because the root setup is in `rc.local`.

---

## 12. tls-client (client, experiments, benign traffic)

### `tls-client/revocation_checker.py`
**Core logic, shared with the detector (an identical copy is in `revocation-ids/`).**

Main functions:
- `load_params()`: reads `~/lab_params.txt` (`OCSP_TIMEOUT`, `CRL_CACHE_TTL`).
- `fetch_peer(host, port)`: TLS handshake to the server IP, with the hostname check for `shop.lab.test`.
  Returns the certificate, the page, and the handshake time.
- `cert_serial()`: the certificate serial number, in hex.
- `ocsp_check()`: asks the OCSP responder (`openssl ocsp`), returns good, revoked, or unavailable, with latency.
- `evaluate_crl(data, serial)`: verifies a CRL against the lab CA and its expiry, and checks whether it lists the serial.
  Returns absent, listed, or unavailable.
- `read_cache()` and `write_cache()`: the CRL cache (`~/crl-cache/crl.pem`), valid for `CRL_CACHE_TTL` seconds.
- `crl_check(serial)`: fetches the CRL. If the fetch fails, uses the cache, and the detail notes `(cached, age Ns)`.
- `decide(policy, ocsp, crl)`: applies soft-fail, hard-fail, or validated.
- `check(host, port, policy)`: runs one full connection decision and returns a dictionary.

Written for Python 3.5 (the Labtainers base image): no f-strings and no `subprocess.run`.

### `tls-client/experiment_runner.py`
**Student code.** Runs connections for one scenario and condition, and records them.
- Arguments: `--scenario benign|attack`, `--policy soft-fail|hard-fail|validated`,
  `--condition normal|ocsp-down|crl-blocked`, `--port`, `--count`, `--interval`.
- For each connection, `run_once()`:
  - calls `revocation_checker.check()`, which returns `served_by` from the page;
  - adds `event_id` (a random UUID), `ts`, `seq`, `scenario`, `condition`, `latency_ms`, and the evaluation label
    `truth` (`revoked` if served by the rogue server, otherwise `valid`);
  - writes a JSON line to `~/results/<scenario>_<condition>_<policy>.jsonl`;
  - writes one line to `~/results/outcomes.log` (the assessment reads this file);
  - sends the event to the detector over UDP (172.20.20.40:5514);
  - prints one console line.
- If a connection fails, the event has `decision=error` and is recorded but not scored.
- At the end, writes a summary to `..._summary.json`.

Outcome line format:
```
SCENARIO=attack CONDITION=ocsp-down POLICY=soft-fail SERVED=rogue DECISION=accept CRL=not_checked NOTE= EVENT=<id>
```

### `tls-client/traffic_generator.py`
**Student code.** Benign background traffic.
- Arguments: `--count`, `--mean-interval` (mean seconds between connections), `--retries`, `--policy`, `--seed`.
- Gaps are exponentially distributed (`random.Random(seed).expovariate`), so the same seed gives the same gaps.
- A failed connection is retried with backoff (2, 4 seconds), up to `--retries` times.
- Records each connection the same way as `experiment_runner.py`, into `~/results/benign_traffic.jsonl`.

### `tls-client/fetch_ca.sh`
Downloads `ca.crt` from `http://172.20.20.20:8080/ca.crt` into `~/certs/`. Retries every 3 seconds until it
succeeds, then moves the file into place.

### `tls-client/lab_params.txt`
Contains `OCSP_TIMEOUT=<placeholder>` and `CRL_CACHE_TTL=<placeholder>`.

### `tls-client/_bin/fixlocal.sh`
Startup hook. Runs `fetch_ca.sh` in the background.

---

## 13. revocation-ids (detector and evaluation)

### `revocation-ids/revocation_ids.py`
**Student code.** The detector.
- Listens on UDP 5514. Each JSON event is handled by `Detector.handle()`.
- Determines whether a revoked certificate was presented:
  - OCSP says revoked; or
  - OCSP is unavailable and the CRL lists the serial (`rc.crl_check()`).
- Applies the rules:
  - **R1 CRITICAL:** presented and accepted.
  - **R5 HIGH:** presented and blocked.
  - **R2 LOW:** accepted without OCSP evidence, and the CRL does not list the serial.
  - **R3 MEDIUM:** `IDS_REPEAT` OCSP failures within `LAB_IDS_WINDOW` seconds (default 60).
  - **R4 LOW:** the CRL used had expired.
- Writes alerts to `~/alerts/alerts.jsonl`, and one verdict per event to `~/alerts/events.jsonl`.
- The verdict's `flagged` field is True when R1 or R5 was raised.
- **It never uses `truth` or `served_by` to decide.** `truth` is stored in the events file only for scoring.
- `--report` prints the number of alerts per rule.

### `revocation-ids/analyze.py`
**Student code.** The evaluation script.
- Reads `~/alerts/events.jsonl` and keeps only events with a truth label and a decision.
- Positive class: `truth == revoked`. Predicted positive: `flagged`.
- Computes TP, FP, TN, FN, precision, recall, F1, false-positive rate, revoked acceptance rate, valid success rate,
  blocked revoked count, detection latency, connection latency, handshake time, and OCSP time.
- Computes these overall, by policy, and by condition. Median and p95 use the nearest-rank method.
- Writes `~/results/metrics.json` and prints the tables.

### `revocation-ids/revocation_checker.py`
Identical copy of `tls-client/revocation_checker.py` (the detector needs the same CRL check). Keep the two
copies identical. Check with `cmp` before each commit.

### `revocation-ids/fetch_ca.sh`
Identical copy of `tls-client/fetch_ca.sh`.

### `revocation-ids/lab_params.txt`
Contains `IDS_REPEAT=<placeholder>`.

### `revocation-ids/_bin/fixlocal.sh`
Startup hook. Fetches the CA, then starts `revocation_ids.py` in the background.

---

## 14. Generated at run time (not in the repository)

| Location | Created by | Content |
|---|---|---|
| `~/pki/` (ocsp-server) | `ca_bootstrap.sh` | CA, certificates, keys, CRL |
| `~/certs/` (other containers) | `fetch_ca.sh`, `https_server.py` | Downloaded CA and server certificates |
| `~/crl-www/` (crl-server) | `crl_publisher.py` | The published CRL |
| `~/crl-cache/` (tls-client, revocation-ids) | `revocation_checker.py` | Cached CRL |
| `~/results/` (tls-client) | `experiment_runner.py`, `traffic_generator.py` | Outcome logs, summaries |
| `~/results/metrics.json` (revocation-ids) | `analyze.py` | Metrics |
| `~/alerts/` (revocation-ids) | `revocation_ids.py` | Alerts and events |
| `~/logs/` (each container) | start hooks and scripts | Service and attack logs |

---

## 15. Commit list

Commit the whole lab folder to the branch `project/2834638-tls-revocation-anomaly`, under `labs/`:

```
labs/tls-revocation-anomaly/
├── .gitignore
├── config/
│   ├── about.txt
│   ├── keywords.txt
│   ├── parameter.config
│   └── start.config
├── crl-server/
│   ├── _bin/fixlocal.sh
│   ├── crl_publisher.py
│   └── lab_params.txt
├── dockerfiles/
│   ├── Dockerfile.tls-revocation-anomaly.crl-server.student
│   ├── Dockerfile.tls-revocation-anomaly.https-server.student
│   ├── Dockerfile.tls-revocation-anomaly.net-gateway.student
│   ├── Dockerfile.tls-revocation-anomaly.ocsp-server.student
│   ├── Dockerfile.tls-revocation-anomaly.revocation-ids.student
│   └── Dockerfile.tls-revocation-anomaly.tls-client.student
├── docs/
│   ├── CODE_GUIDE.md
│   ├── MILESTONE3.md
│   └── read_first.txt
├── https-server/
│   ├── _bin/fixlocal.sh
│   └── https_server.py
├── instr_config/
│   ├── goals.config
│   ├── pregrade.sh
│   └── results.config
├── net-gateway/
│   ├── _bin/fixlocal.sh
│   ├── _system/etc/rc.local
│   └── attack_mode.sh
├── ocsp-server/
│   ├── _bin/fixlocal.sh
│   ├── ca_bootstrap.sh
│   ├── lab_params.txt
│   └── start_ocsp.sh
├── revocation-ids/
│   ├── _bin/fixlocal.sh
│   ├── analyze.py
│   ├── fetch_ca.sh
│   ├── lab_params.txt
│   ├── revocation_checker.py
│   └── revocation_ids.py
└── tls-client/
    ├── _bin/fixlocal.sh
    ├── experiment_runner.py
    ├── fetch_ca.sh
    ├── lab_params.txt
    ├── revocation_checker.py
    └── traffic_generator.py
```

That is 41 files in the lab folder, including `.gitignore`.

**Do not commit:**
- every `.DS_Store` file (the `.gitignore` excludes them, including the ones in `crl-server/` and `net-gateway/`);
- anything from `evidence/` (logs and screenshots are kept as separate evidence, not in the repository);
- `report1-inital-tasks.md`, `code-explanation.md`, `milestone3.txt`, `AGENTS.md`, `opencode.json`,
  `proposal.pdf`, `term-project-def.pages` (these are outside the lab folder);
- any `.key`, `.crt`, `.pem`, or `.pcap` file (none should exist in the lab folder).

Before committing, check that `revocation-ids/revocation_checker.py` and `tls-client/revocation_checker.py`
are identical (`cmp` prints nothing when they match).

---

## 16. Checks before committing

1. `cmp labs/tls-revocation-anomaly/tls-client/revocation_checker.py labs/tls-revocation-anomaly/revocation-ids/revocation_checker.py`
   — no output means identical.
2. `find labs/tls-revocation-anomaly -name "*.key" -o -name "*.crt" -o -name "*.pem" -o -name "*.pcap"`
   — no output means no key material is included.
3. `grep -rn "@@" labs/tls-revocation-anomaly --include=*.txt` — only `config/parameter.config` and the `lab_params.txt` files should appear.
