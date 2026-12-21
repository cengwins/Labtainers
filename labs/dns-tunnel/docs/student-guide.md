# DNS Tunneling Detection Lab

CENG519 Network Security · Student lab manual

## Learning objectives

- Identify the client and domain behind abnormal DNS activity in a live resolver log.
- Explain how legitimate DNS can trigger a per-query rule.
- Compare a per-query detector with a sliding-window detector on real traffic.
- Apply resolver policy and verify that ordinary DNS still works.

## Scenario

A workstation can reach only the internal DNS resolver. A process on it is suspected of sending data out inside DNS query names. Every query passes the resolver, which logs it to `/var/log/named/queries.log`. You will record a window of that live log while the suspicious process runs, find it with a detector, block its domain, and check that ordinary DNS still works.

The LAN (192.168.50.0/24) contains `victim` (.10), `benign-client` (.11), and the resolver (.2). The resolver also has a WAN interface (10.0.0.0/24). The `auth-ns` server at 10.0.0.20 answers for the example zones. The `evil-ns` server at 10.0.0.10 serves another zone. The resolver does not route between the two networks. `benign-client` sends ordinary background queries all the time, including some long random-looking names that real CDNs and telemetry services use.

## Start the lab and collect a baseline

From the Labtainers student environment, run `rebuild dns-tunnel` on a source checkout. Use `labtainer dns-tunnel` to reopen an existing deployment. Use the `resolver` terminal unless a step names another host.

**If `rebuild` is not found**, run `./bin/rebuild dns-tunnel` from `scripts/labtainer-student`. If the wrapper reports `/opt/labtainer/venv/bin/python` missing, set `LABTAINER_DIR` to the checkout root and use a Python environment with the Labtainers dependencies: `<venv>/bin/python bin/rebuild.py dns-tunnel`; use `bin/start.py` and `bin/stop.py` the same way.

1. On `victim`, run `dig www.example.com A +noall +comments +answer`. Record the DNS status and address.
2. On `resolver`, run `python3 ~/lab_check.py baseline`. This checks an ordinary name and a second, assigned name before any mitigation. Follow the reset procedure at the end if the baseline fails.
3. Run `tail -n 20 /var/log/named/queries.log`. Compare client addresses and record types. Identify a query made by the background traffic generator.

[[page]]
# Analyze live DNS traffic

## Capture a window of the query log

`~/capture.sh` remembers where the query log ends and later copies everything written after that point, unchanged.

4. On `resolver`, run `./capture.sh start`.
5. On `victim`, a suspicious service called `tunnel-client.service` already ran once when the lab started (see `systemctl status tunnel-client.service`). Run it again inside your window: `sudo systemctl start tunnel-client.service`. It finishes within a few seconds; `systemctl status` then shows it inactive again.
6. Wait at least 60 seconds so the window also holds background traffic after the incident. On `resolver`, run `./capture.sh save window`. It reports how many queries it saved to `window/queries.log`.

## Run the detector on the window

Use new directory names for every attempt so that each detector output represents one run.

```
cd ~
python3 detector.py --batch --file window/queries.log --log-dir analysis
```

Method A flags individual queries in `analysis/query-flags.log`. Method B groups queries by client and parent domain in `analysis/alerts.log`. Record the client, domain, first alert time and two alert features. Compare your findings with the live alerts in `/var/log/dns-tunnel/alerts.log`.

7. Run `python3 lab_check.py analysis window analysis`. This checks the capture against the resolver log and looks for an incident alert with no unrelated alerts.

**If Method A flagged no benign queries**, wait another minute and run `./capture.sh save extended` before starting a new capture. This keeps the original start time. Repeat the detector command with `extended/queries.log` and a new output directory, `extra`. Use this only for question 2. Keep your step 7 evidence unchanged.

## Optional: a low-and-slow run (before you block)

Repeat steps 4 to 6 with a new directory (`./capture.sh save window2`), but on `victim` run the client by hand with a long pause between queries: `python3 ~/tunnel_client.py --interval 10` (it takes about three minutes). Analyze it into `analysis2`. Do not run `lab_check.py` on this window; it would replace your analysis evidence.

[[page]]
# Mitigation and questions

## Apply and verify resolver policy

The live detector service is alert-only: it writes `/var/log/dns-tunnel/alerts.log` but never blocks a domain. The block is your decision. Use `./apply_block.sh --help` to find the interface for applying a Response Policy Zone (RPZ) rule.

8. With `sudo`, apply a rule to the parent domain you identified: `sudo ./apply_block.sh <domain>`.
9. Run `python3 lab_check.py verify`. Record the status of the assigned name and the ordinary name.
10. On `victim`, repeat the ordinary lookup and compare it with your baseline. Start `tunnel-client.service` once more and read `~/tunnel-client.log`: where did the transfer stop?

**Before stopping**, collect the evidence for all required questions, including the authority log for question 4. Then run `stoplab dns-tunnel` on the host to collect your assessment.

**To reset**, run `sudo ~/apply_block.sh --clear` on the resolver. Blocks survive restarts. Repeat the baseline only for a new attempt because it clears your assessment evidence. Choose fresh capture and analysis directories.

## Questions to submit

1. Which observations identify the suspicious client and domain? From your window, calculate the delay from that client's first query to the first window alert, and count its queries up to the alert.
2. Why might Method A flag a legitimate query? Cite a flag and its matching query from the same capture. If neither capture contains a benign flag, cite a benign query and explain why it stayed unflagged.
3. **Optional.** If you completed the low-and-slow run, how did the alerts change? Explain your observations using the number of unique names and their total length.
4. How did you verify which names the policy affected? On `evil-ns`, `~/exfil.log` lists every chunk the authority received. How many chunks of your step 5 transfer arrived, and how many of the step 10 transfer? What does this say about detecting first and blocking second?
