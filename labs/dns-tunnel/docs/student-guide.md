# DNS Tunneling Detection Lab

CENG519 Network Security · Student lab manual

## Learning objectives

- Identify the client and domain associated with abnormal DNS activity.
- Explain how legitimate DNS can trigger a per-query rule.
- Evaluate a sliding-window detector against labeled observations.
- Apply resolver policy and verify that ordinary DNS still works.

## Scenario

A workstation can reach only the internal DNS resolver. An analyst has received a synthetic resolver trace that mixes routine queries with tunneling-like observations. The exercise uses timestamped DNS records for analysis and fixed DNS probes for policy verification.

The LAN (192.168.50.0/24) contains `victim`, `benign-client`, and the resolver at 192.168.50.2. The resolver also has a WAN interface (10.0.0.0/24). The `auth-ns` server at 10.0.0.20 answers for the example zones. The `evil-ns` server at 10.0.0.10 serves the assigned case zone. The resolver does not route between the two networks.

## Start the lab and collect a baseline

From the Labtainers student environment, run `rebuild dns-tunnel` on a source checkout. Use `labtainer dns-tunnel` to reopen an existing deployment. Work in the `resolver` terminal unless a task specifies another container.

1. On `victim`, run `dig www.example.com A +noall +comments +answer`. Record the DNS status and address.
2. On `resolver`, run `python3 ~/lab_check.py baseline`. This checks an ordinary name and the assigned case probe before mitigation. Follow the reset procedure if the case is already blocked.
3. Examine the newest lines of `/var/log/named/queries.log`. Compare client addresses and record types. Identify a query made by the background traffic generator.

[[page]]
# Detection and verification

## Analyze the trace

Use new directory names for each attempt so that the detector output represents one run.

```
cd ~
python3 make_trace.py --output trace
python3 detector.py --batch --file trace/queries.txt --log-dir analysis
```

Inspect `analysis/query-flags.log` and `analysis/alerts.log`. The former lists per-query flags. The latter lists aggregate alerts by client and parent domain. Record the case client, domain, first alert time, and two features in the alert. Find an example of ordinary traffic flagged by the per-query rules. Check your findings against `trace/truth.csv`.

Run `python3 lab_check.py analysis trace analysis` to record the analysis evidence.

## Apply and verify resolver policy

The resolver also runs the detector live (`detector.service`) against its own query log. It is alert-only: it writes `/var/log/dns-tunnel/alerts.log` but never blocks a domain. The block is your decision. Use `./apply_block.sh --help` to find the interface for applying a Response Policy Zone (RPZ) rule. With `sudo`, apply a rule to the parent domain you identified (`sudo ./apply_block.sh <domain>`). Run `python3 lab_check.py verify`. Record the status of the case probe and the ordinary name. On `victim`, repeat the ordinary lookup and compare it with your baseline.

End the lab from the host with `stoplab dns-tunnel` so Labtainers collects the assessment artifact. To repeat the exercise before stopping, remove lab RPZ entries with `sudo ~/apply_block.sh --clear`, rerun the baseline, and use new trace and analysis directories.

## Questions to submit

1. Which observations identify the case client? Calculate the delay from its first trace record to the first aggregate alert.
2. Why could a legitimate query appear in the per-query flags? Cite one flag and its corresponding record.
3. Generate a new trace with `--scenario sparse` and repeat offline analysis in fresh directories. Explain what happens to the window alerts.
4. How did you verify which names the policy affected? What additional evidence would show which queries reached the authority?
