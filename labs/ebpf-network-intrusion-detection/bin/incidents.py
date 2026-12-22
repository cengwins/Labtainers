"""Group the decisions of one A-node attachment and forward its first alerts."""
import http.client
import json
import logging
import queue
import threading


def openings(records, *, run, node, attachment_id, quiet_ns=2_000_000_000,
             bucket_ms=100, tolerance=1):
    """Consume (sequence, observation) pairs in detector lock order, starting at 0."""
    if quiet_ns <= 0:
        raise ValueError("The quiet interval must be positive")
    last_alert = None
    active_run = run
    for expected, (sequence, event) in enumerate(records):
        if sequence != expected:
            raise ValueError(f"Incomplete or unordered audit at sequence {expected}")
        event_run = event.get("run", run)
        if event_run != active_run:
            active_run = event_run
            last_alert = None
        if event["direction"] != "O" or event["expired"] or not event["alert"]:
            continue

        # An alert extends the current group even if it needs no new report.
        # CPUs sample time before taking the lock. Never move the clock back.
        now = event["elapsed_ns"]
        first = last_alert is None or now - last_alert >= quiet_ns
        last_alert = now if last_alert is None else max(last_alert, now)
        if first:
            yield dict(type="incident_opened", run=active_run, node=node,
                       attachment_id=attachment_id, sequence=sequence, elapsed_ns=now,
                       incoming=event["incoming"], outgoing=event["outgoing"],
                       allowed=event["incoming"] + tolerance, k=1, tolerance=tolerance,
                       bucket_ms=bucket_ms, buckets=10, quiet_ns=quiet_ns)


def post(report, address="orchestrator:9000"):
    """One HTTP attempt. The receiver acknowledges after writing its log."""
    connection = http.client.HTTPConnection(address, timeout=2)
    try:
        connection.request("POST", "/report", json.dumps(report),
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200 or json.loads(response.read()) != {"status": "recorded"}:
            raise ValueError(f"Missing recording acknowledgement (HTTP {response.status})")
    finally:
        connection.close()


def forward(reports, send=post):
    """Keep HTTP off the event reader. Drain pending reports on normal shutdown."""
    pending = queue.Queue(maxsize=8)

    def worker():
        for report in iter(pending.get, None):
            try:
                send(report)
            except (OSError, http.client.HTTPException, ValueError) as error:
                logging.error("Incident unconfirmed (%s) %s", error, json.dumps(report))

    sender = threading.Thread(target=worker, name="incident-reporter")
    sender.start()
    try:
        for report in reports:
            try:
                pending.put_nowait(report)
            except queue.Full:
                logging.error("Incident unsent (queue full) %s", json.dumps(report))
    finally:
        pending.put(None)
        sender.join()
