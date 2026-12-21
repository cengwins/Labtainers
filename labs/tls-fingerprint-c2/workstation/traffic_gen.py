#!/usr/bin/env python3
"""
Benign traffic generator for the workstation.

Produces legitimate HTTPS traffic with several different TLS stacks so the
detector must separate malicious handshakes from normal ones:

  - python requests, at irregular human-like intervals
  - curl, at irregular intervals
  - openssl s_client, at irregular intervals
  - a periodic "update checker" that connects at a fixed interval

The update checker is deliberately periodic. It is the realistic false
positive that a naive timing detector will flag, which is the point of the
lab's discussion of false positives.
"""

import argparse
import random
import subprocess
import threading
import time

WEB = "www.example.lab"
UPDATE = "updates.example.lab"


def run_quiet(cmd):
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    except Exception:
        pass


def requests_client(host):
    import requests
    import urllib3
    urllib3.disable_warnings()
    try:
        requests.get("https://%s/" % host, verify=False, timeout=10)
    except Exception:
        pass


def curl_client(host):
    run_quiet(["curl", "-sk", "https://%s/" % host, "-o", "/dev/null"])


def openssl_client(host):
    run_quiet(["bash", "-c", "echo | openssl s_client -connect %s:443 -servername %s >/dev/null 2>&1" % (host, host)])


def irregular_worker(name, func, host, stop):
    while not stop.is_set():
        func(host)
        print("benign %s -> %s" % (name, host), flush=True)
        stop.wait(max(1.0, random.expovariate(1.0 / 7.5)))


def update_worker(host, interval, stop):
    while not stop.is_set():
        requests_client(host)
        print("benign update-check -> %s" % host, flush=True)
        stop.wait(interval)


def main():
    parser = argparse.ArgumentParser(description="Generate benign HTTPS traffic")
    parser.add_argument("--web", default=WEB)
    parser.add_argument("--update", default=UPDATE)
    parser.add_argument("--update-interval", type=float, default=30.0)
    parser.add_argument("--duration", type=float, default=0, help="seconds to run, 0 means forever")
    args = parser.parse_args()

    stop = threading.Event()
    workers = [
        threading.Thread(target=irregular_worker, args=("requests", requests_client, args.web, stop)),
        threading.Thread(target=irregular_worker, args=("curl", curl_client, args.web, stop)),
        threading.Thread(target=irregular_worker, args=("openssl", openssl_client, args.web, stop)),
        threading.Thread(target=update_worker, args=(args.update, args.update_interval, stop)),
    ]
    for worker in workers:
        worker.daemon = True
        worker.start()
    print("traffic_gen started web=%s update=%s interval=%.0fs" % (args.web, args.update, args.update_interval),
          flush=True)
    try:
        if args.duration:
            time.sleep(args.duration)
            stop.set()
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        stop.set()


if __name__ == "__main__":
    main()
