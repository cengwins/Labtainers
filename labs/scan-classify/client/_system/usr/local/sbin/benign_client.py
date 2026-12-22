#!/usr/bin/env python3
"""
benign_client.py - legitimate external user for the scan-classify lab.

Runs forever as a service on the client (203.0.113.20):
  * browses the web server (HTTP GETs on 192.168.1.10:80, a few pages per visit,
    sometimes https on 443),
  * logs in to the file server over SSH and runs a short command,
  * now and then mistypes a port (e.g. 8080 on the web server, 2222 for ssh),
    which produces a failed connection like a scan probe does.
Every connection attempt is logged to /var/log/scanlab/client.log
(ts,src,dst,port,result,activity) -- this is ground truth for evaluation.
"""
import errno
import os
import random
import socket
import subprocess
import time

SRC = "203.0.113.20"
WEB, FILE = "192.168.1.10", "192.168.1.20"
LOG = "/var/log/scanlab/client.log"
PAGES = ["/", "/index.html", "/news", "/products", "/about", "/contact", "/login", "/static/app.js"]


def log(dst, port, result, activity):
    with open(LOG, "a") as f:
        f.write("%.6f,%s,%s,%d,%s,%s\n" % (time.time(), SRC, dst, port, result, activity))


def tcp(dst, port, payload=None, activity="tcp"):
    s = socket.socket()
    s.settimeout(3)
    try:
        rc = s.connect_ex((dst, port))
        if rc == 0 and payload:
            s.sendall(payload)
            s.recv(4096)
    except OSError as e:
        rc = e.errno or errno.ETIMEDOUT
    finally:
        s.close()
    res = "open" if rc == 0 else ("closed" if rc == errno.ECONNREFUSED else "filtered")
    log(dst, port, res, activity)
    return res


def browse():
    for _ in range(random.randint(2, 6)):
        page = random.choice(PAGES)
        tcp(WEB, 80, ("GET %s HTTP/1.0\r\nHost: www.example.lab\r\n\r\n" % page).encode(), "http")
        time.sleep(random.uniform(0.3, 2.0))
    if random.random() < 0.3:
        tcp(WEB, 443, b"\x16\x03\x01", "https")


def ssh_login():
    cmd = ["sshpass", "-p", "ubuntu", "ssh", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
           "-o", "LogLevel=ERROR", "ubuntu@%s" % FILE, "ls /home/ubuntu; uptime"]
    t = time.time()
    rc = subprocess.call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    with open(LOG, "a") as f:
        f.write("%.6f,%s,%s,22,%s,ssh\n" % (t, SRC, FILE, "open" if rc == 0 else "rc%d" % rc))


def mistake():
    dst, port = random.choice([(WEB, 8080), (WEB, 8000), (FILE, 2222), (WEB, 22)])
    tcp(dst, port, None, "typo")


def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    time.sleep(20)  # let the gateway and the servers come up
    while True:
        r = random.random()
        if r < 0.6:
            browse()
        elif r < 0.85:
            ssh_login()
        else:
            mistake()
        time.sleep(random.uniform(2, 8))


if __name__ == "__main__":
    main()
