#!/usr/bin/env python3
"""
health_check.py - internal monitoring host for the scan-classify lab.

Every 10 seconds the mgmt host (192.168.2.10) checks the same management
port (the ACME agent port, individualised per student) and ssh (22) on every
server in its inventory.  The inventory still lists a decommissioned server
(192.168.1.50), so some checks always fail.

This traffic is legitimate but looks a little like a horizontal scan:
one port, several hosts, some failures.  A good detector must not alert on it.
Every check is logged to /var/log/scanlab/mgmt.log (ts,src,dst,port,result,activity).
"""
import errno
import os
import socket
import time

SRC = "192.168.2.10"
INVENTORY = ["192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.50"]
LOG = "/var/log/scanlab/mgmt.log"
INTERVAL = 10


def agent_port():
    with open("/etc/scanlab/lab.conf") as f:
        for line in f:
            if line.startswith("HPORT="):
                return int(line.split("=", 1)[1])
    return 8500


def check(dst, port):
    s = socket.socket()
    s.settimeout(2)
    try:
        rc = s.connect_ex((dst, port))
    except OSError as e:
        rc = e.errno or errno.ETIMEDOUT
    finally:
        s.close()
    res = "open" if rc == 0 else ("closed" if rc == errno.ECONNREFUSED else "filtered")
    with open(LOG, "a") as f:
        f.write("%.6f,%s,%s,%d,%s,healthcheck\n" % (time.time(), SRC, dst, port, res))


def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    ports = [agent_port(), 22]
    time.sleep(20)
    while True:
        start = time.time()
        for port in ports:
            for dst in INVENTORY:
                check(dst, port)
        time.sleep(max(1, INTERVAL - (time.time() - start)))


if __name__ == "__main__":
    main()
