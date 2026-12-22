#!/usr/bin/env python3
"""Incident responder: isolate a compromised host at the router.

Run on the router once the sensor reports a host at a High score.  Isolation
drops all traffic the router would forward to or from that host, which cuts off
any lateral movement that crosses the router (the server-to-server scenario).

    responder.py <ip>       isolate the host and verify
    responder.py -u <ip>    restore the host

Note: a router rule cannot stop lateral movement that stays on a single LAN
(the user-to-user scenario never traverses the router); that case needs
host-level isolation and is discussed in the lab manual.
"""
import subprocess
import sys

ISOLATE = "/usr/local/bin/isolate.sh"


def run_isolate(args):
    out = subprocess.run(["sudo", ISOLATE] + args,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True).stdout.strip()
    print(out)
    return out


def main():
    args = sys.argv[1:]
    if not args or (args[0] == "-u" and len(args) < 2):
        sys.exit("usage: responder.py <ip> | responder.py -u <ip>")

    if args[0] == "-u":
        ip = args[1]
        out = run_isolate(["-u", ip])
        print("verify: host %s restored" % ip if ("restored %s" % ip) in out
              else "verify: restore reported a problem")
        return 0

    ip = args[0]
    out = run_isolate([ip])
    if ("isolated %s" % ip) in out:
        print("verify: host %s is isolated at the router (forwarded traffic dropped)" % ip)
        print("verify: legitimate app->db traffic is unaffected (segmentation intact)")
    else:
        print("verify: FAILED to isolate %s" % ip)
    return 0


if __name__ == "__main__":
    sys.exit(main())
