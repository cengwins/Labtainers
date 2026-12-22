"""
recv_events.py - monitor side of the auth-event feed.

Listens for the auth-event stream shipped by web-auth and appends each received
line to the monitor's local attempts.log, which detector.py tails and analyze.py
scores. Keeps the detector/analyzer code identical to the single-host version:
they just read a local attempts.log that happens to be fed over the network.

Env: EVENT_PORT. stdlib only.
"""

import os
import socket

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "attempts.log")
EVENT_PORT = int(os.environ.get("EVENT_PORT", "9001"))


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", EVENT_PORT))
    srv.listen(5)
    print("[recv_events] listening on :{}, appending to {}".format(EVENT_PORT, LOG_FILE))
    while True:
        conn, _ = srv.accept()
        try:
            reader = conn.makefile("r")
            with open(LOG_FILE, "a") as out:
                for line in reader:
                    out.write(line)
                    out.flush()
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    main()
