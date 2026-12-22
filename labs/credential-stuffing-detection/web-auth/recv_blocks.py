"""
recv_blocks.py - web-auth side of the mitigation feedback channel.

Receives the blocklist shipped by the monitor and writes it atomically to the
service's local blocklist.json, which app.py reads to reject (429) blocked IPs.
Keeps app.py identical to the single-host version: it just reads a local
blocklist.json that happens to be maintained over the network.

Env: BLOCK_PORT. stdlib only.
"""

import os
import socket

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BLOCKLIST_FILE = os.path.join(BASE_DIR, "blocklist.json")
BLOCK_PORT = int(os.environ.get("BLOCK_PORT", "9002"))


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", BLOCK_PORT))
    srv.listen(5)
    print("[recv_blocks] listening on :{}, writing {}".format(BLOCK_PORT, BLOCKLIST_FILE))
    while True:
        conn, _ = srv.accept()
        try:
            reader = conn.makefile("r")
            for line in reader:
                line = line.strip()
                if not line:
                    continue
                tmp = BLOCKLIST_FILE + ".tmp"
                with open(tmp, "w") as out:
                    out.write(line)
                os.replace(tmp, BLOCKLIST_FILE)  # atomic; app never reads a partial file
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    main()
