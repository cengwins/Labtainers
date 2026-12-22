"""
ship_blocks.py - monitor side of the mitigation feedback channel.

mitigate.py writes the monitor's local blocklist.json ({ip: expires_at}). This
script watches that file and ships it to web-auth whenever it changes, so the
service can enforce the blocks the monitor decided on. This is the
"block / throttle / challenge" arrow from monitor back to web-auth.

Env: WEBAUTH_HOST, BLOCK_PORT. stdlib only.
"""

import os
import socket
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BLOCKLIST_FILE = os.path.join(BASE_DIR, "blocklist.json")
WEBAUTH_HOST = os.environ.get("WEBAUTH_HOST", "172.20.0.2")
BLOCK_PORT = int(os.environ.get("BLOCK_PORT", "9002"))
POLL_INTERVAL = 1.0


def main():
    print("[ship_blocks] shipping {} -> {}:{}".format(BLOCKLIST_FILE, WEBAUTH_HOST, BLOCK_PORT))
    last = None
    while True:
        try:
            if os.path.exists(BLOCKLIST_FILE):
                with open(BLOCKLIST_FILE, "r") as f:
                    content = f.read().strip()
                if content and content != last:
                    try:
                        sock = socket.create_connection((WEBAUTH_HOST, BLOCK_PORT), timeout=5)
                        sock.sendall((content + "\n").encode())
                        sock.close()
                        last = content
                    except OSError:
                        pass  # web-auth not ready; retry next tick
        except OSError:
            pass
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
