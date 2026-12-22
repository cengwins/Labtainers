#!/usr/bin/env python3
# Toggles the monitor's padding defense via a flag file detector.py polls.
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFENSE_FLAG = os.path.join(HERE, ".local", "defense_enabled")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("on", "off", "status"):
        print("usage: defense_ctl.py {on|off|status}", file=sys.stderr)
        sys.exit(1)

    cmd = sys.argv[1]
    os.makedirs(os.path.dirname(DEFENSE_FLAG), exist_ok=True)

    if cmd == "status":
        enabled = os.path.isfile(DEFENSE_FLAG) and open(DEFENSE_FLAG).read().strip() == "1"
        print(f"DEFENSE {'ENABLED' if enabled else 'DISABLED'}")
        return

    with open(DEFENSE_FLAG, "w") as f:
        f.write("1" if cmd == "on" else "0")

    if cmd == "on":
        print("DEFENSE ENABLED: flagged flows will now be length-normalized before relay")
    else:
        print("DEFENSE DISABLED: all flows are relayed with their original lengths")


if __name__ == "__main__":
    main()
