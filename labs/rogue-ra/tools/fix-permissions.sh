#!/bin/bash
#
# Restore executable bits after copying the lab from a non-POSIX filesystem
# (for example, a Windows checkout).  Run this from the root of the
# Labtainers repository:
#
#     bash labs/rogue-ra/tools/fix-permissions.sh
#
# Then record the modes in git:
#
#     git add labs/rogue-ra
#
set -e
LAB="labs/rogue-ra"

chmod 0755 "$LAB"/*/_bin/fixlocal.sh
chmod 0755 "$LAB"/*/_system/etc/rc.local
chmod 0755 "$LAB"/instr_config/pregrade.sh
chmod 0755 "$LAB"/attacker/*.sh "$LAB"/victim/*.sh "$LAB"/monitor/*.sh
chmod 0755 "$LAB"/attacker/*.py "$LAB"/monitor/*.py "$LAB"/server/*.py "$LAB"/tools/*.py
chmod 0644 "$LAB"/*/lab_env.sh

echo "rogue-ra: executable bits restored"
