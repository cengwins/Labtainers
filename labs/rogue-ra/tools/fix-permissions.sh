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
#     git update-index --chmod=+x \
#         labs/rogue-ra/*/_bin/fixlocal.sh \
#         labs/rogue-ra/*/_system/etc/rc.local \
#         labs/rogue-ra/instr_config/pregrade.sh \
#         labs/rogue-ra/attacker/*.sh labs/rogue-ra/victim/*.sh \
#         labs/rogue-ra/monitor/*.sh
#
set -e
LAB="labs/rogue-ra"

chmod 0755 "$LAB"/*/_bin/fixlocal.sh
chmod 0755 "$LAB"/*/_system/etc/rc.local
chmod 0755 "$LAB"/instr_config/pregrade.sh
chmod 0755 "$LAB"/attacker/*.sh "$LAB"/victim/*.sh "$LAB"/monitor/*.sh

echo "rogue-ra: executable bits restored"
