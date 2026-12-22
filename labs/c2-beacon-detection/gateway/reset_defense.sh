#!/bin/bash
#
# Restore the permissive FORWARD baseline, e.g. to repeat the exercise with
# different parameters.
#
set -euo pipefail

iptables -F FORWARD
iptables -P FORWARD ACCEPT
echo "FORWARD chain reset to permissive baseline"
