#!/bin/bash
# nxlab_role.sh -- give this client its role (run once by fixlocal, as root).
#
# ROLE_PERM (parameterized per student, the same on all clients) picks one of
# the six orders of the roles; CLIENT_INDEX (1, 2 or 3) says which client this
# is. The result goes to /etc/nxlab/role and the role's traffic profile is
# appended to lab.conf (later lines win):
#   benign         browsing, typos, browser-style random probes
#   misconfigured  browsing, typos, an app polling a deleted hostname
#   infected       browsing, plus the DGA malware (dga.service)
#
#   nxlab_role.sh [lab.conf] [role file]     (defaults: /etc/nxlab/...)
conf=${1:-/etc/nxlab/lab.conf}
role_file=${2:-/etc/nxlab/role}

value() { awk -F= -v k="$1" '$1 == k {v = $2} END {print v}' "$conf"; }
perm=$(value ROLE_PERM)
idx=$(value CLIENT_INDEX)
case "$perm" in ''|*[!0-9]*) echo "nxlab_role: bad ROLE_PERM '$perm'" >&2; exit 1 ;; esac
case "$idx" in 1|2|3) ;; *) echo "nxlab_role: bad CLIENT_INDEX '$idx'" >&2; exit 1 ;; esac

# Roles of client1, client2, client3: B benign, M misconfigured, I infected.
# RAND_REPLACE can return its upper bound + 1, hence the modulo.
orders=(BMI BIM MBI MIB IBM IMB)
letter=${orders[$((perm % 6))]:$((idx - 1)):1}
case "$letter" in
    B) role=benign;        profile=browse,typo,probe ;;
    M) role=misconfigured; profile=browse,typo,stale ;;
    I) role=infected;      profile=browse ;;
esac

echo "ROLE=$role" > "$role_file"
if ! grep -q '^# role profile' "$conf"; then
    printf '# role profile (nxlab_role.sh)\nBENIGN_PROFILE=%s\n' "$profile" >> "$conf"
fi
echo "$role"
