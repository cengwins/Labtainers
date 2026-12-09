#!/bin/bash
# ws2: victim workstation.  Runs SSH and holds a confidential file in the
# account the user-to-user scenario targets.
# $1 = container user password.
PW="$1"
run(){ echo "$PW" | sudo -S bash -c "$1"; }

run "sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config"
run "systemctl enable --now labssh.service"

# A local staff account with a weak password (cracked in the user-to-user
# scenario).  The base image already has a 'staff' group, so reuse it with -g.
run "id staff >/dev/null 2>&1 || useradd -m -s /bin/bash -g staff staff"
run "echo 'staff:Autumn2024' | chpasswd"

# Move the (already parameterized) secret into the staff account's home so the
# attacker reads it after logging in as staff.
run "mv -f /home/user/secret.txt /home/staff/secret.txt"
run "chown staff:staff /home/staff/secret.txt && chmod 600 /home/staff/secret.txt"

# Normal peer file share and benign traffic generator.
run "systemctl enable --now share.service"
run "systemctl enable --now benign.service"
exit 0
