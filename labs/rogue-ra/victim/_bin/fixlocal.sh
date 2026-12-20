#!/bin/bash
#
# Runs once after parameterization on the first start of the container.
# The container user password is passed as the first argument.
#
PASSWORD="$1"

# Make the lab's user scripts executable (they can also be run with
# "bash script.sh" or "python3 script.py" directly).
chmod +x /home/ubuntu/*.sh /home/ubuntu/*.py 2>/dev/null

# rc.local must be executable for systemd's rc-local generator to run it.
# The Dockerfile already sets this, this is a safety net.
echo "$PASSWORD" | sudo -S chmod 0755 /etc/rc.local 2>/dev/null

exit 0
