#!/bin/bash
cd /home/admin 2>/dev/null
chmod +x covert_recv.py webserver.py 2>/dev/null
touch /var/log/covert_recv.log /var/log/target_web.log 2>/dev/null
exit 0

