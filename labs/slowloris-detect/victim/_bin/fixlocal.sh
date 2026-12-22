#!/bin/bash
#
# Configure Apache prefork with a deliberately small worker pool so Slowloris
# can exhaust it. mod_reqtimeout stays disabled until the detector flags a
# source and applies the defense. The container user password is $1.
#
PW="$1"
# Replaced per student. One occurrence; both the Listen line and the vhost use it.
PORT=LISTEN_PORT

echo "$PW" | sudo -S tee /etc/apache2/ports.conf >/dev/null <<EOF
Listen ${PORT}
EOF
echo "$PW" | sudo -S sed -i "s/<VirtualHost \\*:80>/<VirtualHost *:${PORT}>/" \
    /etc/apache2/sites-available/000-default.conf

echo "$PW" | sudo -S a2dismod -f mpm_event  >/dev/null 2>&1
echo "$PW" | sudo -S a2dismod -f mpm_worker >/dev/null 2>&1
echo "$PW" | sudo -S a2enmod mpm_prefork    >/dev/null 2>&1

echo "$PW" | sudo -S tee /etc/apache2/mods-available/mpm_prefork.conf >/dev/null <<'EOF'
<IfModule mpm_prefork_module>
    StartServers             5
    MinSpareServers          5
    MaxSpareServers          10
    ServerLimit              28
    MaxRequestWorkers        28
    MaxConnectionsPerChild   0
</IfModule>
EOF

# Enable server-status so students can observe parked workers (lab subnet only).
echo "$PW" | sudo -S a2enmod status >/dev/null 2>&1
echo "$PW" | sudo -S tee /etc/apache2/mods-available/status.conf >/dev/null <<'EOF'
<IfModule mod_status.c>
    <Location /server-status>
        SetHandler server-status
        <RequireAny>
            Require local
            Require ip 172.25.0.0/16
        </RequireAny>
    </Location>
    ExtendedStatus On
</IfModule>
EOF

# Defense off at baseline.
echo "$PW" | sudo -S a2dismod reqtimeout >/dev/null 2>&1

# Simple index page.
echo "$PW" | sudo -S tee /var/www/html/index.html >/dev/null <<'EOF'
<html><body><h1>slowloris-detect victim</h1><p>OK</p></body></html>
EOF

if ! grep -q '^ServerName ' /etc/apache2/apache2.conf 2>/dev/null; then
    echo "$PW" | sudo -S tee -a /etc/apache2/apache2.conf >/dev/null <<'EOF'
ServerName localhost
EOF
fi

# Labtainers containers have no systemd. systemctl restart apache2 waits
# forever there, so bound it and fall back to apache2ctl.
echo "$PW" | sudo -S timeout 8 systemctl enable apache2 >/dev/null 2>&1 || true
echo "$PW" | sudo -S timeout 8 systemctl restart apache2 >/dev/null 2>&1 \
    || echo "$PW" | sudo -S apache2ctl restart
