#!/bin/bash
sudo mkdir -p /etc/c2 /var/log/c2
sudo chmod 777 /var/log/c2
if [ ! -f /etc/c2/c2.pem ]; then
    sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -subj "/CN=cdn-update.lab" \
        -keyout /etc/c2/c2.key -out /etc/c2/c2.pem >/dev/null 2>&1
    sudo chmod 644 /etc/c2/c2.key
fi
sudo systemctl enable c2.service >/dev/null 2>&1
sudo systemctl restart c2.service
