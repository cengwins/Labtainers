#!/bin/bash
sudo mkdir -p /etc/nginx/certs
if [ ! -f /etc/nginx/certs/web.pem ]; then
    sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -subj "/CN=www.example.lab" \
        -keyout /etc/nginx/certs/web.key -out /etc/nginx/certs/web.pem >/dev/null 2>&1
fi
sudo rm -f /etc/nginx/sites-enabled/default
sudo ln -sf /etc/nginx/sites-available/lab.conf /etc/nginx/sites-enabled/lab.conf
sudo systemctl enable nginx >/dev/null 2>&1
sudo systemctl restart nginx
