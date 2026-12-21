#!/bin/bash
sudo systemctl enable traffic.service >/dev/null 2>&1
sudo systemctl restart traffic.service
