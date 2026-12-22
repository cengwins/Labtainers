#!/usr/bin/env python3
import os
import time
import urllib.request
import configparser

HERE = os.path.dirname(os.path.abspath(__file__))

def load_conf(path):
    parser = configparser.ConfigParser(allow_unnamed_section=True)
    conf = {}
    loaded = parser.read(path, encoding="utf-8")
    if loaded:
        if parser.has_section(configparser.UNNAMED_SECTION):
            conf = dict(parser[configparser.UNNAMED_SECTION])
    return conf

def logMessage(file, msg):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
    print(line, flush=True)
    if file:
        file.write(line + '\n')
        file.flush()

def main():
    conf = load_conf(os.path.join(HERE, "benign.conf"))
    url = f"http://{conf.get('target_ip', '203.0.113.20')}:{conf.get('web_port', '80')}/" 
    interval = float(conf.get('interval', 1.5))
    log_file = conf.get("log_file", "/var/log/benign_client.log")
    try:
        logfh = open(log_file, "a")
    except Exception:
        logfh = None

    log = lambda msg: logMessage(logfh, msg)

    log(f"BENIGN START url={url} interval={interval}s")
    n = 0
    while True:
        n += 1
        try:
            with urllib.request.urlopen(url, timeout=5) as req:
                req.read()
                log(f"BENIGN_OK {req.status} req#{n}")
        except Exception as e:
            log(f"BENIGN_FAIL req#{n} {str(e)}")
        time.sleep(interval)

if __name__ == "__main__":
    main()
