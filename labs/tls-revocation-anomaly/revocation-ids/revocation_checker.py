#!/usr/bin/env python3
"""Revocation policies: soft-fail, hard-fail, validated (OCSP first, then CRL with cache).

Used by tls-client and revocation-ids. Keep both copies identical.
"""
import datetime
import os
import re
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.request

POLICIES = ("soft-fail", "hard-fail", "validated")
PARAM_FILE = os.path.expanduser("~/lab_params.txt")
CERT_DIR = os.environ.get("LAB_CERT_DIR", os.path.expanduser("~/certs"))
CA_FILE = os.path.join(CERT_DIR, "ca.crt")
CRL_URL = os.environ.get("LAB_CRL_URL", "http://172.20.20.30:8000/crl.pem")
OCSP_URL = os.environ.get("LAB_OCSP_URL", "http://172.20.20.20:8888")
CRL_CACHE = os.path.expanduser(os.environ.get("LAB_CRL_CACHE", "~/crl-cache/crl.pem"))
CONNECT_IP = os.environ.get("LAB_CONNECT_IP", "172.20.20.10")


def load_params(path=PARAM_FILE):
    params = {}
    if not os.path.exists(path):
        return params
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            params[key.strip()] = value.strip()
    return params


PARAMS = load_params()
OCSP_TIMEOUT = int(PARAMS.get("OCSP_TIMEOUT", "2"))
CRL_CACHE_TTL = int(PARAMS.get("CRL_CACHE_TTL", "300"))


def run(cmd, timeout=OCSP_TIMEOUT + 3):
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    return proc.returncode, out, err


def fetch_peer(host, port):
    """Complete a TLS handshake and return (pem, page_body, handshake_ms)."""
    started = datetime.datetime.now()
    ctx = ssl.create_default_context(cafile=CA_FILE)
    ctx.check_hostname = True
    with socket.create_connection((CONNECT_IP, port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            page = b""
            tls.sendall(("GET / HTTP/1.0\r\nHost: %s\r\n\r\n" % host).encode())
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                page += chunk
    pem = ssl.DER_cert_to_PEM_cert(der)
    elapsed = (datetime.datetime.now() - started).total_seconds() * 1000
    return pem, page.decode(errors="replace"), round(elapsed, 1)


def cert_serial(pem_path):
    _, out, _ = run(["openssl", "x509", "-in", pem_path, "-noout", "-serial"])
    return out.strip().split("=", 1)[1].lstrip("0") or "0"


def ocsp_check(pem_path):
    """Return (status, latency_ms). Status is good, revoked, unknown, or unavailable."""
    started = datetime.datetime.now()
    try:
        code, out, err = run(["openssl", "ocsp", "-issuer", CA_FILE, "-cert", pem_path,
                              "-url", OCSP_URL, "-CAfile", CA_FILE,
                              "-timeout", str(OCSP_TIMEOUT), "-no_nonce"])
    except subprocess.TimeoutExpired:
        out, err, code = "", "timeout", 1
    latency = round((datetime.datetime.now() - started).total_seconds() * 1000, 1)
    match = re.search(r":\s*(good|revoked|unknown)\s*$", out, re.MULTILINE)
    if not match or "Error" in out + err:
        return "unavailable", latency
    return match.group(1), latency


def evaluate_crl(data, serial):
    """Verify a CRL against the lab CA and check the serial. Return (status, detail)."""
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as fh:
        fh.write(data)
        crl_path = fh.name
    try:
        code, out, err = run(["openssl", "crl", "-in", crl_path, "-CAfile", CA_FILE, "-noout"])
        if code != 0 or "verify OK" not in out + err:
            return "unavailable", "CRL signature invalid"
        _, text, _ = run(["openssl", "crl", "-in", crl_path, "-noout", "-nextupdate"])
        next_update = text.strip().split("=", 1)[-1]
        expires = datetime.datetime.strptime(next_update, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) > expires:
            return "unavailable", "CRL expired"
        _, listing, _ = run(["openssl", "crl", "-in", crl_path, "-noout", "-text"])
        serials = set(m.lstrip("0") or "0"
                      for m in re.findall(r"Serial Number: ([0-9A-Fa-f]+)", listing))
        return ("listed" if serial in serials else "absent"), next_update
    finally:
        os.unlink(crl_path)


def read_cache():
    """Return (data, age_seconds) for a cached CRL younger than CRL_CACHE_TTL, else None."""
    if not os.path.exists(CRL_CACHE):
        return None
    age = time.time() - os.path.getmtime(CRL_CACHE)
    if age > CRL_CACHE_TTL:
        return None
    with open(CRL_CACHE, "rb") as fh:
        return fh.read(), int(age)


def write_cache(data):
    os.makedirs(os.path.dirname(CRL_CACHE), exist_ok=True)
    tmp = CRL_CACHE + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, CRL_CACHE)


def crl_check(serial):
    """Return (status, detail). Status is absent, listed, or unavailable."""
    try:
        data = urllib.request.urlopen(CRL_URL, timeout=OCSP_TIMEOUT).read()
    except OSError as exc:
        cached = read_cache()
        if cached is None:
            return "unavailable", "fetch failed: %s" % exc
        data, age = cached
        status, detail = evaluate_crl(data, serial)
        return status, "%s (cached, age %ds)" % (detail, age)
    status, detail = evaluate_crl(data, serial)
    if status in ("absent", "listed"):
        write_cache(data)
    return status, detail


def decide(policy, ocsp_status, crl_status):
    """Return (accept, reason) for a policy given the revocation evidence."""
    if policy == "soft-fail":
        if ocsp_status == "good":
            return True, "OCSP good"
        if ocsp_status == "revoked":
            return False, "OCSP revoked"
        return True, "revocation unavailable, accepted by soft-fail"
    if policy == "hard-fail":
        if ocsp_status == "good":
            return True, "OCSP good"
        return False, "OCSP %s, rejected by hard-fail" % ocsp_status
    if policy == "validated":
        if ocsp_status == "good":
            return True, "OCSP good"
        if ocsp_status == "revoked":
            return False, "OCSP revoked"
        if crl_status == "listed":
            return False, "serial listed in valid CRL"
        if crl_status == "absent":
            return True, "absent from valid fresh CRL, OCSP unavailable"
        return False, "indeterminate revocation evidence (%s)" % crl_status
    raise ValueError("unknown policy %s" % policy)


def check(host, port, policy):
    """Run one full connection decision and return a dict describing it."""
    if policy not in POLICIES:
        raise ValueError("policy must be one of %s" % (POLICIES,))
    pem, page, handshake_ms = fetch_peer(host, port)
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as fh:
        fh.write(pem.encode())
        pem_path = fh.name
    try:
        serial = cert_serial(pem_path)
        ocsp_status, ocsp_ms = ocsp_check(pem_path)
        crl_status, crl_detail = ("not_checked", "")
        if policy == "validated" and ocsp_status == "unavailable":
            crl_status, crl_detail = crl_check(serial)
        accept, reason = decide(policy, ocsp_status, crl_status)
    finally:
        os.unlink(pem_path)
    return {
        "host": host,
        "port": port,
        "serial": serial,
        "served_by": page.split("served by ")[-1].strip() if "served by" in page else "unknown",
        "handshake_ms": handshake_ms,
        "ocsp_status": ocsp_status,
        "ocsp_ms": ocsp_ms,
        "crl_status": crl_status,
        "crl_detail": crl_detail,
        "policy": policy,
        "decision": "accept" if accept else "reject",
        "reason": reason,
    }


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Check one TLS connection under a revocation policy")
    parser.add_argument("--host", default="shop.lab.test")
    parser.add_argument("--port", type=int, default=4433)
    parser.add_argument("--policy", choices=POLICIES, required=True)
    args = parser.parse_args()
    print(json.dumps(check(args.host, args.port, args.policy), indent=2))
