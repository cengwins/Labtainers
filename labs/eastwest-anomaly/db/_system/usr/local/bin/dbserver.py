#!/usr/bin/env python3
"""Minimal stand-in for a database server.

Listens on TCP 5432 and returns the "records" table to any client that
connects.  The table (including the per-student secret token) is read from a
data file so it can be individualised by the lab parameterization step; this is
not a real SQL engine, only an east-west target for the lab.
"""
import socket

DATA_FILE = "/home/db/records.txt"
PORT = 5432


def load_table():
    try:
        with open(DATA_FILE) as f:
            return f.read()
    except OSError as exc:
        return "records unavailable: %s\n" % exc


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        try:
            conn.recv(256)          # read the query, ignore its content
            conn.sendall(load_table().encode())
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    main()
