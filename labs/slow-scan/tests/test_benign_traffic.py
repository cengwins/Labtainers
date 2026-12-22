#!/usr/bin/env python3
"""Exercise the client schedule and its actions without a running lab."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from itertools import takewhile
import socket
import socketserver
import subprocess
import sys
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.error import URLError

from scenarios import BENIGN_PATH, benign_traffic


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == '/catalog.html' else 404)
        self.end_headers()

    def log_message(self, *_):
        pass


class Banner(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'220 slow-scan cluster service ready\r\n')


class BenignTrafficTests(unittest.TestCase):
    def test_dry_run_is_repeatable(self):
        argv = [sys.executable, BENIGN_PATH, '--dry-run', '--seed', '42', '--duration', '120']
        first = subprocess.check_output(argv, text=True, timeout=10)
        self.assertEqual(subprocess.check_output(argv, text=True, timeout=10), first)
        self.assertIn('activity=web', first)
        self.assertIn('activity=ssh', first)
        self.assertIn('activity=cluster', first)

    def test_cluster_rotates_through_all_ports(self):
        actions = list(takewhile(lambda action: action.at < 630,
                                benign_traffic.schedule(519, activities=('cluster',))))
        self.assertGreaterEqual(actions[0].at, 30)
        self.assertEqual(tuple(action.port for action in actions[:16]), benign_traffic.CLUSTER_PORTS)
        for first, second in zip(actions, actions[1:]):
            self.assertTrue(29.999 <= second.at - first.at <= 36.001)

    def test_web_and_cluster_against_local_listeners(self):
        with HTTPServer(('127.0.0.1', 0), Page) as web, socketserver.TCPServer(('127.0.0.1', 0), Banner) as app:
            for server, activity, path in ((web, 'web', '/catalog.html'), (app, 'cluster', '')):
                with self.subTest(activity=activity):
                    server.timeout = 3
                    thread = Thread(target=server.handle_request)
                    thread.start()
                    action = benign_traffic.Action(0, activity, server.server_address[1], path)
                    try:
                        self.assertEqual(benign_traffic.perform(action, '127.0.0.1', 'ubuntu'), 'OK')
                    finally:
                        thread.join(timeout=4)

    def test_timeout_during_http_connection_is_reported(self):
        action = benign_traffic.Action(0, 'web', 80, '/')
        with patch.object(benign_traffic.HTTP, 'open', side_effect=URLError(socket.timeout())):
            self.assertEqual(benign_traffic.perform(action, '127.0.0.1', 'ubuntu'), 'TIMEOUT')

    def test_live_traffic_requires_assigned_ports(self):
        result = subprocess.run([sys.executable, BENIGN_PATH, '--duration', '1'],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn('--test-ports is required', result.stderr)
