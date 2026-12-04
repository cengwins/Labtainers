#!/usr/bin/env python3
import time
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

ACTIVE_WORKERS = 0
LOCK = threading.Lock()
TOTAL_PROCESSED = 0

class BackendHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # [RFC 9112] Enables persistent connections

    def do_GET(self):
        global ACTIVE_WORKERS, TOTAL_PROCESSED
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
            return

        with LOCK:
            ACTIVE_WORKERS += 1
            current = ACTIVE_WORKERS
        
        try:
            time.sleep(0.015)  # [RANDOM] Arbitrary 15ms delay to simulate backend work
            body = f'{{"status":"ok","active_workers":{current}}}\n'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally:
            with LOCK:
                ACTIVE_WORKERS -= 1
                TOTAL_PROCESSED += 1
                if TOTAL_PROCESSED % 100 == 0:  # [RANDOM] Log every 100 requests
                    print(f"[BACKEND] Processed={TOTAL_PROCESSED} ActiveWorkers={ACTIVE_WORKERS}", flush=True)

    def log_message(self, format, *args):
        # Suppressing BaseHTTPRequestHandler's call of log_message so only [BACKEND] logs are seen
        pass

class FastThreadingHTTPServer(ThreadingHTTPServer):
    request_queue_size = 512  # [OS/TCP] Override Python's default listen(5) backlog so concurrent bursts don't drop SYNs

if __name__ == "__main__":
    # [TOPOLOGY/OS] 0.0.0.0 binds all interfaces (incl. 172.16.0.10); 8080 = unprivileged port (>1023)
    server = FastThreadingHTTPServer(("0.0.0.0", 8080), BackendHandler)
    print("[BACKEND] Listening on 0.0.0.0:8080", flush=True)
    server.serve_forever()
