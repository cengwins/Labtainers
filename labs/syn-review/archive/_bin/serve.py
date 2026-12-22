import http.server
import os
from pathlib import Path
os.chdir('/usr/local/share/syn-review')
port = int(Path('/etc/review-port').read_text())
http.server.HTTPServer(('10.93.52.10', port), http.server.SimpleHTTPRequestHandler).serve_forever()
