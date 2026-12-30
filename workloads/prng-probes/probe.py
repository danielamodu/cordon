# Python 3 post-fork PRNG collision probe (AC2)
# Holds live Mersenne Twister (`random`) state in RAM across Virtax Point capture.
import http.server
import json
import os
import random
import signal
import sys

# Warm up userspace PRNG before Point capture
random.getrandbits(64)

def handle_sighup(_signum, _frame):
    random.seed(os.urandom(32))

signal.signal(signal.SIGHUP, handle_sighup)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        out = {
            "runtime": "python",
            "version": sys.version.split()[0],
            "pid": os.getpid(),
            "random_getrandbits_128": f"{random.getrandbits(128):032x}",
            "os_urandom_16": os.urandom(16).hex(),
        }
        body = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass

if __name__ == "__main__":
    print("python prng-probe listening on :8083", flush=True)
    http.server.HTTPServer(("0.0.0.0", 8083), Handler).serve_forever()
