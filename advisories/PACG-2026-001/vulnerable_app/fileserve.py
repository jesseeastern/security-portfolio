#!/usr/bin/env python3
"""
fileserve.py (vulnerable version, kept for the advisory)

A tiny "download your report" service. Serves files from ./public by name.
It has a path traversal bug on purpose. Do not deploy it anywhere.

Run:  python3 fileserve.py 8080
Then: curl 'http://127.0.0.1:8080/download?file=report.txt'
"""

import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

PUBLIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path != "/download":
            self.send_error(404)
            return
        name = parse_qs(url.query).get("file", [""])[0]
        if not name:
            self.send_error(400, "file parameter required")
            return

        # BUG: user input is joined onto the base directory with no check
        # that the result is still inside it.
        path = os.path.join(PUBLIC, name)

        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except FileNotFoundError:
            self.send_error(404)
            return
        except IsADirectoryError:
            self.send_error(400)
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print(f"serving {PUBLIC} on 127.0.0.1:{port}")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
