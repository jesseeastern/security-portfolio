#!/usr/bin/env python3
"""
fileserve.py (fixed version)

A tiny "download your report" service. Serves files from ./public by name.
Path traversal from PACG-2026-001 is fixed here; see ../ADVISORY.md and ../fix.patch.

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

        # Resolve the requested path and refuse anything that does not stay
        # inside PUBLIC. realpath() also collapses symlinks, so a symlink
        # planted inside public/ pointing outside is rejected too.
        path = os.path.realpath(os.path.join(PUBLIC, name))
        if os.path.commonpath([path, PUBLIC]) != PUBLIC:
            self.send_error(403, "invalid file name")
            return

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
