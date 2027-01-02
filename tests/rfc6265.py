#!/usr/bin/env python3
# Copyright (C) Kirill Petunin
#
# SPDX-License-Identifier: curl

"""Compare curl's Cookie headers with abarth/http-state's parser.json."""

import argparse
import json
import re
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import cast

ORIGIN = "http://home.example.org:8888"
EXPIRES = re.compile(r";[ \t]*expires[ \t]*=", re.IGNORECASE)


class CookieServer(HTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), CookieHandler)
        self.requests = []
        self.received = []
        self.destination = ""


class CookieHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        server = cast(CookieServer, self.server)
        requests = server.requests
        requests.append(self.headers.get_all("Cookie", []))
        if len(requests) == 1:
            self.send_response(302)
            for value in server.received:
                self.send_header("Set-Cookie", value)
            self.send_header("Location", server.destination)
        else:
            self.send_response(200)
        self.end_headers()


def header_value(value):
    """Encode JSON text as UTF-8 bytes for send_header's Latin-1 encoder."""
    if not isinstance(value, str) or any(c in value for c in "\r\n\0"):
        raise ValueError(f"invalid header value {value!r}")
    return value.encode("utf-8").decode("latin-1")


def load_cases(path):
    cases = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(cases, list) or not cases:
        raise ValueError("expected a nonempty array of cases")
    names = set()
    for case in cases:
        name = case["test"]
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_]+", name):
            raise ValueError(f"invalid case name {name!r}")
        if name in names:
            raise ValueError(f"duplicate case name {name!r}")
        names.add(name)
        received = case["received"]
        sent = case["sent"]
        destination = case.get("sent-to", f"/cookie-parser-result?{name.lower()}")
        if not isinstance(received, list) or not isinstance(sent, list):
            raise TypeError(f"{name}: expected arrays for received and sent")

        if name.startswith("DISABLED_"):
            reason = "disabled upstream"
        elif name.startswith("OPTIONAL_"):
            reason = "optional upstream"
        elif any(isinstance(c, str) and EXPIRES.search(c) for c in received):
            reason = "absolute Expires date"
        else:
            reason = None
        if reason:
            yield name, reason, None, None, None
            continue

        if not isinstance(destination, str) or not destination.startswith(
            ("/", "http://")
        ):
            raise ValueError(f"{name}: expected an HTTP redirect or absolute path")
        expected = "; ".join(
            header_value(cookie["name"]) + "=" + header_value(cookie["value"])
            for cookie in sent
        )
        yield (
            name,
            None,
            [header_value(value) for value in received],
            header_value(destination),
            [expected] if sent else [],
        )


def run_cases(curl, cases):
    passed = mismatched = skipped = errors = 0
    with CookieServer() as server:
        # Keep the original URL host and port for cookie matching while
        # routing every connection, including redirects, to this listener.
        command = [
            str(curl), "--disable", "--silent", "--show-error", "--fail",
            "--noproxy", "*", "--connect-to", f"::127.0.0.1:{server.server_port}",
            "--proto", "=http", "--proto-redir", "=http", "--globoff",
            "--path-as-is", "--http1.1", "--cookie", "", "--location",
            "--max-redirs", "1", "--max-time", "5",
        ]
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            for name, reason, received, destination, expected in cases:
                if reason:
                    print(f"SKIP {name}: {reason}")
                    skipped += 1
                    continue

                server.requests = []
                server.received = received
                server.destination = destination
                result = subprocess.run(
                    command + [f"{ORIGIN}/cookie-parser?{name.lower()}"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                if result.returncode or len(server.requests) != 2:
                    detail = result.stderr.decode(errors="replace").strip()
                    print(
                        f"ERROR {name}: curl exited {result.returncode}, "
                        f"received {len(server.requests)} of 2 requests",
                        file=sys.stderr,
                    )
                    if detail:
                        print(detail, file=sys.stderr)
                    errors += 1
                elif server.requests[1] != expected:
                    actual = server.requests[1]
                    print(f"FAIL {name}: expected {expected!r}, got {actual!r}")
                    mismatched += 1
                else:
                    passed += 1
        finally:
            server.shutdown()
            thread.join()

    print(
        f"{passed} passed, {mismatched} mismatched, "
        f"{skipped} skipped, {errors} errors"
    )
    if errors or not (passed or mismatched):
        return 2
    return 1 if mismatched else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--curl", required=True, type=Path, help="curl executable")
    parser.add_argument("parser_json", type=Path, help="http-state parser.json")
    args = parser.parse_args()
    try:
        cases = list(load_cases(args.parser_json))
        return run_cases(args.curl.resolve(), cases)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
