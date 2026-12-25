"""Harmless lab traffic for the live capture demo. Python standard library only.

On the target laptop (where run_capture.py runs):
    python scripts/lab_traffic.py serve --bind 192.168.43.20

On the second laptop:
    python lab_traffic.py scan      --target 192.168.43.20
    python lab_traffic.py dns-large --target 192.168.43.20
    python lab_traffic.py dns-flood --target 192.168.43.20
    python lab_traffic.py slow-scan --target 192.168.43.20
    python lab_traffic.py login     --target 192.168.43.20
    python lab_traffic.py normal    --target 192.168.43.20

Nothing here is an exploit. The traffic only has the SHAPE the rules look for: connection
attempts to a few ports, DNS messages filled with zeros, wrong logins to the page that
"serve" itself offers. Safety limits in the code:
* the target must be a private IPv4 address, and
* it must be running "serve" (the script asks it first), so an unprepared machine is refused;
* ports, rates and durations are capped.
Use it only between two machines you own or may test, on your own network.
"""
from __future__ import annotations

import argparse
import ipaddress
import random
import socket
import socketserver
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAB_PORT = 8080
MARKER = b"sentinelai-lab-target"


def lab_address(value: str) -> str:
    ip = ipaddress.ip_address(value)
    if ip.version != 4 or not ip.is_private or ip.is_unspecified or ip.is_link_local:
        raise argparse.ArgumentTypeError(f"{value} is not a private lab address")
    return str(ip)


# ---------------------------------------------------------------------- target side
class _Page(BaseHTTPRequestHandler):
    def _answer(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._answer(200, MARKER if self.path == "/lab" else b"SentinelAI lab page " * 100)

    def do_POST(self):
        self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 10_000))
        self._answer(401, b"wrong password")            # there is no right one

    def log_message(self, *_):
        pass


class _Dns(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if len(data) >= 12:                             # same ID, "response, no such name", same question
            sock.sendto(data[:2] + b"\x81\x83" + data[4:], self.client_address)


def serve(args) -> int:
    page = ThreadingHTTPServer((args.bind, LAB_PORT), _Page)
    threading.Thread(target=page.serve_forever, daemon=True).start()
    print(f"Lab page on {args.bind}:{LAB_PORT}")
    try:
        dns = socketserver.ThreadingUDPServer((args.bind, 53), _Dns)
        threading.Thread(target=dns.serve_forever, daemon=True).start()
        print(f"Lab DNS responder on {args.bind}:53")
    except OSError as error:                            # the requests are still captured without answers
        print(f"No DNS responder on port 53 ({error}). The DNS tests still work, with one-way flows.")
    print("Stop with Ctrl+C.", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        return 0


# ---------------------------------------------------------------------- second laptop
def check_target(target: str) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://{target}:{LAB_PORT}/lab", timeout=5) as reply:
            if reply.read(100) == MARKER:
                return
    except (OSError, urllib.error.URLError) as error:
        raise SystemExit(f"{target} is not running 'lab_traffic.py serve' (or its firewall blocks port {LAB_PORT}): "
                         f"{error}. Nothing was sent.") from error
    raise SystemExit(f"{target} did not identify itself as the lab target. Nothing was sent.")


def _connect(target: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        s.connect_ex((target, port))                    # open and close; no data


def _dns(target: str, size: int) -> None:
    """One DNS query for lab.invalid; an EDNS option filled with zeros pads it to `size` bytes."""
    question = b"\x03lab\x07invalid\x00" + struct.pack("!HH", 16, 1)
    header = struct.pack("!HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 1)
    pad = max(0, size - len(header) - len(question) - 15)
    edns = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, pad + 4) + struct.pack("!HH", 12, pad) + b"\x00" * pad
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.2)
        s.sendto(header + question + edns, (target, 53))
        try:
            s.recv(4096)
        except OSError:                                 # no responder: the query was still sent
            pass


def _get(target: str, data: bytes | None = None) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        opener.open(f"http://{target}:{LAB_PORT}/", data=data, timeout=5).read()
    except urllib.error.HTTPError:
        pass                                            # 401 is the expected answer to a wrong login


def _paced(n: int, every_s: float, action) -> None:
    start = time.monotonic()
    for i in range(n):
        time.sleep(max(0.0, start + i * every_s - time.monotonic()))
        action(i)
        if (i + 1) % max(1, n // 5) == 0:
            print(f"  {i + 1} of {n} sent", flush=True)


def scan(target):
    ports = random.sample([p for p in range(1, 1024) if p != 53], 30)
    _paced(30, 0.3, lambda i: _connect(target, ports[i]))


def slow_scan(target):
    ports = random.sample([p for p in range(1, 1024) if p != 53], 6)
    _paced(6, 50.0, lambda i: _connect(target, ports[i]))


def dns_large(target):
    _paced(40, 0.5, lambda _: _dns(target, 500))        # about 1,000 bytes with the answer


def dns_flood(target):
    _paced(1100, 0.2, lambda _: _dns(target, 60))       # 5 per second, under four minutes


def login(target):
    _paced(40, 0.5, lambda i: _get(target, f"user=lab&password=wrong{i}".encode()))


def normal(target):
    _paced(20, 1.0, lambda i: _get(target) if i % 2 else _dns(target, 60))


SCENARIOS = {
    "scan": (scan, "30 ports in about 10 s. Expected: R-MANY-PORTS-5MIN from the 11th port on"),
    "dns-large": (dns_large, "40 large DNS messages in about 20 s. Expected: R-DNS-LARGE-QUERY"),
    "dns-flood": (dns_flood, "1,100 small DNS queries in under 4 minutes. Expected: R-DNS-VOLUME-HIGH near the end"),
    "slow-scan": (slow_scan, "6 ports in about 4 minutes. Expected: no rule (known limit)"),
    "login": (login, "40 wrong logins to the lab page. Expected: no rule (known limit)"),
    "normal": (normal, "10 page visits and 10 DNS lookups. Expected: no rule"),
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    s = sub.add_parser("serve", help="run on the target laptop: marker page, login page, DNS responder")
    s.add_argument("--bind", type=lab_address, required=True, help="this laptop's address on the lab network")
    for name, (_, text) in SCENARIOS.items():
        sub.add_parser(name, help=text).add_argument("--target", type=lab_address, required=True)
    args = ap.parse_args(argv)
    if args.command == "serve":
        return serve(args)
    action, text = SCENARIOS[args.command]
    check_target(args.target)
    print(f"{args.command} -> {args.target}: {text}", flush=True)
    action(args.target)
    print("Done. Wait 5 minutes before the next scenario if you want a clean window.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
