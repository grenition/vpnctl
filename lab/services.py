import argparse
import base64
import http.server
import hashlib
import ipaddress
import json
from pathlib import Path
import socketserver
import struct
import threading
from urllib.parse import parse_qs, urlsplit


TYPES = {"A": 1, "CNAME": 5, "AAAA": 28}


def wire_name(name):
    return b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.rstrip(".").split(".")) + b"\x00"


def read_name(packet, offset):
    labels = []
    visited = set()
    end = None
    while True:
        if offset in visited or offset >= len(packet):
            raise ValueError("invalid DNS name")
        visited.add(offset)
        size = packet[offset]
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("invalid DNS pointer")
            if end is None:
                end = offset + 2
            offset = ((size & 0x3F) << 8) | packet[offset + 1]
            continue
        offset += 1
        if size == 0:
            break
        if size > 63 or offset + size > len(packet):
            raise ValueError("invalid DNS label")
        labels.append(packet[offset:offset + size].decode("ascii"))
        offset += size
    return ".".join(labels).lower(), end or offset


def dns_response(packet, records):
    if len(packet) < 12:
        return b""
    transaction, flags, questions, _, _, _ = struct.unpack("!6H", packet[:12])
    response_flags = 0x8000 | 0x0400 | (flags & 0x0100)
    try:
        if questions != 1 or flags & 0xF800:
            raise ValueError("unsupported DNS request")
        name, end = read_name(packet, 12)
        query_type, query_class = struct.unpack("!HH", packet[end:end + 4])
        question = wire_name(name) + struct.pack("!HH", query_type, query_class)
        if query_class != 1 or query_type not in (1, 28):
            return struct.pack("!6H", transaction, response_flags | 5, 1, 0, 0, 0) + question
        if name not in records:
            return struct.pack("!6H", transaction, response_flags | 3, 1, 0, 0, 0) + question
        answers = []
        visited = set()
        while name not in visited and len(visited) < 8:
            visited.add(name)
            aliases = []
            for record in records.get(name, []):
                record_type = TYPES[record["type"]]
                if record_type not in (query_type, 5):
                    continue
                payload = wire_name(record["value"]) if record_type == 5 else ipaddress.ip_address(record["value"]).packed
                answers.append(wire_name(name) + struct.pack("!HHIH", record_type, 1, record.get("ttl", 5), len(payload)) + payload)
                if record_type == 5:
                    aliases.append(record["value"].rstrip(".").lower())
            if not aliases:
                break
            name = aliases[0]
        return struct.pack("!6H", transaction, response_flags, 1, len(answers), 0, 0) + question + b"".join(answers)
    except (ValueError, KeyError, UnicodeError, struct.error):
        return struct.pack("!6H", transaction, response_flags | 1, 0, 0, 0, 0)


class Fixture:
    def __init__(self, config):
        self.config = Path(config)

    def settings(self):
        return json.loads(self.config.read_text())

    def resolve(self, packet, peer, transport):
        settings = self.settings()
        try:
            name, end = read_name(packet, 12)
            query_type = struct.unpack("!H", packet[end:end + 2])[0]
            query = {"name_hash": hashlib.sha256(name.encode()).hexdigest(), "query_type": query_type}
        except (ValueError, UnicodeError, struct.error):
            query = {"malformed": True}
        print(json.dumps({"node": settings["node"], "event": "dns", "peer": peer, "transport": transport, **query}), flush=True)
        return dns_response(packet, settings["records"])


def servers(fixture, host, http_port, dns_port):
    class HTTP(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def peer(self):
            if self.client_address[0] == "127.0.0.1" and "X-Vpnctl-Peer" in self.headers:
                return str(ipaddress.ip_address(self.headers["X-Vpnctl-Peer"]))
            return self.client_address[0]

        def do_GET(self):
            parsed = urlsplit(self.path)
            if parsed.path == "/dns-query":
                try:
                    encoded = parse_qs(parsed.query)["dns"][0]
                    payload = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
                except (KeyError, ValueError):
                    self.send_error(400)
                    return
                self.reply(200, fixture.resolve(payload, self.peer(), "doh"), "application/dns-message")
            elif parsed.path == "/whoami":
                result = {"node": fixture.settings()["node"], "peer": self.peer()}
                print(json.dumps({**result, "event": "http"}), flush=True)
                self.reply(200, json.dumps(result).encode(), "application/json")
            else:
                self.send_error(404)

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.send_error(400)
                return
            if self.path != "/dns-query" or not 0 < length <= 65535:
                self.send_error(400)
                return
            self.reply(200, fixture.resolve(self.rfile.read(length), self.peer(), "doh"), "application/dns-message")

        def reply(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            packet, connection = self.request
            connection.sendto(fixture.resolve(packet, self.client_address[0], "udp"), self.client_address)

    class TCP(socketserver.StreamRequestHandler):
        def handle(self):
            prefix = self.rfile.read(2)
            if len(prefix) != 2:
                return
            packet = self.rfile.read(struct.unpack("!H", prefix)[0])
            response = fixture.resolve(packet, self.client_address[0], "tcp")
            self.wfile.write(struct.pack("!H", len(response)) + response)

    return [http.server.ThreadingHTTPServer((host, http_port), HTTP),
            socketserver.ThreadingUDPServer((host, dns_port), UDP),
            socketserver.ThreadingTCPServer((host, dns_port), TCP)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--http-port", type=int, default=18080)
    parser.add_argument("--dns-port", type=int, default=15353)
    args = parser.parse_args()
    running = servers(Fixture(args.config), args.host, args.http_port, args.dns_port)
    for server in running:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
