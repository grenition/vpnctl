import importlib.util
import json
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest
import urllib.request


spec = importlib.util.spec_from_file_location("lab_services", Path(__file__).resolve().parents[1] / "lab/services.py")
services = importlib.util.module_from_spec(spec)
spec.loader.exec_module(services)


def question(name="foreign.test", query_type=1):
    return struct.pack("!6H", 42, 0x100, 1, 0, 0, 0) + services.wire_name(name) + struct.pack("!HH", query_type, 1)


class LabServicesTests(unittest.TestCase):
    def test_controlled_answers_cname_ttl_and_negative_response(self):
        records = {"foreign.test": [{"type": "CNAME", "value": "target.test", "ttl": 3}],
                   "target.test": [{"type": "A", "value": "203.0.113.1", "ttl": 3},
                                   {"type": "AAAA", "value": "2001:db8::1", "ttl": 3}]}
        response = services.dns_response(question(), records)
        self.assertEqual(struct.unpack("!6H", response[:12])[3], 2)
        self.assertIn(socket.inet_aton("203.0.113.1"), response)
        ipv6 = services.dns_response(question(query_type=28), records)
        self.assertIn(socket.inet_pton(socket.AF_INET6, "2001:db8::1"), ipv6)
        unknown = services.dns_response(question("unknown.test"), records)
        self.assertEqual(struct.unpack("!6H", unknown[:12])[1] & 15, 3)
        refused = services.dns_response(question(query_type=16), records)
        self.assertEqual(struct.unpack("!6H", refused[:12])[1] & 15, 5)

    def test_http_and_udp_tcp_dns_observe_mutable_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            settings = {"node": "synthetic-exit", "records": {"foreign.test": [{"type": "A", "value": "203.0.113.1"}]}}
            config.write_text(json.dumps(settings))
            running = services.servers(services.Fixture(config), "127.0.0.1", 0, 0)
            threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in running]
            for thread in threads:
                thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{running[0].server_port}/whoami", timeout=3) as response:
                    self.assertEqual(json.load(response), {"node": "synthetic-exit", "peer": "127.0.0.1"})
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(3)
                    client.sendto(question(), running[1].server_address)
                    self.assertIn(socket.inet_aton("203.0.113.1"), client.recv(65535))
                settings["records"]["foreign.test"][0]["value"] = "203.0.113.2"
                config.write_text(json.dumps(settings))
                with socket.create_connection(running[2].server_address, timeout=3) as client:
                    client.sendall(struct.pack("!H", len(question())) + question())
                    stream = client.makefile("rb")
                    length = struct.unpack("!H", stream.read(2))[0]
                    self.assertIn(socket.inet_aton("203.0.113.2"), stream.read(length))
                    stream.close()
                request = urllib.request.Request(f"http://127.0.0.1:{running[0].server_port}/dns-query", data=question(), headers={"Content-Type": "application/dns-message"})
                with urllib.request.urlopen(request, timeout=3) as response:
                    self.assertIn(socket.inet_aton("203.0.113.2"), response.read())
            finally:
                for server in running:
                    server.shutdown()
                    server.server_close()
                for thread in threads:
                    thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
