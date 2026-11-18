from dataclasses import asdict
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import unittest

from lab_helpers import Lab
from vpnctl.ansible import run_playbook
from vpnctl.state import atomic_json, private_directory


def question(name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    return struct.pack("!6H", 42, 0x100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)


def tls_request(address, certificate, path, body=None):
    context = ssl.create_default_context(cafile=str(certificate))
    context.set_alpn_protocols(["http/1.1"])
    connection = http.client.HTTPSConnection("target.test", 18443, context=context, timeout=10)
    connection.sock = context.wrap_socket(socket.create_connection((address, 18443), timeout=10), server_hostname="target.test")
    tls_version = connection.sock.version()
    try:
        connection.request("POST" if body else "GET", path, body=body, headers={"Content-Type": "application/dns-message"} if body else {})
        response = connection.getresponse()
        return response.status, response.read(), tls_version
    finally:
        connection.close()


@unittest.skipUnless(os.environ.get("VPNCTL_TEST_LAB") == "1", "Requires an explicitly selected live lab")
class FixtureTests(unittest.TestCase):
    def test_controlled_dns_destinations_and_reality_target(self):
        lab = Lab()
        directory = lab.store.directory / "lab"
        private_directory(directory)
        certificate = directory / "target.crt"
        key = directory / "target.key"
        if not certificate.exists() and not key.exists():
            config = directory / "tls.cnf"
            config.write_text("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=extensions\n[dn]\nCN=target.test\n[extensions]\nsubjectAltName=DNS:target.test\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\nextendedKeyUsage=serverAuth\n")
            config.chmod(0o600)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                            "-keyout", str(key), "-out", str(certificate), "-config", str(config)], capture_output=True, check=True)
            key.chmod(0o600)
            certificate.chmod(0o600)
        self.assertTrue(key.exists() and certificate.exists(), "Incomplete fixture certificate pair")
        records = {f"{node.id}.test": [{"type": "A", "value": lab.state["resources"][node.id]["addresses"]["mesh"], "ttl": 3}]
                   for node in lab.network.nodes}
        variables = {
            **lab.variables,
            "vpnctl_base_listeners": [{"port": str(port), "proto": protocol, "source": source}
                                      for port, protocol in ((18080, "tcp"), (18443, "tcp"), (15353, "tcp"), (15353, "udp"))
                                      for source in lab.variables["vpnctl_base_admin_cidrs"]],
            "vpnctl_lab_enabled": True, "vpnctl_lab_records": records,
            "vpnctl_lab_tls_certificate": str(certificate), "vpnctl_lab_tls_key": str(key),
        }
        result = run_playbook(lab.root / "ansible/fixtures.yml", lab.inventory, variables, lab.store.directory, timeout=1800)
        self.assertEqual(result.returncode, 0, asdict(result))
        report = {}
        for node in lab.network.nodes:
            address = lab.ssh[node.id].host
            status, response, version = tls_request(address, certificate, "/whoami")
            self.assertEqual(status, 200)
            self.assertEqual(version, "TLSv1.3")
            self.assertEqual(json.loads(response), {"node": node.id, "peer": lab.controller_ip})
            packet = question(f"{node.id}.test")
            expected = socket.inet_aton(records[f"{node.id}.test"][0]["value"])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(5)
                client.sendto(packet, (address, 15353))
                self.assertIn(expected, client.recv(65535))
            with socket.create_connection((address, 15353), timeout=5) as client:
                client.sendall(struct.pack("!H", len(packet)) + packet)
                with client.makefile("rb") as stream:
                    size = struct.unpack("!H", stream.read(2))[0]
                    self.assertIn(expected, stream.read(size))
            status, response, _ = tls_request(address, certificate, "/dns-query", packet)
            self.assertEqual(status, 200)
            self.assertIn(expected, response)
            output = lab.remote(node.id, "sudo", "journalctl", "-u", "vpnctl-lab", "--no-pager", "-o", "cat")
            events = [json.loads(line) for line in output.splitlines() if line.startswith('{"node"')]
            self.assertTrue(any(event.get("peer") == lab.controller_ip and event.get("event") == "http" for event in events))
            report[node.id] = {"http": "success", "dns_udp": "success", "dns_tcp": "success", "doh": "success", "tls": version}
        atomic_json(directory / "fixtures-check.json", report)


if __name__ == "__main__":
    unittest.main()
