from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vpnctl.bundles import digest
from vpnctl.cli import main
from vpnctl.network import Check, parse_network
from vpnctl.revisions import revision
from vpnctl.state import StateStore
from test_network import topology


class CheckTests(unittest.TestCase):
    def test_cli_health_failure_and_unavailable_management(self):
        with tempfile.TemporaryDirectory() as directory:
            self.network = replace(parse_network(topology()), checks=(
                Check('entry-1', 'foreign', 'http://fixture.test/', {'node': 'exit-1'}),
                Check('exit-1', 'foreign', 'http://fixture.test/', {'node': 'exit-1'})))
            store = StateStore(Path(directory) / 'state', self.network.project_id)
            store.initialize()
            before = store.path.read_bytes()
            observed = {'service': 'active', 'config_revision': revision(self.network, store.read()),
                        'paths': [{'id': digest({'url': 'http://fixture.test/', 'expect': {'node': 'exit-1'}}),
                                   'status': 'passed', 'reason': None}]}
            with patch('vpnctl.cli.load_network', return_value=self.network), patch('vpnctl.check.observe', return_value=observed):
                output = StringIO()
                with redirect_stdout(output):
                    self.assertEqual(main(['--state-dir', str(store.directory), 'check', '--json']), 0)
                self.assertTrue(json.loads(output.getvalue())['success'])
                observed['paths'][0].update(status='failed', reason='unexpected response')
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(main(['--state-dir', str(store.directory), 'check']), 1)
                self.assertIn('service=active', output.getvalue())
                self.assertIn('foreign: failed', output.getvalue())
            with patch('vpnctl.cli.load_network', return_value=self.network), patch('vpnctl.check.observe', side_effect=TimeoutError):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(main(['--state-dir', str(store.directory), 'check', '--timeout', '1', '--json']), 1)
                self.assertEqual(json.loads(output.getvalue())['nodes']['entry-1']['paths'][0]['status'], 'not-run')
            self.assertEqual(before, store.path.read_bytes())
