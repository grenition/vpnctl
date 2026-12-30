from contextlib import chdir, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vpnctl.cli import main
from vpnctl.state import StateStore


class CliTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(chdir(root))
        self.stdout = self.enterContext(redirect_stdout(StringIO()))
        self.stderr = self.enterContext(redirect_stderr(StringIO()))
        Path('network.toml').write_text('[entry]\naddress = "192.0.2.1"\n[exit]\naddress = "198.51.100.2"\n')

    def test_shared_project_id_requires_an_explicit_state_choice(self):
        self.assertEqual(main(['init']), 0)
        original = StateStore(Path('.vpnctl'), 'entry-exit')
        before = original.path.read_bytes()
        Path('other').mkdir()
        Path('other/network.toml').write_text(Path('network.toml').read_text().replace('192.0.2.1', '192.0.2.3'))
        args = ['--network', 'other/network.toml']
        self.assertEqual(main([*args, 'access', 'issue']), 1)
        self.assertIn('--state-dir', self.stderr.getvalue())
        self.assertFalse(Path('other/.vpnctl').exists())
        self.assertEqual(main([*args, '--state-dir', '.vpnctl', 'access', 'list']), 0)
        self.assertEqual(main([*args, '--state-dir', 'other/.vpnctl', 'init']), 0)
        self.assertEqual(main([*args, 'access', 'issue']), 0)
        self.assertEqual(len(StateStore(Path('other/.vpnctl'), 'entry-exit').read()['access']), 1)
        self.assertEqual(original.path.read_bytes(), before)

    def test_empty_release_id_never_publishes_a_new_profile(self):
        with patch('vpnctl.publication.publish') as publish:
            self.assertEqual(main(['access', 'publish', '--release', '']), 1)
        publish.assert_not_called()
        self.assertIn('Invalid saved publication ID', self.stderr.getvalue())

    def test_failed_rollback_preflight_reports_no_changes(self):
        report = {'phase': 'preflight', 'success': False, 'nodes': {
            'entry': {'success': True, 'error': None},
            'exit': {'success': False, 'error': 'Required rollback node is unavailable'},
        }}
        with patch('vpnctl.rollback.rollback', return_value=report):
            self.assertEqual(main(['rollback', 'a' * 64]), 1)
        output = self.stdout.getvalue()
        self.assertIn('No nodes changed', output)
        self.assertIn('exit: Required rollback node is unavailable', output)
        self.assertNotIn('restored', output)
