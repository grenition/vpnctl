from dataclasses import replace
import json
import os
import unittest

from update_helpers import UpdateProbe
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class GeodataTransactionTests(unittest.TestCase):
    def test_policy_race_and_failed_restart_restore_the_active_pair(self):
        probe = UpdateProbe()
        lock_unit = probe.unit + '-lock'
        dropin = '/etc/systemd/system/' + probe.unit + '.service.d'
        try:
            probe.start()
            probe.remote('sudo', 'systemctl', 'stop', probe.unit + '-update.timer')
            self.assertTrue(probe.update()['success'])
            original, process = probe.current(), probe.pid()
            policy = replace(probe.network.policy, foreign_domains=('exclusive.test',))
            changed = replace(probe.network, policy=policy)
            release, bundle = probe.prepare(changed)
            marker = probe.root + '/locked'
            probe.remote('sudo', 'rm', '-f', marker)
            script = "import fcntl,time;from pathlib import Path;f=open('" + probe.root + "/.activation.lock','a');fcntl.flock(f,fcntl.LOCK_EX);Path('" + marker + "').touch();time.sleep(90)"
            probe.remote('sudo', 'systemd-run', '--unit=' + lock_unit, '--collect', '/usr/bin/python3', '-c', script)
            probe.wait_for(lambda: probe.remote('sudo', 'ls', marker, check=False).strip() == marker, timeout=10)
            try:
                probe.remote('sudo', 'systemctl', 'start', probe.unit + '-update', check=False)
                self.assertEqual(probe.remote('systemctl', 'show', probe.unit + '-update', '--property=Result', '--value').strip(), 'exit-code')
                self.assertEqual(probe.current(), original)
                with self.assertRaises(AssertionError):
                    probe.activate(release, bundle)
                self.assertEqual(probe.current(), original)
                self.assertEqual(probe.pid(), process)
            finally:
                probe.remote('sudo', 'systemctl', 'stop', lock_unit, check=False)
            probe.activate(release, bundle)
            installed = probe.current()
            self.assertEqual(installed['release_id'], release.id)
            probe.publish('conflict', russian_domain='exclusive.test')
            rejected = probe.update()
            self.assertFalse(rejected['success'])
            self.assertEqual(probe.current(), installed)
            probe.publish('v2')
            script = "import json,sys;from pathlib import Path;m=json.loads(Path('" + probe.root + "/current/geodata/manifest.json').read_text());sys.exit(any(x['version']=='v2' for x in m['files'].values()))"
            writer = "from pathlib import Path;import sys;p=Path(sys.argv[1]);p.parent.mkdir(exist_ok=True);p.write_text(sys.argv[2]);p.chmod(0o644)"
            probe.remote('sudo', 'python3', '-c', writer, probe.root + '/reject-new.py', script)
            probe.remote('sudo', 'python3', '-c', writer, dropin + '/failure.conf',
                         '[Service]\nExecStartPre=/usr/bin/python3 ' + probe.root + '/reject-new.py\n')
            probe.remote('sudo', 'systemctl', 'daemon-reload')
            failed = probe.update()
            self.assertFalse(failed['success'])
            self.assertTrue(failed['rollback_succeeded'])
            self.assertEqual(probe.current(), installed)
            self.assertNotEqual(probe.pid(), '0')
            status = json.loads(probe.remote('sudo', 'cat', probe.root + '/status.json'))
            self.assertTrue(status['rollback_succeeded'])
            atomic_json(probe.lab.store.directory / 'lab/geodata-transaction-check.json', {
                'timer_and_apply_share_lock': True, 'locked_apply_preserved_pair_and_pid': True,
                'new_policy_used_after_lock_release': True, 'conflicting_candidate_rejected': True,
                'failed_start_restored_both_files': True, 'restored_path_verified': True,
            })
        finally:
            probe.remote('sudo', 'systemctl', 'stop', lock_unit, check=False)
            probe.remote('sudo', 'rm', '-f', dropin + '/failure.conf', check=False)
            probe.remote('sudo', 'systemctl', 'daemon-reload', check=False)
            probe.close()


if __name__ == '__main__':
    unittest.main()
