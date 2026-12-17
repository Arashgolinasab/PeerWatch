import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

with tempfile.TemporaryDirectory() as directory:
    config = Path(directory) / 'config.json'
    config.write_text(json.dumps({'log_path': os.devnull}))
    with patch.dict(os.environ, PEERWATCH_CONFIG=str(config)):
        import peerwatch as monitor


class MonitorTests(unittest.TestCase):
    def contacts(self, text):
        with patch.object(monitor, 'ast', side_effect=[text, 'Endpoint: 1001']):
            return monitor.collect_pjsip()

    def test_default_monitor_only(self):
        self.assertFalse(monitor.CFG['remediate'])

    def test_incomplete_snapshot(self):
        self.assertEqual(self.contacts(''), {})

    def test_unqualified_contact(self):
        self.assertEqual(self.contacts('Contact: 1001/sip:1001@192.0.2.1 NonQual'), {})

    def test_reachable_contact_wins_in_both_orders(self):
        a = 'Contact: 1001/sip:1001@192.0.2.1 Unavail'
        b = 'Contact: 1001/sip:1001@192.0.2.2 Avail'
        for lines in ([a, b], [b, a]):
            peer = self.contacts('\n'.join(lines))['1001']
            self.assertTrue(peer['up'])
            self.assertEqual(peer['ip'], '192.0.2.2')

    def lifecycle(self, accepted):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            monitor.CFG, db_path=str(Path(tmp) / 'state.db'), send_email=True,
            grace_seconds=300, remediate=False
        ), patch.object(monitor, 'collect_all') as poll, patch.object(
            monitor, 'send_mail', return_value=accepted
        ) as mail, patch.object(monitor.blocklist, 'check', return_value=[]):
            con = monitor.db_connect()
            self.addCleanup(con.close)

            def tick(up):
                poll.return_value = {'1001': dict(up=up, tech='pjsip', ip='192.0.2.2' if up else None,
                                                  status='OK' if up else 'UNKNOWN',
                                                  raw_status=None, kind='extension')}
                monitor.tick(con)

            tick(False)
            tick(False)
            self.assertEqual(con.execute('SELECT count(*) FROM incidents').fetchone()[0], 0)
            mail.reset_mock()
            tick(True)
            tick(False)
            mail.assert_not_called()
            con.execute("UPDATE peers SET since='2000-01-01 00:00:00'")
            tick(False)
            tick(False)
            self.assertEqual(mail.call_count, 1)
            tick(True)
            self.assertEqual(con.execute('SELECT state FROM incidents').fetchone()[0], 'CLOSED')
            self.assertEqual(mail.call_count, 2 if accepted else 1)
            if accepted:
                self.assertIn('[RESOLVED]', mail.call_args.args[0])

    def test_recovery_after_accepted_alert(self):
        self.lifecycle(True)

    def test_no_recovery_after_failed_alert(self):
        self.lifecycle(False)
