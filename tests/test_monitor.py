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

    def test_default_recovery_requires_enrollment(self):
        self.assertTrue(monitor.CFG['remediate'])
        self.assertEqual(monitor.CFG['recovery_targets'], {})

    def test_incomplete_snapshot(self):
        self.assertEqual(self.contacts(''), {})

    def test_unqualified_contact(self):
        self.assertEqual(self.contacts('Contact: 1001/sip:1001@192.0.2.1 NonQual')['1001']['status'], 'NONQUAL')

    def test_endpoint_states(self):
        for label in ("Not in use", "In use", "Busy", "Ringing", "On Hold", "Ring+Inuse"):
            with self.subTest(label=label), patch.object(monitor, "ast", side_effect=[
                    "Contact: 1001/sip:1001@192.0.2.1 12345abcdef Unavail nan",
                    f"Endpoint: 1001/1001 {label} 0 of inf"]):
                self.assertTrue(monitor.collect_pjsip()["1001"]["up"])

    def test_endpoint_without_binding(self):
        for label, expected in [("Unavailable", "UNAVAILABLE"), ("Unavail", "UNREACHABLE"),
                                ("Unknown", "UNKNOWN"), ("Invalid", "INVALID"),
                                ("Forbidden", "FORBIDDEN"), ("Rejected", "REJECTED"),
                                ("New state", "UNPARSED")]:
            with self.subTest(label=label), patch.object(monitor, "ast", side_effect=[
                    "Objects found: 0", f"Endpoint: 1001/1001 {label} 0 of inf"]):
                self.assertEqual(monitor.collect_pjsip()["1001"]["status"], expected)

    def test_contact_fields_and_ambiguous_contact(self):
        prefix = "Contact: 1001/sip:Avail@192.0.2.1:5060 a12bc34567 "
        down = prefix + "Unavail nan"
        self.assertEqual(self.contacts(down)["1001"]["status"], "UNREACHABLE")
        self.assertTrue(self.contacts(prefix + "Avail 13.905")["1001"]["up"])
        for label in ("NonQual", "Unknown", "Unexpected"):
            for rows in ([down, prefix + label], [prefix + label, down]):
                peer = self.contacts("\n".join(rows))["1001"]
                self.assertTrue(monitor.remediation.blocks_remediation(peer["status"]))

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
                                                  status='OK' if up else 'UNREACHABLE',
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


REAL_UNBLOCK = monitor.blocklist.unblock


class RecoveryTests(unittest.TestCase):
    ip = '192.0.2.10'
    mac = '02:00:00:00:00:01'

    def setUp(self):
        from unittest.mock import Mock
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmpdir = tmp.name
        cfg = patch.dict(monitor.CFG, db_path=str(Path(tmp.name) / 'state.db'),
                         recovery_targets={'1001': {'ip': self.ip, 'mac': self.mac}},
                         grace_seconds=0, send_email=True, gdms_refresh_minutes=0)
        cfg.start()
        self.addCleanup(cfg.stop)
        self.db = monitor.db_connect()
        self.addCleanup(self.db.close)
        self.db.execute("INSERT INTO inventory(peer,mac,shared_mac) VALUES('1001',?,0)", (self.mac,))
        self.api = Mock(org_id=42)
        self.api.account_status.return_value = [{'sipUserId': '1001'}]
        self.api.is_online.return_value = True
        self.poll = self.stub(monitor, 'collect_all', {})
        self.mail = self.stub(monitor, 'send_mail', True)
        self.stub(monitor, 'get_gdms', self.api)
        self.stub(monitor.blocklist, 'coverage_summary', 'mock')
        self.check = self.stub(monitor.blocklist, 'check', [])
        self.stub(monitor.blocklist, 'repeat_pressure', None)
        self.unblock = self.stub(monitor.blocklist, 'unblock', (True, ['cleared']))
        self.pause = self.stub(monitor.remediation, 'paused', False)
        self.channels = self.stub(monitor.remediation.subprocess, 'run',
                                  Mock(returncode=0, stdout='', stderr=''))
        self.tick(True)

    def stub(self, obj, name, result):
        p = patch.object(obj, name, return_value=result)
        self.addCleanup(p.stop)
        return p.start()

    def tick(self, up=False, status='UNREACHABLE'):
        self.poll.return_value = {'1001': dict(up=up, tech='pjsip', ip=self.ip if up else None,
                                              status='OK' if up else status, raw_status=None,
                                              kind='extension')}
        monitor.tick(self.db)

    def expire(self):
        self.db.execute("UPDATE incidents SET stage_since='2000-01-01 00:00:00'")

    def test_live_unblock_then_reboot_and_recovery(self):
        hits = [('fail2ban', 'asterisk')]
        self.check.return_value = hits
        self.tick()
        self.unblock.assert_called_once_with(self.ip, hits, dry_run=False)
        self.check.return_value = []
        self.tick()
        self.api.reboot.assert_not_called()
        self.expire()
        self.tick()
        self.tick()
        self.api.reboot.assert_called_once_with([self.mac])
        self.tick(True)
        self.assertEqual(self.db.execute('SELECT state FROM incidents').fetchone()[0], 'CLOSED')
        self.mail.assert_not_called()

    def test_recovery_during_wait_cancels_reboot(self):
        self.check.return_value = [('xt_recent', 'ATTACKER')]
        self.tick()
        self.tick(True)
        self.api.reboot.assert_not_called()
        self.unblock.assert_called_once()

    def test_timeout_reserves_cooldown_and_escalates(self):
        self.api.reboot.side_effect = TimeoutError()
        for _ in range(4):
            self.tick()
        self.api.reboot.assert_called_once()
        self.mail.assert_called_once()
        self.assertFalse(monitor.remediation.rate_ok(self.db, self.mac, monitor.CFG)[0])

    def unreachable(self):
        self.tick(status='UNREACHABLE')
        self.tick(status='UNREACHABLE')

    def test_unreachable_ignores_stale_gdms_presence(self):
        self.db.execute("UPDATE inventory SET gdms_status='offline'")
        self.api.is_online.return_value = True
        self.unreachable()
        self.tick(status='UNREACHABLE')
        self.api.is_online.assert_called_with(self.mac)
        self.api.account_status.assert_called_once_with(self.mac)
        self.api.reboot.assert_called_once_with([self.mac])
        self.unblock.assert_not_called()
        self.assertEqual(self.db.execute('SELECT stage FROM incidents').fetchone()[0], 'WAIT_REBOOT')

    def test_unreachable_still_requires_live_account_match(self):
        self.api.account_status.return_value = [{'sipUserId': '1002'}]
        self.unreachable()
        self.api.reboot.assert_not_called()

    def test_unreachable_still_checks_for_new_block(self):
        self.tick(status='UNREACHABLE')
        self.check.return_value = [('fail2ban', 'asterisk')]
        self.tick(status='UNREACHABLE')
        self.api.reboot.assert_not_called()

    def test_unreachable_still_protects_active_call(self):
        self.channels.return_value.stdout = 'PJSIP/1001-00000!default!s'
        self.unreachable()
        self.api.reboot.assert_not_called()

    def test_unreachable_recovers_before_reboot(self):
        self.tick(status='UNREACHABLE')
        self.tick(True)
        self.api.reboot.assert_not_called()

    def test_unknown_gdms_status(self):
        self.api.is_online.return_value = None
        self.reject()

    def test_shared_account(self):
        self.api.account_status.return_value.append({'sipUserId': '1002'})
        self.reject()

    def shared_device(self):
        self.db.execute("UPDATE inventory SET shared_mac=1")
        self.db.execute("INSERT INTO inventory(peer,mac,shared_mac) VALUES('1002',?,1)", (self.mac,))
        self.api.account_status.return_value.append({"sipUserId": "1002"})
        for peer in ("1001", "1002"):
            monitor.CFG["recovery_targets"][peer] = dict(ip=self.ip, mac=self.mac, allow_shared=True)

    def test_approved_adapter(self):
        self.shared_device()
        self.tick()
        self.tick()
        self.api.reboot.assert_called_once_with([self.mac])

    def test_other_line_busy(self):
        self.shared_device()
        self.channels.return_value.stdout = 'PJSIP/1002-00000!default!s'
        self.reject()

    def test_other_line_unapproved(self):
        self.shared_device()
        del monitor.CFG["recovery_targets"]["1002"]["allow_shared"]
        self.reject()

    def test_other_line_changed(self):
        self.shared_device()
        self.api.account_status.return_value[1]["sipUserId"] = "1003"
        self.reject()

    def test_bulk_review(self):
        import runpy
        wizard = runpy.run_path(str(Path(monitor.__file__).with_name("setup.py")))
        self.shared_device()
        self.db.execute("INSERT INTO peers(name,tech,up,since,last_ip,peer_kind,watch_state,updated_at) "
                        "SELECT '1002',tech,up,since,last_ip,peer_kind,watch_state,updated_at FROM peers")
        self.db.execute("INSERT INTO ip_history SELECT '1002',ip,first_seen,last_seen FROM ip_history")
        rows = [dict(peer=x, mac=self.mac) for x in ("1001", "1002")]
        enroll = wizard["enroll_all"]
        with patch.dict(enroll.__globals__, CONFIG=Path(self.tmpdir) / 'bulk.json'), patch(
                "builtins.input", return_value="ENABLE"):
            cfg = dict(reboot_cooldown_hours=6)
            with self.assertRaises(SystemExit):
                enroll(cfg, self.db, rows[:1], 2)
            with self.assertRaises(SystemExit):
                enroll(cfg, self.db, rows, 3)
            enroll(cfg, self.db, rows, 2)
            self.assertEqual(cfg["reboot_cooldown_minutes"], 30)
            self.assertFalse(cfg["remediate_dry_run"])
            self.assertTrue(cfg["recovery_targets"]["1002"]["allow_shared"])

    def test_busy_phone(self):
        self.channels.return_value.stdout = 'PJSIP/1001-00000!default!s'
        self.reject()

    def test_cli_failure(self):
        self.channels.side_effect = OSError()
        self.reject()

    def test_auth_change(self):
        self.tick()
        self.tick(status='FORBIDDEN')
        self.tick(status='FORBIDDEN')
        self.api.reboot.assert_not_called()
        self.mail.assert_called_once()

    def test_unknown_site(self):
        monitor.CFG['recovery_targets']['1001']['ip'] = '192.0.2.11'
        self.check.return_value = [('fail2ban', 'asterisk')]
        self.reject()

    def test_dry_run(self):
        monitor.CFG['remediate_dry_run'] = True
        self.tick()
        self.tick()
        self.api.reboot.assert_not_called()
        self.assertEqual(self.db.execute('SELECT stage FROM incidents').fetchone()[0], 'WAIT_REBOOT')

    def test_pause(self):
        self.pause.return_value = True
        self.reject()

    def test_unrelated_ban(self):
        self.check.return_value = [('fail2ban', 'sshd')]
        self.reject()

    def test_unblock_failure(self):
        self.check.return_value = [('fail2ban', 'asterisk')]
        self.unblock.return_value = (False, ['failed'])
        self.tick()
        self.tick()
        self.mail.assert_called_once()
        self.api.reboot.assert_not_called()

    def reject(self):
        for _ in range(3):
            self.tick()
        self.unblock.assert_not_called()
        self.api.reboot.assert_not_called()
        self.mail.assert_called_once()

    def test_no_reboot_after_recovery_during_gdms_lookup(self):
        self.tick()
        def recovered(mac):
            self.poll.return_value['1001']['up'] = True
            return True
        self.api.is_online.side_effect = recovered
        self.tick()
        self.api.reboot.assert_not_called()

    def test_expired_trust(self):
        self.db.execute("UPDATE ip_history SET last_seen='2000-01-01 00:00:00'")
        self.check.return_value = [('fail2ban', 'asterisk')]
        self.reject()

    def test_no_permissions_by_default(self):
        monitor.CFG['recovery_targets'] = {}
        self.check.return_value = [('fail2ban', 'asterisk')]
        self.reject()

    def test_reboot_no_recovery(self):
        self.tick()
        self.tick()
        self.expire()
        self.tick()
        self.tick()
        self.api.reboot.assert_called_once()
        self.mail.assert_called_once()
        self.tick(True)
        self.assertIn('[RESOLVED]', self.mail.call_args.args[0])

    def test_live_unban_command(self):
        self.unblock.side_effect = REAL_UNBLOCK
        self.check.side_effect = [[('fail2ban', 'asterisk')], [('fail2ban', 'asterisk')], []]
        runner = self.stub(monitor.blocklist, 'run', (0, '1'))
        self.tick()
        runner.assert_called_once_with(['fail2ban-client', 'set', 'asterisk', 'unbanip', self.ip], timeout=60)

    def test_enroll_and_remove(self):
        import importlib.util
        script = Path(monitor.__file__).with_name('setup.py')
        spec = importlib.util.spec_from_file_location('pw_setup', script)
        wizard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wizard)
        cfg = dict(remediate=False, remediate_dry_run=True)
        with tempfile.TemporaryDirectory() as directory:
            wizard.CONFIG = Path(directory) / 'config.json'
            with patch('builtins.input', side_effect=['1001', self.ip, self.mac, 'ENABLE']):
                wizard.recovery_setup(cfg)
            saved = json.loads(wizard.CONFIG.read_text())
            self.assertEqual(saved['recovery_targets']['1001'], {'ip': self.ip, 'mac': self.mac})
            self.assertTrue(saved['remediate'] and saved['remediate_reboot'])
            self.assertFalse(saved['remediate_dry_run'])
            with patch('builtins.input', side_effect=['1001', 'REMOVE']):
                wizard.recovery_setup(saved)
            self.assertEqual(json.loads(wizard.CONFIG.read_text())['recovery_targets'], {})

    def test_offline_after_two_minutes_and_one_recovery_message(self):
        from datetime import datetime, timezone, timedelta
        self.assertEqual(monitor.DEFAULTS['grace_seconds'], 120)
        monitor.CFG['grace_seconds'] = 120
        self.api.is_online.return_value = False
        start = datetime.now(timezone.utc).replace(microsecond=0)
        with patch.object(monitor, 'now') as clock:
            for seconds in (0, 119, 120, 151):
                clock.return_value = start + timedelta(seconds=seconds)
                self.tick(status='UNREACHABLE')
                self.assertEqual(self.mail.call_count, int(seconds >= 120))
        self.assertIn('[OFFLINE]', self.mail.call_args.args[0])
        self.tick(True)
        self.assertEqual(self.mail.call_count, 2)
        self.assertIn('[RESOLVED]', self.mail.call_args.args[0])
        self.unblock.assert_not_called()
        self.api.reboot.assert_not_called()

    def test_unavailable_cli_and_offline_with_block(self):
        with patch.object(monitor, 'ast', side_effect=['Objects found: 0', 'Endpoint: 1001/1001 Unavailable 0 of inf']):
            self.assertEqual(monitor.collect_pjsip()['1001']['status'], 'UNAVAILABLE')
        self.api.is_online.return_value = False
        self.check.return_value = [('fail2ban', 'asterisk')]
        self.tick(status='UNAVAILABLE')
        self.assertIn('[OFFLINE]', self.mail.call_args.args[0])
        self.unblock.assert_not_called()
        self.api.reboot.assert_not_called()

    def test_offline_before_reboot_cancels_request(self):
        self.api.is_online.side_effect = [True, False]
        self.unreachable()
        self.api.reboot.assert_not_called()
        self.assertIn('[OFFLINE]', self.mail.call_args.args[0])

    def test_offline_in_monitoring_mode(self):
        monitor.CFG.update(remediate=False, recovery_targets={})
        self.api.is_online.return_value = False
        self.mail.side_effect = [False, True]
        self.unreachable()
        self.tick(status='UNREACHABLE')
        self.assertEqual(self.mail.call_count, 2)
        self.assertIn('[OFFLINE]', self.mail.call_args.args[0])
        self.api.reboot.assert_not_called()

    def test_gdms_error_is_not_offline(self):
        self.api.is_online.side_effect = TimeoutError()
        self.unreachable()
        self.assertIn('[CHECK]', self.mail.call_args.args[0])
        self.api.reboot.assert_not_called()

    def test_missing_binding_is_not_explicitly_unavailable(self):
        self.api.is_online.return_value = False
        self.tick(status='UNKNOWN')
        self.assertIn('[CHECK]', self.mail.call_args.args[0])
        self.api.reboot.assert_not_called()

    def test_diagnostics_alert_once_without_actions(self):
        for status, tag in [("UNKNOWN", "CHECK"), ("INVALID", "CONFIG"),
                            ("NONQUAL", "QUALIFY"), ("UNPARSED", "CHECK")]:
            self.mail.reset_mock()
            self.tick(status=status)
            self.tick(status=status)
            self.mail.assert_called_once()
            self.assertIn(f"[{tag}]", self.mail.call_args.args[0])
        self.check.assert_not_called()
        self.api.is_online.assert_not_called()
        self.api.reboot.assert_not_called()
        self.unblock.assert_not_called()
        self.assertEqual(self.db.execute("SELECT count(*) FROM incidents").fetchone()[0], 0)

    def test_unknown_interrupts_pending_reboot(self):
        self.tick()
        self.tick(status="UNKNOWN")
        self.tick(status="UNKNOWN")
        self.api.reboot.assert_not_called()
        monitor.CFG["grace_seconds"] = 120
        self.tick()
        self.api.reboot.assert_not_called()

    def test_active_call_cancels_pending_reboot(self):
        self.tick()
        self.poll.return_value["1001"].update(up=True, status="ACTIVE")
        monitor.tick(self.db)
        self.api.reboot.assert_not_called()
        self.assertEqual(self.db.execute("SELECT state FROM incidents").fetchone()[0], "CLOSED")

    def test_warning_retries_after_grace(self):
        monitor.CFG["grace_seconds"] = 120
        self.tick(status="UNKNOWN")
        self.mail.assert_not_called()
        self.db.execute("UPDATE peers SET since='2000-01-01 00:00:00'")
        self.mail.side_effect = [False, True]
        for _ in range(3):
            self.tick(status="UNKNOWN")
        self.assertEqual(self.mail.call_count, 2)
        self.tick()
        self.check.assert_not_called()

    def test_reachable_cli_does_not_trigger_offline(self):
        self.api.is_online.return_value = False
        self.tick(True)
        self.mail.assert_not_called()
        self.api.reboot.assert_not_called()

    def test_separate_incident_cooldown_boundary(self):
        self.assertEqual(monitor.CFG['reboot_cooldown_minutes'], 30)
        self.db.execute("INSERT INTO reboots(mac,at) VALUES(?,?)", (self.mac,'2026-01-01 10:00:00'))
        for stamp, allowed in [('10:29:59', False), ('10:30:00', True)]:
            with patch.object(monitor.remediation, 'ts', return_value='2026-01-01 '+stamp):
                self.assertEqual(monitor.remediation.rate_ok(self.db,self.mac,monitor.CFG)[0], allowed)

    def test_existing_hour_policy_is_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'prefs.json'
            with patch.object(monitor, 'CONFIG_PATH', str(p)):
                p.write_text('{"reboot_cooldown_hours":6}')
                self.assertEqual(monitor.load_config()['reboot_cooldown_minutes'],360)
                p.write_text('{"reboot_cooldown_hours":6,"reboot_cooldown_minutes":30}')
                self.assertEqual(monitor.load_config()['reboot_cooldown_minutes'],30)
