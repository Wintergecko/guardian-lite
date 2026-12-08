"""Isolated Linux smoke test; no Plesk or production website required."""
import importlib.machinery
import multiprocessing
import os
import pathlib
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
helper = importlib.machinery.SourceFileLoader('guardian_monitor_integration', str(ROOT/'sbin/guardian-helper')).load_module()


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Linux root CI runner required')
class InotifyIntegrationTests(unittest.TestCase):
    def test_monitor_overflow_queues_a_full_domain_scan(self):
        jobid = 'a' * 32
        with mock.patch.object(helper, 'enqueue_scan', return_value={'ok': True, 'id': jobid, 'status': 'queued'}) as enqueue, \
             mock.patch.object(helper, 'dispatch_next_scan', return_value={'started': False}) as dispatch:
            result = helper.monitor_overflow_scan('example.com')
        self.assertEqual(result, {'id': jobid, 'error': ''})
        enqueue.assert_called_once_with('example.com', 'monitor-overflow')
        dispatch.assert_called_once_with()

    def test_monitor_overflow_budget_survives_restart_window(self):
        history, allowed = helper.monitor_overflow_window([100, 200], now=300)
        self.assertEqual(history, [100.0, 200.0])
        self.assertTrue(allowed)
        history, allowed = helper.monitor_overflow_window(history, now=301, record=True)
        self.assertTrue(allowed)
        self.assertEqual(history, [100.0, 200.0, 301.0])
        history, allowed = helper.monitor_overflow_window(history, now=302, record=True)
        self.assertFalse(allowed)
        self.assertEqual(history[-1], 302.0)
        history, allowed = helper.monitor_overflow_window(history, now=4000, record=True)
        self.assertTrue(allowed)
        self.assertEqual(history, [4000.0])

    def test_monitor_status_exposes_recent_heartbeat_and_recovery_state(self):
        with tempfile.TemporaryDirectory() as temp:
            state_path = pathlib.Path(temp) / 'state.json'
            state_path.write_text(helper.json.dumps({
                'pid': os.getpid(), 'state': 'recovering', 'heartbeat': time.time(),
                'watch_count': 17, 'coverage_complete': False, 'overflows': 1,
                'recovery_scan_id': 'b' * 32, 'recovery_error': ''}), encoding='utf-8')
            with mock.patch.object(helper, 'monitor_config', return_value={'example.com': True}), \
                 mock.patch.object(helper, 'monitor_state_path', return_value=state_path), \
                 mock.patch.object(helper, 'monitor_running', return_value=True):
                result = helper.monitor_status()[0]
        self.assertTrue(result['running'])
        self.assertEqual(result['state'], 'recovering')
        self.assertEqual(result['watch_count'], 17)
        self.assertFalse(result['coverage_complete'])
        self.assertEqual(result['overflows'], 1)
        self.assertEqual(result['recovery_scan_id'], 'b' * 32)

    def test_file_write_triggers_event_without_modifying_site(self):
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            prev = (helper.ROOT, helper.VHOSTS, helper.INCIDENT_LOG, helper.ALERT_FILE, helper.MONITOR_CONFIG)
            worker = None
            try:
                helper.ROOT = base/'guardian'
                helper.VHOSTS = base/'vhosts'
                helper.INCIDENT_LOG = helper.ROOT/'incidents.jsonl'
                helper.ALERT_FILE = helper.ROOT/'alerts.json'
                helper.MONITOR_CONFIG = helper.ROOT/'realtime.json'
                web = helper.VHOSTS/'example.com'/'httpdocs'
                web.mkdir(parents=True)
                subtree = web / 'old' / 'nested'
                subtree.mkdir(parents=True)
                os.chown(web, 65534, 65534)
                helper.prepare_dir()
                helper.write_json(helper.MONITOR_CONFIG, {'domains': {'example.com': True}})
                # Stub the authoritative Plesk metadata for this isolated test.
                original_lookup = helper.plesk_hosting_path
                helper.plesk_hosting_path = lambda domain: (str(web), str(web.parent))
                worker = multiprocessing.Process(target=helper.watch_worker, args=('example.com',))
                worker.start()
                for _ in range(80):
                    status = helper.read_json(helper.monitor_state_path('example.com'), {})
                    if status.get('state') in ('running', 'degraded'):
                        break
                    if not worker.is_alive():
                        self.fail('Monitor exited before starting')
                    time.sleep(.1)
                else:
                    self.fail('Monitor failed to start')
                target = web/'watch.php'
                data = '<?php echo "unchanged"; ?>'
                target.write_text(data)
                for _ in range(80):
                    if any(x['type']=='file_change' and x['path']=='watch.php' for x in helper.incident_list()):
                        break
                    time.sleep(.1)
                else:
                    self.fail('Live file event not recorded')
                self.assertEqual(target.read_text(), data)
                # Moving a watched subtree outside the site must detach its watches.
                external = base / 'outside'
                (web / 'old').rename(external)
                time.sleep(.5)
                (external / 'nested' / 'external.php').write_text(data)
                time.sleep(.5)
                self.assertFalse(any(x['path'] == 'old/nested/external.php'
                                     for x in helper.incident_list()))
                # Moving it back under a new name must restore nested monitoring.
                external.rename(web / 'renamed')
                time.sleep(.5)
                (web / 'renamed' / 'nested' / 'inside.php').write_text(data)
                for _ in range(80):
                    if any(x['path'] == 'renamed/nested/inside.php'
                           for x in helper.incident_list()):
                        break
                    time.sleep(.1)
                else:
                    self.fail('Moved-in subtree is not monitored under its new path')
                helper.write_json(helper.MONITOR_CONFIG, {'domains': {}})
                worker.join(timeout=6)
                self.assertEqual(worker.exitcode, 0, 'Worker did not shut down after disabling')
            finally:
                if worker is not None and worker.is_alive():
                    worker.terminate()
                    worker.join(timeout=3)
                if 'original_lookup' in locals():
                    helper.plesk_hosting_path = original_lookup
                (helper.ROOT, helper.VHOSTS, helper.INCIDENT_LOG,
                 helper.ALERT_FILE, helper.MONITOR_CONFIG) = prev
