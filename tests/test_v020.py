"""Security and workflow tests, run without Plesk or live firewall changes."""
import importlib.machinery
import importlib.util
import gzip
import io
import json
import os
import pathlib
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

PATH = pathlib.Path(__file__).resolve().parents[1] / 'sbin' / 'guardian-helper'
loader = importlib.machinery.SourceFileLoader('guardian_helper_v2', str(PATH))
spec = importlib.util.spec_from_loader(loader.name, loader)
h = importlib.util.module_from_spec(spec)
loader.exec_module(h)


class NewFeatureTests(unittest.TestCase):
    def test_scan_resource_profiles_define_bounded_clamav_arguments(self):
        standard = h.scan_profile_config('standard')
        low_impact = h.scan_profile_config('low-impact')
        self.assertEqual((standard['nice'], standard['cpu_seconds'], standard['max_scansize_mb']), (10, 1800, 150))
        self.assertEqual((low_impact['nice'], low_impact['cpu_seconds'], low_impact['max_scansize_mb']), (19, 900, 75))
        standard_args = h.clam_scan_args('/usr/bin/clamscan', 'standard')
        low_impact_args = h.clam_scan_args('/usr/bin/clamscan', 'low-impact')
        self.assertIn('--alert-exceeds-max=yes', standard_args)
        self.assertIn('--max-filesize=10M', low_impact_args)
        self.assertIn('--max-files=5000', low_impact_args)
        self.assertNotIn('--max-scantime', ' '.join(standard_args + low_impact_args))
        with self.assertRaises(ValueError):
            h.scan_profile_config('unbounded')

    def test_scan_queue_pause_blocks_dispatch_and_resume_starts_oldest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'jobs').mkdir(mode=0o700)
            jobid = 'a' * 32
            h.write_json(root / 'jobs' / (jobid + '.json'), {
                'id': jobid, 'domain': 'example.com', 'trigger': 'manual', 'status': 'queued',
                'started_at': h.utc_now(), 'epoch': time.time(), 'findings': []})
            h.write_json(root / 'scan-queue.json', {'jobs': [jobid]})
            lock_fds = []

            def open_scan_lock():
                fd = os.open(os.devnull, os.O_RDONLY)
                lock_fds.append(fd)
                return fd

            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h.os, 'geteuid', return_value=0, create=True), \
                 mock.patch.object(h, 'lock_scan', side_effect=open_scan_lock), \
                 mock.patch.object(h.subprocess, 'Popen', return_value=mock.Mock(pid=123)) as spawn:
                paused = h.scan_queue_set_paused(True)
                self.assertTrue(paused['paused'])
                blocked = h.dispatch_next_scan()
                self.assertEqual(blocked['reason'], 'paused')
                self.assertEqual(h.queued_jobs(), [jobid])
                spawn.assert_not_called()
                resumed = h.scan_queue_set_paused(False)
                self.assertFalse(resumed['paused'])
                started = h.dispatch_next_scan()
                self.assertEqual(started['id'], jobid)
                self.assertTrue(h.scan_queue_status()['paused'] is False)
                spawn.assert_called_once()
            for fd in lock_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def test_corrupt_scan_queue_control_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            root.mkdir(mode=0o700, exist_ok=True)
            control = root / 'scan-queue-control.json'
            control.write_text('{broken', encoding='utf-8')
            control.chmod(0o600)
            with mock.patch.object(h, 'ROOT', root):
                status = h.scan_queue_status()
            self.assertTrue(status['paused'])
            self.assertIn('ungueltig', status['pause_error'])

    def test_limit_exceeded_clamav_findings_are_not_malware_or_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            docroot = pathlib.Path(temp)
            findings = h.findings_from_log(docroot,
                str(docroot) + '/large.zip: Heuristics.Limits.Exceeded.MaxScanSize FOUND\n'
                + str(docroot) + '/many-files.zip: Heuristics.Limits.Exceeded.MaxFiles FOUND\n')
            self.assertEqual(len(findings), 2)
            self.assertTrue(all(item['state'] == 'limit_exceeded' for item in findings))
            self.assertTrue(all('fingerprint' not in item for item in findings))
            with mock.patch.object(h, 'ignored_hash_set', return_value={'a' * 64}):
                self.assertEqual(h.annotate_ignored_findings('example.com', findings), 0)
            self.assertFalse(findings[0]['ignored'])

    def test_scan_queue_is_fifo_and_dispatches_only_one_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            jobs = root / 'jobs'
            jobs.mkdir()
            ids = ['a' * 32, 'b' * 32]
            for jobid in ids:
                (jobs / (jobid + '.json')).write_text(json.dumps({
                    'id': jobid, 'domain': 'example-' + jobid[0] + '.com',
                    'trigger': 'schedule', 'status': 'queued', 'started_at': h.utc_now(),
                    'epoch': time.time(), 'pid': None, 'findings': []}))
            h.write_json(root / 'scan-queue.json', {'jobs': ids})
            scanfd = os.open(os.devnull, os.O_RDONLY)
            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h, 'prepare_dir'), \
                 mock.patch.object(h, 'lock_scan', return_value=scanfd), \
                 mock.patch.object(h.subprocess, 'Popen', return_value=mock.Mock(pid=123)) as spawn:
                result = h.dispatch_next_scan()
                self.assertEqual(result['id'], ids[0])
                self.assertEqual(h.queued_jobs(), ids[1:])
                self.assertEqual(h.load_job(ids[0])['status'], 'starting')
                self.assertEqual(h.load_job(ids[1])['status'], 'queued')
                spawn.assert_called_once()
            os.close(scanfd)

    def test_scan_request_queues_when_another_scan_holds_global_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / 'guardian'
            (root / 'jobs').mkdir(parents=True)
            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h, 'prepare_dir'), \
                 mock.patch.object(h.os, 'geteuid', return_value=0, create=True), \
                 mock.patch.object(h, 'site_docroot', return_value=(root, 1000, 1000)), \
                 mock.patch.object(h, 'binary', return_value='/usr/bin/clamscan'), \
                 mock.patch.object(h, 'dispatch_next_scan', return_value={'started': False, 'reason': 'busy'}):
                result = h.scan_start('example.com')
                self.assertEqual(result['status'], 'queued')
                self.assertEqual(h.load_job(result['id'])['status'], 'queued')
                self.assertEqual(h.scan_queue_status()['count'], 1)

    def test_scan_queue_is_bounded_and_deduplicates_queued_domain(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'jobs').mkdir()
            jobid = 'c' * 32
            h.write_json(root / 'jobs' / (jobid + '.json'), {
                'id': jobid, 'domain': 'example.com', 'trigger': 'manual', 'status': 'queued',
                'started_at': h.utc_now(), 'epoch': time.time(), 'findings': []})
            h.write_json(root / 'scan-queue.json', {'jobs': [jobid]})
            with mock.patch.object(h, 'ROOT', root), mock.patch.object(h, 'prepare_dir'):
                duplicate = h.enqueue_scan('example.com', 'manual')
                self.assertEqual(duplicate['id'], jobid)
                self.assertTrue(duplicate['duplicate'])
                full_ids = []
                for index in range(h.MAX_SCAN_QUEUE):
                    current = '%032x' % (index + 1000)
                    full_ids.append(current)
                    h.write_json(root / 'jobs' / (current + '.json'), {
                        'id': current, 'domain': 'd%d.example.com' % index, 'status': 'queued'})
                h.write_json(root / 'scan-queue.json', {'jobs': full_ids})
                with self.assertRaisesRegex(ValueError, 'Warteschlange voll'):
                    h.enqueue_scan('overflow.example.com', 'manual')

    def test_bulk_scan_jobs_enqueue_atomically_and_report_existing_domains(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'jobs').mkdir()
            existing = 'a' * 32
            h.write_json(root / 'jobs' / (existing + '.json'), {
                'id': existing, 'domain': 'already.example.com', 'trigger': 'manual',
                'status': 'queued', 'started_at': h.utc_now(), 'epoch': time.time(), 'findings': []})
            h.write_json(root / 'scan-queue.json', {'jobs': [existing]})
            with mock.patch.object(h, 'ROOT', root), mock.patch.object(h, 'prepare_dir'):
                result = h.enqueue_scans(['already.example.com', 'new.example.com'], 'global-manual')
                self.assertEqual(h.queued_jobs(), [existing, result[1]['id']])
                self.assertEqual(result[0]['status'], 'queued')
                self.assertTrue(result[0]['duplicate'])
                self.assertFalse(result[1]['duplicate'])
                self.assertEqual(h.load_job(result[1]['id'])['trigger'], 'global-manual')

    def test_bulk_scan_queue_capacity_rejects_without_partial_jobs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'jobs').mkdir()
            ids = []
            for index in range(h.MAX_SCAN_QUEUE):
                jobid = '%032x' % (index + 1)
                ids.append(jobid)
                h.write_json(root / 'jobs' / (jobid + '.json'), {
                    'id': jobid, 'domain': 'd%d.example.com' % index, 'trigger': 'manual',
                    'status': 'queued', 'started_at': h.utc_now(), 'epoch': time.time(), 'findings': []})
            h.write_json(root / 'scan-queue.json', {'jobs': ids})
            with mock.patch.object(h, 'ROOT', root), mock.patch.object(h, 'prepare_dir'):
                with self.assertRaisesRegex(ValueError, 'Warteschlange voll'):
                    h.enqueue_scans(['overflow.example.com'], 'global-manual')
                self.assertEqual(h.queued_jobs(), ids)
                self.assertEqual(len(list((root / 'jobs').glob('*.json'))), h.MAX_SCAN_QUEUE)

    def test_bulk_scan_cleans_up_job_and_log_if_log_initialization_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'jobs').mkdir()
            original_open = os.open
            original_close = os.close
            opened_log = []

            def open_and_record(path, flags, *args, **kwargs):
                fd = original_open(path, flags, *args, **kwargs)
                if str(path).endswith('.log'):
                    opened_log.append(fd)
                return fd

            def close_and_fail_once(fd):
                original_close(fd)
                if opened_log and fd == opened_log[0]:
                    opened_log.pop(0)
                    raise OSError('injected log close failure')

            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h, 'prepare_dir'), \
                 mock.patch.object(h.os, 'open', side_effect=open_and_record), \
                 mock.patch.object(h.os, 'close', side_effect=close_and_fail_once):
                with self.assertRaisesRegex(OSError, 'injected log close failure'):
                    h.enqueue_scans(['example.com'], 'global-manual')
            self.assertEqual(list((root / 'jobs').iterdir()), [])
            self.assertFalse((root / 'scan-queue.json').exists())

    def test_global_scan_validates_targets_before_atomic_enqueue(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'jobs').mkdir()
            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h.os, 'geteuid', return_value=0), \
                 mock.patch.object(h, 'prepare_dir'), \
                 mock.patch.object(h, 'binary', return_value='/usr/bin/clamscan'), \
                 mock.patch.object(h, 'site_docroot', return_value=(root, 1000, 1000)) as docroot, \
                 mock.patch.object(h, 'dispatch_next_scan', return_value={'started': False, 'reason': 'busy'}):
                result = h.scan_start_many(['one.example.com', 'two.example.com'])
            self.assertEqual(result['requested'], 2)
            self.assertEqual(result['enqueued'], 2)
            self.assertEqual(result['duplicates'], 0)
            self.assertEqual([item['status'] for item in result['jobs']], ['queued', 'queued'])
            self.assertEqual(docroot.call_args_list, [mock.call('one.example.com'), mock.call('two.example.com')])
            with mock.patch.object(h, 'ROOT', root):
                self.assertEqual(h.queued_jobs(), [item['id'] for item in result['jobs']])

    def test_scan_start_many_cli_reads_bounded_json_from_stdin(self):
        output = io.StringIO()
        with mock.patch.object(h.sys, 'stdin', io.StringIO('{"domains":["one.example.com"],"profile":"low-impact"}')), \
             mock.patch.object(h, 'scan_start_many', return_value={'ok': True, 'requested': 1}) as start_many, \
             redirect_stdout(output):
            code = h._main(['scan-start-many'])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())['requested'], 1)
        start_many.assert_called_once_with(['one.example.com'], 'low-impact')

    def test_hourly_scheduler_enqueues_every_due_domain(self):
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(h, 'ROOT', pathlib.Path(temp)), \
                 mock.patch.object(h.os, 'geteuid', return_value=0, create=True), \
                 mock.patch.object(h, 'prepare_dir'), \
                 mock.patch.object(h, 'firewall_expiry_tick', return_value={'remaining_due': 0}), \
                 mock.patch.object(h, 'dispatch_next_scan', return_value={'started': False}), \
                 mock.patch.object(h, 'schedules', return_value={
                     'a.example.com': {'enabled': True}, 'b.example.com': {'enabled': True}}), \
                 mock.patch.object(h, 'watch_changes'), \
                 mock.patch.object(h, 'monitor_config', return_value={}), \
                 mock.patch.object(h, 'prune_reports'), \
                 mock.patch.object(h, 'history', return_value=[]), \
                 mock.patch.object(h, 'site_docroot'), \
                 mock.patch.object(h, 'scan_start', return_value={'ok': True, 'status': 'queued'}) as start:
                result = h.scheduled_tick()
        self.assertEqual(result['accepted'], 2)
        self.assertEqual(start.call_args_list, [
            mock.call('a.example.com', 'schedule'), mock.call('b.example.com', 'schedule')])

    def test_hourly_scheduler_reports_queue_saturation(self):
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(h, 'ROOT', pathlib.Path(temp)), \
                 mock.patch.object(h.os, 'geteuid', return_value=0, create=True), \
                 mock.patch.object(h, 'prepare_dir'), \
                 mock.patch.object(h, 'firewall_expiry_tick', return_value={'remaining_due': 0}), \
                 mock.patch.object(h, 'dispatch_next_scan', return_value={'started': False}), \
                 mock.patch.object(h, 'schedules', return_value={'full.example.com': {'enabled': True}}), \
                 mock.patch.object(h, 'watch_changes'), \
                 mock.patch.object(h, 'monitor_config', return_value={}), \
                 mock.patch.object(h, 'prune_reports'), \
                 mock.patch.object(h, 'history', return_value=[]), \
                 mock.patch.object(h, 'site_docroot'), \
                 mock.patch.object(h, 'scan_start', side_effect=ValueError('Scan-Warteschlange voll')), \
                 mock.patch.object(h, 'incident_log') as incident:
                result = h.scheduled_tick()
        self.assertEqual(result['deferred'], 1)
        self.assertIn('beim naechsten Lauf erneut geprueft', result['message'])
        incident.assert_called_once()

    def test_scheduler_keeps_24h_interval_beyond_visible_history(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'jobs').mkdir()
            now = time.time()
            for index in range(32):
                jobid = '%032x' % index
                report = {'id': jobid, 'domain': 'example.com', 'status': 'finished',
                          'trigger': 'schedule' if index == 0 else 'manual',
                          'started_at': h.utc_now(), 'findings': []}
                path = root / 'jobs' / (jobid + '.json')
                path.write_text(json.dumps(report))
                os.utime(path, (now + index, now + index))
            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h.os, 'geteuid', return_value=0), \
                 mock.patch.object(h, 'prepare_dir'), \
                 mock.patch.object(h, 'prune_reports'), \
                 mock.patch.object(h, 'watch_changes'), \
                 mock.patch.object(h, 'monitor_config', return_value={}), \
                 mock.patch.object(h, 'schedules', return_value={'example.com': {'enabled': True}}), \
                 mock.patch.object(h, 'scan_start') as start:
                self.assertEqual(len(h.history()), 30)
                self.assertEqual(len(h.history(limit=None)), 32)
                h.scheduled_tick()
                start.assert_not_called()
                # An older scheduled report must still allow a due scan.
                path = root / 'jobs' / ('%032x.json' % 0)
                report = json.loads(path.read_text())
                report['started_at'] = (h.datetime.datetime.now(h.datetime.timezone.utc)
                                        - h.datetime.timedelta(days=2)).isoformat()
                path.write_text(json.dumps(report))
                with mock.patch.object(h, 'site_docroot'):
                    h.scheduled_tick()
                start.assert_called_once_with('example.com', 'schedule')

    def test_safe_relative_rejects_escapes(self):
        for candidate in ('../data', '/etc/passwd', 'folder/../passwd', 'folder//file',
                          'foo\\bar', './data', 'trick\nname', 'file\x00bad', ''):
            with self.subTest(candidate=candidate):
                self.assertFalse(h.safe_relative(candidate))
        self.assertTrue(h.safe_relative('wp-content/plugins/test.php'))

    def test_waf_excludes_request_bodies(self):
        lines = [
            'Message: Access denied with code 403 [id "942100"] [client 203.0.113.8] [msg "secret"]',
            'POST /wp-admin HTTP/1.1 Authorization: Bearer mySecret',
            'Message: Warning [id "920100"] [client 2001:db8::1]'
        ]
        events = h.parse_waf_lines(lines)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]['rule'], '920100')
        self.assertEqual(events[1]['ip'], '203.0.113.8')
        self.assertTrue(events[1]['blocked'])
        self.assertNotIn('secret', str(events))

    def test_waf_audit_sections_include_source_ip_and_timestamp(self):
        events = h.parse_waf_lines([
            '--abc123-A--',
            '[06/Nov/2026:12:34:56 +0100]',
            'abc123 203.0.113.9 54321 192.0.2.10 443',
            '--abc123-H--',
            'Message: Access denied with code 403 [id "942100"] [severity "CRITICAL"]',
            '--abc123-Z--',
        ])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['ip'], '203.0.113.9')
        self.assertEqual(events[0]['ts'], '2026-11-06T12:34:56+01:00')
        self.assertTrue(events[0]['blocked'])

    def test_waf_concurrent_audit_log_uses_real_ip_header_and_fractional_timestamp(self):
        events = h.parse_waf_lines([
            '--abc123-A--',
            '[06/Nov/2026:00:58:29.839857 +0100]',
            '--abc123-B--',
            'GET /redacted HTTP/1.1',
            'Host: example.invalid',
            'X-Real-IP: 203.0.113.17',
            '--abc123-H--',
            'Message: Access denied with code 403 [id "210492"] [severity "CRITICAL"]',
            '--abc123-Z--',
        ])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['ip'], '203.0.113.17')
        self.assertEqual(events[0]['ts'], '2026-11-06T00:58:29.839857+01:00')
        self.assertTrue(events[0]['blocked'])

    def test_waf_apache_error_lines_include_source_ip_and_timestamp(self):
        events = h.parse_waf_lines([
            '[Fri Nov  6 12:34:56.123456 2026] [security2:error] [pid 123] '
            '[client 198.51.100.8:54321] ModSecurity: Access denied [id "942100"] '
            '[severity "CRITICAL"]',
        ])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['ip'], '198.51.100.8')
        self.assertEqual(events[0]['ts'], '2026-11-06T12:34:56.123456')
        self.assertTrue(events[0]['blocked'])

    def test_waf_status_reads_active_and_rotated_logs_for_last_30_days(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / 'guardian-state'
            root.mkdir(mode=0o700)
            log = pathlib.Path(temp) / 'modsec_audit.log'
            now = h.datetime.datetime.now(h.datetime.timezone.utc)

            def audit_event(days_ago, rule_id, ip):
                timestamp = (now - h.datetime.timedelta(days=days_ago)).strftime(
                    '%d/%b/%Y:%H:%M:%S +0000')
                return ('[' + timestamp + '] [client ' + ip + '] ModSecurity: '
                        'Access denied [id "' + rule_id + '"] [severity "CRITICAL"]\n')

            log.write_text(audit_event(1, '942100', '203.0.113.8'), encoding='utf-8')
            with gzip.open(str(log) + '.1.gz', 'wt', encoding='utf-8') as archive:
                archive.write(audit_event(2, '920100', '198.51.100.9'))
                archive.write(audit_event(31, '930100', '192.0.2.10'))
            pathlib.Path(str(log) + '.2').write_text(
                audit_event(4, '911100', '203.0.113.11'), encoding='utf-8')

            with mock.patch.object(h, 'ROOT', root), mock.patch.object(h, 'MODSEC_LOG', log), \
                    mock.patch.object(h, 'prepare_dir'):
                status = h.waf_status()

            self.assertTrue(status['available'])
            self.assertEqual(status['window_days'], 30)
            self.assertEqual(status['files_scanned'], 3)
            self.assertEqual([event['rule'] for event in status['recent_events']],
                             ['942100', '920100', '911100'])
            self.assertTrue(all(event['epoch'] >= int(time.time()) - 30 * 86400
                                for event in status['recent_events']))
            self.assertTrue(all(event['blocked'] for event in status['recent_events']))

    def test_waf_status_limits_combined_history_to_200_newest_events(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / 'guardian-state'
            root.mkdir(mode=0o700)
            log = pathlib.Path(temp) / 'modsec_audit.log'
            now = h.datetime.datetime.now(h.datetime.timezone.utc)
            rows = []
            for index in range(250):
                timestamp = (now - h.datetime.timedelta(seconds=index)).strftime(
                    '%d/%b/%Y:%H:%M:%S +0000')
                rows.append('[' + timestamp + '] [client 203.0.113.8] ModSecurity: '
                            'Access denied [id "942100"] [severity "CRITICAL"]\n')
            log.write_text(''.join(rows), encoding='utf-8')

            with mock.patch.object(h, 'ROOT', root), mock.patch.object(h, 'MODSEC_LOG', log), \
                    mock.patch.object(h, 'prepare_dir'):
                status = h.waf_status()

            self.assertEqual(len(status['recent_events']), 200)
            self.assertTrue(status['events_limited'])
            self.assertEqual(status['recent_events'][0]['epoch'],
                             max(event['epoch'] for event in status['recent_events']))

    def test_waf_status_keeps_history_after_system_log_rotation_removes_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / 'guardian-state'
            root.mkdir(mode=0o700)
            log = pathlib.Path(temp) / 'modsec_audit.log'
            timestamp = h.datetime.datetime.now(h.datetime.timezone.utc).strftime(
                '%d/%b/%Y:%H:%M:%S +0000')
            log.write_text('[%s] [client 203.0.113.8] ModSecurity: Access denied '
                           '[id "942100"] [severity "CRITICAL"]\n' % timestamp,
                           encoding='utf-8')

            with mock.patch.object(h, 'ROOT', root), mock.patch.object(h, 'MODSEC_LOG', log), \
                    mock.patch.object(h, 'prepare_dir'):
                first = h.waf_status()
                log.unlink()
                second = h.waf_status()

            self.assertEqual(len(first['recent_events']), 1)
            self.assertEqual(len(second['recent_events']), 1)
            self.assertEqual(second['history_event_count'], 1)
            self.assertTrue(second['available'])

    def test_findings_ignore_outside_root_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / 'httpdocs'
            root.mkdir()
            (root / 'bad.php').write_bytes(b'TEST')
            text = (str(root) + '/bad.php: Test.Signature FOUND\n' +
                    str(root) + '/../etc/passwd: Test.Signature FOUND\n' +
                    '/etc/passwd: Test.Signature FOUND\n')
            findings = h.findings_from_log(root, text)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]['path'], 'bad.php')
            self.assertEqual(findings[0]['state'], 'found')

    def test_admin_tool_candidates_are_read_only_and_require_known_markers(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / 'httpdocs'
            root.mkdir()
            adminer = root / 'adminer-4.8.1.php'
            adminer.write_bytes(b'<?php /* Adminer database management https://www.adminer.org */')
            tinyfm = root / 'filemanager.php'
            tinyfm.write_bytes(b'<?php // TinyFileManager web file manager')
            phpminiadmin = root / 'phpminiadmin.php'
            phpminiadmin.write_bytes(b'<?php // phpMiniAdmin MySQL administration script')
            phpliteadmin = root / 'phpliteadmin.php'
            phpliteadmin.write_bytes(b'<?php define("PROJECT", "phpLiteAdmin");')
            phpmyadmin_dir = root / 'phpMyAdmin'
            phpmyadmin_dir.mkdir()
            phpmyadmin = phpmyadmin_dir / 'index.php'
            phpmyadmin.write_bytes(b'<!doctype html><title>phpMyAdmin</title>')
            (root / 'adminer.php.bak').write_bytes(b'Adminer adminer.org')
            (root / 'adminer-copy.php').write_bytes(b'<?php echo "hello";')
            (root / 'linked-adminer.php').symlink_to(adminer)

            result = h.admin_tool_candidates(root)

            self.assertEqual({(item['tool'], item['path']) for item in result['findings']}, {
                ('Adminer', 'adminer-4.8.1.php'), ('TinyFileManager', 'filemanager.php'),
                ('phpMiniAdmin', 'phpminiadmin.php'), ('phpLiteAdmin', 'phpliteadmin.php'),
                ('phpMyAdmin', 'phpMyAdmin/index.php')})
            self.assertTrue(all(len(item['sha256']) == 64 for item in result['findings']))
            self.assertTrue(result['incomplete'])  # Symlink skipped; never followed.
            self.assertFalse(result['truncated'])
            self.assertTrue(adminer.exists())
            self.assertTrue(tinyfm.exists())

    def test_admin_tool_candidate_scan_reports_bounds(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'adminer.php').write_bytes(b'<?php Adminer adminer.org' + b'x' * h.MAX_ADMIN_TOOL_FILE_BYTES)
            oversized = h.admin_tool_candidates(root)
            self.assertEqual(oversized['findings'], [])
            self.assertTrue(oversized['incomplete'])
            with mock.patch.object(h, 'MAX_ADMIN_TOOL_FILES', 0):
                result = h.admin_tool_candidates(root)
            self.assertEqual(result['findings'], [])
            self.assertTrue(result['incomplete'])
            self.assertTrue(result['truncated'])

    def test_file_metadata_rejects_symlink_inside_site(self):
        with tempfile.TemporaryDirectory() as tmp:
            docroot = pathlib.Path(tmp)
            (docroot / 'link.php').symlink_to('/etc/passwd')
            with self.assertRaises(OSError):
                h.file_metadata(docroot, 'link.php')
            (docroot / 'folder').symlink_to('/etc')
            with self.assertRaises(OSError):
                h.file_metadata(docroot, 'folder/passwd')

    def test_atomic_json_blocks_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            secret = root / 'secret.json'
            secret.write_text('{"ok":false}')
            (root / 'link.json').symlink_to(secret)
            self.assertIsNone(h.read_json(root / 'link.json'))
            h.write_json(root / 'link.json', {'safe': True})
            self.assertEqual(secret.read_text(), '{"ok":false}')
            self.assertTrue((root / 'link.json').is_file())
            self.assertFalse((root / 'link.json').is_symlink())

    def test_schedule_opt_in_off_by_default_and_toggle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h, 'site_docroot', return_value=(root, os.getuid(), os.getgid())), \
                 mock.patch.object(h.os, 'geteuid', return_value=0):
                self.assertEqual(h.schedules(), {})
                h.write_json(root / 'schedule.json', {'domains': {'legacy.example.com': {'enabled': True}}})
                self.assertEqual(h.schedules()['legacy.example.com']['interval_hours'], 24)
                configured = h.schedule_set('example.com', 'on', '168')
                self.assertTrue(configured['enabled'])
                self.assertEqual(configured['interval_hours'], 168)
                self.assertIn('example.com', h.schedules())
                self.assertEqual(h.schedules()['example.com']['interval_hours'], 168)
                with self.assertRaises(ValueError):
                    h.schedule_set('example.com', 'on', '48')
                self.assertFalse(h.schedule_set('example.com', 'off')['enabled'])
                self.assertNotIn('example.com', h.schedules())

    def test_scheduler_respects_weekly_interval(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            recent = (h.datetime.datetime.now(h.datetime.timezone.utc)
                      - h.datetime.timedelta(days=2)).isoformat()
            history = [{'domain': 'weekly.example.com', 'trigger': 'schedule', 'started_at': recent}]
            patches = [
                mock.patch.object(h, 'ROOT', root),
                mock.patch.object(h.os, 'geteuid', return_value=0),
                mock.patch.object(h, 'prepare_dir'),
                mock.patch.object(h, 'firewall_expiry_tick', return_value={'remaining_due': 0}),
                mock.patch.object(h, 'alert_queue_process'),
                mock.patch.object(h, 'dispatch_next_scan', return_value={'started': False}),
                mock.patch.object(h, 'schedules', return_value={
                    'weekly.example.com': {'enabled': True, 'interval_hours': 168}}),
                mock.patch.object(h, 'watch_changes'),
                mock.patch.object(h, 'monitor_config', return_value={}),
                mock.patch.object(h, 'prune_reports'),
                mock.patch.object(h, 'history', side_effect=lambda limit=30: history),
                mock.patch.object(h, 'site_docroot'),
                mock.patch.object(h, 'scan_start', return_value={'ok': True}),
                mock.patch.object(h, 'queued_jobs', return_value=[]),
                mock.patch.object(h, 'scan_queue_status', return_value={'count': 0}),
            ]
            with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], \
                 patches[6], patches[7], patches[8], patches[9], patches[10], patches[11], \
                 patches[12] as start, patches[13], patches[14]:
                h.scheduled_tick()
                start.assert_not_called()
                history[0]['started_at'] = (h.datetime.datetime.now(h.datetime.timezone.utc)
                                            - h.datetime.timedelta(days=8)).isoformat()
                h.scheduled_tick()
                start.assert_called_once_with('weekly.example.com', 'schedule')

    def test_manual_ban_requires_valid_jail_and_ip(self):
        state = {'banned': False}
        def execute(args, timeout=5):
            if args[1] == 'set':
                state['banned'] = args[3] == 'banip'
            return mock.Mock(returncode=0, stdout='1' if state['banned'] else '0')
        fake = mock.Mock(side_effect=execute)
        with mock.patch.object(h.os, 'geteuid', return_value=0), \
             mock.patch.object(h, 'binary', side_effect=lambda paths: None if paths == h.PLESK_BINARIES else '/usr/bin/fail2ban-client'), \
             mock.patch.object(h, 'fail2ban_status', return_value={'jails': [{'name': 'sshd'}]}), \
             mock.patch.object(h, 'incident_log'), \
             mock.patch.object(h, 'execute', fake):
            self.assertTrue(h.manual_ban('sshd', '8.8.8.8', 'ban')['ok'])
            fake.assert_any_call(['/usr/bin/fail2ban-client', 'set', 'sshd', 'banip', '8.8.8.8'], 8)
            fake.assert_called_with(['/usr/bin/fail2ban-client', 'get', 'sshd', 'banned', '8.8.8.8'], 4)
            self.assertTrue(h.manual_ban('sshd', '127.0.0.1', 'unban')['ok'])
            fake.assert_any_call(['/usr/bin/fail2ban-client', 'set', 'sshd', 'unbanip', '127.0.0.1'], 8)
            fake.assert_called_with(['/usr/bin/fail2ban-client', 'get', 'sshd', 'banned', '127.0.0.1'], 4)
            with self.assertRaises(ValueError):
                h.manual_ban('sshd', '127.0.0.1', 'ban')
            with self.assertRaises(ValueError):
                h.manual_ban('foo; rm -rf', '8.8.8.8', 'ban')
            with self.assertRaises(ValueError):
                h.manual_ban('ghost', '8.8.8.8', 'ban')

    def test_quarantine_and_restore_dont_overwrite_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / 'guardian'
            site = pathlib.Path(tmp) / 'vhost'
            site.mkdir()
            original = site / 'bad.php'
            original.write_bytes(b'virus evidence')
            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h, 'site_docroot', return_value=(site, os.getuid(), os.getgid())), \
                 mock.patch.object(h.os, 'geteuid', return_value=0):
                h.prepare_dir()
                meta, fd, _ = h.file_metadata(site, 'bad.php')
                os.close(fd)
                jobid = 'd' * 32
                h.save_job({'id': jobid, 'domain': 'example.com', 'status': 'finished',
                            'epoch': time.time(), 'findings': [{'path': 'bad.php',
                            'state': 'found', 'fingerprint': meta}]})
                self.assertTrue(h.quarantine_file(jobid, 0)['ok'])
                self.assertFalse(original.exists())
                self.assertEqual(h.load_job(jobid)['findings'][0]['state'], 'quarantined')
                original.write_text('replacement')
                with self.assertRaises(FileExistsError):
                    h.restore_file(jobid, 0)
                self.assertEqual(original.read_text(), 'replacement')
                original.unlink()
                self.assertTrue(h.restore_file(jobid, 0)['ok'])
                self.assertEqual(original.read_bytes(), b'virus evidence')

    def test_quarantine_refuses_modified_scan_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / 'guardian'
            site = pathlib.Path(tmp) / 'site'
            site.mkdir()
            original = site / 'bad.php'
            original.write_text('first')
            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h, 'site_docroot', return_value=(site, os.getuid(), os.getgid())), \
                 mock.patch.object(h.os, 'geteuid', return_value=0):
                h.prepare_dir()
                meta, fd, _ = h.file_metadata(site, 'bad.php')
                os.close(fd)
                jobid = 'e' * 32
                h.save_job({'id': jobid, 'domain': 'example.com', 'status': 'finished',
                            'epoch': time.time(), 'findings': [{'path': 'bad.php',
                            'state': 'found', 'fingerprint': meta}]})
                original.write_text('changed')
                with self.assertRaisesRegex(ValueError, 'geaendert'):
                    h.quarantine_file(jobid, 0)
                self.assertTrue(original.exists())

    def test_file_watch_baseline_and_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / 'guardian'
            site = pathlib.Path(tmp) / 'site'
            site.mkdir()
            file = site / 'index.php'
            file.write_text('hello')
            with mock.patch.object(h, 'ROOT', root), \
                 mock.patch.object(h, 'site_docroot', return_value=(site, os.getuid(), os.getgid())):
                h.prepare_dir()
                self.assertEqual(h.watch_changes('example.com')['change_count'], 0)
                file.write_text('hello changed')
                state = h.watch_changes('example.com')
                self.assertEqual(state['change_count'], 1)
                self.assertEqual(state['last_changes'][0]['type'], 'geaendert')
                (site / 'new.php').write_text('another')
                state = h.watch_changes('example.com')
                self.assertEqual(state['last_changes'][0]['type'], 'neu')

    def test_rapid_scan_caches_clean_files_and_invalidates_on_signature_change(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / 'guardian'
            (root / 'jobs').mkdir(parents=True)
            os.chmod(root, 0o700)
            os.chmod(root / 'jobs', 0o700)
            site = pathlib.Path(temp) / 'site'
            site.mkdir()
            file = site / 'index.php'
            file.write_text('<?php echo "clean";')
            calls = []

            def scan_command(args, **kwargs):
                calls.append(args)
                file_list = next((arg.split('=', 1)[1] for arg in args if arg.startswith('--file-list=')), None)
                self.assertIsNotNone(file_list)
                listed = pathlib.Path(file_list).read_bytes().splitlines()
                self.assertEqual(listed, [os.fsencode(str(file))])
                kwargs['stdout'].write(b'')
                return h.subprocess.CompletedProcess(args, 0)

            signatures = iter(['signature-v1', 'signature-v1', 'signature-v2'])
            reports = []
            for jobid in ('a' * 32, 'b' * 32, 'c' * 32):
                h.write_json(root / 'jobs' / (jobid + '.json'), {
                    'id': jobid, 'domain': 'example.com', 'status': 'starting',
                    'started_at': h.utc_now(), 'findings': []})
                inherited = os.open(os.devnull, os.O_RDONLY)
                with mock.patch.object(h, 'ROOT', root), \
                     mock.patch.object(h.os, 'geteuid', return_value=0), \
                     mock.patch.object(h, 'site_docroot', return_value=(site, os.getuid(), os.getgid())), \
                     mock.patch.object(h, 'binary', return_value='/usr/bin/clamscan'), \
                     mock.patch.object(h, 'clam_scan_identity', return_value=next(signatures)), \
                     mock.patch.object(h.subprocess, 'run', side_effect=scan_command), \
                     mock.patch.object(h, 'dispatch_next_scan', return_value={'started': False}):
                    h.scan_worker('example.com', jobid, inherited)
                    reports.append(h.load_job(jobid))

            self.assertEqual([report.get('status') for report in reports], ['finished', 'finished', 'finished'],
                             repr(reports))
            self.assertEqual(len(calls), 2, repr(reports))
            self.assertEqual(reports[0]['rapid_scan']['files_scanned'], 1)
            self.assertTrue(reports[0]['rapid_scan']['cache_updated'])
            self.assertEqual(reports[1]['rapid_scan']['cached_clean'], 1)
            self.assertEqual(reports[1]['rapid_scan']['files_scanned'], 0)
            self.assertEqual(reports[2]['rapid_scan']['files_scanned'], 1)
            self.assertEqual(reports[2]['rapid_scan']['cached_clean'], 0)

    def test_scan_inventory_skips_symlinks_and_rejects_uncertain_coverage(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'safe.php').write_text('safe')
            outside = root.parent / (root.name + '-outside')
            outside.write_text('outside')
            (root / 'link.php').symlink_to(outside)
            inventory, complete, reason = h.scan_file_inventory(root)
            self.assertTrue(complete, reason)
            self.assertEqual(set(inventory), {'safe.php'})

    def test_rejects_unrecognized_worker_command(self):
        with mock.patch.object(h, 'respond', return_value=1) as reply:
            self.assertEqual(h.main(['run', '--all']), 1)
            self.assertEqual(reply.call_args.args[0]['ok'], False)


if __name__ == '__main__':
    unittest.main()
