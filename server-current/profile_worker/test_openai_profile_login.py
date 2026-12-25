import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

try:
    from . import openai_oauth_reauth_worker as worker
except ImportError:
    import openai_oauth_reauth_worker as worker


class ProfileWorkerTests(unittest.TestCase):
    def claim(self):
        return dict(task_id=7, account_id=42, login_email='fixture@example.com', password='private-fixture',
            totp_secret='A' * 32, proxy_url='http://127.0.0.1:9', expected_workspace='acct-1',
            profile_endpoint='http://172.19.0.1:8767/api/v1/relogin', profile_key='k' * 32)

    def stream(self, items):
        raw = io.BytesIO(b''.join(json.dumps(item).encode() + b'\n' for item in items))
        return raw

    def test_progress_renews_lease_and_original_task_gets_credentials(self):
        credential = dict(access_token='access-fixture', refresh_token='refresh-fixture', id_token='id-fixture')
        api = Mock()
        api.credentials.return_value = {'status': 'succeeded'}
        stream = self.stream([dict(type='progress', payload={'stage': 'mailbox_lookup'}),
            dict(type='heartbeat'), dict(type='result', payload={'status': 'success', 'credential': credential})])
        with patch.object(worker.PROFILE_OPENER, 'open', return_value=stream) as request:
            worker.process_profile_claim(api, self.claim())
        api.credentials.assert_called_once_with(7, credential, {})
        self.assertEqual(api.progress.call_count, 2)
        sent = json.loads(request.call_args.args[0].data)
        self.assertEqual(sent['proxy_url'], self.claim()['proxy_url'])
        self.assertEqual(sent['expected_workspace'], 'acct-1')

    def test_changed_or_unknown_exit_never_submits_tokens(self):
        for code in ('exit_ip_mismatch', 'ip_capacity_unknown', 'phone_required', 'security_check'):
            api = Mock()
            stream = self.stream([dict(type='progress', payload={'stage': 'network_verifying'}),
                dict(type='result', payload={'status': 'failed', 'error': {'code': code}})])
            with patch.object(worker.PROFILE_OPENER, 'open', return_value=stream):
                with self.assertRaises(worker.WorkerError) as raised:
                    worker.process_profile_claim(api, self.claim())
            self.assertIn('reason=' + code, worker.safe_worker_failure(raised.exception))
            api.credentials.assert_not_called()

    def test_lost_task_lease_stops_before_credential_write(self):
        api = Mock()
        api.progress.side_effect = worker.WorkerError('lease expired')
        stream = self.stream([dict(type='heartbeat')])
        with patch.object(worker.PROFILE_OPENER, 'open', return_value=stream):
            with self.assertRaises(worker.WorkerError):
                worker.process_profile_claim(api, self.claim())
        api.credentials.assert_not_called()


if __name__ == '__main__':
    unittest.main()
