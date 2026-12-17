import hashlib
import json
import sqlite3
import unittest
from urllib.parse import urlsplit, parse_qs
from unittest.mock import patch
from gdms_sync import GDMS, rows_from_api, upsert, ensure_schema

CFG = dict(domain='www.gdms.cloud', username='example-user', client_id='example-id',
           client_secret='example-secret', password='test-password', org_id=12345)

class TestGDMS(unittest.TestCase):
    def test_authentication(self):
        api = GDMS(CFG)
        with patch.object(api, '_open', return_value={'access_token':'test-token','expires_in': 3600}) as request:
            self.assertEqual(api.authenticate(), 'test-token')
            self.assertEqual(api.authenticate(), 'test-token')
            request.assert_called_once()
            req = request.call_args[0][0]
            query = parse_qs(urlsplit(req.full_url).query)
            self.assertEqual(req.method, 'GET')
            self.assertEqual(query['password'], [hashlib.sha256(hashlib.md5(b'test-password').hexdigest().encode('ascii')).hexdigest()])
            self.assertEqual(urlsplit(req.full_url).path, '/oapi/oauth/token')

    def test_device_and_account_requests(self):
        api = GDMS(CFG)
        responses = [dict(access_token='test-token', expires_in=3600),
                     dict(retCode=0, data=dict(result=[dict(mac='02:00:00:00:00:01', deviceType='Example')], pages=1)),
                     dict(retCode=0, data=dict(sipAccountInfoList=[dict(sipUserId='1001', account=1),dict(sipUserId='1002',account=2)]))]
        with patch.object(api, '_open', side_effect=responses) as request:
            rows = list(rows_from_api(CFG, api))
            self.assertEqual([r['peer'] for r in rows], ['1001','1002'])
            self.assertEqual(rows[1]['account_index'], 2)
            requests = [c[0][0] for c in request.call_args_list]
            self.assertEqual(requests[1].method, 'POST')
            self.assertEqual(json.loads(requests[1].data), {'pageNum':1,'pageSize':20,'orgId':12345})
            self.assertNotIn('client_id', parse_qs(urlsplit(requests[1].full_url).query))
            self.assertEqual(json.loads(requests[2].data), {'mac':'020000000001','orgId':12345})
            self.assertEqual(urlsplit(requests[2].full_url).path, '/oapi/v1.0.0/device/account/status')
        con = sqlite3.connect(':memory:')
        con.row_factory = sqlite3.Row
        ensure_schema(con)
        self.assertEqual(upsert(con, rows, dry_run=True)['shared_mac'], 1)
        self.assertEqual(con.execute('SELECT COUNT(*) FROM inventory').fetchone()[0], 0)
        self.assertEqual(upsert(con, rows)['new'], 2)
        self.assertEqual(con.execute('SELECT SUM(shared_mac) FROM inventory').fetchone()[0], 2)
        con.close()

    def test_untrusted_domain(self):
        with self.assertRaises(ValueError):
            GDMS(dict(CFG, domain='example.com'))

    def test_error(self):
        api = GDMS(CFG)
        with patch.object(api, '_open', return_value={'retCode':14007}):
            with self.assertRaises(RuntimeError):
                api.authenticate()

    def test_reboot_request_and_acknowledgement(self):
        api = GDMS(CFG)
        mac = '02:00:00:00:00:01'
        with patch.object(api, '_open', side_effect=[
                dict(access_token='test-token', expires_in=3600), {'retCode': 0}, {}, {'retCode': 42}
        ]) as request:
            api.reboot([mac])
            req = request.call_args.args[0]
            self.assertEqual(req.method, 'POST')
            self.assertEqual(urlsplit(req.full_url).path, '/oapi/v1.0.0/task/add')
            self.assertEqual(json.loads(req.data), dict(taskName='REBOOT', taskType=1,
                                                        macList=[mac], execType=1))
            self.assertEqual(set(parse_qs(urlsplit(req.full_url).query)),
                             {'access_token', 'timestamp', 'signature'})
            for _ in range(2):
                with self.assertRaises(RuntimeError):
                    api.reboot([mac])
            with self.assertRaises(ValueError):
                api.reboot([mac, mac])


if __name__ == '__main__':
    unittest.main()
