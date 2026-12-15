"""Live Docker/Jenkins/GLPI/core-router integration suite.
Run with: $env:NETGRAPH_RUN_LIVE='1'; python -m unittest test_integration_live -v
"""
import json
import os
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import bant
import netgraph_app as app


@unittest.skipUnless(os.getenv('NETGRAPH_RUN_LIVE') == '1', 'Set NETGRAPH_RUN_LIVE=1 to run live Docker integration tests')
class LiveDockerIntegrationTests(unittest.TestCase):
    def test_router_requires_token_and_accepts_valid_token(self):
        url = app.resolved_integrations()['lab']['url']
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(url + '/rates', timeout=4)
        self.assertEqual(ctx.exception.code, 401)

        tok = bant._load_lab_token()
        self.assertTrue(tok, 'Missing .secrets/lab.token')
        req = urllib.request.Request(url + '/rates', headers={'X-NetGraph-Token': tok})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(r.status, 200)

    def test_glpi_and_jenkins_live_health(self):
        gl = app.health('GLPI')
        self.assertEqual(gl['status'], 'HTTP_OK')
        jk = app.health('JENKINS')
        self.assertEqual(jk['status'], 'ONLINE')
        self.assertEqual(app.resolved_integrations()['jenkins']['user'], 'netgraph-bot')

    def test_shared_link_real_saturation_cap(self):
        import time
        url = app.resolved_integrations()['lab']['url']
        tok = bant._load_lab_token()
        for _ in range(25):
            req = urllib.request.Request(
                url + '/contend',
                data=json.dumps({'seconds': 2, 'saturate': True}).encode(),
                headers={'Content-Type': 'application/json', 'X-NetGraph-Token': tok},
            )
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    d = json.loads(r.read())
                    self.assertTrue(d['saturated'])
                    self.assertTrue(d['capped'])
                    self.assertLessEqual(d['total_mbps'], d['limit_mbps'])
                    self.assertGreaterEqual(d['total_mbps'],.8*d['limit_mbps'])
                    self.assertTrue(all(v>0 for v in d['delta_bytes'].values()))
                    return
            except urllib.error.HTTPError as e:
                if e.code == 409:
                    time.sleep(2)
                    continue
                raise
        self.fail('Router lease remained busy after waiting 50s')


if __name__ == '__main__':
    unittest.main()
