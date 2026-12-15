import http.client
import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import bant
import experiment
import netgraph_app as app


def make_custom_company_topology():
    """10-node, 3-switch custom company topology (NO 'CORE', NOT 83/82)."""
    nodes = [
        {'node_id': '1', 'name': 'HQ-SW', 'node_type': 'ethernet_switch'},
        {'node_id': '2', 'name': 'SW-FIN', 'node_type': 'ethernet_switch'},
        {'node_id': '3', 'name': 'SW-OPS', 'node_type': 'ethernet_switch'},
        {'node_id': '4', 'name': 'PC-F1', 'node_type': 'vpcs'},
        {'node_id': '5', 'name': 'PC-F2', 'node_type': 'vpcs'},
        {'node_id': '6', 'name': 'PC-O1', 'node_type': 'vpcs'},
        {'node_id': '7', 'name': 'PC-O2', 'node_type': 'vpcs'},
        {'node_id': '8', 'name': 'SRV-ERP', 'node_type': 'vpcs'},
        {'node_id': '9', 'name': 'SRV-DB', 'node_type': 'vpcs'},
        {'node_id': '10', 'name': 'SRV-LOG', 'node_type': 'vpcs'},
    ]
    pairs = [('1', '2'), ('1', '3'), ('2', '4'), ('2', '5'), ('3', '6'), ('3', '7'), ('1', '8'), ('1', '9'), ('1', '10')]
    links = [{'link_id': f'L{i}', 'nodes': [{'node_id': a}, {'node_id': b}]} for i, (a, b) in enumerate(pairs, 1)]
    return {'nodes': nodes, 'links': links}


class Faz6DynamicTests(unittest.TestCase):
    def setUp(self):
        self.old_cwd = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        for name in ('bant.json', 'baseline.json', 'R2911.txt', 'demo-erp.txt', 'demo-veritabani.txt', 'politika.csv', 'topoloji.json', 'NetGraph.html'):
            shutil.copy2(app.ROOT / name, Path(self.tmp.name) / name)
        os.chdir(self.tmp.name)
        app._rate_hits.clear()
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), app.Handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        os.chdir(self.old_cwd)
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        hdrs = {'Host': f'127.0.0.1:{self.port}'}
        raw = None
        if body is not None:
            raw = json.dumps(body).encode()
            hdrs['Content-Type'] = 'application/json'
            hdrs['Content-Length'] = str(len(raw))
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=raw, headers=hdrs)
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res.status, data

    def test_custom_company_topology_import_and_dynamic_departments(self):
        topo = make_custom_company_topology()
        # Works completely without 'CORE' and without (83,82,82)!
        opts = experiment.evaluate(topo)
        self.assertEqual(len(opts), 1)
        self.assertEqual(opts[0][:2], ['SW-FIN', 'SW-OPS'])

        code, raw = self.req('POST', '/api/topology/import', topo)
        self.assertEqual(code, 200)
        res = json.loads(raw)
        self.assertEqual(res['hub'], 'HQ-SW')
        self.assertEqual(res['stats']['nodes'], 10)
        self.assertTrue(Path('baseline.prev.json').exists())

        # Save brand-new company-specific department profiles (3 custom departments)
        custom_cfg = {
            'pool': 50,
            'link': 35,
            'profiles': {
                'Finans': ['PC-F1', 'SRV-ERP', 6, 12],
                'Operasyon': ['PC-O1', 'SRV-ERP', 6, 12],
                'Veri': ['SRV-ERP', 'SRV-DB', 6, 10],
            },
        }
        code2, raw2 = self.req('POST', '/api/config', custom_cfg)
        self.assertEqual(code2, 200)
        self.assertEqual(set(json.loads(raw2)['profiles'].keys()), {'Finans', 'Operasyon', 'Veri'})

    def test_o04_surplus_redistribution_reclaims_safely(self):
        # a needs 6.6 (currently 2), b has 20 (min 6). Pool=25 -> 6.6+20=26.6 > 25.
        # b can safely donate 1.6 (20 -> 18.4 >= 20*0.92=18.4 and >= 6*1.1=6.6)!
        s = {
            'rates': {'a': 2, 'b': 20},
            'minimum': {'a': 6, 'b': 6},
            'pool': 25,
            'link': 25,
            'paths': {'a': ['X'], 'b': ['X']},
            'before': {'a': [{'mbps': 2}] * 3, 'b': [{'mbps': 20}] * 3},
        }
        bant.analyze(s)
        self.assertEqual(s['decision'], 'OPTIMIZE')
        self.assertEqual(s['plan']['a'], 6.6)
        self.assertLessEqual(s['plan']['b'], 18.4)
        self.assertGreaterEqual(s['plan']['b'], 18.4 - 0.01)
        self.assertIn('b', s['reclaimed_from'])

    def test_cisco_ssh_driver_dryrun_and_live_guard(self):
        drv = bant.make_driver('cisco-dryrun')
        self.assertEqual(drv.name, 'cisco-ssh')
        self.assertTrue(drv.dry_run)
        drv.configure(40, 26)
        drv.apply({'İdari': 8, 'Tesis': 8, 'Üretim': 6.6, 'BT': 8}, revert_after=90)
        self.assertEqual(drv.last_commands[0], 'reload in 3')
        drv.commit()
        self.assertIn('reload cancel', drv.last_commands)

        live_drv = bant.CiscoSSHDriver(host='', dry_run=False)
        with self.assertRaises(RuntimeError):
            live_drv.current()

    def test_glpi_pagination_reads_multiple_pages(self):
        page1 = [{'id': i, 'name': f'PC-{i}'} for i in range(1, 51)]
        page2 = [{'id': i, 'name': 'NG-TEST-001' if i == 55 else f'PC-{i}'} for i in range(51, 63)]
        class FakeGlpi:
            def __init__(self, kind): pass
            def get(self, path, **k):
                return page1 if 'start=0' in path else page2

        with patch.dict(os.environ, {'GLPI_TOKEN': 'tok'}), patch.object(app, 'Client', FakeGlpi):
            out = app.sync_glpi()
            self.assertTrue(out['ok'])
            self.assertEqual(out['count'], 62)
            self.assertTrue(out['referenceFound'])

    def test_panel_token_and_rate_limit(self):
        with patch.dict(os.environ, {'NETGRAPH_PANEL_TOKEN': 'top-secret-panel'}):
            code, _ = self.req('POST', '/api/glpi/sync', {})
            self.assertEqual(code, 401)
            code2, _ = self.req('POST', '/api/glpi/sync', {}, headers={'X-Panel-Token': 'top-secret-panel'})
            self.assertEqual(code2, 200)

        with patch.object(app, 'RATE_LIMIT_MAX', 2):
            app._rate_hits.clear()
            self.assertEqual(self.req('POST', '/api/glpi/sync', {})[0], 200)
            self.assertEqual(self.req('POST', '/api/glpi/sync', {})[0], 200)
            self.assertEqual(self.req('POST', '/api/glpi/sync', {})[0], 429)


if __name__ == '__main__':
    unittest.main()
