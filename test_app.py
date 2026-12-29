import http.client
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import bant
import netgraph_app as app


class ControlAppTests(unittest.TestCase):
    def setUp(self):
        self.old_cwd = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        for name in ('bant.json', 'baseline.json', 'R2911.txt', 'demo-erp.txt', 'demo-veritabani.txt', 'politika.csv', 'topoloji.json'):
            shutil.copy2(app.ROOT / name, Path(self.tmp.name) / name)
        os.chdir(self.tmp.name)
        app.status = dict(running=False, stage='IDLE')
        app.services = {'jenkins': {'status': 'OFFLINE'}, 'glpi': {'status': 'HTTP_OK', 'http': 200}}
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), app.Handler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        os.chdir(self.old_cwd)
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        hdrs = {'Host': f'127.0.0.1:{self.port}'}
        if body is not None:
            raw = json.dumps(body).encode()
            hdrs['Content-Type'] = 'application/json'
            hdrs['Content-Length'] = str(len(raw))
        else:
            raw = None
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=raw, headers=hdrs)
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res.status, dict(res.getheaders()), data

    def test_index_and_headers(self):
        code, hdrs, data = self.req('GET', '/')
        self.assertEqual(code, 200)
        self.assertIn('text/html', hdrs.get('Content-Type', ''))
        self.assertEqual(hdrs.get('X-Frame-Options'), 'DENY')
        self.assertIn(b'liveBar', data)

    def test_host_and_origin_guard(self):
        code, _, _ = self.req('GET', '/api/state', headers={'Host': 'evil.example'})
        self.assertEqual(code, 403)
        code2, _, _ = self.req('GET', '/api/state', headers={'Origin': 'http://evil.example'})
        self.assertEqual(code2, 403)
        code3, _, _ = self.req('GET', '/api/state', headers={'Host': f'localhost:{self.port}', 'Origin': f'http://localhost:{self.port}'})
        self.assertEqual(code3, 200)

    def test_state_and_config_roundtrip(self):
        code, _, raw = self.req('GET', '/api/state')
        self.assertEqual(code, 200)
        st = json.loads(raw)
        self.assertIn('config', st)
        self.assertIn('services', st)
        self.assertEqual(st['job']['stage'], 'IDLE')

        cfg = st['config']
        cfg['pool'] = 44
        code2, _, raw2 = self.req('POST', '/api/config', cfg)
        self.assertEqual(code2, 200)
        self.assertEqual(json.loads(raw2)['pool'], 44)
        self.assertEqual(bant.read('bant.json')['pool'], 44)

    def test_config_validation_rejects_bad_capacity_and_endpoints(self):
        cfg = bant.read('bant.json')
        bad_pool = json.loads(json.dumps(cfg))
        bad_pool['pool'] = 10
        code, _, _ = self.req('POST', '/api/config', bad_pool)
        self.assertEqual(code, 400)

        bad_ep = json.loads(json.dumps(cfg))
        bad_ep['profiles']['BT'][0] = 'N99'
        code2, _, _ = self.req('POST', '/api/config', bad_ep)
        self.assertEqual(code2, 400)

        # Original config remains untouched
        self.assertEqual(bant.read('bant.json')['pool'], 40)

    def test_run_validation_and_lock_409(self):
        code, _, _ = self.req('POST', '/api/run', {'mode': 'local', 'scenario': 'bad', 'config': 'R2911.txt'})
        self.assertEqual(code, 400)

        self.assertTrue(app.gate.acquire(False))
        try:
            code2, _, _ = self.req('POST', '/api/run', {'mode': 'local', 'scenario': 'normal', 'config': 'R2911.txt'})
            self.assertEqual(code2, 409)
        finally:
            app.gate.release()

    def test_run_fallback_when_no_jenkins_credentials(self):
        started = threading.Event()
        seen = {}
        def fake_worker(mode, scenario, config, driver_kind='loopback'):
            try:
                seen['driver'] = driver_kind
                started.set()
                app.progress('DONE', outcome='NORMAL')
            finally:
                app.status['running'] = False
                app.gate.release()

        with patch.dict(os.environ, {}, clear=False), patch.object(app, 'worker', side_effect=fake_worker):
            os.environ.pop('JENKINS_USER', None)
            os.environ.pop('JENKINS_TOKEN', None)
            code, _, raw = self.req('POST', '/api/run', {'mode': 'jenkins', 'scenario': 'normal', 'config': 'R2911.txt', 'driver': 'live'})
            self.assertEqual(code, 202)
            body = json.loads(raw)
            self.assertEqual(body['mode'], 'local')
            self.assertEqual(body['driver'], 'live')
            self.assertTrue(body['fallback'])
            self.assertTrue(started.wait(2))
            self.assertEqual(seen['driver'], 'live')

    def test_health_states(self):
        class FakeClient:
            def __init__(self, kind):
                self.kind = kind
            def get(self, path, form=None, headers=None):
                if self.kind == 'GLPI':
                    return 200
                return {'lastBuild': {'number': 7, 'result': 'SUCCESS', 'building': False}}

        with patch.object(app, 'Client', FakeClient):
            self.assertEqual(app.health('GLPI'), {'status': 'HTTP_OK', 'http': 200})
            self.assertEqual(app.health('JENKINS'), {'status': 'ONLINE', 'number': 7, 'result': 'SUCCESS'})

        class AuthFailClient:
            def __init__(self, kind): pass
            def get(self, *a, **k):
                raise urllib.error.HTTPError('http://127.0.0.1:18082', 403, 'Forbidden', {}, None)

        with patch.object(app, 'Client', AuthFailClient):
            self.assertEqual(app.health('JENKINS')['status'], 'AUTH_REQUIRED')

        class OfflineClient:
            def __init__(self, kind): pass
            def get(self, *a, **k):
                raise OSError('refused')

        with patch.object(app, 'Client', OfflineClient):
            self.assertEqual(app.health('JENKINS'), {'status': 'OFFLINE'})

    def test_remote_jenkins_flow_and_artifact_sync(self):
        sample_result = {
            'build': '12',
            'config': 'R2911.txt',
            'scenario': 'low',
            'source': bant.driver.source, 'driver':bant.driver.name,
            'result': 'COMMIT',
            'applied': {'Üretim': 6.6},
            'time': '2026-12-15T00:00:00+00:00',
        }
        class FakeJenkins:
            def __init__(self, kind): self.calls = 0
            def get(self, path, form=None, headers=None):
                if path == '/crumbIssuer/api/json':
                    return {'crumbRequestField': 'Jenkins-Crumb', 'crumb': 'abc'}
                if path.endswith('/buildWithParameters'):
                    return 'http://127.0.0.1:18082/queue/item/42/'
                if path == '/queue/item/42/api/json':
                    return {'executable': {'number': 12}}
                if '/12/api/json' in path:
                    return {'building': False, 'result': 'SUCCESS', 'number': 12}
                if path.endswith('/artifact/result.json'):
                    return dict(sample_result)
                raise AssertionError(path)

        with patch.object(app, 'Client', FakeJenkins), patch.object(app.time, 'sleep'):
            out = app.remote('low', 'R2911.txt')
            self.assertEqual(out['result'], 'COMMIT')
            self.assertEqual(len(bant.read('history.json')), 1)
            self.assertEqual(bant.read('result.json')['build'], '12')

    def test_failed_jenkins_build_reports_acl_reason_and_keeps_last_result(self):
        failed = {
            'build': '32', 'config': 'R2911.txt', 'scenario': 'low', 'result': 'INCOMPLETE',
            'source': bant.driver.source, 'driver': bant.driver.name,
            'events': [['MEASURE', 'ERROR', 'ValueError', 'ACL'], ['RECOVER', 'OK']],
            'acl': {'tests': '8', 'failures': '1', 'skipped': '0'},
            'acl_cases': [{'name': 'N4 -> N31 TCP/443', 'status': 'failed', 'detail': 'expected=ret, observed=izin'}],
        }
        class FakeJenkins:
            def __init__(self, kind): pass
            def get(self, path, form=None, headers=None):
                if path == '/crumbIssuer/api/json':
                    return {'crumbRequestField': 'Jenkins-Crumb', 'crumb': 'abc'}
                if path.endswith('/buildWithParameters'):
                    return 'http://127.0.0.1:18082/queue/item/42/'
                if path == '/queue/item/42/api/json':
                    return {'executable': {'number': 32}}
                if '/32/api/json' in path:
                    return {'building': False, 'result': 'FAILURE', 'number': 32}
                if path.endswith('/artifact/result.json'):
                    return dict(failed)
                raise AssertionError(path)

        bant.save('result.json', {'build': '29'})
        app.gate.acquire(False)
        with patch.object(app, 'Client', FakeJenkins), patch.object(app.time, 'sleep'), patch.object(app, 'health', return_value={}):
            app.worker('jenkins', 'low', 'R2911.txt')
        self.assertEqual(app.status['stage'], 'ERROR')
        self.assertIn('N4 -> N31', app.status['error'])
        self.assertEqual(app.status['failure']['step'], 'MEASURE')
        self.assertEqual(bant.read('result.json')['build'], '29')

    def test_contend_endpoint_and_lock(self):
        class FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self):
                return json.dumps({'iface': 'eth0', 'limit_mbps': 26.0, 'total_mbps': 22.95, 'flows': {'İdari': {'mbps': 7.65}}}).encode()

        with patch.object(app.urllib.request.OpenerDirector, 'open', return_value=FakeResp()):
            code, _, raw = self.req('POST', '/api/contend', {})
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw)['total_mbps'], 22.95)

        self.assertTrue(app.gate.acquire(False))
        try:
            code2, _, _ = self.req('POST', '/api/contend', {})
            self.assertEqual(code2, 409)
        finally:
            app.gate.release()

    def test_integrations_auto_secret_and_masking(self):
        Path('.secrets').mkdir(exist_ok=True)
        (Path('.secrets') / 'jenkins.json').write_text(json.dumps({'user': 'admin', 'token': 'super-secret-token'}), encoding='utf8')
        code, _, raw = self.req('GET', '/api/integrations')
        self.assertEqual(code, 200)
        self.assertNotIn(b'super-secret-token', raw)
        body = json.loads(raw)['integrations']
        self.assertTrue(body['jenkins']['hasToken'])
        self.assertEqual(body['jenkins']['tokenSource'], 'auto')

        with patch.object(app, 'refresh_all_health'):
            code2, _, raw2 = self.req('POST', '/api/integrations', {
                'gns3': {'url': 'http://127.0.0.1:3080', 'projectId': 'proj-1'},
                'glpi': {'url': 'http://127.0.0.1:18081', 'token': 'glpi-secret-xyz'},
            })
            self.assertEqual(code2, 200)
            self.assertNotIn(b'glpi-secret-xyz', raw2)
            self.assertTrue(json.loads(raw2)['integrations']['glpi']['hasToken'])

            code3, _, _ = self.req('POST', '/api/integrations', {'gns3': {'url': 'ftp://bad'}})
            self.assertEqual(code3, 400)

    def test_glpi_and_gns3_sync_endpoints(self):
        code, _, raw = self.req('POST', '/api/glpi/sync', {})
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(raw)['ok'])

        class FakeGlpi:
            def __init__(self, kind): self.kind = kind
            def get(self, path, **k):
                return [{'id': 1, 'name': 'NG-TEST-001'}, {'id': 2, 'name': 'ERP-SRV'}]

        with patch.dict(os.environ, {'GLPI_TOKEN': 'tok'}), patch.object(app, 'Client', FakeGlpi):
            code2, _, raw2 = self.req('POST', '/api/glpi/sync', {})
            self.assertEqual(code2, 200)
            d = json.loads(raw2)
            self.assertTrue(d['ok'])
            self.assertEqual(d['count'], 2)
            self.assertTrue(d['referenceFound'])

        base = bant.read('baseline.json')
        class FakeGns3:
            def __init__(self, kind): self.kind = kind
            def get(self, path, **k):
                if path == '/v2/version': return {'version': '2.2.49'}
                if path == '/v2/projects': return [{'project_id': 'p1', 'name': 'NetGraph83', 'status': 'opened'}]
                if path.endswith('/nodes'): return base['nodes']
                if path.endswith('/links'): return base['links']
                raise AssertionError(path)

        with patch.object(app, 'Client', FakeGns3):
            code3, _, raw3 = self.req('POST', '/api/gns3/sync', {})
            self.assertEqual(code3, 200)
            g = json.loads(raw3)
            self.assertTrue(g['ok'])
            self.assertTrue(g['matchesBaseline'])
            self.assertEqual(g['live']['nodes'], 83)


    def test_gns3_import_stages_changes_and_can_be_discarded(self):
        base = bant.read('baseline.json')
        extra = {'node_id': 999, 'name': 'YENI-PC', 'node_type': 'vpcs', 'console': 5000}
        live = {'nodes': list(base['nodes']), 'links': list(base['links'])}
        projects = [{'project_id': 'p0', 'name': 'Kapali', 'status': 'closed'}, {'project_id': 'p1', 'name': 'Fabrika', 'status': 'opened'}]
        class FakeGns3:
            def __init__(self, kind): pass
            def get(self, path, **k):
                if path == '/v2/projects': return projects
                self_path = path.split('/')
                assert self_path[3] == 'p1', path
                return live[self_path[4]]
        def load(**k):
            code, _, raw = self.req('POST', '/api/topology/import', dict(source='gns3', **k))
            return code, json.loads(raw)
        with patch.object(app, 'Client', FakeGns3):
            code, d = load()
            self.assertEqual((code, d['unchanged']), (200, True))
            self.assertFalse(Path('topology.draft.json').exists())
            code, d = load(projectId='p0')
            self.assertEqual(code, 400)
            self.assertIn('Fabrika', d['error'])
            live['nodes'].append(extra)
            code, d = load()
            self.assertEqual(code, 400)
            self.assertIn('YENI-PC', d['error'])
            live['links'].append({'nodes': [{'node_id': 999, 'port_number': 0}, {'node_id': 2, 'port_number': 9}]})
            code, d = load()
            self.assertEqual(code, 200)
            self.assertEqual((d['gns3']['added'], d['gns3']['linksAdded'], d['stats']['nodes']), (['YENI-PC'], 1, 84))
            self.assertEqual(set(bant.read('topology.draft.json')['nodes'][-1]), {'node_id', 'name', 'node_type'})
            self.assertEqual(len(bant.read('baseline.json')['nodes']), 83)
            code, _, raw = self.req('POST', '/api/topology/discard', {})
            self.assertEqual((code, json.loads(raw)['stats']['nodes']), (200, 83))
            self.assertFalse(Path('topology.draft.json').exists())
            load()
            code, _, _ = self.req('POST', '/api/config', bant.read('bant.json'))
            self.assertEqual((code, len(bant.read('baseline.json')['nodes'])), (200, 84))

    def test_gns3_import_reports_offline_server(self):
        class Down:
            def __init__(self, kind): pass
            def get(self, *a, **k): raise urllib.error.URLError('refused')
        with patch.object(app, 'Client', Down):
            code, _, raw = self.req('POST', '/api/topology/import', {'source': 'gns3'})
        self.assertEqual(code, 503)
        self.assertIn('GNS3', json.loads(raw)['error'])


if __name__ == '__main__':
    unittest.main()
