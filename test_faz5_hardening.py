import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bant
import lab_agent
import netgraph_app as app


class Faz5HardeningTests(unittest.TestCase):
    def setUp(self):
        self.old_cwd = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        for name in ('bant.json', 'baseline.json', 'R2911.txt', 'demo-erp.txt', 'demo-veritabani.txt', 'politika.csv', 'topoloji.json', 'NetGraph.html'):
            shutil.copy2(app.ROOT / name, Path(self.tmp.name) / name)
        os.chdir(self.tmp.name)
        bant.set_driver('loopback')

    def tearDown(self):
        bant.set_driver('loopback')
        os.chdir(self.old_cwd)
        self.tmp.cleanup()

    def test_k01_normal_measure_does_not_overwrite_existing_qos(self):
        # Simulate previously committed optimization (Üretim=6.6)
        existing = {'İdari': 8, 'Tesis': 8, 'Üretim': 6.6, 'BT': 8}
        bant.save('lab-rate.json', existing)
        with patch.object(bant.driver, 'apply', side_effect=AssertionError('MEASURE must not mutate existing QoS in normal mode')):
            bant.stage('MEASURE', 'normal', 'R2911.txt')
        s = bant.read('run.json')
        self.assertEqual(s['rates'], existing)
        self.assertFalse(s['mutated_during_measure'])
        self.assertEqual(bant.read('lab-rate.json'), existing)

    def test_k02_orphan_pending_run_recovered_automatically(self):
        # Run through OPTIMIZE on fault scenario and simulate sudden crash before VALIDATE/FINISH
        bant.stage('MEASURE', 'fault', 'R2911.txt')
        bant.stage('ANALYZE')
        bant.stage('BACKUP')
        bant.stage('OPTIMIZE')
        crashed = bant.read('run.json')
        self.assertTrue(crashed['pending'])
        self.assertEqual(bant.read('lab-rate.json')['Üretim'], 1)

        # Startup crash recovery must restore previous 2 Mbps + R2911 ACL and verify
        rec = bant.recover_pending()
        self.assertEqual(rec['result'], 'ROLLBACK_VERIFIED')
        self.assertFalse(rec['pending'])
        self.assertEqual(bant.read('lab-rate.json')['Üretim'], 2)
        self.assertEqual(Path('lab-acl.txt').read_bytes(), Path('R2911.txt').read_bytes())

    def test_k03_apply_tc_restores_previous_tree_on_mid_failure(self):
        prev_state = {
            'iface': 'eth1',
            'rates': {'İdari': 8.0, 'Tesis': 8.0, 'Üretim': 2.0, 'BT': 8.0},
            'pool_mbps': 40.0,
            'link_mbps': 26.0,
            'counters': {},
            'raw': '',
        }
        calls = []
        def fake_run(args, check=True):
            calls.append(args)
            if '1:13' in args and 'change' in args:
                raise RuntimeError('simulated tc failure')
            return ''

        with patch.object(lab_agent, 'read_tc', return_value=prev_state), \
             patch.object(lab_agent, '_tree_ready', return_value=True), \
             patch.object(lab_agent, 'run_cmd', side_effect=fake_run), \
             patch.object(lab_agent, '_build_full_tree') as mock_restore:
            with self.assertRaises(RuntimeError):
                lab_agent.apply_tc('eth1', {'İdari': 8, 'Tesis': 8, 'Üretim': 6.6, 'BT': 8}, 40, 26)
            mock_restore.assert_called_once_with('eth1', prev_state['rates'], 40.0, 26.0)

    def test_k04_lab_agent_token_auth_and_lease(self):
        with patch.dict(os.environ, {'NETGRAPH_LAB_TOKEN': 'secret-lab-tok'}):
            self.assertFalse(lab_agent.check_auth({}))
            self.assertFalse(lab_agent.check_auth({'X-NetGraph-Token': 'wrong'}))
            self.assertTrue(lab_agent.check_auth({'X-NetGraph-Token': 'secret-lab-tok'}))

        lab_agent.lease_state.update(owner='run-A', expires=lab_agent.time.monotonic() + 60)
        try:
            self.assertTrue(lab_agent._check_lease('run-A'))
            self.assertFalse(lab_agent._check_lease('run-B'))
        finally:
            lab_agent.lease_state.update(owner=None, expires=0.0)

    def test_k07_ssrf_guard_and_token_cleared_on_url_change(self):
        for bad in ('http://169.254.169.254/latest/meta-data', 'http://0.0.0.0:8080', 'http://public.example.com:8080', 'http://user:pass@127.0.0.1:18082'):
            with self.assertRaises(ValueError, msg=f'Should reject {bad}'):
                app._check_url(bad)
        self.assertEqual(app._check_url('http://127.0.0.1:18082/'), 'http://127.0.0.1:18082')
        self.assertEqual(app._check_url('https://jenkins.company.com/'), 'https://jenkins.company.com')

        # Save token for host A, then change URL to host B without providing a new token -> token must be cleared!
        app.save_integrations({'jenkins': {'url': 'http://127.0.0.1:18082', 'user': 'netgraph-bot', 'token': 'tok-host-A'}})
        self.assertEqual(bant.read('connections.local.json')['jenkins']['token'], 'tok-host-A')
        app.save_integrations({'jenkins': {'url': 'http://127.0.0.1:19999', 'user': 'netgraph-bot'}})
        self.assertNotIn('token', bant.read('connections.local.json')['jenkins'])

    def test_remote_rejects_mismatched_driver_artifact(self):
        sample = {
            'build': '15', 'config': 'R2911.txt', 'scenario': 'low',
            'driver': 'loopback', 'source': bant.LoopbackDriver.source, 'result': 'COMMIT',
        }
        class FakeJenkins:
            def __init__(self, kind): pass
            def get(self, path, form=None, headers=None, timeout=4):
                if path == '/crumbIssuer/api/json': return {'crumbRequestField': 'Crumb', 'crumb': 'x'}
                if path.endswith('/buildWithParameters'): return 'http://127.0.0.1:18082/queue/item/9/'
                if path == '/queue/item/9/api/json': return {'executable': {'number': 15}}
                if '/15/api/json' in path: return {'building': False, 'result': 'SUCCESS', 'number': 15}
                if path.endswith('/artifact/result.json'): return sample
                raise AssertionError(path)

        with patch.object(app, 'Client', FakeJenkins), patch.object(app.time, 'sleep'):
            with self.assertRaises(ValueError):
                app.remote('low', 'R2911.txt', driver_kind='live')

    def test_gns3_edge_set_comparison_catches_different_wiring_with_same_counts(self):
        base = bant.read('baseline.json')
        mutated = json.loads(json.dumps(base))
        # Swap a leaf node name -> exact same (83, 82, 82) counts, different node/edge signature!
        mutated['nodes'][0]['name'] = 'RENAMED-NODE'
        class FakeGns3:
            def __init__(self, kind): pass
            def get(self, path, **k):
                if path == '/v2/version': return {'version': '2.2.49'}
                if path == '/v2/projects': return [{'project_id': 'p1', 'name': 'Other', 'status': 'opened'}]
                if path.endswith('/nodes'): return mutated['nodes']
                if path.endswith('/links'): return mutated['links']
                raise AssertionError(path)

        with patch.object(app, 'Client', FakeGns3):
            out = app.sync_gns3()
            self.assertTrue(out['ok'])
            self.assertEqual(out['live'], out['baseline'])
            self.assertFalse(out['matchesBaseline'])

    def test_cisco_qos_includes_shared_link_and_complete_rollback(self):
        qos = bant.cisco_qos({'İdari': 8, 'Tesis': 8, 'Üretim': 6.6, 'BT': 8}, 40, 26)
        apply_txt = '\n'.join(qos['apply'])
        undo_txt = '\n'.join(qos['rollback'])
        self.assertIn('policy-map NG-SHARED-CORE-N31', apply_txt)
        self.assertIn('shape average 26000000', apply_txt)
        self.assertIn('no policy-map NG-SHARED-CORE-N31', undo_txt)
        self.assertIn('no class-map match-all NG-RETIM', undo_txt)
        self.assertIn('no ip access-list extended ACL-NG-DAR', undo_txt)


if __name__ == '__main__':
    unittest.main()
