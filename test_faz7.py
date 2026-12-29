import json,os,shutil,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
import bant,lab_agent as lab,netgraph_app as app,cisco_read

class Safety(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old=Path.cwd()
        for f in ('bant.json','baseline.json','NetGraph.html','R2911.txt','demo-veritabani.txt','politika.csv','topoloji.json'):
            shutil.copyfile(app.ROOT/f,Path(self.tmp.name)/f)
        os.chdir(self.tmp.name)
        self.driver=bant.driver
        bant.set_driver('loopback')

    def tearDown(self):
        bant.driver=self.driver
        os.chdir(self.old)
        self.tmp.cleanup()

    def test_io_failure_no_write(self):
        with patch.object(bant.driver,'current',side_effect=OSError),patch.object(bant.driver,'apply') as write:
            with self.assertRaises(OSError):bant.stage('MEASURE')
            write.assert_not_called()

    def test_recovery_blocks_next_run(self):
        bant.save('run.json',dict(run_id='x',pending=True,driver='loopback',source=bant.driver.source))
        bant.save('backup.json',{'a':1})
        with self.assertRaisesRegex(RuntimeError,'RECOVERY_REQUIRED'):bant.stage('MEASURE')
        self.assertTrue(bant.read('run.json')['pending'])
        self.assertEqual(bant.read('backup.json'),{'a':1})

    def test_no_uninitialized_live_write(self):
        drv=bant.set_driver('live')
        with patch.object(drv,'current',return_value={}),patch.object(drv,'apply') as write:
            with self.assertRaises(RuntimeError):bant._seed_if_needed({'rates':{'a':1}},'normal')
            write.assert_not_called()

    def test_missing_secret_denied(self):
        with patch.object(lab,'load_token',return_value=''):
            self.assertFalse(lab.check_auth({}))

    def test_window_math(self):
        s=dict(paths={'a':['X'],'b':['X']},pool=20,link=10)
        self.assertIsNone(bant.measured_usage(s,{}))
        result=bant.measured_usage(s,dict(window_seconds=2,delta_bytes=dict(a=1000000,b=500000)))
        self.assertEqual(result['pool']['utilization_pct'],30)
        self.assertEqual(result['shared']['X']['utilization_pct'],60)

    def test_readback_preserves_window(self):
        drv=bant.LiveNetDriver()
        with patch.object(drv,'_call',side_effect=[{'measurements':{},'tc':{'window_seconds':8}}, {'rates':{}}]):
            drv.measure()
            drv.current()
            self.assertEqual(drv.sample['window_seconds'],8)

    def test_untrusted_service(self):
        with patch.dict(os.environ,{'JENKINS_URL':'','JENKINS_TOKEN':''}),patch.object(app,'_auto_jenkins',return_value={'user':'bot','token':'fixture'}):
            app.save_integrations({'jenkins':{'url':'http://127.0.0.1:19999'}})
            self.assertFalse(app.credentials())
            with self.assertRaises(ValueError):app.Client('JENKINS')

    def test_topology_change_is_staged(self):
        from test_faz6_dynamic import make_custom_company_topology
        old=bant.read('baseline.json')
        graph=make_custom_company_topology()
        app.import_topology(graph)
        with self.assertRaises(ValueError):app.commit_profile(bant.read('bant.json'))
        self.assertEqual(old,bant.read('baseline.json'))
        app.commit_profile(dict(pool=40,link=20,profiles={'A':['PC-F1','SRV-ERP',2,4]}))
        self.assertEqual(graph,bant.read('baseline.json'))
        app.validate(bant.read('bant.json'))

    def test_reboot_restore(self):
        expected={'rates':{'X':2},'pool_mbps':12,'link_mbps':4}
        with patch.object(lab,'JOURNAL',Path('guard.json')),patch.object(lab,'STABLE',Path('stable.json')):
            lab.persist(lab.JOURNAL,expected)
            with patch.object(lab,'apply_tc',side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):lab.initialize_router('test')
            self.assertTrue(lab.JOURNAL.exists())
            with patch.object(lab,'apply_tc',return_value=expected):lab.initialize_router('test')
            self.assertFalse(lab.JOURNAL.exists())
            self.assertEqual(bant.read('stable.json'),expected)

    def test_expired_lease(self):
        with patch.dict(lab.lease_state,owner='a',expires=0):
            self.assertFalse(lab._check_lease('a'))

    def test_cisco_passive(self):
        with patch.object(cisco_read.subprocess,'run',return_value=Mock(stdout='Gi1 is up, line protocol is up\n 12 packets output, 9876 bytes')) as run:
            self.assertEqual(cisco_read.sample('router','reader','Gi1')[1],9876)
            self.assertEqual(run.call_args.args[0][-1],'show interfaces Gi1')

    def test_long_inventory(self):
        fake=Mock()
        fake.get.side_effect=[[{'id':i,'name':str(i)} for i in range(n,n+50)] for n in range(0,550,50)]+[[]]
        with patch.dict(os.environ,GLPI_TOKEN='fixture'),patch.object(app,'Client',return_value=fake):
            self.assertEqual(app.sync_glpi()['count'],550)

    def test_custom_live_mapping(self):
        from test_faz6_dynamic import make_custom_company_topology
        from lab_profile import generate
        graph=make_custom_company_topology()
        generated=generate(graph,dict(pool=40,link=20,profiles={'Finans':['PC-F1','SRV-ERP',2,4],'Veri':['SRV-ERP','SRV-DB',3,5]}))
        self.assertEqual(set(generated['flows']),{'Finans','Veri'})

    def test_five_decision_paths_with_fixture(self):
        # Unit fixtures only. These numbers are never shipped as lab measurements.
        def fixture(rate):
            return dict(mbps=rate,bytes=0,seconds=0)
        # Fixed starting rates: the result must not depend on values edited in the panel.
        config=bant.read('bant.json')
        for row in config['profiles'].values():
            row[2:]=[6,8]
        bant.save('bant.json',config)
        with patch.object(bant,'probe',side_effect=fixture):
            for name,expected in zip(app.SCENARIOS,['NORMAL','COMMIT','ROLLBACK_VERIFIED','CAPACITY','ROLLBACK_VERIFIED']):
                Path('lab-rate.json').unlink(missing_ok=True)
                result=app.local(name,'R2911.txt')
                self.assertEqual(result['result'],expected)
                self.assertFalse(result['pending'])

