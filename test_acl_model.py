from acl_model import *
import unittest
class Match(unittest.TestCase):
 def setUp(self):
    self.t=(ROOT/'R2911.txt').read_text()
    self.h=json.loads((ROOT/'topoloji.json').read_text())['hosts']
 def run_case(self,s,a,b,p):return decision(parse(s),self.h[a],self.h[b],p)[0]
 def test_first_match(self):
    self.assertEqual(self.run_case(self.t.replace('deny tcp','permit ip any any\ndeny tcp'),'N35','N31',443),'izin')
 def test_implicit(self):
    self.assertEqual(self.run_case(self.t.replace('permit ip any any',''),'N35','N32',443),'ret')
 def test_direction(self):
    self.assertEqual(self.run_case(self.t,'N31','N35',443),'izin')
 def test_wrong_port(self):
    self.assertEqual(self.run_case(self.t,'N4','N33',443),'izin')
 def test_reject(self):
    with self.assertRaises(ValueError):parse(self.t.replace(' in\n',' out\n'))
 def test_rollback(self):
    self.assertEqual(parse((ROOT/'GeriAl.txt').read_text(),parse(self.t)),({},{}))
 def test_resolved_flow_denied(self):
    self.assertEqual(self.run_case(self.t,'N50','N32',443),'ret')
