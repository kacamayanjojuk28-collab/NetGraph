import unittest
import bant
from unittest.mock import patch

class Band(unittest.TestCase):
    def setUp(self):
        self.s=dict(rates={'a':2,'b':8},minimum={'a':6,'b':6},pool=20,link=16,
                    paths={'a':['X'],'b':['X']},before={k:[dict(mbps=v) for _ in range(3)] for k,v in [('a',2),('b',8)]})
    def test_spare(self):
        bant.analyze(self.s)
        self.assertEqual(self.s['plan'],{'a':6.6,'b':8})
    def test_shared(self):
        self.s['link']=13
        bant.analyze(self.s)
        self.assertEqual(self.s['decision'],'CAPACITY')
    def test_spike(self):
        self.s['before']['a'][1]['mbps']=7
        bant.analyze(self.s)
        self.assertNotIn('plan',self.s)
    def test_pool(self):
        self.s['pool']=11
        bant.analyze(self.s)
        self.assertEqual(self.s['decision'],'CAPACITY')
    def test_bad_backup(self):
        with patch.object(bant,'save'),patch.object(bant,'read',return_value={}):
            with self.assertRaises(ValueError):bant.rollback(self.s)
            self.assertEqual(self.s['result'],'ROLLBACK_FAILED')
