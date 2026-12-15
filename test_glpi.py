from glpi import check
import unittest
class Identity(unittest.TestCase):
 def test_minimal(self):
    self.assertEqual(set(check(dict(id=5,name='NG-TEST-001',other='ignored'),5)),{'source','type','id','name'})
 def test_mismatch(self):
    for obj in [dict(id=6,name='NG-TEST-001'),dict(id=5,name='OTHER')]:
        with self.assertRaises(ValueError):check(obj,5)
