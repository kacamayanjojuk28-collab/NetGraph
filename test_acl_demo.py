import unittest

from acl_demo import CONFIG, DB_OPEN, ERP_DENY, change


class AclDemo(unittest.TestCase):
    def test_break_and_repair_round_trip(self):
        good = change(CONFIG.read_text(encoding='ascii'), 'duzelt')
        for mode, rule in (('boz', DB_OPEN), ('boz-erp', ERP_DENY)):
            broken = change(good, mode)
            self.assertIn(rule, broken.splitlines())
            self.assertEqual(change(broken, mode), broken)
            self.assertEqual(change(broken, 'duzelt'), good)

    def test_unknown_file_is_rejected(self):
        with self.assertRaises(ValueError):
            change('end\n', 'boz')


if __name__ == '__main__':
    unittest.main()