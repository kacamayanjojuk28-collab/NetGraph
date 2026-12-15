import json,unittest
from pathlib import Path
from experiment import evaluate
class Scenario(unittest.TestCase):
    def test_rank(self):
        t=json.loads(Path('baseline.json').read_text())
        before=json.dumps(t)
        r=evaluate(t)
        self.assertEqual(len(r),66)
        self.assertEqual(len({tuple(x[:2]) for x in r}),66)
        self.assertEqual(sum(x[3]==130 for x in r),8)
        self.assertEqual(r[0][2:],[180,130,28,18,79])
        self.assertTrue(all(x[3]<=x[2] for x in r))
        self.assertEqual(before,json.dumps(t))
