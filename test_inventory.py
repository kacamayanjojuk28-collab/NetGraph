import unittest
from inventory import inspect_graph
class Tests(unittest.TestCase):
    def graph(self,edges):
        return inspect_graph(dict(nodes=[dict(node_id=i,node_type='test') for i in range(4)],links=[dict(nodes=[dict(node_id=i) for i in e]) for e in edges]))
    def test_chain(self):
        self.assertEqual(self.graph([(0,1),(1,2),(2,3)])['bridges'],3)
    def test_cycle(self):
        r=self.graph([(0,1),(1,2),(2,0)])
        self.assertEqual((r['bridges'],r['components']),(0,[1,3]))
    def test_bad_endpoint(self):
        with self.assertRaises(KeyError): self.graph([(0,4)])
    def test_duplicate(self):
        with self.assertRaises(ValueError): self.graph([(0,1),(1,0)])
