import unittest,csv,json,tempfile,os
from build import policy,address,cisco,counts,Path
class Lab(unittest.TestCase):
 def setUp(self):
    self.rows=list(csv.DictReader(Path('akis.csv').read_text(encoding='utf-8-sig').splitlines()))
    self.names={n['name'] for n in json.loads(Path('baseline.json').read_text())['nodes']}
 def test_identity(self):
    self.rows[0]['kaynak']='N999'
    with self.assertRaises(ValueError):policy(self.rows,self.names)
 def test_dup(self):
    with self.assertRaises(ValueError):policy(self.rows+self.rows[:1],self.names)
 def test_owner(self):
    self.rows[0]['sahip']=' '
    with self.assertRaises(ValueError):policy(self.rows,self.names)
 def test_derived(self):
    for r in self.rows:r['sonra']='ret'
    rows=policy(self.rows,self.names)
    self.assertEqual(counts(rows,'once'),[0,3,1])
    self.assertEqual(counts(rows,'sonra'),[0,0,1])
 def test_repair(self):
    self.rows[0]['once']='ret'
    self.assertEqual(counts(policy(self.rows,self.names),'sonra')[0],0)
 def test_acl(self):
    rows=policy(self.rows,self.names)
    old=os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.chdir(tmp);cisco(rows);rules=Path('R2911.txt').read_text().splitlines()
        finally:os.chdir(old)
    for r in rows:
        if r['sonra']=='belirsiz':continue
        a,b=map(address,[r['kaynak'],r['hedef']])
        key='NG'+a.split('.')[2]
        i=rules.index('ip access-list extended '+key) if 'ip access-list extended '+key in rules else None
        blocked=False
        if i is not None:
            end=rules.index('permit ip any any',i)
            self.assertEqual(rules[end+2:end+4],['interface GigabitEthernet0/0.'+key[2:],'ip access-group '+key+' in'])
            blocked=f"deny tcp host {a} host {b} eq {r['protokol'][4:]}" in rules[i:end]
        self.assertEqual(blocked,r['sonra']=='ret')
