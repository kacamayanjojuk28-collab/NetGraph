import csv,json,sqlite3,hashlib,time,os,sys
from pathlib import Path
from experiment import evaluate
from inventory import inspect_graph
from datetime import datetime,timezone
os.chdir(Path(__file__).resolve().parent)
def zone(i):
    if 4<=i<=30:return 10
    if 35<=i<=46:return 20
    if i>=50 and i not in (53,57,61,65,66,67,71,75,79):return 30
    if i in (31,32):return 40
    if i==33:return 50
def address(n):
    i=int(n[1:])
    if not zone(i):raise ValueError(n)
    return f'10.45.{zone(i)}.{i}'
def policy(rows,names):
    seen=set()
    for r in rows:
        a,b,s=[r[k] for k in ('kaynak','hedef','protokol')]
        if not {a,b}<=names or a==b or (a,b,s) in seen or not all(str(v or '').strip() for v in r.values()):raise ValueError(r)
        if r['gerekli'] not in ('0','1') or r['once'] not in ('izin','ret','belirsiz') or s not in ('TCP/443','TCP/5432'):raise ValueError(r)
        address(a);address(b)
        seen.add((a,b,s))
        r['sonra']='izin' if r['gerekli']=='1' else 'belirsiz' if r['once']=='belirsiz' else 'ret'
    return rows
def counts(rows,k):
    return [sum(r['gerekli']=='1' and r[k]!='izin' for r in rows),sum(r['gerekli']=='0' and r[k]=='izin' for r in rows),sum(r[k]=='belirsiz' for r in rows)]
def cisco(rows):
    vlans=[10,20,30,40,50]
    sw=['enable','configure terminal','hostname NG-SW']
    rt=['enable','configure terminal','hostname NG-R1','interface GigabitEthernet0/0','no shutdown','exit']
    undo=['enable','configure terminal']
    for v in vlans:
        sw+=['vlan '+str(v),'exit']
        port='interface GigabitEthernet0/0.'+str(v)
        rt+=[port,'encapsulation dot1Q '+str(v),f'ip address 10.45.{v}.1 255.255.255.0','exit']
        deny=[r for r in rows if r['sonra']=='ret' and zone(int(r['kaynak'][1:]))==v]
        if deny:
            acl='NG'+str(v)
            rt+=['ip access-list extended '+acl]+[f"deny tcp host {address(r['kaynak'])} host {address(r['hedef'])} eq {r['protokol'][4:]}" for r in deny]+['permit ip any any','exit',port,'ip access-group '+acl+' in','exit']
            undo+=[port,'no ip access-group '+acl+' in','exit','no ip access-list extended '+acl]
    sw+=['interface GigabitEthernet0/1','switchport mode trunk','switchport trunk allowed vlan 10,20,30,40,50','exit']
    for j,i in enumerate([4,35,50,31,32,33],1):
        sw+=[f'interface FastEthernet0/{j}',f'description N{i}','switchport mode access',f'switchport access vlan {zone(i)}','exit']
    for name,lines in [('SW2960',sw),('R2911',rt),('GeriAl',undo)]:Path(name+'.txt').write_text('\n'.join(lines+['end','']),encoding='ascii')
def build():
    start=time.perf_counter()
    t=json.loads(Path('baseline.json').read_text())
    st=inspect_graph(t)
    if len(st['components'])!=1:raise ValueError('Disconnected')
    names={x['name'] for x in t['nodes']}
    rows=policy(list(csv.DictReader(Path('akis.csv').read_text(encoding='utf-8-sig').splitlines())),names)
    opts=evaluate(t)
    Path('referans').mkdir(exist_ok=True)
    os.chdir('referans')
    try:cisco(rows)
    finally:os.chdir('..')
    with open('politika.csv','w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    d=dict(graph=t,options=opts,flows=rows,stats=st,before=counts(rows,'once'),after=counts(rows,'sonra'))
    with sqlite3.connect('deney.sqlite') as db:
        db.execute('create table if not exists runs(utc text, python text, sha256 text, seconds real, results text)')
        db.execute('insert into runs values(?,?,?,?,?)',(datetime.now(timezone.utc).isoformat(),sys.version.split()[0],hashlib.sha256(Path('baseline.json').read_bytes()+Path('akis.csv').read_bytes()).hexdigest(),time.perf_counter()-start,json.dumps(d)))
    Path('NetGraph.html').write_text(Path('panel.html').read_text(encoding='utf8').replace('/*DATA*/',json.dumps(d).replace('<',r'\u003c')),encoding='utf8')
    print(st,d['before'],d['after'],round(time.perf_counter()-start,3))
if __name__=='__main__':build()
