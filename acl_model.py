"""Evaluate the exact NetGraph IOS subset. Does not transmit packets."""
from pathlib import Path
import csv,json,re,itertools
ROOT=Path(__file__).resolve().parent
def parse(text,initial=None):
    import copy
    rules,attached=copy.deepcopy(initial) if initial else ({},{})
    acl=vlan=None
    for line in text.splitlines():
        line=line.strip()
        if not line or line in ('enable','configure terminal','end','exit','no shutdown','interface GigabitEthernet0/0'):
            acl=vlan=None
        elif m:=re.fullmatch(r'interface GigabitEthernet0/0\.(\d+)',line):
            vlan=int(m[1]);acl=None
        elif m:=re.fullmatch(r'ip access-list extended (NG\d+)',line):
            acl=m[1];rules[acl]=[];vlan=None
        elif m:=re.fullmatch(r'(permit|deny) tcp host ([.\d]+) host ([.\d]+) eq (\d+)',line):
            rules[acl].append((m[1],m[2],m[3],int(m[4])))
        elif line=='permit ip any any':rules[acl].append(('permit',None,None,None))
        elif m:=re.fullmatch(r'(no )?ip access-group (NG\d+) in',line):
            if vlan is None:raise ValueError(line)
            if m[1]:
                if attached.pop(vlan)!=m[2]:raise ValueError(line)
            else:attached[vlan]=m[2]
        elif line.startswith('no ip access-list extended '):del rules[line.split()[-1]]
        elif not line.startswith(('hostname ','ip address ','encapsulation dot1Q ')):raise ValueError(line)
    if any(k not in rules for k in attached.values()):raise ValueError('Missing ACL')
    return rules,attached
def decision(state,a,b,port):
    rules,links=state
    if a['vlan']==b['vlan']:return 'izin','L2'
    key=links.get(a['vlan'])
    if not key:return 'izin','ACL yok'
    for i,(action,src,dst,num) in enumerate(rules[key],1):
        if src is None or (a['ip'],b['ip'],port)==(src,dst,num):
            return ('izin' if action=='permit' else 'ret'),key+' / '+str(i)
    return 'ret',key+' / implicit'
def main():
    hosts=json.loads((ROOT/'topoloji.json').read_text())['hosts']
    before=({},{});after=parse((ROOT/'R2911.txt').read_text());undo=parse((ROOT/'GeriAl.txt').read_text(),after)
    if undo!=before:raise ValueError('Rollback incomplete')
    goals={(r['kaynak'],r['hedef'],int(r['protokol'][4:])):r['sonra'] for r in csv.DictReader((ROOT/'politika.csv').read_text(encoding='utf-8-sig').splitlines())}
    out=[]
    for a,b in itertools.permutations(hosts,2):
        for p in (443,5432):
            key=(a,b,p);goal=goals.get(key,'kapsam dışı')
            x,y,z=[decision(s,hosts[a],hosts[b],p) for s in [before,after,undo]]
            if (goal in ['izin','ret'] and y[0]!=goal) or x!=z or (goal=='kapsam dışı' and x[0]!=y[0]):raise ValueError(key)
            out.append([a,b,p,goal,x[0],y[0],z[0],y[1]])
    if len(out)!=60 or not goals.keys()<={tuple(row[:3]) for row in out}:raise ValueError('Coverage')
    with (ROOT/'ACL-Model.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f,delimiter=';');w.writerow(['Kaynak','Hedef','TCP port','İş kararı','Önce model','Sonra model','Geri alma modeli','Kural / sıra']);w.writerows(sorted(out,key=lambda x:x[3]=='kapsam dışı'))
    print(len(out),sum(x[4]!=x[5] for x in out),sum(x[4]==x[6] for x in out))
if __name__=='__main__':main()
