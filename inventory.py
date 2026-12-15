import json, hashlib, zipfile, collections
from pathlib import Path

def inspect_graph(t):
    adj={n['node_id']:set() for n in t['nodes']}
    if len(adj)!=len(t['nodes']): raise ValueError('duplicate node')
    for link in t['links']:
        a,b=[p['node_id'] for p in link['nodes']]
        if a==b or b in adj[a]: raise ValueError('loop or parallel link')
        adj[a].add(b)
        adj[b].add(a)
    def reach(start,skip=None):
        seen={start}
        todo=[start]
        while todo:
            a=todo.pop()
            for b in adj[a]:
                if b not in seen and frozenset((a,b))!=skip:
                    seen.add(b)
                    todo.append(b)
        return seen
    left=set(adj)
    parts=[]
    while left:
        component=reach(next(iter(left)))
        parts.append(len(component))
        left-=component
    bridges=sum(b not in reach(a,frozenset((a,b))) for a in adj for b in adj[a] if a<b)
    return dict(nodes=len(adj),links=len(t['links']),components=sorted(parts),bridges=bridges,
                types=collections.Counter(n['node_type'] for n in t['nodes']))
if __name__=='__main__':
    with zipfile.ZipFile('backups/baseline.zip') as z:
        if z.testzip(): raise ValueError('CRC')
        out={}
        for f in z.namelist():
            if f.endswith('.gns3'):
                raw=z.read(f)
                out[f]=dict(sha256=hashlib.sha256(raw).hexdigest(),**inspect_graph(json.loads(raw)['topology']))
        Path('inventory.json').write_text(json.dumps(out,indent=2))
        print(out)
