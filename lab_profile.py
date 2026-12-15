"""Render the isolated Docker lab in a separate folder after editing department settings."""
import hashlib
import json
import sys
from pathlib import Path
import bant


def generate(graph,config):
    profiles=config['profiles']
    if not 1<=len(profiles)<=32:
        raise ValueError('1-32 departments')
    paths=bant.routes(graph,profiles)
    groups={tuple(d for d,path in paths.items() if edge in path)
            for edge in set().union(*paths.values())}
    groups={group for group in groups if len(group)>1}
    if len(groups)>1:
        raise ValueError('This HTB lab supports one shared group only')
    shared=next(iter(groups),())
    if not 1<=config['link']<=10000 or not 1<=config['pool']<=10000:
        raise ValueError('Invalid lab limits')
    for i in (2,3):
        rates={d:r[i] for d,r in profiles.items()}
        if not all(.1<=v<=1000 for v in rates.values()) or not bant.fits(dict(config,paths=paths),rates):
            raise ValueError('Lab capacity')
    flows={}
    for i,d in enumerate(profiles):
        if not d.strip() or '$' in d or any(ord(c)<32 for c in d):
            raise ValueError('Invalid name')
        ip='10.45.100.'+str(i+10)
        flows[d]=dict(classid='1:'+str(11+i),parent='1:10' if d in shared else '1:1',
                      client_ip=ip,client_url='http://'+ip+':18091',target='10.45.200.31',port=5201+i)
    return dict(endpoints={d:r[:2] for d,r in profiles.items()},flows=flows,
                graph_sha256=hashlib.sha256(json.dumps(graph,sort_keys=True,ensure_ascii=False).encode()).hexdigest())


def render():
    import shutil
    if Path('company.pending.json').exists() or Path('topology.draft.json').exists():
        raise RuntimeError('Finish editing first')
    config=bant.read('bant.json')
    profile=generate(bant.read('baseline.json'),config)
    prefix,tail=Path('compose.yaml').read_text(encoding='utf8').split('  # BEGIN CLIENTS')
    _,suffix=tail.split('  # END CLIENTS')
    rows=[]
    for i,(dept,m) in enumerate(profile['flows'].items()):
        service=dict(build=dict(context='.',dockerfile='Dockerfile.lab'),
                     command=['--role','client','--dept',dept,'--route-cidr','10.45.200.0/24','--route-gw','10.45.100.254'],
                     cap_add=['NET_ADMIN'],depends_on=['core-router'],
                     volumes=['./lab_agent.py:/opt/netgraph/lab_agent.py:ro','./lab-profile.json:/opt/netgraph/lab-profile.json:ro',
                              './.secrets/probe.token:/run/netgraph-secrets/lab.token:ro'],
                     networks=dict(dept_net=dict(ipv4_address=m['client_ip'])))
        rows.append('  lab-unit-'+str(i+1)+': '+json.dumps(service,ensure_ascii=False))
    target=Path('lab-export')
    target.mkdir(exist_ok=False)
    for f in Path('.').iterdir():
        if f.is_file() and (f.suffix in ('.py','.html','.groovy','.js','.md','.ps1','.bat','.csv') or f.name in
            ('Dockerfile','Dockerfile.lab','Jenkinsfile','R2911.txt','demo-erp.txt','demo-veritabani.txt','GeriAl.txt','bant.json','baseline.json','topoloji.json','.env.example','.gitignore','.dockerignore')):
            shutil.copyfile(f,target/f.name)
    (target/'lab-profile.json').write_text(json.dumps(profile,ensure_ascii=False,indent=2),encoding='utf8')
    (target/'lab-defaults.json').write_text(json.dumps(config,ensure_ascii=False),encoding='utf8')
    import re
    prefix=prefix.replace('name: netgraph-platform','name: netgraph-profile-'+profile['graph_sha256'][:10])
    suffix=re.sub(r'name: netgraph_qos_[a-f0-9]+','name: netgraph_qos_'+hashlib.sha256(json.dumps(profile).encode()).hexdigest()[:12],suffix)
    (target/'compose.yaml').write_text(prefix+'  # BEGIN CLIENTS\n'+'\n'.join(rows)+'\n  # END CLIENTS'+suffix,encoding='utf8')


if __name__=='__main__':
    render()