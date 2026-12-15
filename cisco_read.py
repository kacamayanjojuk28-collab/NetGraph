"""Read-only IOS telemetry through the system OpenSSH client, strict host keys."""
import json
import os
import re
import subprocess
import time
from pathlib import Path


def interfaces():
    config=json.loads(Path('cisco.local.json').read_text(encoding='utf8'))
    if set(config)!=set(json.loads(Path('bant.json').read_text(encoding='utf8'))['profiles']):
        raise ValueError('Interface map must match department names')
    if len(set(config.values()))!=len(config):
        raise ValueError('Use distinct interfaces')
    if not all(re.fullmatch(r'[A-Za-z][A-Za-z0-9./-]{0,50}',v) for v in config.values()):
        raise ValueError('Invalid interface')
    return config


def sample(host,user,interface):
    if not (re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*',host) and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*',user)):
        raise RuntimeError('Configure Cisco host and username')
    output=subprocess.run(['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
        '-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','ConnectTimeout=5',
        user+'@'+host,'show interfaces '+interface],timeout=15,capture_output=True,text=True,check=True).stdout
    count=re.search(r'([\d,]+) packets output,\s*([\d,]+) bytes',output)
    if not count or 'line protocol is up' not in output:
        raise RuntimeError('Interface unavailable or unsupported IOS output')
    return time.monotonic(),int(count[2].replace(',',''))


def monitor(host,user):
    result={}
    for name,iface in interfaces().items():
        points=[]
        start,prev=sample(host,user,iface)
        for _ in range(3):
            time.sleep(1)
            end,count=sample(host,user,iface)
            if count<prev:
                raise RuntimeError('Interface counter reset')
            points.append(dict(bytes=count-prev,seconds=end-start,mbps=round((count-prev)*8e-6/(end-start),4)))
            start,prev=end,count
        result[name]=points
    return result


if __name__=='__main__':
    print(json.dumps({'source':'Cisco IOS SSH / passive interface output (not capacity)',
                      'samples':monitor(os.getenv('NETGRAPH_CISCO_HOST',''),os.getenv('NETGRAPH_CISCO_USER',''))},ensure_ascii=False))