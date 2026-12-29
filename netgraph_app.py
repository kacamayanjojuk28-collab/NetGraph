"""NetGraph unified local control plane. Start from this directory."""
import base64
import hmac
import http.cookiejar
import ipaddress
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import bant
import experiment
from inventory import inspect_graph

ROOT = Path(__file__).resolve().parent
JOB = '/job/NetGraph-Policy'
SCENARIOS = ('normal', 'low', 'fault', 'capacity', 'security')
CONFIGS = ('R2911.txt', 'demo-erp.txt', 'demo-veritabani.txt')
DRIVERS = ('loopback', 'live', 'cisco-dryrun')
RATE_LIMIT_MAX = 60
RATE_LIMIT_WINDOW = 60.0
_rate_hits = {}
_rate_lock = threading.Lock()
DEFAULTS = {
    'jenkins': {'url': 'http://127.0.0.1:18082', 'user': 'admin', 'token': ''},
    'glpi': {'url': 'http://127.0.0.1:18081', 'token': ''},
    'gns3': {'url': 'http://127.0.0.1:3080', 'projectId': ''},
    'lab': {'url': 'http://127.0.0.1:18090'},
}
gate = threading.Lock()
status = dict(running=False, stage='IDLE')
services = {
    'jenkins': {'status': 'CHECKING'},
    'glpi': {'status': 'CHECKING'},
    'gns3': {'status': 'CHECKING'},
    'lab': {'status': 'CHECKING'},
}


def optional(file, default):
    try:
        return bant.read(file)
    except (OSError, ValueError):
        return default


def _local_saved():
    return optional('connections.local.json', {})


def _auto_jenkins():
    p = Path('.secrets') / 'jenkins.json'
    try:
        if p.exists():
            return json.loads(p.read_text(encoding='utf8'))
    except (OSError, ValueError):
        pass
    return {}


def trusted(kind,url):
    # Remote service origins are pinned by the administrator, never by the panel.
    configured=os.getenv(kind.upper()+'_URL' if kind!='lab' else 'NETGRAPH_LAB_URL') or DEFAULTS[kind]['url']
    if _origin_key(_check_url(url)) != _origin_key(_check_url(configured)):
        raise ValueError('Untrusted service origin')
    return url


def resolved_integrations():
    saved = _local_saved()
    auto = _auto_jenkins()

    j_saved = saved.get('jenkins', {})
    j_url = (os.getenv('JENKINS_URL') or j_saved.get('url') or DEFAULTS['jenkins']['url']).rstrip('/')
    j_user = os.getenv('JENKINS_USER') or j_saved.get('user') or auto.get('user') or DEFAULTS['jenkins']['user']
    if _origin_key(j_url)!=_origin_key(os.getenv('JENKINS_URL') or DEFAULTS['jenkins']['url']):
        j_token,j_src='','none'
    elif os.getenv('JENKINS_TOKEN'):
        j_token, j_src = os.environ['JENKINS_TOKEN'], 'env'
    elif j_saved.get('token'):
        j_token, j_src = j_saved['token'], 'saved'
    elif auto.get('token') and j_url==DEFAULTS['jenkins']['url'] and j_user==auto.get('user'):
        j_token, j_src = auto['token'], 'auto'
    else:
        j_token, j_src = '', 'none'

    gl_saved = saved.get('glpi', {})
    gl_url = (os.getenv('GLPI_URL') or gl_saved.get('url') or DEFAULTS['glpi']['url']).rstrip('/')
    if _origin_key(gl_url)!=_origin_key(os.getenv('GLPI_URL') or DEFAULTS['glpi']['url']):
        gl_token,gl_src='','none'
    elif os.getenv('GLPI_TOKEN'):
        gl_token, gl_src = os.environ['GLPI_TOKEN'], 'env'
    elif gl_saved.get('token'):
        gl_token, gl_src = gl_saved['token'], 'saved'
    else:
        gl_token, gl_src = '', 'none'

    gn_saved = saved.get('gns3', {})
    gn_url = (os.getenv('GNS3_URL') or gn_saved.get('url') or DEFAULTS['gns3']['url']).rstrip('/')
    gn_proj = gn_saved.get('projectId', '')

    lab_saved = saved.get('lab', {})
    lab_url = (os.getenv('NETGRAPH_LAB_URL') or lab_saved.get('url') or DEFAULTS['lab']['url']).rstrip('/')

    return {
        'jenkins': {'url': j_url, 'user': j_user, 'token': j_token, 'tokenSource': j_src},
        'glpi': {'url': gl_url, 'token': gl_token, 'tokenSource': gl_src},
        'gns3': {'url': gn_url, 'projectId': gn_proj},
        'lab': {'url': lab_url},
    }


def public_integrations():
    cfg = resolved_integrations()
    return {
        'jenkins': {
            'url': cfg['jenkins']['url'],
            'user': cfg['jenkins']['user'],
            'hasToken': bool(cfg['jenkins']['token']),
            'tokenSource': cfg['jenkins']['tokenSource'],
        },
        'glpi': {
            'url': cfg['glpi']['url'],
            'hasToken': bool(cfg['glpi']['token']),
            'tokenSource': cfg['glpi']['tokenSource'],
        },
        'gns3': {
            'url': cfg['gns3']['url'],
            'projectId': cfg['gns3']['projectId'],
        },
        'lab': {'url': cfg['lab']['url']},
    }


def _check_url(u):
    if type(u) != str or not u.strip():
        raise ValueError('empty url')
    sp = urllib.parse.urlsplit(u.strip())
    if sp.scheme not in ('http', 'https') or not sp.hostname or sp.username or sp.password:
        raise ValueError('bad scheme or embedded creds')
    host = sp.hostname.lower()
    # SSRF defense (K07): block link-local / cloud metadata / unspecified / multicast,
    # and require HTTPS for non-local, non-private hosts.
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise ValueError('blocked ip range')
        if not (ip.is_loopback or ip.is_private) and sp.scheme != 'https':
            raise ValueError('remote host requires https')
    except ValueError as exc:
        if str(exc) in ('blocked ip range', 'remote host requires https'):
            raise
        is_local_name = host in ('localhost', 'core-router', 'jenkins', 'glpi', 'gns3') or host.endswith('.local')
        if not is_local_name and sp.scheme != 'https':
            raise ValueError('remote hostname requires https')
    if sp.query or sp.fragment or sp.path not in ('','/') or sp.port == 0:
        raise ValueError('Only service origins are accepted')
    return u.strip().rstrip('/')


def _origin_key(url):
    sp = urllib.parse.urlsplit(url or '')
    return (sp.scheme.lower(), (sp.hostname or '').lower(), sp.port)


def save_integrations(payload):
    if type(payload) != dict or not set(payload) <= {'jenkins', 'glpi', 'gns3', 'lab'}:
        raise ValueError
    cur = _local_saved()
    out = {k: dict(cur.get(k, {})) for k in ('jenkins', 'glpi', 'gns3', 'lab')}
    if 'jenkins' in payload:
        j = payload['jenkins']
        if type(j) != dict:
            raise ValueError
        old_url = out['jenkins'].get('url') or DEFAULTS['jenkins']['url']
        if 'url' in j:
            new_url = _check_url(j['url'])
            if _origin_key(new_url) != _origin_key(old_url) and not str(j.get('token', '')).strip():
                out['jenkins'].pop('token', None)
            out['jenkins']['url'] = new_url
        if 'user' in j:
            u = str(j['user']).strip()
            if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', u):
                raise ValueError
            out['jenkins']['user'] = u
        if 'token' in j and str(j['token']).strip():
            out['jenkins']['token'] = str(j['token']).strip()[:256]
    if 'glpi' in payload:
        g = payload['glpi']
        if type(g) != dict:
            raise ValueError
        old_url = out['glpi'].get('url') or DEFAULTS['glpi']['url']
        if 'url' in g:
            new_url = _check_url(g['url'])
            if _origin_key(new_url) != _origin_key(old_url) and not str(g.get('token', '')).strip():
                out['glpi'].pop('token', None)
            out['glpi']['url'] = new_url
        if 'token' in g and str(g['token']).strip():
            out['glpi']['token'] = str(g['token']).strip()[:512]
    if 'gns3' in payload:
        g = payload['gns3']
        if type(g) != dict:
            raise ValueError
        if 'url' in g:
            out['gns3']['url'] = _check_url(g['url'])
        if 'projectId' in g:
            pid = str(g['projectId']).strip()
            if pid and not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', pid):
                raise ValueError
            out['gns3']['projectId'] = pid
    if 'lab' in payload:
        lb = payload['lab']
        if type(lb) != dict:
            raise ValueError
        if 'url' in lb:
            out['lab']['url'] = _check_url(lb['url'])
    if os.name=='nt':
        import subprocess
        # Set the ACL before writing any secrets, preserve it through rename.
        tmp=Path('connections.local.json.tmp')
        tmp.touch(exist_ok=True)
        user=os.environ['USERDOMAIN']+'\\'+os.environ['USERNAME']
        subprocess.run(['icacls',str(tmp),'/inheritance:r','/grant:r',user+':F','*S-1-5-32-544:F'],check=True,capture_output=True)
    bant.save('connections.local.json', out)
    return public_integrations()


def validate(c, topo=None):
    """Validate dynamic company department profiles against the currently active topology."""
    if type(c) != dict or set(c) != {'pool', 'link', 'profiles'}:
        raise ValueError
    profiles = c['profiles']
    if type(profiles) != dict or not (1 <= len(profiles) <= 32):
        raise ValueError
    def number(v, limit):
        return type(v) in (int, float) and 0.1 <= v <= limit and math.isfinite(v)
    if not all(number(c[k], 1000000) for k in ('pool', 'link')):
        raise ValueError
    topo = topo or bant.read('baseline.json')
    valid_nodes = {n['name'] for n in topo.get('nodes', [])}
    for d, row in profiles.items():
        if type(d) != str or not (1 <= len(d.strip()) <= 40):
            raise ValueError
        if (type(row) != list or len(row) != 4 or row[0] not in valid_nodes or row[1] not in valid_nodes
                or row[0] == row[1] or not all(number(v, 10000) for v in row[2:])):
            raise ValueError
    state = dict(c, paths=bant.routes(topo, profiles))
    for index in (2, 3):
        if not bant.fits(state, {d: r[index] for d, r in profiles.items()}):
            raise ValueError


def _rate_ok(client_ip):
    now = time.monotonic()
    with _rate_lock:
        hits = [t for t in _rate_hits.get(client_ip, []) if now - t < RATE_LIMIT_WINDOW]
        if len(hits) >= RATE_LIMIT_MAX:
            _rate_hits[client_ip] = hits
            return False
        hits.append(now)
        _rate_hits[client_ip] = hits
        return True


def _panel_auth_ok(headers):
    expected = os.getenv('NETGRAPH_PANEL_TOKEN', '').strip()
    if not expected:
        return True
    got = (headers.get('X-Panel-Token') or '').strip()
    return bool(got) and hmac.compare_digest(got, expected)


def topology_payload(topo=None):
    t = topo if topo is not None else bant.read('baseline.json')
    st = inspect_graph(t)
    opts = experiment.evaluate(t)
    names = {n['node_id']: n['name'] for n in t['nodes']}
    g = {k: set() for k in names.values()}
    for e in t['links']:
        a, b = [names[x['node_id']] for x in e['nodes']]
        g[a].add(b)
        g[b].add(a)
    hub = experiment.detect_hub(t, g)
    return dict(graph=t, stats=st, options=opts, hub=hub, nodeNames=sorted(names.values()))


def import_topology(graph):
    if type(graph) != dict or not isinstance(graph.get('nodes'), list) or not isinstance(graph.get('links'), list):
        raise ValueError('Invalid topology structure')
    st = inspect_graph(graph)
    if st['nodes'] < 2 or st['links'] < 1 or len(st['components']) != 1:
        raise ValueError('Topology must be connected with at least 2 nodes and 1 link')
    if len(graph['nodes'])>512 or len(graph['links'])>1024:
        raise ValueError('Topology exceeds interactive limits')
    if any(not isinstance(n.get('name'),str) or not n['name'].strip() or '/' in n['name'] for n in graph['nodes']):
        raise ValueError('Invalid node name')
    if sum(n.get('node_type') in ('ethernet_switch','switch','router') for n in graph['nodes'])>40:
        raise ValueError('Too many candidate switches')
    payload = topology_payload(graph)
    if Path('baseline.json').exists():
        Path('baseline.prev.json').write_bytes(Path('baseline.json').read_bytes())
    # Stage only. Existing jobs keep the active pair until configuration is confirmed.
    bant.save('topology.draft.json',graph)
    payload['draft']=True
    return payload


def commit_profile(config):
    draft=optional('topology.draft.json',None)
    validate(config,draft)
    if draft is None:
        bant.save('bant.json',config)
        return
    bant.save('company.pending.json',{'graph':draft,'config':config})
    complete_profile()


def complete_profile():
    if not Path('company.pending.json').exists():
        return
    tx=bant.read('company.pending.json')
    validate(tx['config'],tx['graph'])
    bant.save('baseline.json',tx['graph'])
    bant.save('bant.json',tx['config'])
    Path('topology.draft.json').unlink(missing_ok=True)
    for name in ('lab-rate.json','result.json'):
        Path(name).unlink(missing_ok=True)
    Path('company.pending.json').unlink()



class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def credentials():
    j = resolved_integrations()['jenkins']
    return bool(j['user'] and j['token'])


class Client:
    def __init__(self, kind):
        self.kind = kind
        cfg = resolved_integrations()
        self.cfg = cfg[kind.lower()]
        self.url = trusted(kind.lower(), self.cfg['url'].rstrip('/'))
        if urllib.parse.urlsplit(self.url).scheme not in ('http', 'https'):
            raise ValueError
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def get(self, path, form=None, headers=None, timeout=4):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        request = urllib.request.Request(self.url + path, data=data, headers=headers or {})
        if self.kind == 'JENKINS' and self.cfg.get('user') and self.cfg.get('token'):
            pair = self.cfg['user'] + ':' + self.cfg['token']
            request.add_header('Authorization', 'Basic ' + base64.b64encode(pair.encode()).decode())
        elif self.kind == 'GLPI' and self.cfg.get('token'):
            request.add_header('Authorization', 'Bearer ' + self.cfg['token'])
        elif self.kind == 'LAB':
            tok = bant._load_lab_token()
            if tok:
                request.add_header('X-NetGraph-Token', tok)
        with self.opener.open(request, timeout=timeout) as response:
            if form is not None:
                return response.headers.get('Location', '')
            if self.kind == 'GLPI' and path == '/':
                return response.status
            return json.loads(response.read(2000000))


def health(kind):
    try:
        client = Client(kind)
        if kind == 'GLPI':
            code = client.get('/')
            tok = getattr(client, 'cfg', {}).get('token')
            info = dict(status='HTTP_OK', http=code)
            if tok:
                info['apiToken'] = True
                try:
                    assets = client.get('/api.php/v2/Assets/Computer?limit=25', timeout=4)
                    if isinstance(assets, list):
                        info['computers'] = len(assets)
                except Exception:
                    pass
            return info
        if kind == 'GNS3':
            ver = client.get('/v2/version', timeout=2)
            projs = client.get('/v2/projects', timeout=2)
            plist = [{'id': p.get('project_id'), 'name': p.get('name'), 'status': p.get('status')} for p in projs[:10]] if isinstance(projs, list) else []
            return dict(status='ONLINE', version=ver.get('version', '?'), projects=len(plist), projectList=plist)
        if kind == 'LAB':
            obj = client.get('/health', timeout=3)
            return dict(status='ONLINE' if obj.get('ok') else 'DEGRADED', iface=obj.get('iface'), clients=obj.get('clients', {}))
        obj = client.get(JOB + '/api/json?tree=lastBuild[number,result,building]')
        build = obj['lastBuild']
        if build is None:
            return dict(status='NO_BUILD')
        return dict(status='ONLINE', number=int(build['number']),
                    result='RUNNING' if build['building'] else build['result'])
    except urllib.error.HTTPError as e:
        label = 'AUTH_REQUIRED' if e.code in (401, 403) or 'login' in (e.headers or {}).get('Location', '').lower() else 'HTTP_' + str(e.code)
        return dict(status=label, http=e.code)
    except OSError:
        return dict(status='OFFLINE')
    except Exception:
        return dict(status='INVALID_RESPONSE')


def refresh_all_health():
    for service in ('JENKINS', 'GLPI', 'GNS3', 'LAB'):
        services[service.lower()] = health(service)


def monitor(kind):
    while True:
        services[kind.lower()] = health(kind)
        time.sleep(5)


def sync_glpi():
    cfg = resolved_integrations()['glpi']
    if not cfg.get('token'):
        return dict(ok=False, message='GLPI API token kayıtlı değil. GLPI panelinden OAuth/Bearer token alıp yukarıdan kaydedin.')
    client = Client('GLPI')
    names = []
    seen_ids = set()
    page_size = 50
    for start in range(0, 100000, page_size):
        data = client.get(f'/api.php/v2/Assets/Computer?start={start}&limit={page_size}', timeout=6)
        items = data if isinstance(data, list) else data.get('data', []) if isinstance(data, dict) else []
        if not items:
            break
        added = 0
        for x in items:
            if not isinstance(x, dict):
                continue
            cid = x.get('id', x.get('name'))
            if cid in seen_ids:
                continue
            seen_ids.add(cid)
            names.append(str(x.get('name', '')))
            added += 1
        if added==0: raise ValueError('GLPI pagination stalled')
        if len(items) < page_size:
            break
    else:
        raise ValueError('GLPI safety limit reached')
    has_ref = 'NG-TEST-001' in names
    return dict(ok=True, count=len(names), sample=names[:12], referenceFound=has_ref,
                message=f'GLPI envanteri okundu: {len(names)} bilgisayar' + (' (NG-TEST-001 doğrulandı)' if has_ref else ''))


def _graph_signature(graph):
    names = {n['node_id']: n['name'] for n in graph['nodes']}
    edges = sorted(tuple(sorted(names[ep['node_id']] for ep in link['nodes'])) for link in graph['links'])
    return sorted(names.values()), edges


def sync_gns3(project_id=''):
    client = Client('GNS3')
    ver = client.get('/v2/version', timeout=3)
    projects = client.get('/v2/projects', timeout=3)
    if not isinstance(projects, list) or not projects:
        return dict(ok=False, version=ver.get('version'), message='GNS3 bağlı ancak açık proje bulunamadı.')
    target = None
    if project_id:
        target = next((p for p in projects if p.get('project_id') == project_id), None)
    if target is None and project_id:
        raise ValueError('Unknown project')
    if target is None:
        target = next((p for p in projects if p.get('status') == 'opened'), projects[0])
    pid = target['project_id']
    nodes = client.get(f'/v2/projects/{pid}/nodes', timeout=5)
    links = client.get(f'/v2/projects/{pid}/links', timeout=5)
    live_graph = {'nodes': nodes, 'links': links}
    base_graph = bant.read('baseline.json')
    stats = inspect_graph(live_graph)
    base_stats = inspect_graph(base_graph)
    # Compare exact node name sets AND edge pairs, not only counts!
    matches = _graph_signature(live_graph) == _graph_signature(base_graph)
    return dict(
        ok=True,
        version=ver.get('version'),
        project=target.get('name'),
        projectId=pid,
        live={'nodes': stats['nodes'], 'links': stats['links'], 'bridges': stats['bridges']},
        baseline={'nodes': base_stats['nodes'], 'links': base_stats['links'], 'bridges': base_stats['bridges']},
        matchesBaseline=matches,
        message=f"GNS3 '{target.get('name')}': {stats['nodes']} düğüm / {stats['links']} bağlantı / {stats['bridges']} köprü "
                + ('(düğüm ve bağlantı çiftleri baseline ile birebir eşleşiyor)' if matches else '(düğüm veya bağlantı çiftleri baseline ile farklı)'),
    )


class Gns3ImportError(ValueError):
    """Message is safe to show in the panel."""


def fetch_gns3_graph(project_id=''):
    """Read the opened GNS3 project and keep only the fields NetGraph uses."""
    client = Client('GNS3')
    projects = client.get('/v2/projects', timeout=3)
    opened = [p for p in projects if p.get('status') == 'opened']
    target = next((p for p in opened if p.get('project_id') == project_id), None) if project_id else next(iter(opened), None)
    if target is None:
        names = ', '.join(str(p.get('name')) for p in opened[:3])
        raise Gns3ImportError('Kayıtlı proje GNS3\'te açık değil.' + (f' Açık olan: {names}. Onu almak için Proje ID kutusunu boşaltın.' if names else ' GNS3\'te projeyi açıp tekrar deneyin.'))
    pid = target['project_id']
    nodes = client.get(f'/v2/projects/{pid}/nodes', timeout=5)
    links = client.get(f'/v2/projects/{pid}/links', timeout=5)
    graph = {'nodes': [{k: n[k] for k in ('node_id', 'name', 'node_type')} for n in nodes],
             'links': [{'nodes': [{'node_id': e['node_id']} for e in l['nodes']]} for l in links]}
    linked = {e['node_id'] for l in graph['links'] for e in l['nodes']}
    alone = [n['name'] for n in graph['nodes'] if n['node_id'] not in linked]
    if alone:
        raise Gns3ImportError('GNS3\'te kablosu takılı olmayan cihaz var: ' + ', '.join(alone[:5]))
    return target.get('name'), graph


def import_gns3(project_id=''):
    project, graph = fetch_gns3_graph(project_id)
    new_names, new_edges = _graph_signature(graph)
    old_names, old_edges = _graph_signature(bant.read('baseline.json'))
    change = dict(project=project,
                  added=sorted(set(new_names) - set(old_names)), removed=sorted(set(old_names) - set(new_names)),
                  linksAdded=len(set(new_edges) - set(old_edges)), linksRemoved=len(set(old_edges) - set(new_edges)))
    if (new_names, new_edges) == (old_names, old_edges):
        # Nothing to stage; a leftover draft would only block runs.
        Path('topology.draft.json').unlink(missing_ok=True)
        return dict(topology_payload(), draft=False, unchanged=True, gns3=change)
    return dict(import_topology(graph), unchanged=False, gns3=change)


def progress(stage, **kwargs):
    status.update(stage=stage, **kwargs)


def local(scenario, config, driver_kind='loopback'):
    lab_url = trusted('lab',resolved_integrations()['lab']['url'])
    bant.set_driver(driver_kind)
    def step(name):
        progress('COMMIT / ROLLBACK' if name == 'FINISH' else name)
        bant.stage(name, scenario, config)
    try:
        step('MEASURE')
        step('ANALYZE')
        if bant.read('run.json').get('plan'):
            step('BACKUP')
            step('OPTIMIZE')
        step('VALIDATE')
        step('FINISH')
    finally:
        if Path('run.json').exists():
            try:
                if bant.read('run.json').get('pending'):
                    step('RECOVER')
            finally:
                step('REPORT')
        bant.set_driver('loopback')
    return bant.read('result.json')


def remote(scenario, config, driver_kind='loopback'):
    client = Client('JENKINS')
    progress('QUEUE')
    headers = {}
    try:
        crumb = client.get('/crumbIssuer/api/json')
        key = crumb['crumbRequestField']
        if not re.fullmatch(r'[A-Za-z0-9_-]+', key):
            raise ValueError
        headers[key] = crumb['crumb']
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    location = client.get(JOB + '/buildWithParameters', dict(LAB=scenario, CONFIG=config, DRIVER=driver_kind), headers)
    match = re.search(r'/queue/item/(\d+)/?$', urllib.parse.urlsplit(location).path)
    if not match:
        raise ValueError
    queue = '/queue/item/' + match[1] + '/api/json'
    deadline = time.monotonic() + 600
    number = None
    while time.monotonic() < deadline:
        time.sleep(1)
        if number is None:
            item = client.get(queue)
            if item.get('cancelled'):
                raise RuntimeError
            if not item.get('executable'):
                continue
            number = int(item['executable']['number'])
            progress('JENKINS', build=number)
        path = JOB + '/' + str(number)
        build = client.get(path + '/api/json?tree=building,result,number')
        if build['building']:
            continue
        progress('REPORT', jenkinsResult=build['result'])
        result = client.get(path + '/artifact/result.json')
        expected_drv = 'live-net' if driver_kind == 'live' else ('cisco-ssh' if driver_kind == 'cisco-dryrun' else 'loopback')
        if (str(result.get('build')) != str(number) or result['config'] != config
                or result['scenario'] != scenario or result.get('source') not in bant.VALID_SOURCES
                or result.get('driver') != expected_drv or result['source'] != bant.make_driver(driver_kind).source or build['result'] not in ('SUCCESS','UNSTABLE')):
            if (build['result'] == 'FAILURE' and str(result.get('build')) == str(number)
                    and result.get('config') == config and result.get('scenario') == scenario):
                details = failure_details(result)
                progress('REPORT', failure=details)
                raise JobFailed(failure_message(details))
            raise ValueError
        history = optional('history.json', [])
        if result.get('applied') or 'ROLLBACK' in result['result']:
            history.append([result.get('time'), number, scenario, result['result'], result.get('run_id')])
        result['history'] = history[-25:]
        bant.save('history.json', result['history'])
        bant.save('result.json', result)
        bant.save('run.json', result)
        return result
    raise TimeoutError


class JobFailed(Exception):
    """A build that ran and reported why it stopped."""


def failure_details(result):
    """Explain a failed Jenkins build without replacing the last verified result."""
    events = result.get('events') or []
    step = next((e[0] for e in events if len(e) > 1 and e[1] == 'ERROR'), None)
    cases = result.get('acl_cases') or []
    return dict(step=step, acl=result.get('acl'), acl_cases=cases)


def failure_message(details):
    bad = [c for c in details['acl_cases'] if c.get('status') == 'failed']
    if bad:
        return 'ACL ihlali: ' + '; '.join(f"{c.get('name')} ({c.get('detail')})" for c in bad)
    return f"İş {details['step'] or 'bilinmeyen'} adımında durdu. Jenkins kaydını kontrol edin."


def worker(mode, scenario, config, driver_kind='loopback'):
    try:
        result = (remote if mode == 'jenkins' else local)(scenario, config, driver_kind)
        progress('DONE', outcome=result['result'])
    except JobFailed as e:
        progress('ERROR', error=str(e))
    except Exception:
        progress('ERROR', error='İş tamamlanamadı. Bağlantıyı, yetkileri ve test sonucunu kontrol edin.')
    finally:
        if mode == 'jenkins':
            services['jenkins'] = health('JENKINS')
        if driver_kind == 'live':
            services['lab'] = health('LAB')
        status['running'] = False
        gate.release()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, value):
        html = isinstance(value, bytes)
        body = value if html else json.dumps(value, allow_nan=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', ('text/html' if html else 'application/json') + '; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Frame-Options', 'DENY')
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        port = str(self.server.server_port)
        hosts = {'127.0.0.1:' + port, 'localhost:' + port}
        host = self.headers.get('Host')
        origin = self.headers.get('Origin')
        referer = self.headers.get('Referer')
        valid_origins = {'http://' + h for h in hosts}
        if host not in hosts:
            return False
        if origin is not None and origin not in valid_origins:
            return False
        if referer is not None:
            rsp = urllib.parse.urlsplit(referer)
            ref_origin = f'{rsp.scheme}://{rsp.netloc}'
            if ref_origin not in valid_origins:
                return False
        return True

    def do_GET(self):
        if not self.allowed():
            return self.send(403, {})
        if self.path == '/':
            return self.send(200, (ROOT / 'NetGraph.html').read_bytes())
        if not _panel_auth_ok(self.headers):
            return self.send(401,{})
        if self.path == '/api/config':
            return self.send(200, bant.read('bant.json'))
        if self.path == '/api/topology':
            draft=optional('topology.draft.json',None)
            return self.send(200,dict(topology_payload(draft),draft=draft is not None))
        if self.path == '/api/integrations':
            return self.send(200, dict(integrations=public_integrations(), services=services.copy()))
        if self.path == '/api/state':
            topo = bant.read('baseline.json')
            return self.send(200, dict(
                config=bant.read('bant.json'),
                nodeNames=sorted(n['name'] for n in topo.get('nodes', [])),
                integrations=public_integrations(),
                job=status.copy(),
                services=services.copy(),
                result=optional('result.json', None),
                history=optional('history.json', []),
                jenkinsReady=credentials(),
            ))
        self.send(404, {})

    def do_POST(self):
        global status
        if not self.allowed():
            return self.send(403, {})
        if not _panel_auth_ok(self.headers):
            return self.send(401, {'error': 'Panel oturum belirteci gerekli.'})
        if not _rate_ok(self.client_address[0]):
            return self.send(429, {'error': 'Çok fazla istek. Biraz bekleyin.'})
        if self.path not in ('/api/config', '/api/run', '/api/contend', '/api/integrations', '/api/glpi/sync', '/api/gns3/sync', '/api/topology/import', '/api/topology/discard'):
            return self.send(404, {})
        try:
            self.connection.settimeout(5)
            length = int(self.headers.get('Content-Length', '0'))
            max_len = 524288 if self.path == '/api/topology/import' else 8192
            if self.headers.get_content_type() != 'application/json' or not 0 < length <= max_len:
                raise ValueError
            data = json.loads(self.rfile.read(length))
            if self.path == '/api/config':
                validate(data,optional('topology.draft.json',None))
            elif self.path in ('/api/contend', '/api/glpi/sync', '/api/gns3/sync', '/api/integrations', '/api/topology/import', '/api/topology/discard'):
                if type(data) != dict:
                    raise ValueError
            elif (type(data) != dict or not ({'mode', 'scenario', 'config'} <= set(data) <= {'mode', 'scenario', 'config', 'driver'}) or
                  data['mode'] not in ('local', 'jenkins') or data['scenario'] not in SCENARIOS or data['config'] not in CONFIGS or
                  data.get('driver', 'loopback') not in DRIVERS):
                raise ValueError
        except (ValueError, TypeError, RecursionError, OSError):
            return self.send(400, {'error': 'Geçersiz parametre veya yetersiz kapasite.'})

        if status.get('running') and self.path in ('/api/config','/api/topology/import','/api/topology/discard','/api/run','/api/contend','/api/integrations'):
            return self.send(409,{'error':'Bir iş çalışıyor.'})
        if optional('run.json',{}).get('pending') or Path('company.pending.json').exists():
            return self.send(409,{'error':'RECOVERY_REQUIRED'})
        if self.path=='/api/run' and Path('topology.draft.json').exists():
            return self.send(409,{'error':'Önce topolojiyle uyumlu departmanları kaydedin.'})
        if self.path == '/api/topology/import':
            if not gate.acquire(False):
                return self.send(409, {'error': 'Bir iş çalışıyor.'})
            try:
                if data.get('source') == 'gns3':
                    return self.send(200, import_gns3(str(data.get('projectId', '')).strip()))
                return self.send(200, import_topology(data))
            except Gns3ImportError as exc:
                return self.send(400, {'error': str(exc)})
            except urllib.error.URLError:
                return self.send(503, {'error': 'GNS3 sunucusuna ulaşılamadı. GNS3 programını açıp tekrar deneyin.'})
            except ValueError as exc:
                return self.send(400, {'error': f'Topoloji geçersiz: {str(exc)[:100]}'})
            except Exception:
                return self.send(503, {'error': 'Topoloji içe aktarılamadı.'})
            finally:
                gate.release()

        if self.path == '/api/topology/discard':
            if not gate.acquire(False):
                return self.send(409, {'error': 'Bir iş çalışıyor.'})
            try:
                Path('topology.draft.json').unlink(missing_ok=True)
                return self.send(200, dict(topology_payload(), draft=False))
            finally:
                gate.release()

        if self.path == '/api/integrations':
            try:
                for kind,item in data.items():
                    if kind not in DEFAULTS or type(item)!=dict or set(item)-{'url','token','user','projectId'}:
                        raise ValueError
                    if 'url' in item:
                        trusted(kind,item['url'])
                saved = save_integrations(data)
                refresh_all_health()
                return self.send(200, dict(integrations=saved, services=services.copy(), jenkinsReady=credentials()))
            except ValueError:
                return self.send(400, {'error': 'Geçersiz bağlantı URL veya kullanıcı formatı.'})

        if self.path == '/api/glpi/sync':
            try:
                return self.send(200, sync_glpi())
            except urllib.error.HTTPError as e:
                return self.send(200, {'ok': False, 'message': f'GLPI API HTTP {e.code} döndü (yetki/token kontrol edin).'})
            except Exception:
                return self.send(200, {'ok': False, 'message': 'GLPI sunucusuna erişilemiyor.'})

        if self.path == '/api/gns3/sync':
            try:
                pid = str(data.get('projectId', '')).strip()
                return self.send(200, sync_gns3(pid))
            except Exception:
                return self.send(200, {'ok': False, 'message': 'GNS3 sunucusu erişilemiyor; kayıtlı baseline.json kullanılıyor.'})

        if not gate.acquire(False):
            return self.send(409, {'error': 'Bir iş çalışıyor.'})
        handed = False
        try:
            if self.path == '/api/config':
                commit_profile(data)
                return self.send(200, data)
            if self.path == '/api/contend':
                try:
                    lab_url = trusted('lab',resolved_integrations()['lab']['url'])
                    hdrs = {'Content-Type': 'application/json'}
                    tok = bant._load_lab_token()
                    if tok:
                        hdrs['X-NetGraph-Token'] = tok
                    req = urllib.request.Request(lab_url + '/contend', data=b'{"seconds":2,"saturate":true}', headers=hdrs)
                    with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect()).open(req, timeout=30) as r:
                        return self.send(200, json.loads(r.read()))
                except Exception:
                    return self.send(503, {'error': 'Ağ laboratuvarı (core-router :18090) erişilemiyor.'})
            mode = data['mode'] if credentials() else 'local'
            drv = data.get('driver', 'loopback')
            status = dict(running=True, mode=mode, driver=drv, scenario=data['scenario'], config=data['config'],
                          stage='START', fallback=mode != data['mode'])
            threading.Thread(target=worker, args=(mode, data['scenario'], data['config'], drv), daemon=True).start()
            handed = True
            self.send(202, status.copy())
        finally:
            if not handed:
                gate.release()


if __name__ == '__main__':
    os.chdir(ROOT)
    # Recover network changes before loading a newer graph.
    # K02: Recover any orphaned pending run left behind by a previous crash before serving.
    recovered = bant.recover_pending()
    complete_profile()
    validate(bant.read('bant.json'))
    if recovered:
        print('Recovered orphaned pending run:', recovered.get('run_id'), recovered.get('result'), flush=True)
    port = int(os.getenv('NETGRAPH_PORT', '18080'))
    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    refresh_all_health()
    for service in ('JENKINS', 'GLPI', 'GNS3', 'LAB'):
        threading.Thread(target=monitor, args=(service,), daemon=True).start()
    print(f'NetGraph http://127.0.0.1:{port}', flush=True)
    server.serve_forever()
