"""NetGraph Faz 5 — Hardened multi-container iperf3 + Linux kernel tc (HTB) agent."""
import argparse
import hmac
import json
import os
import re
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FLOWS=json.loads(Path(__file__).with_name('lab-profile.json').read_text(encoding='utf8'))['flows']
ALLOWED_PORTS={m['port'] for m in FLOWS.values()}
ALLOWED_TARGETS={m['target'] for m in FLOWS.values()}
SHARED=[d for d,m in FLOWS.items() if m['parent']=='1:10']

router_lock = threading.Lock()
lease_state = {'owner': None, 'expires': 0.0}
revert_state = {'timer': None, 'snapshot': None, 'deadline': 0.0}


def load_token():
    env_tok = os.getenv('NETGRAPH_LAB_TOKEN', '').strip()
    if env_tok:
        return env_tok
    for path in (Path('/run/netgraph-secrets/lab.token'), Path('.secrets/lab.token')):
        try:
            if path.exists():
                tok = path.read_text(encoding='utf8').strip()
                if tok:
                    return tok
        except OSError:
            pass
    return ''


def check_auth(headers):
    expected = load_token()
    if not expected:
        return False
    provided = (headers.get('X-NetGraph-Token') or '').strip()
    return bool(provided) and hmac.compare_digest(provided, expected)


def run_cmd(args, check=True):
    res = subprocess.run(args, capture_output=True, text=True, timeout=20)
    if check and res.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout


def find_iface(prefix='10.45.200.'):
    out = run_cmd(['ip', '-o', '-4', 'addr', 'show'])
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3].startswith(prefix):
            return parts[1]
    raise RuntimeError(f'Interface with prefix {prefix} not found')


def parse_rate_mbps(token):
    m = re.fullmatch(r'([0-9]+(?:\.[0-9]+)?)(bit|Kbit|Mbit|Gbit)', token)
    if not m:
        raise ValueError(f'Unknown tc rate token: {token}')
    val = float(m.group(1))
    unit = m.group(2)
    scale = {'bit': 1e-6, 'Kbit': 1e-3, 'Mbit': 1.0, 'Gbit': 1e3}[unit]
    return round(val * scale, 3)


def parse_tc_classes(text):
    classes = {}
    cur = None
    for line in text.splitlines():
        m = re.match(r'^class htb (\d+:\d+)\b.*?\brate (\S+).*?\bceil (\S+)', line.strip())
        if m:
            cur = m.group(1)
            classes[cur] = {
                'rate_mbps': parse_rate_mbps(m.group(2)),
                'ceil_mbps': parse_rate_mbps(m.group(3)),
                'sent_bytes': 0,
                'sent_pkts': 0,
            }
            continue
        if cur:
            sm = re.search(r'Sent (\d+) bytes (\d+) pkt', line)
            if sm:
                classes[cur]['sent_bytes'] = int(sm.group(1))
                classes[cur]['sent_pkts'] = int(sm.group(2))
    return classes


def tc_kbit(mbps):
    return f'{max(100, int(round(float(mbps) * 1000)))}kbit'


def _tree_ready(iface):
    raw = run_cmd(['tc', '-s', 'class', 'show', 'dev', iface], check=False)
    classes = parse_tc_classes(raw)
    required = {'1:1', '1:10', '1:99'} | {m['classid'] for m in FLOWS.values()}
    return required.issubset(classes.keys())


def _build_full_tree(iface, rates, pool, link):
    run_cmd(['tc', 'qdisc', 'del', 'dev', iface, 'root'], check=False)
    run_cmd(['tc', 'qdisc', 'add', 'dev', iface, 'root', 'handle', '1:', 'htb', 'default', '99', 'r2q', '100'])
    run_cmd(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', '1:1', 'htb',
             'rate', tc_kbit(pool), 'ceil', tc_kbit(pool)])
    run_cmd(['tc', 'class', 'add', 'dev', iface, 'parent', '1:1', 'classid', '1:10', 'htb',
             'rate', tc_kbit(link), 'ceil', tc_kbit(link)])
    run_cmd(['tc', 'class', 'add', 'dev', iface, 'parent', '1:1', 'classid', '1:99', 'htb',
             'rate', '1000kbit', 'ceil', tc_kbit(pool)])
    for idx, (dept, meta) in enumerate(FLOWS.items(), start=1):
        ceil_r = tc_kbit(rates[dept])
        guar_r = tc_kbit(min(float(rates[dept]), max(0.5, float(link) / (len(SHARED)+1)))) if meta['parent'] == '1:10' else ceil_r
        run_cmd(['tc', 'class', 'add', 'dev', iface, 'parent', meta['parent'], 'classid', meta['classid'],
                 'htb', 'rate', guar_r, 'ceil', ceil_r])
        run_cmd(['tc', 'filter', 'add', 'dev', iface, 'protocol', 'ip', 'parent', '1:', 'prio', str(idx),
                 'u32', 'match', 'ip', 'src', meta['client_ip'] + '/32',
                 'match', 'ip', 'dport', str(meta['port']), '0xffff',
                 'flowid', meta['classid']])


def apply_tc(iface, rates, pool=40, link=26):
    """Apply HTB classes in-place when tree exists (zero-drop), with automatic snapshot rollback on failure."""
    if set(rates.keys()) != set(FLOWS.keys()):
        raise ValueError('Invalid department keys')
    for d, v in rates.items():
        if not (0.1 <= float(v) <= 1000):
            raise ValueError(f'Invalid rate for {d}')
    if not (1 <= float(pool) <= 10000 and 1 <= float(link) <= 10000):
        raise ValueError('Invalid pool/link')

    prev = read_tc(iface)
    prev_ok = set(prev['rates'].keys()) == set(FLOWS.keys()) and prev['pool_mbps'] and prev['link_mbps']
    try:
        if _tree_ready(iface):
            # Sequential in-place class modification — never drops the root qdisc or filters!
            run_cmd(['tc', 'class', 'change', 'dev', iface, 'parent', '1:', 'classid', '1:1', 'htb',
                     'rate', tc_kbit(pool), 'ceil', tc_kbit(pool)])
            run_cmd(['tc', 'class', 'change', 'dev', iface, 'parent', '1:1', 'classid', '1:10', 'htb',
                     'rate', tc_kbit(link), 'ceil', tc_kbit(link)])
            run_cmd(['tc', 'class', 'change', 'dev', iface, 'parent', '1:1', 'classid', '1:99', 'htb',
                     'rate', '1000kbit', 'ceil', tc_kbit(pool)])
            for dept, meta in FLOWS.items():
                ceil_r = tc_kbit(rates[dept])
                guar_r = tc_kbit(min(float(rates[dept]), max(0.5, float(link) / (len(SHARED)+1)))) if meta['parent'] == '1:10' else ceil_r
                run_cmd(['tc', 'class', 'change', 'dev', iface, 'parent', meta['parent'], 'classid', meta['classid'],
                         'htb', 'rate', guar_r, 'ceil', ceil_r])
        else:
            _build_full_tree(iface, rates, pool, link)
    except Exception:
        if prev_ok:
            try:
                _build_full_tree(iface, prev['rates'], prev['pool_mbps'], prev['link_mbps'])
            except Exception as restore_error:
                raise RuntimeError('HTB restore failed') from restore_error
        raise
    time.sleep(0.05)
    return read_tc(iface)


def cancel_revert_timer():
    t = revert_state.get('timer')
    if t is not None:
        t.cancel()
    revert_state.update(timer=None, snapshot=None, deadline=0.0)


STATE=Path('/var/lib/netgraph')
JOURNAL=STATE/'guard.json'
STABLE=STATE/'stable.json'
SEED=STATE/'experiment.json'


def persist(path, value):
    path.parent.mkdir(exist_ok=True,parents=True)
    tmp=path.with_suffix('.tmp')
    with tmp.open('w',encoding='utf8') as f:
        json.dump(value,f,allow_nan=False)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


def snapshot(tc):
    return {k:tc[k] for k in ('rates','pool_mbps','link_mbps')}


def restore(iface, original):
    state=apply_tc(iface,original['rates'],original['pool_mbps'],original['link_mbps'])
    if snapshot(state)!=original:
        raise RuntimeError('Recovery readback mismatch')
    persist(STABLE,original)
    JOURNAL.unlink(missing_ok=True)
    cancel_revert_timer()


def arm_revert_timer(iface, original, seconds):
    cancel_revert_timer()
    persist(JOURNAL,original)
    def expire():
        with router_lock:
            if revert_state.get('timer') is not timer:
                return
            try:
                restore(iface,original)
            except Exception:
                print('RECOVERY_REQUIRED: durable journal retained',flush=True)
    timer=threading.Timer(seconds,expire)
    timer.daemon=True
    revert_state.update(timer=timer,snapshot=original,deadline=time.monotonic()+seconds)
    timer.start()


def initialize_router(iface):
    if SEED.exists():
        restore(iface,json.loads(SEED.read_text()))
        SEED.unlink()
    elif JOURNAL.exists() or STABLE.exists():
        restore(iface,json.loads((JOURNAL if JOURNAL.exists() else STABLE).read_text()))
    else:
        c=json.loads(Path('lab-defaults.json').read_text())
        restore(iface,dict(pool_mbps=c['pool'],link_mbps=c['link'],rates={d:x[3] for d,x in c['profiles'].items()}))


def read_tc(iface):
    raw = run_cmd(['tc', '-s', 'class', 'show', 'dev', iface], check=False)
    classes = parse_tc_classes(raw)
    rates = {}
    counters = {}
    for dept, meta in FLOWS.items():
        cid = meta['classid']
        if cid in classes:
            rates[dept] = classes[cid]['ceil_mbps']
            counters[dept] = {
                'classid': cid,
                'sent_bytes': classes[cid]['sent_bytes'],
                'sent_pkts': classes[cid]['sent_pkts'],
            }
    return {
        'iface': iface,
        'rates': rates,
        'pool_mbps': classes.get('1:1', {}).get('ceil_mbps'),
        'link_mbps': classes.get('1:10', {}).get('ceil_mbps'),
        'counters': counters,
        'revert_pending': revert_state['timer'] is not None,
        'raw': raw,
    }


def run_iperf_client(target, port, seconds=1):
    if target not in ALLOWED_TARGETS or port not in ALLOWED_PORTS or not (1 <= int(seconds) <= 5):
        raise ValueError('Invalid iperf3 probe arguments')
    last_err = 'iperf3 failed'
    for attempt in range(6):
        res = subprocess.run(
            ['iperf3', '-c', target, '-p', str(port), '-t', str(int(seconds)), '-J', '--connect-timeout', '3000'],
            capture_output=True, text=True, timeout=20,
        )
        try:
            data = json.loads(res.stdout) if res.stdout.strip() else {}
        except ValueError:
            data = {}
        err = data.get('error') or res.stderr.strip()
        if res.returncode == 0 and 'end' in data and 'sum_received' in data['end']:
            recv = data['end']['sum_received']
            sent = data['end'].get('sum_sent', {})
            return {
                'bytes': int(recv['bytes']),
                'seconds': float(recv['seconds']),
                'mbps': round(float(recv['bits_per_second']) / 1e6, 3),
                'retransmits': int(sent.get('retransmits', 0)),
            }
        last_err = err or f'exit {res.returncode}'
        if any(k in last_err.lower() for k in ('busy', 'interrupt', 'reset', 'refused', 'unable to connect')) and attempt < 5:
            time.sleep(0.5)
            continue
        break
    raise RuntimeError(last_err)


def http_json(url, payload=None, timeout=15):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {'Content-Type': 'application/json'} if data is not None else {}
    tok = Path('/run/netgraph-secrets/probe.token').read_text().strip()
    if tok:
        headers['X-NetGraph-Token'] = tok
    req = urllib.request.Request(url, data=data, headers=headers)
    class Direct(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args):
            return None
    with urllib.request.build_opener(urllib.request.ProxyHandler({}),Direct()).open(req,timeout=timeout) as res:
        return json.loads(res.read())


def _check_lease(owner):
    now = time.monotonic()
    cur = lease_state['owner']
    if owner:
        return cur == owner and lease_state['expires'] > now
    return not cur or lease_state['expires'] <= now


def make_client_handler(dept_name):
    class ClientHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == '/health':
                return self.reply(200, {'ok': True, 'dept': dept_name})
            self.reply(404, {'error': 'not found'})

        def do_POST(self):
            if self.path != '/probe':
                return self.reply(404, {'error': 'not found'})
            if not check_auth(self.headers):
                return self.reply(401, {'error': 'unauthorized'})
            try:
                n = int(self.headers.get('Content-Length', '0'))
                if not 0 <= n <= 8192: raise ValueError('Body size')
                body = json.loads(self.rfile.read(n))
                if body.get('port') != FLOWS[dept_name]['port']: raise ValueError('Port mismatch')
                res = run_iperf_client(body['target'], int(body['port']), int(body.get('seconds', 1)))
                self.reply(200, res)
            except Exception as e:
                self.reply(400, {'error': str(e)[:120]})

    return ClientHandler


def make_router_handler(iface):
    class RouterHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            try:
                if self.path == '/health':
                    clients = {}
                    for dept, meta in FLOWS.items():
                        try:
                            clients[dept] = http_json(meta['client_url'] + '/health', timeout=2)['ok']
                        except Exception:
                            clients[dept] = False
                    ok = all(clients.values()) and not (JOURNAL.exists() and time.monotonic() >= revert_state['deadline'])
                    return self.reply(200 if ok else 503, {'ok': ok, 'iface': iface, 'clients': clients, 'auth': bool(load_token())})
                if self.path == '/rates':
                    if not check_auth(self.headers):
                        return self.reply(401, {'error': 'unauthorized'})
                    with router_lock:
                        return self.reply(200, read_tc(iface))
                self.reply(404, {'error': 'not found'})
            except Exception as e:
                self.reply(500, {'error': str(e)[:160]})

        def do_DELETE(self):
            if self.path != '/lease':
                return self.reply(404, {'error': 'not found'})
            if not check_auth(self.headers):
                return self.reply(401, {'error': 'unauthorized'})
            owner = (self.headers.get('X-NetGraph-Owner') or '').strip()
            with router_lock:
                if not lease_state['owner'] or lease_state['owner'] == owner or lease_state['expires'] <= time.monotonic():
                    lease_state.update(owner=None, expires=0.0)
                    return self.reply(200, {'released': True})
                return self.reply(409, {'error': 'lease owned by another run'})

        def do_POST(self):
            if not check_auth(self.headers):
                return self.reply(401, {'error': 'unauthorized'})
            owner = (self.headers.get('X-NetGraph-Owner') or '').strip()
            try:
                n = int(self.headers.get('Content-Length', '0'))
                if not 0 <= n <= 8192: raise ValueError('Body size')
                body = json.loads(self.rfile.read(n)) if n > 0 else {}
                if self.path == '/lease':
                    ttl = max(10, min(600, int(body.get('ttl', 180))))
                    req_owner = str(body.get('owner') or owner).strip()
                    if not req_owner:
                        return self.reply(400, {'error': 'owner required'})
                    with router_lock:
                        now = time.monotonic()
                        if body.get('renew') and (not _check_lease(owner) or req_owner!=owner):
                            return self.reply(409,{'error':'expired lease'})
                        if lease_state['owner'] and lease_state['expires'] > now and lease_state['owner'] != req_owner:
                            return self.reply(409, {'error': 'busy', 'owner': lease_state['owner']})
                        if SEED.exists() and not body.get('renew') and (lease_state['owner']!=req_owner or lease_state['expires']<=now):
                            restore(iface,json.loads(SEED.read_text()))
                            SEED.unlink()
                        lease_state.update(owner=req_owner, expires=now + ttl)
                        return self.reply(200, {'acquired': True, 'owner': req_owner, 'ttl': ttl})

                if self.path in ('/experiment/start','/experiment/end'):
                    with router_lock:
                        if not owner or not _check_lease(owner) or JOURNAL.exists():
                            return self.reply(409,{'error':'transaction unavailable'})
                        if self.path.endswith('start'):
                            if SEED.exists():
                                raise RuntimeError('Experiment already active')
                            persist(SEED,snapshot(read_tc(iface)))
                        elif SEED.exists():
                            restore(iface,json.loads(SEED.read_text()))
                            SEED.unlink()
                        return self.reply(200,{'ok':True})
                if self.path == '/commit':
                    with router_lock:
                        if not _check_lease(owner):
                            return self.reply(409, {'error': 'lease conflict'})
                        if not owner or owner!=lease_state['owner'] or not JOURNAL.exists() or time.monotonic()>=revert_state['deadline']:
                            raise RuntimeError('Expired or absent transaction')
                        persist(STABLE,snapshot(read_tc(iface)))
                        SEED.unlink(missing_ok=True)
                        JOURNAL.unlink()
                        cancel_revert_timer()
                        return self.reply(200, {'committed': True})

                if self.path == '/apply':
                    revert_after = float(body.get('revert_after', 0) or 0)
                    with router_lock:
                        if not _check_lease(owner):
                            return self.reply(409, {'error': 'lease conflict'})
                        prev = read_tc(iface)
                        prev_snap = (
                            {'rates': dict(prev['rates']), 'pool_mbps': prev['pool_mbps'], 'link_mbps': prev['link_mbps']}
                            if set(prev['rates'].keys()) == set(FLOWS.keys()) and prev['pool_mbps'] and prev['link_mbps']
                            else None
                        )
                        if not owner or owner!=lease_state['owner'] or time.monotonic()>=lease_state['expires'] or not prev_snap:
                            raise RuntimeError('Active lease and snapshot required')
                        target=dict(rates=body['rates'],pool_mbps=body['pool'],link_mbps=body['link'])
                        if JOURNAL.exists():
                            if target!=json.loads(JOURNAL.read_text()):
                                raise RuntimeError('RECOVERY_REQUIRED')
                            restore(iface,target)
                            return self.reply(200,read_tc(iface))
                        arm_revert_timer(iface,prev_snap,min(300,revert_after) if revert_after>0 else 120)
                        try:
                            res=apply_tc(iface,target['rates'],target['pool_mbps'],target['link_mbps'])
                            if snapshot(res)!=target:
                                raise RuntimeError('Readback mismatch')
                            if revert_after>0:
                                res['revert_pending']=True
                            else:
                                persist(STABLE,target)
                                JOURNAL.unlink()
                                cancel_revert_timer()
                        except Exception:
                            restore(iface,prev_snap)
                            raise
                    return self.reply(200, res)

                if self.path == '/measure':
                    samples = int(body.get('samples', 3))
                    seconds = int(body.get('seconds', 1))
                    if not (1 <= samples <= 5 and 1 <= seconds <= 5):
                        raise ValueError('Invalid samples/seconds')
                    with router_lock:
                        if not _check_lease(owner):
                            return self.reply(409, {'error': 'lease conflict'})
                        tc_before = read_tc(iface)
                        t0 = time.monotonic()
                        results = {}
                        for dept, meta in FLOWS.items():
                            pts = []
                            for _ in range(samples):
                                pts.append(http_json(
                                    meta['client_url'] + '/probe',
                                    {'target': meta['target'], 'port': meta['port'], 'seconds': seconds},
                                    timeout=20,
                                ))
                            results[dept] = pts
                        elapsed = max(0.1, time.monotonic() - t0)
                        tc_now = read_tc(iface)
                        delta_bytes = {}
                        for d, c in tc_now.get('counters', {}).items():
                            prev_b = tc_before.get('counters', {}).get(d, {}).get('sent_bytes', 0)
                            if d not in tc_before['counters'] or c['sent_bytes']<prev_b: raise RuntimeError('Counter reset')
                            delta_bytes[d] = c['sent_bytes'] - prev_b
                        tc_now['delta_bytes'] = delta_bytes
                        tc_now['window_seconds'] = round(elapsed, 3)
                    return self.reply(200, {'measurements': results, 'tc': tc_now})

                if self.path == '/contend':
                    seconds = int(body.get('seconds', 2))
                    saturate = bool(body.get('saturate', True))
                    if not (1 <= seconds <= 5):
                        raise ValueError('Invalid seconds')
                    shared = SHARED
                    if len(shared)<2: raise ValueError('No shared group')
                    with router_lock:
                        if not _check_lease(owner):
                            return self.reply(409, {'error': 'lease conflict'})
                        if JOURNAL.exists() or SEED.exists(): raise RuntimeError('Transaction active')
                        tc_orig = read_tc(iface)
                        had_orig = set(tc_orig['rates'].keys()) == set(FLOWS.keys()) and tc_orig['pool_mbps'] and tc_orig['link_mbps']
                        link_cap = tc_orig.get('link_mbps') or 26.0
                        pool_cap = tc_orig.get('pool_mbps') or 40.0
                        if not had_orig:
                            raise RuntimeError('No stable tree')
                        if saturate:
                            arm_revert_timer(iface,snapshot(tc_orig),120)
                        try:
                            # When saturate=True, raise each shared leaf to 15 Mbit (45 > 26 Mbit)
                            # so the shared CORE-N31 parent class (1:10) genuinely enforces its cap!
                            if saturate:
                                sat_rates = dict(tc_orig['rates'])
                                leaf_ceil = round(min(1000.0,link_cap * 1.8 / len(shared)), 1)
                                if leaf_ceil*len(shared)<=link_cap: raise ValueError('Insufficient test demand')
                                for d in shared:
                                    sat_rates[d] = leaf_ceil
                                apply_tc(iface, sat_rates, max(pool_cap, link_cap + 14), link_cap)
                            start_tc=read_tc(iface)
                            start_time=time.monotonic()
                            out = {}
                            errs = []
                            def run_one(dept):
                                meta = FLOWS[dept]
                                try:
                                    out[dept] = http_json(
                                        meta['client_url'] + '/probe',
                                        {'target': meta['target'], 'port': meta['port'], 'seconds': seconds},
                                        timeout=25,
                                    )
                                except Exception as exc:
                                    errs.append(f'{dept}: {exc}')
                            threads = [threading.Thread(target=run_one, args=(d,)) for d in shared]
                            for t in threads:
                                t.start()
                            for t in threads:
                                t.join()
                            if errs:
                                raise RuntimeError('; '.join(errs))
                            tc_after = read_tc(iface)
                            elapsed=time.monotonic()-start_time
                            changes={d:tc_after['counters'][d]['sent_bytes']-start_tc['counters'][d]['sent_bytes'] for d in shared}
                            observed=sum(changes.values())*8e-6/elapsed
                        finally:
                            if saturate and had_orig:
                                restore(iface,snapshot(tc_orig))
                    total = round(sum(v['mbps'] for v in out.values()), 3)
                    return self.reply(200, {
                        'iface': iface,
                        'saturated': saturate,
                        'demand_mbps': round(min(1000.0,link_cap * 1.8 / len(shared)) * len(shared), 1) if saturate else round(sum(tc_orig['rates'][d] for d in shared), 1),
                        'limit_mbps': link_cap,
                        'flows': out,
                        'total_mbps': total,
                        'window_mbps':round(observed,3),'delta_bytes':changes,
                            'capped': saturate and all(x>0 for x in changes.values()) and 0.80*link_cap<=total<=link_cap and 0.70*link_cap<=observed<=1.05*link_cap,
                        'tc': tc_after,
                    })
                self.reply(404, {'error': 'not found'})
            except Exception as e:
                self.reply(400, {'error': str(e)[:160]})

    return RouterHandler


def run_servers():
    procs = [subprocess.Popen(['iperf3', '-s', '-p', str(p)]) for p in sorted(ALLOWED_PORTS)]
    print(f'iperf3 servers started on ports {sorted(ALLOWED_PORTS)}', flush=True)
    try:
        while True:
            for idx, p in enumerate(procs):
                if p.poll() is not None:
                    port = sorted(ALLOWED_PORTS)[idx]
                    procs[idx] = subprocess.Popen(['iperf3', '-s', '-p', str(port)])
            time.sleep(2)
    finally:
        for p in procs:
            p.terminate()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--role', choices=('router', 'client', 'server'), required=True)
    parser.add_argument('--dept', default='')
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--route-cidr', default='')
    parser.add_argument('--route-gw', default='')
    args = parser.parse_args()

    if args.route_cidr and args.route_gw:
        run_cmd(['ip', 'route', 'replace', args.route_cidr, 'via', args.route_gw])

    if args.role != 'server' and not load_token():
        raise RuntimeError('Agent credential missing')
    if args.role == 'server':
        run_servers()
    elif args.role == 'client':
        port = args.port or 18091
        srv = ThreadingHTTPServer(('0.0.0.0', port), make_client_handler(args.dept))
        print(f'NetGraph client agent ({args.dept}) listening on :{port}', flush=True)
        srv.serve_forever()
    else:
        iface = find_iface('10.45.200.')
        initialize_router(iface)
        def sweep():
            while True:
                time.sleep(2)
                with router_lock:
                    if SEED.exists() and time.monotonic()>=lease_state['expires']:
                        try:
                            restore(iface,json.loads(SEED.read_text()))
                            SEED.unlink()
                        except Exception:
                            print('RECOVERY_REQUIRED: experiment restore failed',flush=True)
        threading.Thread(target=sweep,daemon=True).start()
        port = args.port or 18090
        srv = ThreadingHTTPServer(('0.0.0.0', port), make_router_handler(iface))
        print(f'NetGraph router QoS agent on {iface} listening on :{port}', flush=True)
        srv.serve_forever()


if __name__ == '__main__':
    main()
