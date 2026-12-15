"""NetGraph Faz 6 — Dynamic multi-topology bandwidth, QoS, redistribution & rollback engine."""
from collections import deque
import json, socket, time, statistics, sys, os, hashlib, uuid, urllib.request, urllib.error
from datetime import datetime, timezone
from pathlib import Path
from inventory import inspect_graph
from degisiklik_kontrol import verify_policy, parse_cases


def read(name):
    return json.loads(Path(name).read_text(encoding='utf8'))


def save(name, value):
    p = Path(name + '.tmp')
    p.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False), encoding='utf8')
    for i in range(5):
        try:
            p.replace(name)
            return
        except PermissionError:
            if i == 4:
                raise
            time.sleep(0.02)


def _load_lab_token():
    tok = os.getenv('NETGRAPH_LAB_TOKEN', '').strip()
    if tok:
        return tok
    for p in (Path('/run/netgraph-secrets/lab.token'), Path('.secrets/lab.token')):
        try:
            if p.exists():
                v = p.read_text(encoding='utf8').strip()
                if v:
                    return v
        except OSError:
            pass
    return ''


def routes(t, profiles):
    """Find shortest path for each department on ANY connected topology (supports redundant/cyclic graphs)."""
    stats = inspect_graph(t)
    if stats['nodes'] < 2 or stats['links'] < 1 or len(stats['components']) != 1:
        raise ValueError('Disconnected or empty topology')
    names = {n['node_id']: n['name'] for n in t['nodes']}
    adj = {n: [] for n in names.values()}
    for e in t['links']:
        a, b = [names[x['node_id']] for x in e['nodes']]
        adj[a].append(b)
        adj[b].append(a)
    for k in adj:
        adj[k].sort()
    result = {}
    for dept, (a, b, minimum, rate) in profiles.items():
        if not (0 < minimum <= 10000 and 0 < rate <= 10000) or a not in adj or b not in adj or a == b:
            raise ValueError(dept)
        queue = deque([[a]])
        seen = {a}
        while queue:
            path = queue.popleft()
            if path[-1] == b:
                result[dept] = ['/'.join(sorted(pair)) for pair in zip(path, path[1:])]
                break
            for v in adj[path[-1]]:
                if v not in seen:
                    seen.add(v)
                    queue.append(path + [v])
        else:
            raise ValueError('Disconnected')
    return result


def probe(rate):
    # Pace real TCP payload on loopback, count only bytes received by peer.
    with socket.socket() as listener:
        listener.settimeout(2)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        with socket.create_connection(listener.getsockname(), 2) as sender, listener.accept()[0] as peer:
            peer.settimeout(2)
            sender.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            block = bytes(max(1, int(rate * 1250)))
            start = time.monotonic()
            total = 0
            for i in range(1, 41):
                time.sleep(max(0, start + i * .01 - time.monotonic()))
                sender.sendall(block)
                left = len(block)
                while left:
                    n = len(peer.recv(left))
                    if not n:
                        raise ConnectionError()
                    total += n
                    left -= n
            seconds = time.monotonic() - start
            return dict(bytes=total, seconds=seconds, mbps=round(total * 8e-6 / seconds, 3))


class LoopbackDriver:
    name = 'loopback'
    source = 'TCP loopback / application pacing'

    def configure(self, pool, link):
        pass

    def acquire_lease(self, owner, ttl=180):
        pass

    def release_lease(self, owner):
        pass

    def commit(self):
        pass

    def current(self):
        return read('lab-rate.json') if Path('lab-rate.json').exists() else {}

    def apply(self, rates, revert_after=0):
        save('lab-rate.json', rates)

    def measure(self):
        return {d: [probe(rate) for _ in range(3)] for d, rate in self.current().items()}


class LiveNetDriver:
    name = 'live-net'
    source = 'Docker iperf3 + Linux tc (HTB)'

    def __init__(self, url=None):
        self.url = (url or os.getenv('NETGRAPH_LAB_URL', 'http://127.0.0.1:18090')).rstrip('/')
        self._pool = 40
        self._link = 26
        self._owner = ''
        self.last_tc = None
        self.sample = None

    def configure(self, pool, link):
        self._pool = pool
        self._link = link

    def _call(self, path, payload=None, timeout=60, method=None):
        data = json.dumps(payload).encode() if payload is not None else None
        headers = {'Content-Type': 'application/json'} if data is not None else {}
        tok = _load_lab_token()
        if tok:
            headers['X-NetGraph-Token'] = tok
        if self._owner:
            headers['X-NetGraph-Owner'] = self._owner
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            class FixedTarget(urllib.request.HTTPRedirectHandler):
                def redirect_request(self,*args):
                    return None
            with urllib.request.build_opener(urllib.request.ProxyHandler({}), FixedTarget()).open(req, timeout=timeout) as res:
                return json.loads(res.read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors='replace')[:120]
            raise RuntimeError(f'Lab HTTP {e.code}: {detail}') from None

    def acquire_lease(self, owner, ttl=600):
        self._owner = owner
        self._call('/lease', {'owner': owner, 'ttl': ttl}, timeout=15)

    def release_lease(self, owner):
        self._owner = owner or self._owner
        try:
            self._call('/lease', None, timeout=10, method='DELETE')
        except Exception:
            pass

    def commit(self):
        self._call('/commit', {}, timeout=15)

    def current(self):
        res = self._call('/rates', timeout=45)
        self.last_tc = res
        return res['rates']

    def apply(self, rates, revert_after=0):
        body = {'rates': rates, 'pool': self._pool, 'link': self._link}
        if revert_after:
            body['revert_after'] = revert_after
        res = self._call('/apply', body, timeout=60)
        self.last_tc = res
        if revert_after and not res.get('revert_pending'):
            raise RuntimeError('Missing rollback guard')

    def measure(self):
        res = self._call('/measure', {'samples': 3, 'seconds': 1}, timeout=120)
        self.last_tc = self.sample = res.get('tc')
        return res['measurements']


class CiscoSSHDriver:
    """Cisco IOS SSH / SNMP driver. Defaults to safe dry-run unless NETGRAPH_CISCO_DRY_RUN=0 + host/creds are provided."""
    name = 'cisco-ssh'
    source = 'Cisco IOS SSH / SNMP (dry-run)'

    def __init__(self, host=None, dry_run=None):
        self.host = (host or os.getenv('NETGRAPH_CISCO_HOST', '')).strip()
        self.user = os.getenv('NETGRAPH_CISCO_USER', '').strip()
        self.password = None  # SSH agent only, no password handling
        self.dry_run = (os.getenv('NETGRAPH_CISCO_DRY_RUN', '1') != '0') if dry_run is None else bool(dry_run)
        self.source = 'Cisco IOS SSH / SNMP (dry-run)' if self.dry_run else 'Cisco IOS SSH / SNMP (live)'
        self._pool = 40
        self._link = 26
        self.last_commands = []

    def configure(self, pool, link):
        self._pool = pool
        self._link = link

    def acquire_lease(self, owner, ttl=180):
        pass

    def release_lease(self, owner):
        pass

    def commit(self):
        if self.dry_run:
            self.last_commands.append('reload cancel')
            self.last_commands.append('write memory')
            return
        raise RuntimeError('Read-only Cisco telemetry cannot commit')

    def current(self):
        if self.dry_run:
            return read('lab-rate.json') if Path('lab-rate.json').exists() else {}
        raise RuntimeError('Passive SSH has no authority to manage QoS. Use cisco_read.py.')

    def apply(self, rates, revert_after=0):
        qos = cisco_qos(rates, self._pool, self._link)
        cmds = (['reload in 3'] if revert_after else []) + qos['apply']
        self.last_commands = cmds
        if self.dry_run:
            save('lab-rate.json', rates)
            return
        raise RuntimeError('Physical Cisco writes disabled: no verified device restore channel')

    def measure(self):
        if self.dry_run:
            return {d: [probe(rate) for _ in range(3)] for d, rate in self.current().items()}
        from cisco_read import monitor
        return monitor(self.host,self.user)


VALID_SOURCES = (LoopbackDriver.source, LiveNetDriver.source, 'Cisco IOS SSH / SNMP (dry-run)', 'Cisco IOS SSH / SNMP (live)')


def make_driver(kind=None):
    chosen = (kind or os.getenv('NETGRAPH_DRIVER', 'loopback')).strip().lower()
    if chosen in ('live', 'live-net'):
        return LiveNetDriver()
    if chosen in ('cisco', 'cisco-ssh', 'cisco-dryrun'):
        return CiscoSSHDriver(dry_run=(chosen == 'cisco-dryrun' or os.getenv('NETGRAPH_CISCO_DRY_RUN', '1') != '0'))
    if chosen == 'loopback':
        return LoopbackDriver()
    raise ValueError(f'Unknown driver: {chosen}')


driver = make_driver()


def set_driver(kind=None):
    global driver
    driver = make_driver(kind)
    return driver


def cisco_qos(rates, pool, link):
    """Generate reference Cisco IOS hierarchical QoS & complete rollback CLI (no physical device write)."""
    acl_map = {'İdari': '10.45.10.4', 'Tesis': '10.45.20.35', 'Üretim': '10.45.30.50', 'BT': '10.45.40.31'}
    if set(rates)!=set(acl_map):
        return {'apply':['! No verified Cisco mapping for this profile'],'rollback':[]}
    apply_lines = ['! Reference Cisco IOS QoS policy (not pushed to physical device)', 'configure terminal']
    cnames = []
    for dept, ip in acl_map.items():
        if dept not in rates:
            continue
        cname = 'NG-' + dept.encode('ascii', 'ignore').decode().upper()
        cnames.append(cname)
        apply_lines += [
            f'ip access-list extended ACL-{cname}', f' permit ip host {ip} any', ' exit',
            f'class-map match-all {cname}', f' match access-group name ACL-{cname}', ' exit',
        ]
    apply_lines += ['policy-map NG-DEPT-QOS']
    for dept, ip in acl_map.items():
        if dept not in rates:
            continue
        cname = 'NG-' + dept.encode('ascii', 'ignore').decode().upper()
        bps = max(64000, int(round(float(rates[dept]) * 1_000_000)))
        apply_lines += [f' class {cname}', f'  shape average {bps}', '  exit']
    apply_lines += [
        ' exit',
        'policy-map NG-SHARED-CORE-N31',
        ' class class-default',
        f'  shape average {max(64000, int(round(float(link) * 1_000_000)))}',
        '  service-policy NG-DEPT-QOS',
        '  exit',
        ' exit',
        'interface GigabitEthernet0/0',
        f' bandwidth {int(round(float(pool) * 1000))}',
        ' service-policy output NG-SHARED-CORE-N31',
        ' end',
    ]
    undo_lines = [
        'configure terminal',
        'interface GigabitEthernet0/0',
        ' no service-policy output NG-SHARED-CORE-N31',
        ' no bandwidth',
        ' exit',
        'no policy-map NG-SHARED-CORE-N31',
        'no policy-map NG-DEPT-QOS',
    ]
    for cname in cnames:
        undo_lines += [f'no class-map match-all {cname}', f'no ip access-list extended ACL-{cname}']
    undo_lines.append('end')
    return {'apply': apply_lines, 'rollback': undo_lines}


def measure():
    return driver.measure()


def policy(s):
    path = Path('lab-acl.txt')
    failed, s['acl'] = verify_policy(path, Path('policy-results.xml'))
    s['acl_cases'] = parse_cases(Path('policy-results.xml'))
    if failed:
        s['acl_error'] = dict(s['acl'])
        Path('incident.xml').write_bytes(Path('policy-results.xml').read_bytes())
        raise ValueError('ACL')
    if hashlib.sha256(path.read_bytes()).hexdigest() != s['digest']:
        raise ValueError('ACL changed')


def fits(s, rates):
    if sum(rates.values()) > s['pool']:
        return False
    paths = s['paths']
    return all(sum(rates[d] for d in paths if edge in paths[d]) <= s['link']
               for edge in set().union(*paths.values()))


def _reclaim_surplus(s, old, plan, low):
    """O04: Reclaim surplus from healthy donors while respecting both minimum*1.1 and verify()'s 90% baseline stability guard."""
    donors = [d for d in old if d not in low and old[d] > s['minimum'][d] * 1.1]
    if not donors:
        return None, {}
    trial = plan.copy()
    floors = {d: round(max(s['minimum'][d] * 1.1, old[d] * 0.92), 3) for d in donors}
    for _ in range(10):
        if fits(s, trial):
            reclaimed = {d: round(old[d] - trial[d], 3) for d in donors if old[d] - trial[d] > 1e-6}
            return trial, reclaimed
        pool_over = sum(trial.values()) - s['pool']
        if pool_over > 1e-6:
            avail = {d: max(0.0, trial[d] - floors[d]) for d in donors}
            tot_avail = sum(avail.values())
            if tot_avail < pool_over - 1e-6:
                return None, {}
            for d in donors:
                if avail[d] > 0:
                    trial[d] = round(trial[d] - pool_over * (avail[d] / tot_avail), 3)
        paths = s['paths']
        for edge in set().union(*paths.values()):
            users = [d for d in paths if edge in paths[d]]
            over = sum(trial[d] for d in users) - s['link']
            if over > 1e-6:
                edge_donors = [d for d in users if d in donors and trial[d] > floors[d]]
                tot_avail = sum(trial[d] - floors[d] for d in edge_donors)
                if tot_avail < over - 1e-6:
                    return None, {}
                for d in edge_donors:
                    share = (trial[d] - floors[d]) / tot_avail
                    trial[d] = round(trial[d] - over * share, 3)
    if fits(s, trial):
        reclaimed = {d: round(old[d] - trial[d], 3) for d in donors if old[d] - trial[d] > 1e-6}
        return trial, reclaimed
    return None, {}


def analyze(s):
    old = s['rates']
    plan = old.copy()
    low = []
    for d, samples in s['before'].items():
        minimum = s['minimum'][d]
        if all(p['mbps'] < minimum for p in samples):
            low.append(d)
            if old[d] < minimum:
                plan[d] = round(minimum * 1.1, 3)
    s['low'] = low
    if not fits(s, s['minimum']):
        s['decision'] = 'CAPACITY'
    elif not low:
        s['decision'] = 'NORMAL' if sufficient(s, s['before']) else 'RECHECK'
    elif any(plan[d] == old[d] for d in low) or not sufficient(s, s['before'], low):
        s['decision'] = 'UNSAFE'
    elif fits(s, plan):
        s['plan'] = plan
        s['decision'] = 'OPTIMIZE'
    else:
        reclaimed_plan, reclaimed_from = _reclaim_surplus(s, old, plan, low)
        if reclaimed_plan is not None and reclaimed_from:
            s['plan'] = reclaimed_plan
            s['reclaimed_from'] = reclaimed_from
            s['decision'] = 'OPTIMIZE'
        else:
            s['decision'] = 'CAPACITY'


def sufficient(s, data, ignore=()):
    return all(min(p['mbps'] for p in data[d]) >= threshold
               for d, threshold in s['minimum'].items() if d not in ignore)


def verify(s, key, expected):
    data = measure()
    s[key] = data
    capture(s,key,data)
    policy(s)
    if driver.current() != expected:
        raise ValueError('Readback')
    check_limits(s)
    for d, points in data.items():
        baseline = statistics.median(p['mbps'] for p in s['before'][d])
        if min(p['mbps'] for p in points) < .90 * baseline:
            raise ValueError('Performance')
    if key == 'after' and (not sufficient(s, data) or not fits(s, expected)):
        raise ValueError('Minimum')


def _unwrap_backup(raw):
    if isinstance(raw, dict) and 'rates' in raw and isinstance(raw['rates'], dict):
        return raw['rates'], raw.get('pool'), raw.get('link')
    return raw, None, None


def rollback(s):
    s['result'] = 'ROLLBACK_FAILED'
    save('run.json', s)
    backup_rates, b_pool, b_link = _unwrap_backup(read('backup.json'))
    if backup_rates != s['rates'] or (s.get('run_id') and (b_pool,b_link)!=(s['pool'],s['link'])):
        raise ValueError('Backup')
    Path('lab-acl.txt').write_bytes(Path('backup-acl.txt').read_bytes())
    driver.configure(b_pool or s['pool'], b_link or s['link'])
    driver.apply(backup_rates)
    verify(s, 'restored', backup_rates)
    s['result'] = 'ROLLBACK_VERIFIED'
    s['pending'] = False


def check_limits(s):
    if driver.name == 'live-net':
        tc = driver.last_tc or {}
        if (tc.get('pool_mbps'), tc.get('link_mbps')) != (s['pool'], s['link']):
            raise RuntimeError('Capacity drift')


def recover_pending():
    if not Path('run.json').exists():
        return None
    prev = read('run.json')
    if prev.get('result')=='RECOVERY_REQUIRED':
        raise RuntimeError('RECOVERY_REQUIRED: verify the laboratory snapshot')
    if not prev.get('pending'):
        return None
    original = driver
    try:
        kind = {'live-net':'live','loopback':'loopback','cisco-ssh':'cisco-dryrun'}[prev['driver']]
        if prev['source'] != make_driver(kind).source:
            raise RuntimeError('Recovery driver mismatch')
        set_driver(kind)
        driver.acquire_lease(prev['run_id'])
        try:
            stage('RECOVER')
        finally:
            stage('REPORT')
        if read('run.json').get('pending'):
            raise RuntimeError('RECOVERY_REQUIRED')
        return read('result.json')
    except Exception as exc:
        raise RuntimeError('RECOVERY_REQUIRED: previous run retained') from exc
    finally:
        globals()['driver'] = original


def _seed_if_needed(s, scenario):
    """Separate controlled lab fault seeding from read-only normal monitoring (K01)."""
    if scenario == 'normal':
        cur = driver.current()  # read errors must propagate
        if not cur and driver.name != 'live-net':
            # Simulator only. No device writes.
            driver.apply(s['rates'])
            cur = driver.current()
        if not cur or set(cur) != set(s['rates']) or not fits(s, cur):
            raise RuntimeError('Invalid or missing QoS. Explicit lab initialization required.')
        check_limits(s)
        s.update(rates=cur, seeded=False, mutated_during_measure=False)
        return
    target = 'Üretim' if 'Üretim' in s['rates'] else next(iter(s['rates']))
    s['target'] = target
    s['rates'][target] = min(2, s['minimum'][target] / 2)
    if scenario == 'capacity':
        s['pool'] = sum(s['minimum'].values()) - 1
        s['rates'] = {d: min(v, 4) for d, v in s['rates'].items()}
    if not fits(s, s['rates']):
        raise ValueError('Invalid initial allocations')
    driver.configure(s['pool'], s['link'])
    driver.apply(s['rates'])
    s['seeded'] = True
    s['mutated_during_measure'] = True


def stage(action, scenario='normal', config='R2911.txt'):
    if action == 'MEASURE':
        if driver.name=='cisco-ssh' and not driver.dry_run:
            raise RuntimeError('Use cisco_read.py for passive SSH monitoring')
        if scenario not in ('normal', 'low', 'fault', 'capacity', 'security') or config not in ('R2911.txt', 'demo-erp.txt', 'demo-veritabani.txt'):
            raise ValueError('Input')
        recover_pending()
        if Path('company.pending.json').exists():
            raise RuntimeError('Profile update incomplete')
        for f in ('run.json', 'backup.json', 'policy-results.xml', 'result.json', 'NetGraph-run.html', 'qos-cisco.txt'):
            Path(f).unlink(missing_ok=True)
        c = read('bant.json')
        profiles = c.pop('profiles')
        run_id = uuid.uuid4().hex[:12]
        s = dict(c, run_id=run_id, scenario=scenario, config=config, paths=routes(read('baseline.json'), profiles),
                 source=driver.source, driver=driver.name, build=os.getenv('BUILD_NUMBER'),
                 minimum={d: x[2] for d, x in profiles.items()}, rates={d: x[3] for d, x in profiles.items()},
                 digest=hashlib.sha256(Path(config).read_bytes()).hexdigest(),
                 result='INCOMPLETE', pending=False, events=[])
        if driver.name == 'live-net':
            lab = read('lab-profile.json')
            if {d:v[:2] for d,v in profiles.items()} != lab['endpoints'] or hashlib.sha256(json.dumps(read('baseline.json'),sort_keys=True,ensure_ascii=False).encode()).hexdigest()!=lab['graph_sha256']:
                raise ValueError('Lab mapping mismatch')
        driver.acquire_lease(run_id)
    else:
        s = read('run.json')
        if s['driver'] != driver.name or s['source'] != driver.source:
            raise RuntimeError('Driver mismatch')
        driver.configure(s['pool'], s['link'])
        if hasattr(driver, '_owner') and s.get('run_id'):
            driver._owner = s['run_id']
            if action in ('BACKUP','OPTIMIZE','VALIDATE','FINISH'):
                driver._call('/lease',{'owner':s['run_id'],'ttl':600,'renew':True},timeout=15)
    try:
        if action == 'MEASURE':
            if scenario!='normal' and driver.name=='live-net':
                driver._call('/experiment/start',{})
                s['experiment']=True
            _seed_if_needed(s, scenario)
            Path('incident.xml').unlink(missing_ok=True)
            Path('lab-acl.txt').write_bytes(Path(config).read_bytes())
            s['before'] = measure()
            capture(s,'before',s['before'])
            s['time'] = datetime.now(timezone.utc).isoformat()
            policy(s)
        elif action == 'ANALYZE':
            analyze(s)
        elif action == 'BACKUP':
            if driver.current() != s['rates'] or not s.get('plan'):
                raise ValueError('Drift')
            check_limits(s)
            policy(s)
            Path('backup-acl.txt').write_bytes(Path('lab-acl.txt').read_bytes())
            save('backup.json', {'rates': s['rates'], 'pool': s['pool'], 'link': s['link']})
        elif action == 'OPTIMIZE':
            b_rates, _, _ = _unwrap_backup(read('backup.json'))
            if b_rates != driver.current() or not fits(s, s['plan']):
                raise ValueError('Precondition')
            check_limits(s)
            s['pending'] = True
            save('run.json', s)
            applied = s['plan'].copy()
            if s['scenario'] == 'fault':
                applied[s['target']] = min(1, s['minimum'][s['target']] / 4)
            if s['scenario'] == 'security':
                Path('lab-acl.txt').write_bytes(Path('demo-veritabani.txt').read_bytes())
            # Arm dead-man auto-revert timer (240s) on live router so a controller crash self-reverts!
            driver.apply(applied, revert_after=240)
            s['applied'] = driver.current()
        elif action == 'VALIDATE':
            if s['pending']:
                verify(s, 'after', s['plan'])
            else:
                policy(s)
            s['valid'] = True
        elif action == 'FINISH':
            if s['pending'] and not s.get('valid'):
                rollback(s)
            elif s.get('valid'):
                if s['pending']:
                    driver.commit()
                s['result'] = 'COMMIT' if s['pending'] else s['decision']
                s['pending'] = False
            else:
                raise ValueError('Incomplete')
        elif action == 'RECOVER':
            if s['pending']:
                rollback(s)
        elif action == 'REPORT':
            if s.get('experiment') and not s.get('pending') and s['result']!='COMMIT':
                try:
                    driver._call('/experiment/end',{})
                    s['pre_experiment_restored']=True
                except Exception:
                    s['result']='RECOVERY_REQUIRED'
                    report(s)
                    raise
            report(s)
        else:
            raise ValueError(action)
        s['events'].append([action, 'OK'])
    except Exception as error:
        s['events'].append([action, 'ERROR', type(error).__name__, str(error)[:80]])
        if action == 'VALIDATE' and s['pending']:
            s['valid'] = False
        else:
            raise
    finally:
        save('run.json', s)
        if action == 'REPORT':
            driver.release_lease(s.get('run_id', ''))
        print(action, s.get('decision'), s['result'], s['events'][-1:])


def allocation(s, rates):
    def totals(limit, used):
        return dict(limit_mbps=limit, allocated_mbps=round(used, 6),
                    available_mbps=round(max(0, limit - used), 6),
                    utilization_pct=round(100 * used / limit, 2))
    shared = {}
    for edge in sorted(set().union(*s['paths'].values())):
        users = [d for d, path in s['paths'].items() if edge in path]
        if len(users) > 1:
            shared[edge] = totals(s['link'], sum(rates[d] for d in users))
    return dict(pool=totals(s['pool'], sum(rates.values())), shared=shared)


def capture(s,key,data):
    if set(data)!=set(s['rates']) or any(len(pts)!=3 for pts in data.values()):
        raise ValueError('Incomplete measurement')
    if any(not (0 <= p['mbps'] < float('inf')) for pts in data.values() for p in pts):
        raise ValueError('Invalid throughput')
    if driver.name=='live-net':
        tc=driver.sample or {}
        s.setdefault('windows',{})[key]={k:tc.get(k) for k in
            ('iface','pool_mbps','link_mbps','counters','delta_bytes','window_seconds')}


def measured_usage(s, window):
    seconds=window.get('window_seconds')
    delta=window.get('delta_bytes') or {}
    if not seconds or seconds<=0 or set(delta)!=set(s['paths']) or any(v<0 for v in delta.values()):
        return None
    rates={d:v*8e-6/seconds for d,v in delta.items()}
    def metric(users,limit):
        used=sum(rates[d] for d in users)
        return dict(measured_mbps=round(used,4),limit_mbps=limit,utilization_pct=round(100*used/limit,2))
    shared={}
    for edge in set().union(*s['paths'].values()):
        users=[d for d,path in s['paths'].items() if edge in path]
        if len(users)>1:
            shared[edge]=metric(users,s['link'])
    return dict(pool=metric(rates,s['pool']),shared=shared,seconds=seconds,source='HTB test window')


def report(s):
    if s.get('before'):
        s['allocation'] = {'before': allocation(s, s['rates'])}
        s['measured_usage'] = {k:measured_usage(s,w) for k,w in s.get('windows',{}).items()}
        if s.get('applied'):
            s['allocation']['applied'] = allocation(s, s['applied'])
        if not s.get('pending') and s['result'] not in ('INCOMPLETE', 'ROLLBACK_FAILED','RECOVERY_REQUIRED'):
            final_rates = s['applied'] if s['result'] == 'COMMIT' else s['rates']
            s['allocation']['final'] = allocation(s, final_rates)
            final_data = s.get('restored') or s.get('after') or s['before']
            s['measured_usage']['final'] = s['measured_usage'].get('restored' if s.get('restored') else 'after' if s.get('after') else 'before')
        else:
            final_rates = s['rates']
        s['cisco_qos'] = cisco_qos(final_rates, s['pool'], s['link'])
        Path('qos-cisco.txt').write_text(
            '\n'.join(s['cisco_qos']['apply'] + ['', '! --- ROLLBACK ---'] + s['cisco_qos']['rollback']) + '\n',
            encoding='utf8',
        )
        if driver.name == 'live-net':
            if not getattr(driver, 'last_tc', None):
                try:
                    driver.current()
                except Exception:
                    pass
            if getattr(driver, 'last_tc', None):
                tc = next(reversed(s.get('windows',{}).values()),driver.last_tc)
                s['tc_readback'] = {
                    'iface': tc.get('iface'),
                    'pool_mbps': tc.get('pool_mbps'),
                    'link_mbps': tc.get('link_mbps'),
                    'counters': tc.get('counters', {}),
                    'delta_bytes': tc.get('delta_bytes', {}),
                    'window_seconds': tc.get('window_seconds'),
                }
        print('Tahsis', s['allocation'])
    history = read('history.json') if Path('history.json').exists() else []
    if s.get('pending'):
        s['result'] = 'ROLLBACK_FAILED'
    if (s.get('applied') or 'ROLLBACK' in s['result']) and not any(len(h)>4 and h[4]==s.get('run_id') for h in history):
        history.append([s.get('time'), s.get('build'), s['scenario'], s['result'], s.get('run_id')])
    s['history'] = history[-25:]
    save('history.json', s['history'])
    save('result.json', s)
    html = Path('NetGraph.html').read_text(encoding='utf8')
    Path('NetGraph-run.html').write_text(html.replace('/*BAND*/null', json.dumps(s).replace('<', r'\u003c')), encoding='utf8')
    for key in ('before', 'after', 'restored'):
        if key in s:
            print(key, {d: [x['mbps'] for x in v] for d, v in s[key].items()})


if __name__ == '__main__':
    if len(sys.argv) > 1:
        stage(*sys.argv[1:])
    else:
        for scenario, expected in zip(('normal', 'low', 'fault', 'capacity', 'security'),
                                      ('NORMAL', 'COMMIT', 'ROLLBACK_VERIFIED', 'CAPACITY', 'ROLLBACK_VERIFIED')):
            print(scenario)
            try:
                stage('MEASURE', scenario)
                stage('ANALYZE')
                if read('run.json').get('plan'):
                    stage('BACKUP')
                    stage('OPTIMIZE')
                stage('VALIDATE')
                stage('FINISH')
            finally:
                try:
                    stage('RECOVER')
                finally:
                    stage('REPORT')
            s = read('result.json')
            save(scenario + '.json', s)
            assert s['result'] == expected and s['acl']['failures'] == '0'
            assert ('applied' in s) == (scenario not in ('normal', 'capacity'))
            if scenario == 'security':
                assert s['acl_error']['failures'] == '1' and Path('R2911.txt').read_bytes() == Path('lab-acl.txt').read_bytes()
            if scenario in ('fault', 'security'):
                assert driver.current() == s['rates'] and 'restored' in s
