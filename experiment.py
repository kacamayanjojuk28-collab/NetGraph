"""Dynamic single-link resilience analysis. Supports any connected topology."""
import itertools, json, csv
from inventory import inspect_graph
from pathlib import Path


def detect_hub(t, g):
    if 'CORE' in g:
        return 'CORE'
    infra = [n['name'] for n in t['nodes'] if n.get('node_type') in ('ethernet_switch', 'switch', 'router', 'dynamips', 'iou')]
    pool = infra or list(g.keys())
    return max(sorted(pool), key=lambda name: len(g[name]))


def evaluate(t):
    nodes = {x['node_id']: x['name'] for x in t['nodes']}
    if len(set(nodes.values())) != len(nodes):
        raise ValueError("ambiguous names")
    g = {k: set() for k in nodes.values()}
    for e in t['links']:
        a, b = [nodes[x['node_id']] for x in e['nodes']]
        g[a].add(b)
        g[b].add(a)
    hub = detect_hub(t, g)

    def losses(u, v):
        reached = {hub}
        queue = [hub]
        while queue:
            a = queue.pop()
            for b in g[a] - reached:
                if {a, b} == {u, v}:
                    continue
                queue.append(b)
                reached.add(b)
        return len(g) - len(reached)

    edges = [(a, b) for a in g for b in g[a] if a < b]
    initial = [losses(*e) for e in edges]
    assert sum(x > 0 for x in initial) == inspect_graph(t)['bridges']

    switches = sorted(n['name'] for n in t['nodes'] if n.get('node_type') in ('ethernet_switch', 'switch', 'router'))
    if len(switches) < 2:
        switches = sorted(k for k, v in g.items() if len(v) >= 2)
    rows = []
    for a, b in itertools.combinations(switches, 2):
        if b in g[a]:
            continue
        g[a].add(b)
        g[b].add(a)
        after = [losses(*e) for e in edges]
        g[a].remove(b)
        g[b].remove(a)
        rows.append([a, b, sum(initial), sum(after), max(initial), max(after), sum(x > 0 for x in after)])
    return sorted(rows, key=lambda r: (r[3], r[5], r[0], r[1]))


if __name__ == '__main__':
    t = json.loads(Path('baseline.json').read_text())
    rows = evaluate(t)
    with open('candidates.csv', 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['switch_a', 'switch_b', 'sum_before', 'sum_after', 'worst_before', 'worst_after', 'bridges_after'])
        w.writerows(rows)
    print(len(rows), rows[:2], sum(r[3] == rows[0][3] for r in rows) if rows else 0)
