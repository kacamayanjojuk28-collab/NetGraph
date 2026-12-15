"""Her tek hat arızasında gerekli iş akışlarının uçları bağlı kalıyor mu?"""
import csv
import json
from pathlib import Path

root = Path(__file__).resolve().parent
graph = json.loads((root / "baseline.json").read_text(encoding="utf-8"))
names = {n["node_id"]: n["name"] for n in graph["nodes"]}
edges = [tuple(names[n["node_id"]] for n in link["nodes"]) for link in graph["links"]]
with (root / "politika.csv").open(encoding="utf-8-sig") as file:
    flows = [(r["kaynak"], r["hedef"]) for r in csv.DictReader(file) if r["gerekli"] == "1"]
with (root / "candidates.csv").open() as file:
    candidates = list(csv.DictReader(file))

def reachable(network, source):
    seen = {source}
    queue = [source]
    while queue:
        for neighbor in network[queue.pop()] - seen:
            seen.add(neighbor)
            queue.append(neighbor)
    return seen

def measure(extra=()):
    losses = [0] * len(flows)
    core_loss = 0
    for index in range(len(edges)):
        network = {name: set() for name in names.values()}
        for a, b in edges[:index] + edges[index + 1:] + list(extra):
            network[a].add(b)
            network[b].add(a)
        core_loss += len(network) - len(reachable(network, "CORE"))
        for i, (source, target) in enumerate(flows):
            losses[i] += target not in reachable(network, source)
    return [core_loss, sum(losses), *losses]

rows = [["Başlangıç", *measure()]]
for candidate in candidates:
    pair = candidate["switch_a"], candidate["switch_b"]
    result = measure([pair])
    assert result[0] == int(candidate["sum_after"])
    rows.append([" / ".join(pair), *result])
with (root / "Hizmet-etkisi.csv").open("w", encoding="utf-8-sig", newline="") as file:
    writer = csv.writer(file, delimiter=";")
    writer.writerow(["Ek bağlantı", "CORE erişim kaybı toplamı", "Akış kesintisi toplamı",
                     *[f"{a} → {b}" for a, b in flows]])
    writer.writerows(rows)
print("Baseline", rows[0], "CORE optimum", rows[1])
print("Service optimum", sorted(rows[1:], key=lambda r: (r[2],r[1]))[:4])
