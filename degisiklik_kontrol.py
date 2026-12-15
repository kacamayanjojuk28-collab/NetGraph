"""Run from a checkout containing NetGraph's ACL model and policy matrix."""
import argparse
import csv
import json
from pathlib import Path
from xml.etree import ElementTree as ET

from acl_model import decision, parse

ROOT = Path(__file__).resolve().parent


def check(config, report):
    hosts = json.loads((ROOT / "topoloji.json").read_text(encoding="utf-8"))["hosts"]
    state = parse(config.read_text(encoding="utf-8-sig"))
    suite = ET.Element("testsuite", name="NetGraph")
    failures = 0
    skipped = 0
    with (ROOT / "politika.csv").open(encoding="utf-8-sig") as file:
        for row in csv.DictReader(file):
            source, target = row["kaynak"], row["hedef"]
            port = int(row["protokol"].split("/")[1])
            name = f"{source} -> {target} TCP/{port}"
            case = ET.SubElement(suite, "testcase", name=name, classname="NetGraph.Policy")
            expected = row["sonra"]
            if expected == "belirsiz":
                ET.SubElement(case, "skipped", message="Business decision pending")
                skipped += 1
                continue
            if expected not in ("izin", "ret"):
                raise ValueError(expected)
            observed, rule = decision(state, hosts[source], hosts[target], port)
            if observed != expected:
                failures += 1
                reason = f"expected={expected}, observed={observed}, rule={rule}"
                ET.SubElement(case, "failure", message=reason)
                print(name, reason)
    suite.attrib.update(tests=str(len(suite)), failures=str(failures), skipped=str(skipped))
    ET.ElementTree(suite).write(report, encoding="utf-8", xml_declaration=True)
    print(f"{config.name}: passed={len(suite)-failures-skipped}, failed={failures}, pending={skipped}")
    return 1 if failures else 0


def parse_cases(report):
    """Return structured per-flow test results from JUnit XML for live UI rendering."""
    if not Path(report).exists():
        return []
    root = ET.parse(report).getroot()
    cases = []
    for tc in root.findall("testcase"):
        fail = tc.find("failure")
        skip = tc.find("skipped")
        if fail is not None:
            cases.append({"name": tc.attrib.get("name", ""), "status": "failed", "detail": fail.attrib.get("message", "")})
        elif skip is not None:
            cases.append({"name": tc.attrib.get("name", ""), "status": "skipped", "detail": skip.attrib.get("message", "")})
        else:
            cases.append({"name": tc.attrib.get("name", ""), "status": "passed", "detail": "OK"})
    return cases


def verify_policy(config, report):
    failed = check(config, report)
    suite = ET.parse(report).getroot()
    with (ROOT / "politika.csv").open(encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise ValueError("Empty policy")
    enforced = 0
    for row in rows:
        val = row.get("sonra")
        if val not in ("izin", "ret", "belirsiz"):
            raise ValueError("Policy coverage")
        if val in ("izin", "ret"):
            enforced += 1
    if enforced < 1:
        raise ValueError("Policy coverage")
    return failed, suite.attrib


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path, nargs="?", default=ROOT / "R2911.txt")
    parser.add_argument("--report", type=Path, default=Path("policy-results.xml"))
    args = parser.parse_args()
    raise SystemExit(check(args.config, args.report))
