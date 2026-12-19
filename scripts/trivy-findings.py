#!/usr/bin/env python3
"""What Trivy Operator found in a cluster, as JSON for `task lookback`. It only reads.

    scripts/trivy-findings.py <kubeconfig context> > findings.json
"""
import json
import subprocess
import sys

if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
    sys.exit(__doc__)
out = subprocess.run(["kubectl", "--context", sys.argv[1], "get", "vulnerabilityreports", "-A", "--chunk-size=20", "-o", "json"],
                     check=True, capture_output=True, text=True).stdout
found = {}
for item in json.loads(out)["items"]:
    report = item["report"]
    system = report.get("os") or {}
    name = f"{system.get('family', '')} {system.get('name', '')}".strip()
    for v in report["vulnerabilities"]:
        kind = v.get("packagePURL", "").split("/")[0].removeprefix("pkg:")
        key = (name, kind, v["vulnerabilityID"], v["resource"], v["installedVersion"])
        found[key] = dict(zip(("os", "type", "cve", "pkg", "ver"), key))
json.dump(list(found.values()), sys.stdout)
