#!/usr/bin/env python3
"""Run Trivy and Grype on the same systems as the assessor and score them the same way.

    python3 scripts/compare-scanners.py testdata/unseen

Each system becomes a package list made from its purls. A scanner can only flag the CVE or
stay silent, so for each system's latest expected verdict:

    flagged   counts as "affected"
    silent    counts as "not affected" if that's right, otherwise as missed

They use today's data, where the assessor only gets what was public at the time. That's in
their favour.
"""

import json
import pathlib
import re
import subprocess
import sys
import tempfile
from urllib.parse import parse_qs, unquote

import yaml


def sbom(purls):
    components, distro = [], None
    for i, purl in enumerate(purls):
        base, _, query = purl.partition("?")
        kind, _, rest = base.removeprefix("pkg:").partition("/")
        path, _, version = rest.rpartition("@")
        q = {k: v[0] for k, v in parse_qs(query).items()}
        name = unquote(path.split("/")[-1]) if kind in ("deb", "rpm", "apk") else unquote(path)
        c = {"type": "library", "bom-ref": f"c{i}", "name": name, "version": version, "purl": purl}
        if kind in ("deb", "rpm", "apk"):
            distro = q["distro"]
            m = re.fullmatch(r"(?:(\d+):)?(.+?)(?:-([^-]+))?", version)
            src = re.sub(r"-[^-]+-[^-]+\.src\.rpm$", "", q["upstream"])
            full = [("PkgType", {"deb": distro.split("-")[0], "rpm": "redhat", "apk": "alpine"}[kind]), ("SrcName", src)]
            if kind == "apk":
                full += [("SrcVersion", version)]
            else:
                full += [("SrcVersion", m[2]), ("SrcRelease", m[3] or ""), ("SrcEpoch", m[1] or "")]
            c["properties"] = [{"name": f"aquasecurity:trivy:{k}", "value": v} for k, v in full if v]
        components.append(c)
    if distro:
        name, _, version = distro.partition("-")
        name = {"rhel": "redhat"}.get(name, name)
        components.append({"type": "operating-system", "bom-ref": "os", "name": name, "version": version,
                           "properties": [{"name": "aquasecurity:trivy:Type", "value": name},
                                          {"name": "aquasecurity:trivy:Class", "value": "os-pkgs"}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}


def run(*cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if r.returncode:
        sys.exit(f"{cmd[0]} failed: {r.stderr.strip()[-400:]}")
    return json.loads(r.stdout)


def trivy(path):
    out = run("trivy", "sbom", "--quiet", "--scanners", "vuln", "--format", "json", path)
    return {i for r in out.get("Results") or [] for v in r.get("Vulnerabilities") or [] for i in [v["VulnerabilityID"], *(v.get("VendorIDs") or [])]}


def grype(path):
    out = run("grype", f"sbom:{path}", "-q", "-o", "json")
    return {i for m in out["matches"] for i in [m["vulnerability"]["id"], *(r["id"] for r in m.get("relatedVulnerabilities") or [])]}


def outcome(expect, flagged):
    allowed = [expect["verdict"], *expect.get("accept", [])]
    if flagged:
        return "right" if expect["verdict"] == "affected" else "acceptable" if "affected" in allowed else "false alarm"
    return "right" if expect["verdict"] == "not_affected" else "missed"


def main():
    totals = {}
    with tempfile.TemporaryDirectory() as tmp:
        for folder in sys.argv[1:]:
            for f in sorted(pathlib.Path(folder).glob("*/case.yaml")):
                case = yaml.safe_load(f.read_text(encoding="utf-8"))
                for s in case["systems"]:
                    expect = s["expect"][-1]
                    if expect["verdict"] == "no_match":
                        continue
                    path = pathlib.Path(tmp, "sbom.json")
                    path.write_text(json.dumps(sbom(s.get("purls", []))))
                    row = []
                    for scanner in (trivy, grype):
                        o = outcome(expect, case["cve"] in scanner(str(path))) if s.get("purls") else outcome(expect, False)
                        row.append(o)
                        for group in ["all"] + (["hard"] if s.get("hard") else []):
                            t = totals.setdefault((scanner.__name__, group), {})
                            t[o] = t.get(o, 0) + 1
                    print(f"{case['name']:11} {s['name']:24} {'hard' if s.get('hard') else '':5} want {expect['verdict']:13} trivy: {row[0]:12} grype: {row[1]}")
    print()
    for (scanner, group), t in sorted(totals.items()):
        n = sum(t.values())
        good = t.get("right", 0) + t.get("acceptable", 0)
        print(f"{scanner:6} {group:5} {good}/{n} right or acceptable ({100 * good // n}%), {t.get('missed', 0)} missed, {t.get('false alarm', 0)} false alarms")


if __name__ == "__main__":
    main()
