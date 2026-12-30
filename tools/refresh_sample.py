"""Rebuilds audit_py/data/osv_sample.json from live OSV answers for the sample projects."""
import datetime
import json
from pathlib import Path

from audit_py.osv import Client
from audit_py.package_scan import requirement_lines

ROOT = Path(__file__).parent.parent
KEPT = ("id", "aliases", "withdrawn")


def trim(advisory, name):
    affected = [
        {"package": {"name": name, "ecosystem": "PyPI"}, "ranges": [r for r in a.get("ranges", []) if r["type"] == "ECOSYSTEM"]}
        for a in advisory.get("affected", [])
        if a["package"]["name"].lower() == name
    ]
    severity = advisory.get("database_specific", {}).get("severity")
    return {**{k: advisory[k] for k in KEPT if k in advisory}, "database_specific": {"severity": severity}, "affected": affected}


pins = sorted({r for f in ROOT.glob("samples/*/requirements.txt") for _, r in requirement_lines(f.read_text()) if "==" in r})
packages = {pin: [trim(a, pin.split("==")[0]) for a in Client().fetch(*pin.split("=="))] for pin in pins}
sample = {"fetched": datetime.date.today().isoformat(), "source": "https://api.osv.dev/v1/query", "packages": packages}
(ROOT / "audit_py/data/osv_sample.json").write_text(json.dumps(sample, indent=1) + "\n", encoding="utf-8")
print({pin: len(found) for pin, found in packages.items()})
