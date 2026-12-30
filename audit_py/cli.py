"""Command line: audit-py PROJECT. Exit code 0 is PASS, 1 is FAIL, 2 is "could not run"."""
import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from audit_py import osv, package_scan, report, route_scan, secret_scan
from audit_py.project import files, read


def main(argv=None):
    parser = argparse.ArgumentParser(prog="audit-py", description="Checks a Python web app for keys in code, open routes and vulnerable packages.")
    parser.add_argument("project", type=Path, help="folder to scan")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    parser.add_argument("-o", "--output", type=Path, metavar="FILE", help="also write the JSON report to a file")
    parser.add_argument("--offline", action="store_true", help="don't call api.osv.dev, use the saved sample only")
    options = parser.parse_args(argv)

    sys.stdout.reconfigure(errors="backslashreplace")  # file names a Windows console can't show
    if not options.project.is_dir():
        return stop(f"{options.project} is not a folder")
    python_files = [f for f in files(options.project) if f.suffix == ".py"]
    if not python_files:
        return stop(f"no Python files in {options.project}")

    result = audit(options.project, osv.Client(offline=options.offline), python_files)
    text = json.dumps(result, indent=2)
    if options.output:
        options.output.write_text(text + "\n", encoding="utf-8")
    print(text if options.json else report.table(result))
    return 0 if result["result"] == "PASS" else 1


def stop(message):
    print(f"audit-py: {message}", file=sys.stderr)
    return 2


def audit(root, client, python_files):
    packages, sources = package_scan.scan(root, client)
    public = sum(read(f).count(route_scan.PUBLIC_MARK) for f in python_files)
    checks = {
        "secrets": check(secret_scan.scan(root), ""),
        "routes": check(route_scan.scan(root), f"{public} marked public" if public else ""),
        "packages": check(packages, package_note(sources), sources=sources),
    }
    failed = any(c["result"] == "FAIL" for c in checks.values())
    return {"tool": "audit-py", "project": root.resolve().name, "result": "FAIL" if failed else "PASS", "checks": checks}


def check(findings, note, **extra):
    return {"result": "FAIL" if findings else "PASS", "note": note, **extra, "findings": [asdict(f) for f in findings]}


def package_note(sources):
    labels = {"live": "asked live on api.osv.dev", "sample": f"from the offline sample of {osv.SAMPLE['fetched']}", "not checked": "not checked"}
    return ", ".join(f"{count} {labels[source]}" for source, count in sources.items() if count)
