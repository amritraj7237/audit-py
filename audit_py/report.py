"""Prints the audit as a table for people."""


def table(report):
    rows = [("CHECK", "RESULT", "FINDINGS", "NOTE")]
    rows += [(name, c["result"], str(len(c["findings"])), c["note"]) for name, c in report["checks"].items()]
    widths = [max(len(r[i]) for r in rows) for i in range(3)]
    lines = [f"audit-py  {report['project']}", ""]
    lines += ["  ".join([*(cell.ljust(w) for cell, w in zip(r, widths)), r[3]]).rstrip() for r in rows]
    for name, check in report["checks"].items():
        if not check["findings"]:
            continue
        places = [f"{f['path']}:{f['line']}" for f in check["findings"]]
        width = max(map(len, places))
        lines += ["", name.upper()]
        for i, (place, finding) in enumerate(zip(places, check["findings"])):
            lines.append(f"  {place.ljust(width)}  {finding['problem']}{id_list(finding['ids'])}")
            following = check["findings"][i + 1 : i + 2]
            if not following or following[0]["fix"] != finding["fix"]:  # one fix line for equal neighbours
                lines.append(f"  {'fix:'.rjust(width)}  {finding['fix']}")
    total = sum(len(c["findings"]) for c in report["checks"].values())
    return "\n".join([*lines, "", f"RESULT: {report['result']} ({total} findings)"])


def id_list(ids):
    if not ids:
        return ""
    return ": " + ", ".join(ids[:3]) + (f" and {len(ids) - 3} more" if len(ids) > 3 else "")
