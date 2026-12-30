"""Checks that dependencies are pinned and that OSV knows no vulnerability for them."""
import re
import tomllib
from concurrent.futures import ThreadPoolExecutor

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from audit_py.project import Finding, files, read, relative

SEVERITIES = ["LOW", "MODERATE", "HIGH", "CRITICAL"]
LOCK_FILES = {"uv.lock", "poetry.lock"}
PIN = "Pin one exact version, for example with pip-compile or uv lock."


def scan(root, client):
    """Returns the findings and how many packages each source answered for."""
    findings, pinned, has_dependency_file = [], [], False
    for path in files(root):
        entries = dependencies(path, root)
        if entries is None:
            continue
        has_dependency_file = True
        for line, text in entries:
            where = (relative(path, root), line)
            try:
                requirement = Requirement(text)
            except InvalidRequirement:
                findings.append(Finding(*where, f"not checked: {text}", "Only PyPI packages with one exact version can be looked up."))
                continue
            name = canonicalize_name(requirement.name)
            if version := exact_version(requirement):
                pinned.append((where, name, version))
            else:
                findings.append(Finding(*where, f"{name} is not pinned ({requirement.specifier or 'any version'})", PIN))
    if not has_dependency_file:
        findings.append(Finding(".", 0, "no requirements*.txt or pyproject.toml dependencies found", "Packages were not checked. Add a dependency file."))

    packages = sorted({(name, version) for _, name, version in pinned})
    with ThreadPoolExecutor(8) as pool:
        answers = dict(zip(packages, pool.map(lambda p: client.lookup(*p), packages)))
    sources = {"live": 0, "sample": 0, "not checked": 0}
    for _, source in answers.values():
        sources[source] += 1
    for where, name, version in pinned:
        advisories, _ = answers[name, version]
        if advisories is None:
            findings.append(Finding(*where, f"{name} {version} was not checked: OSV gave no answer", "Run again with network access. Unknown is not clean."))
        elif advisories := [a for a in advisories if not a.get("withdrawn")]:
            findings.append(Finding(*where, *describe(name, version, advisories)))
    return sorted(findings), sources


def dependencies(path, root):
    """Yields (line, requirement), or returns None when the file lists no dependencies."""
    if path.suffix == ".txt" and (path.name.startswith("requirements") or path.parent.name == "requirements"):
        return list(requirement_lines(read(path)))
    if path.name in LOCK_FILES:
        return list(locked_packages(read(path)))
    if path.name == "pyproject.toml" and not has_lock_file(path, root):
        text = read(path)
        try:
            project = tomllib.loads(text).get("project", {})
        except tomllib.TOMLDecodeError:
            return [(1, "pyproject.toml is not valid TOML")]
        if "dependencies" in project:
            extras = project.get("optional-dependencies", {}).values()
            return [(line_of(d, text), d) for d in sum(extras, project["dependencies"])]
    return None


def has_lock_file(path, root):
    folders = [f for f in path.parents if f == root or root in f.parents]
    return any((folder / name).is_file() for folder in folders for name in LOCK_FILES)


def locked_packages(text):
    """Yields every package of a uv or Poetry lock file, except the project itself."""
    for package in tomllib.loads(text).get("package", []):
        source = package.get("source", {})  # Poetry leaves it out for PyPI packages
        if source.keys() & {"editable", "virtual", "directory"} or source.get("type") == "directory":
            continue
        name, version = package["name"], package.get("version", "")
        from_pypi = not source or source.get("registry") == "https://pypi.org/simple"
        line = next(n for n, content in enumerate(text.splitlines(), 1) if content == f'name = "{name}"')
        yield line, f"{name}=={version}" if from_pypi else f"{name} {version} (not from PyPI)"


def requirement_lines(text):
    entry, start = "", 0
    for number, line in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*", "", line).strip()
        start = start if entry else number
        entry += line.removesuffix("\\")
        if line.endswith("\\"):
            continue
        requirement = re.split(r"\s--", entry)[0].strip()  # drops --hash=...
        entry = ""
        if requirement and (not requirement.startswith("-") or requirement.startswith(("-e", "--editable"))):
            yield start, requirement


def line_of(dependency, text):
    return next((n for n, line in enumerate(text.splitlines(), 1) if dependency in line), 1)


def exact_version(requirement):
    specifiers = list(requirement.specifier)
    if len(specifiers) == 1 and specifiers[0].operator in ("==", "===") and not specifiers[0].version.endswith(".*"):
        return specifiers[0].version
    return None


def describe(name, version, advisories):
    groups = same_vulnerability(advisories)
    labels = sorted(next((i for i in sorted(ids) if i.startswith("CVE-")), min(ids)) for ids in groups)
    severities = [a.get("database_specific", {}).get("severity") for a in advisories]
    worst = max((s for s in severities if s in SEVERITIES), key=SEVERITIES.index, default="severity not listed")
    noun = "vulnerability" if len(groups) == 1 else "vulnerabilities"
    problem = f"{name} {version} has {len(groups)} known {noun}, worst {worst}"
    if fixed := first_fixed(name, version, advisories):
        return problem, f"Upgrade to {fixed}, the first version OSV lists as fixed for all of them.", tuple(labels)
    return problem, "OSV lists no fixed version for all of them. Look for a replacement package.", tuple(labels)


def same_vulnerability(advisories):
    """Groups the ids that name one vulnerability: OSV returns GHSA and PYSEC entries separately."""
    groups = []
    for advisory in advisories:
        ids = {advisory["id"], *advisory.get("aliases", [])}
        for group in [g for g in groups if g & ids]:
            groups.remove(group)
            ids |= group
        groups.append(ids)
    return groups


def first_fixed(name, version, advisories):
    ranges = [
        r["events"]
        for advisory in advisories
        for affected in advisory.get("affected", [])
        if canonicalize_name(affected.get("package", {}).get("name", "")) == name
        for r in affected.get("ranges", [])
        if r.get("type") == "ECOSYSTEM"
    ]
    try:
        current = Version(version)
        candidates = sorted({Version(e["fixed"]) for events in ranges for e in events if "fixed" in e})
        return next((c for c in candidates if c > current and not any(is_affected(c, events) for events in ranges)), None)
    except InvalidVersion:
        return None


def is_affected(version, events):
    affected = False
    for event in events:  # OSV lists them in version order
        if "introduced" in event and version >= Version(event["introduced"]):
            affected = True
        elif "fixed" in event and version >= Version(event["fixed"]):
            affected = False
        elif "last_affected" in event and version > Version(event["last_affected"]):
            affected = False
    return affected
