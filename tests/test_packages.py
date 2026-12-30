import io
import json
import urllib.error

import pytest

from audit_py import osv, package_scan


def vuln(id, aliases=(), fixed="2.0", severity="HIGH", **extra):
    events = [{"introduced": "0"}, {"fixed": fixed}] if fixed else [{"introduced": "0"}]
    return {
        "id": id,
        "aliases": list(aliases),
        "database_specific": {"severity": severity},
        "affected": [{"package": {"name": "pkg", "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}],
        **extra,
    }


class FakeOSV:
    """Stands in for the network: answers with queued pages, or fails."""

    def __init__(self, *pages, error=None):
        self.pages, self.error, self.requests = list(pages), error, []

    def __call__(self, request, timeout):
        self.requests.append(json.loads(request.data))
        if self.error:
            raise self.error
        return io.BytesIO(json.dumps(self.pages.pop(0)).encode())


def scan(root, *pages, error=None, offline=False):
    fake = FakeOSV(*pages, error=error)
    findings, _ = package_scan.scan(root, osv.Client(offline=offline, urlopen=fake))
    return [f.problem for f in findings], fake


def test_pinned_package_without_vulnerabilities_passes(project):
    problems, fake = scan(project({"requirements.txt": "Pkg==1.0  # comment\n"}), {})
    assert problems == []
    assert fake.requests == [{"package": {"name": "pkg", "ecosystem": "PyPI"}, "version": "1.0"}]


@pytest.mark.parametrize("line", ["pkg", "pkg>=1.0", "pkg~=1.0", "pkg==1.*", "pkg==1.0,<2"])
def test_unpinned_package_is_reported_and_not_queried(project, line):
    problems, fake = scan(project({"requirements.txt": line + "\n"}))
    assert len(problems) == 1 and "not pinned" in problems[0]
    assert fake.requests == []


def test_same_vulnerability_under_two_ids_counts_once(project):
    page = {"vulns": [vuln("GHSA-1", ["CVE-1", "PYSEC-1"], fixed="1.5"), vuln("PYSEC-1", ["CVE-1", "GHSA-1"], fixed="1.5"), vuln("GHSA-2", ["CVE-2"], fixed="1.10")]}
    root = project({"requirements.txt": "pkg==1.0\n"})
    [finding], _ = package_scan.scan(root, osv.Client(urlopen=FakeOSV(page)))
    assert "2 known vulnerabilities" in finding.problem
    assert finding.ids == ("CVE-1", "CVE-2")
    assert "1.10" in finding.fix


def test_no_fix_is_invented_when_osv_lists_none(project):
    page = {"vulns": [vuln("GHSA-1", ["CVE-1"], fixed="1.5"), vuln("GHSA-2", ["CVE-2"], fixed=None)]}
    [finding], _ = package_scan.scan(project({"requirements.txt": "pkg==1.0\n"}), osv.Client(urlopen=FakeOSV(page)))
    assert "no fixed version" in finding.fix


def test_withdrawn_advisory_is_ignored(project):
    problems, _ = scan(project({"requirements.txt": "pkg==1.0\n"}), {"vulns": [vuln("GHSA-1", withdrawn="2024-01-01T00:00:00Z")]})
    assert problems == []


def test_all_result_pages_are_read(project):
    problems, fake = scan(
        project({"requirements.txt": "pkg==1.0\n"}),
        {"vulns": [vuln("GHSA-1", ["CVE-1"])], "next_page_token": "t"},
        {"vulns": [vuln("GHSA-2", ["CVE-2"])]},
    )
    assert "2 known vulnerabilities" in problems[0]
    assert fake.requests[1]["page_token"] == "t"


NETWORK_DOWN = urllib.error.URLError("no network")


def test_offline_sample_is_used_when_osv_is_unreachable(project):
    root = project({"requirements.txt": "flask==0.12\n"})
    findings, sources = package_scan.scan(root, osv.Client(urlopen=FakeOSV(error=NETWORK_DOWN)))
    assert "4 known vulnerabilities" in findings[0].problem
    assert sources == {"live": 0, "sample": 1, "not checked": 0}


def test_package_missing_from_the_sample_is_not_called_clean(project):
    problems, _ = scan(project({"requirements.txt": "somepkg==1.0\n"}), error=NETWORK_DOWN)
    assert len(problems) == 1 and "not checked" in problems[0]


def test_rejected_query_does_not_fall_back_to_a_pass(project):
    error = urllib.error.HTTPError("url", 400, "Bad Request", {}, None)
    problems, _ = scan(project({"requirements.txt": "somepkg==1.0\n"}), error=error)
    assert len(problems) == 1 and "not checked" in problems[0]


def test_offline_flag_sends_nothing(project):
    _, fake = scan(project({"requirements.txt": "flask==0.12\n"}), offline=True)
    assert fake.requests == []


def test_pyproject_dependencies_are_read(project):
    problems, _ = scan(project({"pyproject.toml": '[project]\nname = "x"\ndependencies = ["pkg>=1"]\n'}))
    assert len(problems) == 1


def test_git_and_editable_requirements_are_reported_as_not_checked(project):
    problems, _ = scan(project({"requirements.txt": "-r base.txt\n--index-url https://x\n-e ./lib\ngit+https://example.com/x.git\n"}))
    assert len(problems) == 2 and all("not checked" in p for p in problems)


def test_project_without_a_dependency_file_is_reported(project):
    problems, _ = scan(project({"app.py": "x = 1\n"}))
    assert len(problems) == 1 and "no requirements" in problems[0]


def test_hashes_and_line_continuations_are_understood(project):
    text = "pkg==1.0 \\\n    --hash=sha256:aaaa \\\n    --hash=sha256:bbbb\nother\n"
    findings, _ = package_scan.scan(project({"requirements.txt": text}), osv.Client(urlopen=FakeOSV({})))
    assert [(f.line, "not pinned" in f.problem) for f in findings] == [(4, True)]


def test_suggested_version_is_not_affected_by_another_of_the_vulnerabilities(project):
    second = vuln("GHSA-2", ["CVE-2"])
    second["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}, {"fixed": "2.2.5"}, {"introduced": "2.3.0"}, {"fixed": "2.3.2"}]
    page = {"vulns": [vuln("GHSA-1", ["CVE-1"], fixed="2.3.0"), second]}
    [finding], _ = package_scan.scan(project({"requirements.txt": "pkg==1.0\n"}), osv.Client(urlopen=FakeOSV(page)))
    assert "2.3.2" in finding.fix


UV_LOCK = """
[[package]]
name = "myapp"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "Pkg"
version = "1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "forked"
version = "3.0"
source = { git = "https://example.com/forked.git" }
"""


def test_lock_file_supplies_the_versions_of_a_pyproject(project):
    root = project({"pyproject.toml": '[project]\nname = "myapp"\ndependencies = ["pkg>=0.5"]\n', "uv.lock": UV_LOCK})
    fake = FakeOSV({})
    [finding], sources = package_scan.scan(root, osv.Client(urlopen=fake))
    assert [r["version"] for r in fake.requests] == ["1.0"]
    assert (finding.path, finding.line) == ("uv.lock", 13) and "forked" in finding.problem and "not checked" in finding.problem
