import json
import os

import pytest

from audit_py import cli
from conftest import SAMPLES


def run(capsys, *args):
    code = cli.main([str(a) for a in args])
    out, err = capsys.readouterr()
    return code, out, err


def test_vulnerable_sample_fails_every_check(capsys):
    code, out, _ = run(capsys, SAMPLES / "vulnerable_portal", "--offline", "--json")
    report = json.loads(out)
    assert code == 1
    assert report["result"] == "FAIL"
    assert {name: check["result"] for name, check in report["checks"].items()} == {"secrets": "FAIL", "routes": "FAIL", "packages": "FAIL"}
    found = [(f["path"], f["line"]) for f in report["checks"]["routes"]["findings"]]
    assert found == [("api.py", 11), ("orders/views.py", 11), ("portal.py", 14), ("portal.py", 19)]
    assert len(report["checks"]["secrets"]["findings"]) == 2
    assert len(report["checks"]["packages"]["findings"]) == 4


def test_clean_sample_passes(capsys):
    code, out, _ = run(capsys, SAMPLES / "clean_portal", "--offline", "--json")
    assert json.loads(out)["checks"]["packages"]["findings"] == []
    assert (code, json.loads(out)["result"]) == (0, "PASS")


def test_table_shows_result_and_where_package_data_came_from(capsys):
    code, out, _ = run(capsys, SAMPLES / "vulnerable_portal", "--offline")
    assert code == 1
    assert "RESULT: FAIL" in out
    assert "offline sample" in out
    assert "1 marked public" in out
    assert "demo-only" not in out  # secrets stay out of the report


def test_output_option_writes_json_next_to_the_table(capsys, tmp_path):
    target = tmp_path / "report.json"
    _, out, _ = run(capsys, SAMPLES / "clean_portal", "--offline", "-o", target)
    assert "RESULT: PASS" in out
    assert json.loads(target.read_text(encoding="utf-8"))["result"] == "PASS"


def test_folder_without_python_code_is_an_error_not_a_pass(capsys, tmp_path):
    code, out, err = run(capsys, tmp_path)
    assert (code, out) == (2, "")
    assert "no Python files" in err


def test_missing_folder_is_an_error(capsys, tmp_path):
    assert run(capsys, tmp_path / "nowhere")[0] == 2


@pytest.mark.skipif(not os.environ.get("AUDIT_PY_LIVE"), reason="set AUDIT_PY_LIVE=1 to query api.osv.dev")
def test_live_osv_still_reports_the_old_flask(capsys):
    _, out, _ = run(capsys, SAMPLES / "vulnerable_portal", "--json")
    packages = json.loads(out)["checks"]["packages"]
    assert packages["sources"]["live"] == 2
    assert any("flask 0.12" in f["problem"] and "CVE-2018-1000656" in f["ids"] for f in packages["findings"])


def test_table_shortens_long_id_lists_and_json_keeps_them(capsys):
    _, table, _ = run(capsys, SAMPLES / "vulnerable_portal", "--offline")
    _, text, _ = run(capsys, SAMPLES / "vulnerable_portal", "--offline", "--json")
    assert "CVE-2018-1000656, CVE-2019-1010083, CVE-2023-30861 and 1 more" in table
    assert "CVE-2026-27205" in text


def test_readme_shows_the_real_output(capsys):
    _, out, _ = run(capsys, SAMPLES / "vulnerable_portal", "--offline")
    assert out in (SAMPLES.parent / "README.md").read_text(encoding="utf-8")
