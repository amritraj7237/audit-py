# audit-py

Checks a small Python web app for three things before it goes live:

1. **Secrets:** keys and passwords written into the code or config files.
2. **Routes:** Flask, FastAPI and Django routes with no sign of a login check.
3. **Packages:** dependencies that aren't pinned, or that have known vulnerabilities in [OSV](https://osv.dev).

It prints PASS or FAIL with the file and line. Whatever it can't check is reported as "not checked" and fails the audit, so a PASS never hides a gap it knows about.

## Run it

Needs Python 3.11 or newer.

```
pip install .
audit-py samples/vulnerable_portal
```

| Option | Effect |
|---|---|
| `--json` | print JSON instead of a table |
| `-o report.json` | also write the JSON report to a file |
| `--offline` | don't call OSV, use the small saved sample |

Exit codes: 0 PASS, 1 FAIL, 2 the audit could not run (for example, no Python files in the folder).

## Output

`audit-py samples/vulnerable_portal --offline` prints this. A test fails if the block stops matching.

```
audit-py  vulnerable_portal

CHECK     RESULT  FINDINGS  NOTE
secrets   FAIL    2
routes    FAIL    4         1 marked public
packages  FAIL    4         2 from the offline sample of 2026-12-30

SECRETS
  portal.py:5  SECRET_KEY has a hardcoded value (25 characters, hidden)
  portal.py:6  Password inside a URL
         fix:  Load it from an environment variable or a vault, and replace the key: it must be treated as leaked.

ROUTES
  api.py:11           /invoices/{invoice_id} is open: no login check found on read_invoice()
  orders/views.py:11  orders/export/ is open: no login check found on export_orders
  portal.py:14        /vendors is open: no login check found on list_vendors()
  portal.py:19        /vendors/<int:vendor_id>/bank-details is open: no login check found on update_bank_details()
                fix:  Require a login, or mark the route with '# audit-py: public' if it is meant to be open.

PACKAGES
  requirements.txt:2  flask 0.12 has 4 known vulnerabilities, worst HIGH: CVE-2018-1000656, CVE-2019-1010083, CVE-2023-30861 and 1 more
                fix:  Upgrade to 3.1.3, the first version OSV lists as fixed for all of them.
  requirements.txt:3  pyyaml 5.3 has 2 known vulnerabilities, worst CRITICAL: CVE-2020-14343, CVE-2020-1747
                fix:  Upgrade to 5.4, the first version OSV lists as fixed for all of them.
  requirements.txt:4  fastapi is not pinned (any version)
  requirements.txt:5  django is not pinned (>=4.2)
                fix:  Pin one exact version, for example with pip-compile or uv lock.

RESULT: FAIL (10 findings)
```

`samples/clean_portal` is the same app after the fixes, and it passes:

```
audit-py  clean_portal

CHECK     RESULT  FINDINGS  NOTE
secrets   PASS    0
routes    PASS    0         1 marked public
packages  PASS    0         4 from the offline sample of 2026-12-30

RESULT: PASS (0 findings)
```

## Where the package data comes from

Each pinned package is looked up live on `api.osv.dev`. Only the package name and version are sent. If OSV can't be reached, the tool uses `audit_py/data/osv_sample.json`, a copy of the answers for the packages in `samples/`. The report says which source was used. A package missing from the sample is "not checked", not clean.

It reads `requirements*.txt`, `pyproject.toml`, `uv.lock` and `poetry.lock`. OSV often lists one vulnerability under several ids, and those are counted once.

## Tried on real projects

I ran it on three public projects on 30 December 2026. This found five mistakes that my own tests had missed. The worst was that routes declared with Django's older `url()` function were skipped without a word. Each one now has a test.

| Project | Secrets | Open routes | Packages |
|---|---|---|---|
| [Flask tutorial app](https://github.com/pallets/flask/tree/main/examples/tutorial) | 1 | 5 | 2 not pinned |
| [FastAPI full-stack template](https://github.com/fastapi/full-stack-fastapi-template) | 0 | 6 | 94 checked, none vulnerable |
| [Django RealWorld app](https://github.com/gothinkster/django-realworld-example-app) | 0 | 7 | 3 of 6 vulnerable |

Most of those open routes are open on purpose, such as login and sign-up. The tool can't know that, so it asks you to mark them with `# audit-py: public`. Marked routes are still counted in the report. One of the seven Django routes is a false alarm: its view only allows deleting, which `IsAuthenticatedOrReadOnly` does protect.

## Limits

- The route check goes by names. It looks at decorators, parameters, base classes and router settings. It doesn't run the app or read function bodies, so a check like `if not user: abort(401)` inside a function isn't seen.
- Router-level protection is only seen in the file that creates the router, not in `include_router(..., dependencies=[...])` somewhere else.
- A function called `login_required` is trusted. The tool doesn't check that it works.
- `IsAuthenticatedOrReadOnly` always counts as open, because anyone can read. That is wrong for a view that only writes.
- In test files only real key formats are reported, not made-up passwords.
- It scans the current files, not the Git history.

## Tests

```
pip install -e ".[dev]"
pytest
```

The tests don't use the network. Set `AUDIT_PY_LIVE=1` to also run the one that queries OSV.
