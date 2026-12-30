import pytest

from audit_py import secret_scan

# Built at run time so that this file holds nothing shaped like a real key.
AWS_KEY = "AKIA" + "Z7Q2" * 4
GITHUB_TOKEN = "ghp_" + "a1B2c3" * 6
PRIVATE_KEY = "-----BEGIN RSA " + "PRIVATE KEY-----"


def problems(root):
    return [(f.path, f.line) for f in secret_scan.scan(root)]


@pytest.mark.parametrize("secret", [AWS_KEY, GITHUB_TOKEN, PRIVATE_KEY])
def test_known_key_formats_are_found_in_any_text_file(project, secret):
    root = project({"notes.py": f'x = 1\ny = "{secret}"\n', "deploy.yml": f"value: {secret}\n"})
    assert problems(root) == [("deploy.yml", 1), ("notes.py", 2)]


@pytest.mark.parametrize(
    "line",
    [
        'SECRET_KEY = "k3-9f8e7d6c5b"',
        'app.config["SECRET_KEY"] = "k3-9f8e7d6c5b"',
        'client = Client(api_key="k3-9f8e7d6c5b")',
        'settings = {"db_password": "k3-9f8e7d6c5b"}',
        'SECRET_KEY: str = "k3-9f8e7d6c5b"',
        'app.config.from_mapping(SECRET_KEY="dev")',
        'SECRET_KEY = os.environ.get("SECRET_KEY", "k3-9f8e7d6c5b")',
        'KEY = os.getenv("API_KEY", "k3-9f8e7d6c5b")',
        'def connect(password="k3-9f8e7d6c5b"): ...',
        'DATABASE_URL = "postgresql://app:k3-9f8e7d6c5b@db/x"',
    ],
)
def test_hardcoded_value_is_reported_once(project, line):
    assert problems(project({"app.py": line + "\n"})) == [("app.py", 1)]


@pytest.mark.parametrize(
    "line",
    [
        'SECRET_KEY = os.environ["SECRET_KEY"]',
        'SECRET_KEY = os.environ.get("SECRET_KEY", "")',
        'API_KEY = "your-api-key-here"',
        'API_KEY = "<paste key here>"',
        'API_KEY = "changethis"',
        'password_field = "password"',
        'TOKEN_URL = "/auth/token/refresh"',
        'token_name = "session cookie name"',
        'DATABASE_URL = f"postgresql://{user}:{password}@db/x"',
        'DATABASE_URL = "postgresql://localhost/x"',
    ],
)
def test_harmless_lines_are_not_reported(project, line):
    assert problems(project({"app.py": line + "\n"})) == []


def test_env_file_values_are_reported(project):
    root = project({".env": "DEBUG=1\nSTRIPE_API_KEY=k3-9f8e7d6c5b\n", ".env.example": "STRIPE_API_KEY=changeme\n"})
    assert problems(root) == [(".env", 2)]


def test_report_never_contains_the_secret(project):
    [finding] = secret_scan.scan(project({"app.py": f'KEY = "{AWS_KEY}"\n'}))
    assert AWS_KEY not in repr(finding)
    assert "AWS access key" in finding.problem


def test_installed_packages_are_skipped(project):
    leak = f'KEY = "{AWS_KEY}"\n'
    assert problems(project({".venv/lib/x.py": leak, "node_modules/x.py": leak, "app.py": "x = 1\n"})) == []


def test_passwords_in_test_code_are_allowed_but_real_key_formats_are_not(project):
    code = f'login(password="k3-9f8e7d6c5b")\nKEY = "{AWS_KEY}"\n'
    root = project({"tests/api/helpers.py": code, "test_login.py": code})
    assert problems(root) == [("test_login.py", 2), ("tests/api/helpers.py", 2)]
