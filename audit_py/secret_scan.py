"""Finds keys and passwords written into files. The value itself is never reported."""
import ast
import re

from audit_py.project import Finding, files, last_name, parse, read, relative

KNOWN_FORMATS = {
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    "Slack token": re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}"),
    "Stripe live key": re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}"),
    "OpenAI or Anthropic key": re.compile(r"\bsk-(?:ant-|proj-)?[0-9A-Za-z_-]{32,}"),
    "private key": re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
}
URL_PASSWORD = re.compile(r"\w+://[^\s/:@'\"]+:([^\s/@'\"{}<>$]+)@")

# The name has to end with one of these, so TOKEN_URL and password_field don't count.
SECRET_NAME = re.compile(r"(secret|password|passwd|pwd|token|credentials?|(api|secret|access|private|signing)[_-]?key)$", re.I)
WEAK_IF_SHORT = re.compile(r"secret[_-]?key$", re.I)  # SECRET_KEY = "dev" is worse than a long one
PLACEHOLDER = re.compile(r"your|change[-_]?(me|this)|example|placeholder|xxx|todo|[<>{}$*]", re.I)
SETTING = re.compile(r"""^\s*(?:export\s+|ENV\s+|-\s+)?["']?([\w.-]+)["']?\s*[:=]\s*["']?([^\s"'#,]+)""")

SETTING_FILES = {".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".sh"}
OTHER_FILES = {".py", ".txt", ".js", ".ts", ".tsx", ".jsx", ".pem", ".key"}

FIX = "Load it from an environment variable or a vault, and replace the key: it must be treated as leaked."


def scan(root):
    findings = []
    for path in files(root):
        kind = ".env" if path.name.startswith(".env") else path.suffix.lower()
        if kind not in SETTING_FILES | OTHER_FILES and path.name != "Dockerfile":
            continue
        text = read(path)
        in_tests = is_test_code(path.relative_to(root))  # test passwords are made up, real key formats are not
        problems = {}
        for number, line in enumerate(text.splitlines(), 1):
            if problem := known_format(line) or (kind not in OTHER_FILES and not in_tests and setting(line)):
                problems[number] = problem
        if kind == ".py" and not in_tests and (tree := parse(text)):
            for number, name, value in named_strings(tree):
                if is_secret(name, value):
                    problems.setdefault(number, describe(name, value))
        findings += [Finding(relative(path, root), number, problem, FIX) for number, problem in problems.items()]
    return sorted(findings)


def is_test_code(path):
    return bool({"test", "tests"} & set(path.parts[:-1])) or path.name.startswith("test_") or path.name == "conftest.py"


def known_format(line):
    for label, pattern in KNOWN_FORMATS.items():
        if (match := pattern.search(line)) and "EXAMPLE" not in match[0]:
            return f"{label} in the file"
    match = URL_PASSWORD.search(line)
    return "Password inside a URL" if match and not PLACEHOLDER.search(match[1]) else None


def setting(line):
    match = SETTING.match(line)
    return describe(*match.groups()) if match and is_secret(*match.groups()) else None


def is_secret(name, value):
    if not SECRET_NAME.search(name) or PLACEHOLDER.search(value) or re.search(r"\s", value):
        return False
    return len(value) >= 8 or bool(WEAK_IF_SHORT.search(name))


def describe(name, value):
    return f"{name} has a hardcoded value ({len(value)} characters, hidden)"


def named_strings(tree):
    """Yields (line, name, text) wherever a string is stored under a name."""
    for node in ast.walk(tree):
        pairs = []
        if isinstance(node, ast.Assign):
            pairs = [(target_name(t), node.value) for t in node.targets]
        elif isinstance(node, ast.AnnAssign):
            pairs = [(target_name(node.target), node.value)]
        elif isinstance(node, ast.Dict):
            pairs = [(text_of(k), v) for k, v in zip(node.keys, node.values)]
        elif isinstance(node, ast.Call):
            pairs = [(k.arg, k.value) for k in node.keywords]
            if last_name(node) in {"get", "getenv"} and len(node.args) == 2:  # the default of os.environ.get
                pairs.append((text_of(node.args[0]), node.args[1]))
        elif isinstance(node, ast.arguments):
            positional = node.posonlyargs + node.args
            pairs = [(a.arg, d) for a, d in zip(positional[len(positional) - len(node.defaults):], node.defaults)]
            pairs += [(a.arg, d) for a, d in zip(node.kwonlyargs, node.kw_defaults)]
        for name, value in pairs:
            if name and (text := text_of(value)):
                yield value.lineno, name, text


def target_name(target):
    if isinstance(target, ast.Subscript):
        return text_of(target.slice)
    return last_name(target)


def text_of(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""
