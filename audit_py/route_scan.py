"""Finds Flask, FastAPI and Django routes that show no sign of a login check.

This is a static check by name: it looks at decorators, parameters, base classes
and router settings. It does not run the app or read function bodies.
"""
import ast
import re

from audit_py.project import Finding, files, last_name, parse, read, relative

PUBLIC_MARK = "# audit-py: public"
FIX = f"Require a login, or mark the route with '{PUBLIC_MARK}' if it is meant to be open."

APPS = {"Flask", "Blueprint", "FastAPI", "APIRouter"}
METHODS = {"route", "api_route", "get", "post", "put", "patch", "delete", "head", "options", "websocket"}

AUTH_WORDS = {"auth", "authenticated", "authentication", "authorize", "authorized", "login", "jwt", "oauth", "token", "permission", "permissions", "role", "roles", "admin", "superuser", "staff"}
AUTH_PAIRS = [{"current", "user"}, {"require", "user"}, {"user", "passes"}, {"api", "key"}]
# IsAuthenticatedOrReadOnly lets anyone read, and a CSRF token is not a login.
NOT_AUTH_WORDS = {"optional", "exempt", "anonymous", "anon", "read", "not", "csrf"}


def scan(root):
    findings, modules = [], {}
    for path in files(root):
        if path.suffix != ".py":
            continue
        text = read(path)
        if (tree := parse(text)) is None:
            findings.append(Finding(relative(path, root), 1, "not checked: this file is not valid Python", "Fix the syntax error and run again."))
        else:
            modules[path] = Module(path, relative(path, root), tree, text.splitlines())
    django = DjangoDefaults(modules.values())
    for module in modules.values():
        findings += flask_and_fastapi(module)
        findings += django_urls(module, modules, django)
    return sorted(set(findings))


class Module:
    def __init__(self, path, name, tree, lines):
        self.path, self.name, self.tree, self.lines = path, name, tree, lines
        self.definitions = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}

    def is_public(self, first, last):
        return any(PUBLIC_MARK in line for line in self.lines[first - 1 : last])


def looks_like_auth(name):
    words = {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)}
    return not words & NOT_AUTH_WORDS and bool(words & AUTH_WORDS or any(pair <= words for pair in AUTH_PAIRS))


# --- Flask and FastAPI


def flask_and_fastapi(module):
    apps = {}  # variable name -> does every route on it need a login?
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and last_name(node.value) in APPS:
            apps.update({last_name(target): has_auth_dependency(node.value) for target in node.targets})
    functions = [n for n in ast.walk(module.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for function in functions:
        for decorator in function.decorator_list:
            if last_name(decorator) == "before_request" and isinstance(decorator, ast.Attribute) and looks_like_auth(function.name):
                apps[last_name(decorator.value)] = True

    for function in functions:
        routes = [d for d in function.decorator_list if is_route(d, apps)]
        others = [d for d in function.decorator_list if d not in routes]
        if any(is_auth_decorator(d) for d in others) or has_auth_parameter(function.args):
            continue
        for route in routes:
            if has_auth_dependency(route) or apps.get(last_name(route.func.value)):
                continue
            if not module.is_public(route.lineno, function.lineno):
                yield Finding(module.name, route.lineno, f"{route_path(route)} is open: no login check found on {function.name}()", FIX)


def is_route(decorator, apps):
    if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute) and decorator.func.attr in METHODS):
        return False
    return last_name(decorator.func.value) in apps or route_path(decorator).startswith("/")


def route_path(call):
    arguments = call.args[:1] + [k.value for k in call.keywords if k.arg in ("rule", "path")]
    if not arguments:
        return "a route"
    path = arguments[0]
    return path.value if isinstance(path, ast.Constant) and isinstance(path.value, str) else ast.unparse(path)


def is_auth_decorator(decorator):
    name = last_name(decorator)
    if name == "permission_classes":
        return allows_only_known_users(decorator.args[0]) if isinstance(decorator, ast.Call) and decorator.args else False
    if name == "method_decorator":
        return isinstance(decorator, ast.Call) and any(looks_like_auth(last_name(a)) for a in decorator.args)
    if name == "authentication_classes":  # says how to log in, not that it is required
        return False
    optional = isinstance(decorator, ast.Call) and any(k.arg == "optional" and getattr(k.value, "value", None) is True for k in decorator.keywords)
    return looks_like_auth(name) and not optional


def has_auth_parameter(arguments):
    parameters = arguments.posonlyargs + arguments.args + arguments.kwonlyargs
    annotations = [p.annotation for p in parameters if p.annotation]
    if any({"current", "user"} <= set(re.findall(r"[a-z]+", re.sub(r"([A-Z])", r" \1", last_name(a)).lower())) for a in annotations):
        return True  # user: CurrentUser, the alias used in FastAPI's own template
    defaults = [d for d in arguments.defaults + arguments.kw_defaults if d]
    return any(is_auth_dependency(node) for expression in annotations + defaults for node in ast.walk(expression))


def has_auth_dependency(call):
    """True for dependencies=[Depends(verify_token)] on an app, a router or a route."""
    return any(is_auth_dependency(node) for k in call.keywords if k.arg == "dependencies" for node in ast.walk(k.value))


def is_auth_dependency(node):
    if not isinstance(node, ast.Call):
        return False
    return last_name(node) == "Security" or (last_name(node) == "Depends" and bool(node.args) and looks_like_auth(last_name(node.args[0])))


# --- Django and Django REST framework


class DjangoDefaults:
    """Project-wide settings that protect views without a decorator."""

    def __init__(self, modules):
        self.login_middleware = self.rest_permission = False
        for module in modules:
            for node in ast.walk(module.tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.endswith(".LoginRequiredMiddleware"):
                    self.login_middleware = True
                if isinstance(node, ast.Dict):
                    for key, value in zip(node.keys, node.values):
                        if getattr(key, "value", None) == "DEFAULT_PERMISSION_CLASSES":
                            self.rest_permission = allows_only_known_users(value)


def allows_only_known_users(classes):
    names = [str(getattr(e, "value", "")).rpartition(".")[2] if isinstance(e, ast.Constant) else last_name(e) for e in getattr(classes, "elts", [])]
    return any(looks_like_auth(n) for n in names)  # every listed permission has to agree


def has_url_patterns(tree):
    names = {last_name(n) for n in ast.walk(tree) if isinstance(n, (ast.Name, ast.Call))}
    return "urlpatterns" in names or any(n.endswith("Router") for n in names)


def django_urls(module, modules, defaults):
    if not has_url_patterns(module.tree):
        return
    for call in ast.walk(module.tree):
        if not (isinstance(call, ast.Call) and len(call.args) >= 2):
            continue
        if last_name(call) not in ("path", "re_path", "url", "register") or not isinstance(call.args[0], ast.Constant):
            continue
        view = call.args[1]
        if last_name(view) == "include" or ast.unparse(view).endswith("site.urls"):
            continue
        while isinstance(view, ast.Call) and last_name(view) != "as_view" and view.args:  # login_required(view)
            if looks_like_auth(last_name(view)):
                break
            view = view.args[0]
        if isinstance(view, ast.Call) and last_name(view) != "as_view":
            continue
        if module.is_public(call.lineno, call.end_lineno):
            continue
        target = view.func.value if isinstance(view, ast.Call) else view
        url = str(call.args[0].value) or "/"
        found = find_view(target, module, modules)
        if found is None:
            yield Finding(module.name, call.lineno, f"{url} not checked: {ast.unparse(target)} is not defined in this project", FIX)
            continue
        owner, definition = found
        if not is_protected(definition, defaults) and not owner.is_public(definition.lineno, definition.lineno):
            yield Finding(owner.name, definition.lineno, f"{url} is open: no login check found on {definition.name}", FIX)


def is_protected(view, defaults):
    if any(last_name(d) == "login_not_required" for d in view.decorator_list):
        return False
    if any(is_auth_decorator(d) for d in view.decorator_list):
        return True
    explicit = [d for d in view.decorator_list if last_name(d) == "permission_classes"]
    is_rest = any(last_name(d) == "api_view" for d in view.decorator_list)
    if isinstance(view, ast.ClassDef):
        bases = [last_name(b) for b in view.bases]
        if any(looks_like_auth(b) for b in bases):
            return True
        for node in view.body:
            if isinstance(node, ast.Assign) and last_name(node.targets[0]) == "permission_classes":
                return allows_only_known_users(node.value)
        is_rest = any("API" in b or "ViewSet" in b for b in bases)
    return defaults.login_middleware or (is_rest and not explicit and defaults.rest_permission)


def find_view(target, urls, modules):
    """Follows the imports of a urls.py to the function or class behind a route."""
    parts = ast.unparse(target).split(".")
    if parts[0] in urls.definitions and len(parts) == 1:
        return urls, urls.definitions[parts[0]]
    for node in ast.walk(urls.tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for alias in node.names:
            if (alias.asname or alias.name) != parts[0]:
                continue
            level = getattr(node, "level", 0)
            package = (getattr(node, "module", None) or "").split(".") if getattr(node, "module", None) else []
            *folders, name = package + alias.name.split(".") + parts[1:]
            folder = urls.path.parents[level - 1] if level else None
            for path, module in modules.items():
                location = (path.parent if path.name == "__init__.py" else path.with_suffix("")).parts
                wanted = (*folder.parts, *folders) if folder else tuple(folders)
                matches = location == wanted if folder else location[-len(wanted):] == wanted
                if wanted and matches and name in module.definitions:
                    return module, module.definitions[name]
    return None
