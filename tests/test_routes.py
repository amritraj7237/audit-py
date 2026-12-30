import pytest

from audit_py import route_scan

FLASK = "from flask import Flask, Blueprint\napp = Flask(__name__)\nbp = Blueprint('b', __name__)\n"
FASTAPI = "from fastapi import *\napp = FastAPI()\nrouter = APIRouter()\n"


def routes(root):
    return [f.problem for f in route_scan.scan(root)]


@pytest.mark.parametrize(
    "code",
    [
        FLASK + "@app.route('/x')\ndef f(): ...",
        FLASK + "@bp.post('/x')\ndef f(): ...",
        FLASK + "@app.route(rule='/x')\ndef f(): ...",
        FLASK + "@app.route('/x')\n@cache.cached()\ndef f(): ...",
        FLASK + "@app.route('/x')\n@jwt_required(optional=True)\ndef f(): ...",
        FLASK + "@app.route('/x')\n@author_cache\ndef f(): ...",
        FASTAPI + "@app.get('/x')\nasync def f(): ...",
        FASTAPI + "@app.get('/x')\ndef f(db=Depends(get_db)): ...",
        FASTAPI + "@app.get('/x')\ndef f(user=Depends(get_optional_user)): ...",
        FASTAPI + "@app.websocket('/x')\nasync def f(ws): ...",
        # The dependency protects the other router, not this one.
        FASTAPI + "safe = APIRouter(dependencies=[Depends(verify_token)])\n@router.get('/x')\ndef f(): ...",
    ],
)
def test_open_route_is_reported(project, code):
    [problem] = routes(project({"app.py": code}))
    assert "/x" in problem


@pytest.mark.parametrize(
    "code",
    [
        FLASK + "@app.route('/x')\n@login_required\ndef f(): ...",
        FLASK + "@app.route('/x')\n@auth.login_required(role='admin')\ndef f(): ...",
        FLASK + "@app.route('/x')\n@jwt_required()\ndef f(): ...",
        FLASK + "@app.before_request\ndef require_login(): ...\n@app.route('/x')\ndef f(): ...",
        FLASK + "@app.route('/x')  # audit-py: public\ndef f(): ...",
        FASTAPI + "@app.get('/x')\ndef f(user=Depends(get_current_user)): ...",
        FASTAPI + "@app.get('/x')\ndef f(user: Annotated[User, Depends(auth.current_user)]): ...",
        FASTAPI + "@app.get('/x')\ndef f(*, key=Security(anything)): ...",
        FASTAPI + "@app.get('/x')\ndef f(user: CurrentUser): ...",
        FASTAPI + "@app.get('/x', dependencies=[Depends(get_current_active_superuser)])\ndef f(): ...",
        FASTAPI + "@app.get('/x', dependencies=[Depends(verify_token)])\ndef f(): ...",
        "from fastapi import *\nr = APIRouter(dependencies=[Depends(verify_token)])\n@r.get('/x')\ndef f(): ...",
        "import cachetools\n@store.get('key')\ndef f(): ...",
        "events.register('login', on_login)",
    ],
)
def test_protected_public_or_unrelated_code_is_not_reported(project, code):
    assert routes(project({"app.py": code})) == []


URLS = "from django.urls import path\nfrom . import views\nurlpatterns = [path('x/', {view})]\n"


@pytest.mark.parametrize(
    ("view", "code"),
    [
        ("views.f", "def f(request): ..."),
        ("views.V.as_view()", "class V(ListView): ..."),
        ("views.f", "@api_view(['GET'])\n@permission_classes([AllowAny])\ndef f(request): ..."),
        ("views.V.as_view()", "class V(APIView):\n    permission_classes = [AllowAny]"),
        ("views.V.as_view()", "class V(APIView):\n    permission_classes = []"),
        ("views.missing", "def f(request): ..."),
    ],
)
def test_open_or_unknown_django_view_is_reported(project, view, code):
    root = project({"shop/urls.py": URLS.format(view=view), "shop/views.py": code})
    [problem] = routes(root)
    assert "x/" in problem


@pytest.mark.parametrize(
    ("view", "code"),
    [
        ("views.f", "@login_required\ndef f(request): ..."),
        ("login_required(views.f)", "def f(request): ..."),
        ("views.V.as_view()", "class V(LoginRequiredMixin, ListView): ..."),
        ("views.V.as_view()", "@method_decorator(login_required, name='dispatch')\nclass V(View): ..."),
        ("views.V.as_view()", "class V(APIView):\n    permission_classes = [IsAuthenticated]"),
        ("views.f", "@api_view(['GET'])\n@permission_classes([IsAdminUser])\ndef f(request): ..."),
        ("include('other.urls')", ""),
        ("admin.site.urls", ""),
    ],
)
def test_protected_django_view_is_not_reported(project, view, code):
    root = project({"shop/urls.py": URLS.format(view=view), "shop/views.py": code})
    assert routes(root) == []


def test_django_views_with_the_same_name_are_not_mixed_up(project):
    root = project(
        {
            "a/urls.py": URLS.format(view="views.index"),
            "a/views.py": "@login_required\ndef index(request): ...",
            "b/urls.py": "from django.urls import path\nfrom b.views import index\nurlpatterns = [path('b/', index)]",
            "b/views.py": "def index(request): ...",
        }
    )
    [finding] = route_scan.scan(root)
    assert finding.path == "b/views.py"


def test_file_that_cannot_be_parsed_is_reported_not_skipped(project):
    [problem] = routes(project({"app.py": "def broken(:\n"}))
    assert "not checked" in problem


REST_VIEW = {"shop/urls.py": URLS.format(view="views.V.as_view()"), "shop/views.py": "class V(APIView): ..."}


@pytest.mark.parametrize(("default", "open_routes"), [("IsAuthenticated", 0), ("AllowAny", 1)])
def test_rest_framework_default_permission_applies(project, default, open_routes):
    settings = f"REST_FRAMEWORK = {{'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.{default}']}}"
    assert len(routes(project({**REST_VIEW, "site/settings.py": settings}))) == open_routes


def test_login_required_middleware_covers_views_that_do_not_opt_out(project):
    root = project(
        {
            "site/settings.py": "MIDDLEWARE = ['django.contrib.auth.middleware.LoginRequiredMiddleware']",
            "shop/urls.py": "from . import views\nurlpatterns = [path('a/', views.a), path('b/', views.b)]",
            "shop/views.py": "def a(request): ...\n@login_not_required\ndef b(request): ...",
        }
    )
    [problem] = routes(root)
    assert "b/" in problem


def test_old_style_django_url_function_is_checked(project):
    urls = "from .views import f\nurlpatterns = [url(r'^x/$', f)]"
    [problem] = routes(project({"shop/urls.py": urls, "shop/views.py": "def f(request): ..."}))
    assert "^x/$" in problem
