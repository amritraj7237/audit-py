"""Orders (Django). Written to fail the audit; do not deploy."""
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse


@login_required
def order_list(request):
    return JsonResponse({"orders": []})


def export_orders(request):
    return JsonResponse({"orders": []})
