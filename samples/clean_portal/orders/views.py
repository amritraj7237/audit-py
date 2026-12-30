"""Orders (Django) after the fixes."""
from django.contrib.auth.decorators import login_required, permission_required
from django.http import JsonResponse


@login_required
def order_list(request):
    return JsonResponse({"orders": []})


@permission_required("orders.export")
def export_orders(request):
    return JsonResponse({"orders": []})
