from django.db.models import Q
from rest_framework.permissions import BasePermission
from .models import User


def apply_crm_scope_queryset(queryset, user, scope: str, owner_field: str = "id", team_field: str = "team_id"):
    if not user or not user.is_authenticated:
        return queryset.none()
    if user.is_superuser or getattr(user, "role", None) == User.Role.SUPER_ADMIN:
        return queryset
    if scope == "all":
        return queryset
    if scope == "team":
        if getattr(user, "team_id", None):
            return queryset.filter(Q(**{team_field: user.team_id}) | Q(**{owner_field: user.id}))
        return queryset.filter(**{owner_field: user.id})
    if scope == "own":
        return queryset.filter(**{owner_field: user.id})
    return queryset.none()


class HasCRMPermission(BasePermission):
    DEFAULT_ACTION_MAP = {
        "GET": "read",
        "HEAD": "read",
        "OPTIONS": "read",
        "POST": "create",
        "PUT": "update",
        "PATCH": "update",
        "DELETE": "delete",
    }

    def has_permission(self, request, view) -> bool:
        user = request.user
        if not (user and user.is_authenticated and user.is_active):
            return False
        if user.is_superuser or user.role == User.Role.SUPER_ADMIN:
            request.crm_scope = "all"
            return True
        if not user.company_id:
            return False
        module = getattr(view, "crm_module", None)
        if not module:
            return True
        action_map = getattr(view, "crm_action_map", self.DEFAULT_ACTION_MAP)
        action = action_map.get(request.method, self.DEFAULT_ACTION_MAP.get(request.method, "read"))
        scope = user.has_crm_permission(module, action)
        if not scope:
            return False
        request.crm_scope = scope
        return True


class IsCompanyAdmin(BasePermission):
    def has_permission(self, request, view) -> bool:
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and user.is_active
            and (user.is_superuser or (user.company_id and user.role in {User.Role.ADMIN, User.Role.SUPER_ADMIN}))
        )


class IsCompanyAdminOrManager(BasePermission):
    def has_permission(self, request, view) -> bool:
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and user.is_active
            and (
                user.is_superuser
                or (user.company_id and user.role in {User.Role.ADMIN, User.Role.SALES_MANAGER, User.Role.SUPER_ADMIN})
            )
        )
