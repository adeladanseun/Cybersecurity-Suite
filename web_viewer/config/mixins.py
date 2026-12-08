"""
Shared view mixins for T2#14 — owner scoping.

Staff (is_staff=True) sees everything; everyone else sees only their own rows.
This mirrors the write-guard policy from T1#11.
"""
from django.contrib.auth.mixins import UserPassesTestMixin


class OwnerScopedQuerysetMixin:
    """
    Filter the queryset to rows owned by request.user (staff bypasses).

    Subclasses set `owner_field` to a field path (supports 'scan__initiated_by').
    If the subclass overrides get_queryset(), it MUST call super().get_queryset()
    — do not start from `<Model>.objects.all()`, or you bypass the scoping.
    """
    owner_field = None

    def get_queryset(self):
        qs = super().get_queryset()
        if self.owner_field is None:
            raise ValueError(f"{type(self).__name__} must set owner_field")
        if getattr(self.request.user, "is_staff", False):
            return qs
        return qs.filter(**{self.owner_field: self.request.user})


class OwnerRequiredMixin(UserPassesTestMixin):
    """403 unless request.user owns the object or is staff."""
    owner_field = None
    raise_exception = True

    def test_func(self):
        if self.owner_field is None:
            raise ValueError(f"{type(self).__name__} must set owner_field")
        if getattr(self.request.user, "is_staff", False):
            return True
        value = self.get_object()
        for part in self.owner_field.split("__"):
            value = getattr(value, part)
        return value is not None and value.pk == self.request.user.pk


def owned_by(user, obj, owner_field):
    """Inline helper for function views. Staff bypasses."""
    if user.is_staff:
        return True
    value = obj
    for part in owner_field.split("__"):
        value = getattr(value, part)
    return value is not None and value.pk == user.pk