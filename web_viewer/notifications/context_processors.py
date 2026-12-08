"""
Adds `unread_count` to every template context so the navbar badge
renders correctly without each view having to include it.
"""


def unread_notifications(request):
    if not request.user.is_authenticated:
        return {'unread_count': 0}

    # Import here to avoid AppRegistryNotReady during startup
    from .models import Notification
    count = Notification.objects.filter(
        user=request.user, is_read=False
    ).count()
    return {'unread_count': count}