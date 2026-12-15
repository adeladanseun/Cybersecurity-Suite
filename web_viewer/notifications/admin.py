from django.contrib import admin
from .models import Notification, NotificationPreference


@admin.register(Notification)
class NotificationAdmin(admin.ModelAdmin):
    list_display = (
        'id_short', 'user', 'title', 'notification_type',
        'priority', 'is_read', 'created_at',
    )
    list_filter = ('notification_type', 'priority', 'is_read')
    search_fields = ('title', 'message', 'user__username')
    readonly_fields = ('id', 'created_at')
    date_hierarchy = 'created_at'
    ordering = ('-created_at',)
    list_select_related = ('user',)
    autocomplete_fields = ('user',)
    actions = ['mark_as_read']

    @admin.display(description='ID')
    def id_short(self, obj):
        return str(obj.id)[:8]

    @admin.action(description='Mark selected as read')
    def mark_as_read(self, request, queryset):
        updated = queryset.update(is_read=True)
        self.message_user(request, f'{updated} notification(s) marked as read.')


@admin.register(NotificationPreference)
class NotificationPreferenceAdmin(admin.ModelAdmin):
    list_display = (
        'user',
        'notify_on_scan_complete', 'notify_on_scan_failed',
        'notify_on_vulnerability', 'notify_on_report',
        'browser_notifications',
    )
    search_fields = ('user__username', 'user__email')
    readonly_fields = ('id', 'created_at', 'updated_at')
    list_select_related = ('user',)
    autocomplete_fields = ('user',)