from django.contrib import admin
from .models import ScanResult, PortResult


@admin.register(ScanResult)
class ScanResultAdmin(admin.ModelAdmin):
    list_display = ('id_short', 'scan', 'result_type', 'severity', 'created_at')
    list_filter = ('result_type', 'severity')
    search_fields = ('scan__target__name', 'scan__target__address')
    readonly_fields = ('id', 'created_at')
    date_hierarchy = 'created_at'
    ordering = ('-created_at',)
    list_select_related = ('scan', 'scan__target')
    autocomplete_fields = ('scan',)

    @admin.display(description='ID')
    def id_short(self, obj):
        return str(obj.id)[:8]


@admin.register(PortResult)
class PortResultAdmin(admin.ModelAdmin):
    list_display = (
        'id_short', 'scan', 'port', 'protocol', 'state',
        'service', 'product', 'version', 'created_at',
    )
    list_filter = ('state', 'protocol')
    search_fields = (
        'scan__target__name', 'scan__target__address',
        'service', 'product', 'version',
    )
    readonly_fields = ('id', 'created_at')
    ordering = ('scan', 'port')
    list_select_related = ('scan', 'scan__target')
    autocomplete_fields = ('scan',)

    @admin.display(description='ID')
    def id_short(self, obj):
        return str(obj.id)[:8]