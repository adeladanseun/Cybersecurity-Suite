from django.contrib import admin
from .models import Scan, ScheduledScan
from vulnerabilities.models import Vulnerability


class VulnerabilityInline(admin.TabularInline):
    model = Vulnerability
    extra = 0
    fields = ('cve_id', 'title', 'severity', 'status', 'priority')
    show_change_link = True


@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display = (
        'id_short', 'target', 'scan_type', 'status', 'progress',
        'initiated_by', 'created_at', 'completed_at',
    )
    list_filter = ('status', 'scan_type')
    search_fields = ('target__name', 'target__address', 'initiated_by__username')
    readonly_fields = (
        'id', 'created_at', 'updated_at',
        'started_at', 'completed_at', 'duration',
        'results_file', 'error_message',
    )
    date_hierarchy = 'created_at'
    ordering = ('-created_at',)
    list_select_related = ('target', 'initiated_by')
    autocomplete_fields = ('target', 'initiated_by')
    inlines = [VulnerabilityInline]

    @admin.display(description='ID')
    def id_short(self, obj):
        return str(obj.id)[:8]


@admin.register(ScheduledScan)
class ScheduledScanAdmin(admin.ModelAdmin):
    list_display = (
        'id_short', 'target', 'scan_type', 'frequency',
        'schedule_time', 'is_active', 'last_run', 'next_run',
    )
    list_filter = ('is_active', 'frequency', 'scan_type')
    search_fields = ('target__name', 'target__address')
    readonly_fields = ('id', 'last_run', 'next_run', 'created_at')
    ordering = ('next_run',)
    list_select_related = ('target', 'created_by')
    autocomplete_fields = ('target', 'created_by')

    @admin.display(description='ID')
    def id_short(self, obj):
        return str(obj.id)[:8]