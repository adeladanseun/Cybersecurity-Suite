from django.contrib import admin
from .models import Vulnerability, RemediationTask, VulnerabilityNote


class RemediationTaskInline(admin.TabularInline):
    model = RemediationTask
    extra = 0
    fields = ('title', 'status', 'assigned_to', 'due_date', 'is_overdue')
    readonly_fields = ('is_overdue',)
    show_change_link = True

    @admin.display(boolean=True, description='Overdue')
    def is_overdue(self, obj):
        return obj.is_overdue() if obj.pk else False


class VulnerabilityNoteInline(admin.TabularInline):
    model = VulnerabilityNote
    extra = 0
    fields = ('author', 'content', 'created_at')
    readonly_fields = ('created_at',)
    show_change_link = True


@admin.register(Vulnerability)
class VulnerabilityAdmin(admin.ModelAdmin):
    list_display = (
        'id_short', 'cve_id', 'title', 'severity', 'priority', 'status',
        'affected_service', 'port', 'assigned_to', 'discovered_by',
        'created_at',
    )
    list_filter = ('severity', 'status', 'priority')
    search_fields = (
        'cve_id', 'title', 'description', 'affected_service',
        'discovered_by__username', 'assigned_to__username',
    )
    readonly_fields = ('id', 'created_at', 'updated_at', 'resolved_at', 'resolved_by')
    date_hierarchy = 'created_at'
    ordering = ('-cvss_score', '-created_at')
    inlines = [RemediationTaskInline, VulnerabilityNoteInline]
    list_select_related = (
        'scan', 'scan__target', 'assigned_to', 'discovered_by',
    )
    autocomplete_fields = ('scan', 'assigned_to', 'discovered_by', 'resolved_by')

    @admin.display(description='ID')
    def id_short(self, obj):
        return str(obj.id)[:8]


@admin.register(RemediationTask)
class RemediationTaskAdmin(admin.ModelAdmin):
    list_display = (
        'title', 'vulnerability', 'status', 'assigned_to',
        'due_date', 'is_overdue', 'created_at',
    )
    list_filter = ('status',)
    search_fields = (
        'title', 'description',
        'vulnerability__title', 'vulnerability__cve_id',
    )
    readonly_fields = ('id', 'created_at', 'updated_at', 'completed_at')
    list_select_related = ('vulnerability', 'assigned_to')
    autocomplete_fields = ('vulnerability', 'assigned_to')

    @admin.display(boolean=True, description='Overdue')
    def is_overdue(self, obj):
        return obj.is_overdue()


@admin.register(VulnerabilityNote)
class VulnerabilityNoteAdmin(admin.ModelAdmin):
    list_display = ('id_short', 'vulnerability', 'author', 'short_content', 'created_at')
    search_fields = (
        'content', 'vulnerability__title', 'vulnerability__cve_id',
        'author__username',
    )
    readonly_fields = ('id', 'created_at')
    list_select_related = ('vulnerability', 'author')
    autocomplete_fields = ('vulnerability', 'author')

    @admin.display(description='ID')
    def id_short(self, obj):
        return str(obj.id)[:8]

    @admin.display(description='Content')
    def short_content(self, obj):
        return obj.content[:80] + ('…' if len(obj.content) > 80 else '')