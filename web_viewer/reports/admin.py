from django.contrib import admin
from .models import Report, ReportTemplate


@admin.register(Report)
class ReportAdmin(admin.ModelAdmin):
    list_display = (
        'id_short', 'name', 'report_type', 'format', 'status',
        'generated_by', 'generated_at', 'file_size', 'download_count',
    )
    list_filter = ('report_type', 'format', 'status')
    search_fields = (
        'name', 'description',
        'scan__target__name', 'generated_by__username',
    )
    readonly_fields = (
        'id', 'created_at', 'updated_at', 'generated_at',
        'file_size', 'download_count', 'error_message',
    )
    date_hierarchy = 'created_at'
    ordering = ('-created_at',)
    list_select_related = ('generated_by', 'scan', 'scan__target')
    autocomplete_fields = ('scan', 'generated_by')

    @admin.display(description='ID')
    def id_short(self, obj):
        return str(obj.id)[:8]


@admin.register(ReportTemplate)
class ReportTemplateAdmin(admin.ModelAdmin):
    list_display = ('name', 'template_type', 'is_active', 'created_by', 'created_at')
    list_filter = ('template_type', 'is_active')
    search_fields = ('name', 'description')
    readonly_fields = ('id', 'created_at', 'updated_at')
    list_select_related = ('created_by',)
    autocomplete_fields = ('created_by',)