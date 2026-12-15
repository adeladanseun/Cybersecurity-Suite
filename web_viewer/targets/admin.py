from django.contrib import admin
from .models import Target, TargetGroup, Project


@admin.register(Target)
class TargetAdmin(admin.ModelAdmin):
    list_display = (
        'name', 'address', 'type', 'priority', 'is_active',
        'created_by', 'last_scanned', 'created_at',
    )
    list_filter = ('type', 'priority', 'is_active')
    search_fields = ('name', 'address', 'description', 'created_by__username')
    readonly_fields = ('id', 'created_at', 'updated_at')
    date_hierarchy = 'created_at'
    ordering = ('-created_at',)
    list_select_related = ('created_by',)
    autocomplete_fields = ('created_by',)


@admin.register(TargetGroup)
class TargetGroupAdmin(admin.ModelAdmin):
    list_display = ('name', 'created_by', 'created_at')
    search_fields = ('name', 'description', 'created_by__username')
    readonly_fields = ('id', 'created_at', 'updated_at')
    filter_horizontal = ('targets',)
    list_select_related = ('created_by',)
    autocomplete_fields = ('created_by',)


@admin.register(Project)
class ProjectAdmin(admin.ModelAdmin):
    list_display = ('name', 'status', 'created_by', 'start_date', 'end_date', 'created_at')
    list_filter = ('status',)
    search_fields = ('name', 'description', 'created_by__username')
    readonly_fields = ('id', 'created_at', 'updated_at')
    filter_horizontal = ('targets', 'members')
    date_hierarchy = 'created_at'
    list_select_related = ('created_by',)
    autocomplete_fields = ('created_by',)