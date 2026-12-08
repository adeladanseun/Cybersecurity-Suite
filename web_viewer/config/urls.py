"""
URL configuration for CyberSecurity Suite Web Viewer
"""

from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static
from django.views.generic import RedirectView

urlpatterns = [
    path("admin/", admin.site.urls),
    # Authentication
    path("accounts/", include("accounts.urls")),
    # Dashboard
    path("", RedirectView.as_view(pattern_name="dashboard:index", permanent=False)),
    path("dashboard/", include("dashboard.urls")),
    # Main apps
    path("targets/", include("targets.urls")),
    path("scans/", include("scans.urls")),
    path("results/", include("results.urls")),
    path("reports/", include("reports.urls")),
    path("vulnerabilities/", include("vulnerabilities.urls")),
    # Notifications
    path("notifications/", include("notifications.urls")),
    # API
    path("api/", include("api.urls")),
]


# No MEDIA_URL auto-serving.
#
# Everything under MEDIA_ROOT is sensitive:
#   reports/generated/   — per-user report files
#   reports/templates/   — uploaded templates
#   scans/results/       — raw scan data
# and none of it is owner-scoped at the filesystem layer. Every media
# resource MUST be served via an explicit authenticated view.
# See reports.views.download_report / preview_report, scans.views.scan_results.
#
# STATIC_URL is handled by django.contrib.staticfiles under `runserver`
# (from STATICFILES_DIRS). Do not re-add a static() route here.
# Serve media files in development
# if settings.DEBUG:
#     urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
    #urlpatterns += static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)
