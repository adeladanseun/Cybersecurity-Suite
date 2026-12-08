"""
Django signals that connect other apps to notifications.

These are the ONLY places where notifications get fired from model changes.
The service enforces preferences; signals supply the intent.

T1#10 — single-owner policy, no fallbacks:
    Scan.initiated_by            → notify that user, or skip + warn if NULL
    Report.generated_by          → notify that user, or skip + warn if NULL
    Vulnerability.discovered_by  → notify that user, or skip + warn if NULL

Callers are responsible for populating these fields at creation time. If a
row has a NULL owner we do NOT guess from adjacent relations — that's what
made scan notifications structurally dead before T1#10.
"""

from django.db.models.signals import post_save, pre_save
from django.dispatch import receiver

from core.logger import get_logger
from .services import NotificationService

logger = get_logger("notifications")


# ═════════════════════════════════════════════════════════════════════════════
# T1#12 — surface notification-delivery failures to staff
# ═════════════════════════════════════════════════════════════════════════════

def _alert_admins(kind, instance, error):
    """Best-effort: never raises, even if the alert path itself fails."""
    try:
        NotificationService.notify_all_admins(
            title=f"Notification delivery failed ({kind})",
            message=(
                f"Could not create a {kind} notification for "
                f"{instance.__class__.__name__} {instance.pk}: {error}"
            ),
            notification_type="system",
            priority="high",
        )
    except Exception as inner:
        logger.critical(
            f"alert-to-admins ALSO failed for {kind} {instance.pk}: {inner}",
            exc_info=True,
        )


# ═════════════════════════════════════════════════════════════════════════════
# SCAN — fire on transition into completed / failed
# ═════════════════════════════════════════════════════════════════════════════

@receiver(pre_save, sender="scans.Scan")
def _scan_capture_old_status(sender, instance, **kwargs):
    if instance.pk:
        try:
            instance._old_status = (
                sender.objects.only("status").get(pk=instance.pk).status
            )
        except sender.DoesNotExist:
            instance._old_status = None
    else:
        instance._old_status = None


@receiver(post_save, sender="scans.Scan")
def _scan_notify_on_status_change(sender, instance, created, **kwargs):
    old = getattr(instance, "_old_status", None)
    if created or old == instance.status:
        return
    if instance.status not in ("completed", "failed"):
        return

    user = instance.initiated_by  # ← single owner field, no fallback
    if user is None:
        logger.warning(
            f"Scan {instance.pk} ({instance.scan_type}, {instance.status}) "
            f"has no owner (initiated_by=NULL); skipping notification"
        )
        return

    try:
        if instance.status == "completed":
            NotificationService.notify_scan_complete(user, instance)
        else:
            NotificationService.notify_scan_failed(user, instance)
    except Exception as e:
        logger.error(
            f"Scan notification failed for {instance.pk}: {e}", exc_info=True
        )
        _alert_admins("scan", instance, e)


# ═════════════════════════════════════════════════════════════════════════════
# VULNERABILITY — fire on creation for high/critical severities
# ═════════════════════════════════════════════════════════════════════════════

@receiver(post_save, sender="vulnerabilities.Vulnerability")
def _vuln_notify_on_creation(sender, instance, created, **kwargs):
    if not created:
        return
    if (instance.severity or "").lower() not in ("critical", "high"):
        return

    user = instance.discovered_by  # ← single owner field, no fallback
    if user is None:
        logger.warning(
            f"Vulnerability {instance.pk} ({instance.title}) has no owner "
            f"(discovered_by=NULL); skipping notification"
        )
        return

    try:
        NotificationService.notify_vulnerability_found(user, instance)
    except Exception as e:
        logger.error(
            f"Vulnerability notification failed for {instance.pk}: {e}",
            exc_info=True,
        )
        _alert_admins("vulnerability", instance, e)


# ═════════════════════════════════════════════════════════════════════════════
# REPORT — fire on transition into completed
# ═════════════════════════════════════════════════════════════════════════════

@receiver(pre_save, sender="reports.Report")
def _report_capture_old_status(sender, instance, **kwargs):
    if instance.pk:
        try:
            instance._old_status = (
                sender.objects.only("status").get(pk=instance.pk).status
            )
        except sender.DoesNotExist:
            instance._old_status = None
    else:
        instance._old_status = None


@receiver(post_save, sender="reports.Report")
def _report_notify_on_completion(sender, instance, created, **kwargs):
    old = getattr(instance, "_old_status", None)
    if created or old == instance.status:
        return
    if instance.status != "completed":
        return

    user = instance.generated_by  # ← single owner field, no fallback
    if user is None:
        logger.warning(
            f"Report {instance.pk} ({instance.name}) has no owner "
            f"(generated_by=NULL); skipping notification"
        )
        return

    try:
        NotificationService.notify_report_ready(user, instance)
    except Exception as e:
        logger.error(
            f"Report notification failed for {instance.pk}: {e}", exc_info=True
        )
        _alert_admins("report", instance, e)