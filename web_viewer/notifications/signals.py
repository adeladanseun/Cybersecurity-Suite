"""
Django signals that connect other apps to notifications.

These are the ONLY places where notifications get fired from model changes.
The service enforces preferences; signals supply the intent.
"""

from django.db.models.signals import post_save, pre_save
from django.dispatch import receiver

from core.logger import get_logger
from .services import NotificationService

logger = get_logger("notifications")


# ═════════════════════════════════════════════════════════════════════════════
# SCAN — fire when status transitions to completed or failed
# ═════════════════════════════════════════════════════════════════════════════

@receiver(pre_save, sender='scans.Scan')
def _scan_capture_old_status(sender, instance, **kwargs):
    """Remember the previous status so post_save can detect a transition."""
    if instance.pk:
        try:
            instance._old_status = (
                sender.objects.only('status').get(pk=instance.pk).status
            )
        except sender.DoesNotExist:
            instance._old_status = None
    else:
        instance._old_status = None


@receiver(post_save, sender='scans.Scan')
def _scan_notify_on_status_change(sender, instance, created, **kwargs):
    """Notify the scan owner on completion or failure."""
    old = getattr(instance, '_old_status', None)
    if created or old == instance.status:
        return

    # The user who should be notified — adjust field name to match your model
    user = getattr(instance, 'user', None) \
        or getattr(instance, 'created_by', None) \
        or getattr(getattr(instance, 'target', None), 'user', None)
    if not user:
        logger.warning(f"Scan {instance.pk} has no user; skipping notification")
        return

    try:
        if instance.status == 'completed':
            NotificationService.notify_scan_complete(user, instance)
        elif instance.status == 'failed':
            NotificationService.notify_scan_failed(user, instance)
    except Exception as e:
        # Never let a notification failure break the scan save
        logger.error(f"Scan notification failed for {instance.pk}: {e}")


# ═════════════════════════════════════════════════════════════════════════════
# VULNERABILITY — fire on creation for high/critical severities
# ═════════════════════════════════════════════════════════════════════════════

@receiver(post_save, sender='vulnerabilities.Vulnerability')
def _vuln_notify_on_creation(sender, instance, created, **kwargs):
    """Notify the owning user when a new high/critical vuln is discovered."""
    if not created:
        return

    if (instance.severity or '').lower() not in ('critical', 'high'):
        return

    # Adjust field names to match your Vulnerability model
    user = getattr(instance, 'user', None) \
        or getattr(instance, 'discovered_by', None) \
        or getattr(getattr(instance, 'scan', None), 'user', None)
    if not user:
        return

    try:
        NotificationService.notify_vulnerability_found(user, instance)
    except Exception as e:
        logger.error(f"Vulnerability notification failed for {instance.pk}: {e}")


# ═════════════════════════════════════════════════════════════════════════════
# REPORT — fire when status transitions to completed
# ═════════════════════════════════════════════════════════════════════════════

@receiver(pre_save, sender='reports.Report')
def _report_capture_old_status(sender, instance, **kwargs):
    if instance.pk:
        try:
            instance._old_status = (
                sender.objects.only('status').get(pk=instance.pk).status
            )
        except sender.DoesNotExist:
            instance._old_status = None
    else:
        instance._old_status = None


@receiver(post_save, sender='reports.Report')
def _report_notify_on_completion(sender, instance, created, **kwargs):
    """Notify the owner when a report finishes generating."""
    old = getattr(instance, '_old_status', None)
    if created or old == instance.status:
        return

    if instance.status != 'completed':
        return

    user = getattr(instance, 'generated_by', None) \
        or getattr(instance, 'user', None) \
        or getattr(getattr(instance, 'created_by', None), 'user', None)
    if not user:
        return

    try:
        NotificationService.notify_report_ready(user, instance)
    except Exception as e:
        logger.error(f"Report notification failed for {instance.pk}: {e}")