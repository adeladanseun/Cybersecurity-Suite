"""
Background task definitions for scans
Using threading for now, can be migrated to Celery later
"""

from datetime import datetime, timedelta
from django.utils import timezone
from django.conf import settings

from core.logger import get_logger
from scans.models import ScheduledScan
logger = get_logger("scans_tasks")


def check_scheduled_scans():
    """Check and run scheduled scans"""
    from .models import ScheduledScan, Scan
    from .services import ScanService
    
    now = timezone.now()
    
    # Find scans that need to run
    scheduled_scans = ScheduledScan.objects.filter(
        is_active=True,
        next_run__lte=now + timedelta(seconds=settings.SCAN_SCHEDULING_DELAY_IN_SECONDS),
    )

    
    for scheduled in scheduled_scans:
        logger.info(f"Running scheduled scan: {scheduled}")
        
        try:
            # Create scan from schedule
            scan = Scan.objects.create(
                target=scheduled.target,
                scan_type=scheduled.scan_type,
                status='pending',
                parameters=scheduled.parameters,
                initiated_by=scheduled.created_by
            )
            
            # Start scan
            ScanService.start_scan(scan)
            
            # Update schedule
            scheduled.last_run = now
            if (scheduled.frequency == ScheduledScan.ONCE):
                scheduled.is_active = False
            else:
                scheduled.next_run = calculate_next_run(scheduled)
            scheduled.save()
            
        except Exception as e:
            logger.error(f"Failed to run scheduled scan: {e}")


def _next_occurrence(now, schedule_time, days_ahead=0):
    """
    Next occurrence of `schedule_time` (a `time` object), at least `days_ahead`
    days from now.

    If days_ahead=0: today at schedule_time if still ahead, else tomorrow.
    """
    candidate = now.replace(
        hour=schedule_time.hour,
        minute=schedule_time.minute,
        second=0,
        microsecond=0,
    ) + timedelta(days=days_ahead)
    if days_ahead == 0 and candidate <= now:
        candidate += timedelta(days=1)
    return candidate


def calculate_next_run(scheduled):
    """Calculate next run time based on frequency"""
    now = timezone.now()

    if scheduled.frequency == ScheduledScan.ONCE:
        # Next occurrence of schedule_time (today if ahead, tomorrow if past)
        return scheduled.schedule_time.strftime("%Y-%m-%d %H:%M:%S")

    elif scheduled.frequency == ScheduledScan.HOURLY:
        # Hourly ignores schedule_time — fires once per hour from now
        return now + timedelta(hours=1)

    elif scheduled.frequency == ScheduledScan.DAILY:
        # Next occurrence of schedule_time — same logic as `once`
        return _next_occurrence(now, scheduled.schedule_time)

    elif scheduled.frequency == ScheduledScan.WEEKLY:
        # One week from now, at schedule_time
        return _next_occurrence(now, scheduled.schedule_time, days_ahead=7)

    elif scheduled.frequency == ScheduledScan.MONTHLY:
        # 30 days from now, at schedule_time
        return _next_occurrence(now, scheduled.schedule_time, days_ahead=30)

    else:
        return None



