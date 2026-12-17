"""
Scan management models
"""

import uuid
from django.db import models
from django.contrib.auth.models import User
from targets.models import Target

class Scan(models.Model):
    """Represents a scan execution"""

    PORT_SCAN = 'port_scan'
    FULL_PORT_SCAN = 'full_port_scan'
    UDP_SCAN = 'udp_scan'
    SERVICE_DETECTION = 'service_scan'
    DNS_ENUMERATION = 'dns_enum'
    SUBDOMAIN_DISCOVERY = 'subdomain_scan'
    REVERSE_DNS_LOOKUP = 'reverse_dns'
    ZONE_TRANSFER_TEST = 'zone_transfer'
    DIRECTORY_BRUTE_FORCE = 'dir_buster'
    TECHNOLOGY_FINGERPRINTING = 'tech_fingerprint'
    WEB_VULNERABILITY_SCAN = 'web_vuln_scan'
    PARAMETER_DISCOVERY = 'param_fuzzer'
    VULNERABILITY_SCAN = 'vuln_scan'
    SSL_TLS_SCAN = 'ssl_scan'
    
    SCAN_TYPE_CHOICES = [
        (PORT_SCAN, 'Port Scan'),
        (FULL_PORT_SCAN, 'Full Port Scan'),
        (UDP_SCAN, 'UDP Scan'),
        (SERVICE_DETECTION, 'Service Detection'),
        (DNS_ENUMERATION, 'DNS Enumeration'),
        (SUBDOMAIN_DISCOVERY, 'Subdomain Discovery'),
        (REVERSE_DNS_LOOKUP, 'Reverse DNS Lookup'),
        (ZONE_TRANSFER_TEST, 'Zone Transfer Test'),
        (DIRECTORY_BRUTE_FORCE, 'Directory Brute Force'),
        (TECHNOLOGY_FINGERPRINTING, 'Technology Fingerprint'),
        (WEB_VULNERABILITY_SCAN, 'Web Vulnerability Scan'),
        (PARAMETER_DISCOVERY, 'Parameter Discovery'),
        (VULNERABILITY_SCAN, 'Vulnerability Scan'),
        (SSL_TLS_SCAN, 'SSL/TLS Scan'),
    ]

    PENDING = 'pending'
    RUNNING = 'running'
    COMPLETED = 'completed'
    FAILED = 'failed'
    CANCELLED = 'cancelled'
    
    STATUS_CHOICES = [
        (PENDING, 'Pending'),
        (RUNNING, 'Running'),
        (COMPLETED, 'Completed'),
        (FAILED, 'Failed'),
        (CANCELLED, 'Cancelled'),
    ]
    
    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False
    )
    
    target = models.ForeignKey(
        Target,
        on_delete=models.CASCADE,
        related_name='scans'
    )
    
    scan_type = models.CharField(
        max_length=50,
        choices=SCAN_TYPE_CHOICES
    )
    
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default=PENDING
    )
    
    progress = models.IntegerField(default=0)
    
    parameters = models.JSONField(default=dict, blank=True)
    
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    duration = models.DurationField(null=True, blank=True)
    
    results_file = models.FileField(
        upload_to='scans/results/',
        null=True,
        blank=True
    )
    
    error_message = models.TextField(blank=True)

    #don't add a user field, owner field, as the initiated_by field will serve that purpose. This is to avoid confusion with the target's owner.
    initiated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        related_name='scans_initiated'
    )
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ['-created_at']
    
    def __str__(self):
        return f"{self.scan_type} on {self.target.name} ({self.status})"
    
    def get_progress_percentage(self):
        """Get progress as percentage"""
        return self.progress
    
    def is_active(self):
        """Check if scan is currently running"""
        return self.status in [PENDING, RUNNING]
    
    def get_duration_display(self):
        """Get formatted duration"""
        if self.duration:
            seconds = int(self.duration.total_seconds())
            if seconds < 60:
                return f"{seconds}s"
            elif seconds < 3600:
                return f"{seconds // 60}m {seconds % 60}s"
            else:
                return f"{seconds // 3600}h {(seconds % 3600) // 60}m"
        return "-"


class ScheduledScan(models.Model):
    """Represents a scheduled scan"""

    ONCE = 1
    HOURLY = 2
    DAILY = 3
    WEEKLY = 4
    MONTHLY = 5
    
    FREQUENCY_CHOICES = [
        (ONCE, 'Once'),
        (HOURLY, 'Hourly'),
        (DAILY, 'Daily'),
        (WEEKLY, 'Weekly'),
        (MONTHLY, 'Monthly'),
    ]
    
    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False
    )
    
    target = models.ForeignKey(
        Target,
        on_delete=models.CASCADE,
        related_name='scheduled_scans'
    )
    
    scan_type = models.CharField(
        max_length=50,
        choices=Scan.SCAN_TYPE_CHOICES
    )
    
    frequency = models.IntegerField(
        choices=FREQUENCY_CHOICES,
        default=DAILY
    )
    
    schedule_time = models.TimeField()
    
    is_active = models.BooleanField(default=True)
    
    parameters = models.JSONField(default=dict, blank=True)
    
    last_run = models.DateTimeField(null=True, blank=True)
    next_run = models.DateTimeField(null=True, blank=True)
    
    created_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        related_name='scheduled_scans_created'
    )
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['next_run']
    
    def __str__(self):
        return f"{self.scan_type} on {self.target.name} ({self.get_frequency_display()})"

    def save(self, *args, **kwargs):
        # Initialize next_run on first save if not set (T5-scheduling fix).
        # Without this, `next_run__lte=now` never matches — NULL is excluded
        # from SQL comparisons.
        if self.next_run is None and self.is_active:
            from scans.tasks import calculate_next_run
            self.next_run = calculate_next_run(self)
        super().save(*args, **kwargs)