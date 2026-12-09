"""
Services for vulnerability management
"""

import os
import sys
from pathlib import Path


from django.utils import timezone
from core.logger import get_logger

logger = get_logger("vuln_management")


class VulnerabilityService:
    """Service for vulnerability operations"""
    
    @classmethod
    def create_from_scan_result(cls, scan, vuln_data):
        """Create or fetch a Vulnerability. Returns (vuln, created: bool)."""
        from vulnerabilities.models import Vulnerability

        vuln, created = Vulnerability.objects.get_or_create(
            scan=scan,
            cve_id=vuln_data.get('cve', ''),
            title=vuln_data.get('title', 'Unknown Vulnerability'),
            defaults={
                'description': vuln_data.get('description', ''),
                'severity': vuln_data.get('severity', 'medium'),
                'cvss_score': vuln_data.get('cvss_score') or vuln_data.get('cvss'),
                'affected_service': vuln_data.get('service', ''),
                'port': vuln_data.get('port'),
                'remediation': vuln_data.get('remediation', ''),
                'discovered_by': scan.initiated_by,   # see note below
            }
        )

        if created:
            logger.info(f"Vulnerability created: {vuln.cve_id or vuln.title}")

        return vuln, created

    @classmethod
    def bulk_create_from_results(cls, scan, results_data):
        """Bulk create; returns count of NEW rows (not processed)."""
        vulnerabilities = results_data.get('vulnerabilities', [])
        created_count = 0

        for vuln_data in vulnerabilities:
            _, created = cls.create_from_scan_result(scan, vuln_data)
            if created:
                created_count += 1

        logger.info(f"Bulk created {created_count} vulnerabilities for scan {scan.id}")
        return created_count


    