"""
Signal tests — the acceptance criteria for T1#10, T1#11, T1#12.

Run:  cd web_viewer && python3 manage.py test notifications

Pre-fix these go RED. After T1#10 + #12 (and T0#7) they go GREEN.
"""
from django.contrib.auth.models import User
from django.test import TestCase


class BaseSignalTestCase(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username="owner", password="pw", email="owner@example.com"
        )
        self.other = User.objects.create_user(
            username="other", password="pw", email="other@example.com"
        )
        from targets.models import Target
        self.target = Target.objects.create(
            name="t", address="127.0.0.1", type="ip",
            created_by=self.user,
        )

    def _scan(self, status="pending", **kw):
        from scans.models import Scan
        defaults = dict(
            target=self.target,
            scan_type="port_scan",
            status=status,
            initiated_by=self.user,
        )
        defaults.update(kw)
        return Scan.objects.create(**defaults)

    def _transition(self, obj, new_status):
        obj.status = new_status
        obj.save()
        return obj


class ScanSignalTests(BaseSignalTestCase):
    """Scans must notify their `initiated_by` user on completed/failed."""

    def test_completed_creates_exactly_one(self):
        from notifications.models import Notification
        s = self._scan(status="running")
        self._transition(s, "completed")
        self.assertEqual(
            Notification.objects.filter(
                user=self.user, notification_type="scan_complete",
            ).count(),
            1,
        )

    def test_failed_creates_exactly_one(self):
        from notifications.models import Notification
        s = self._scan(status="running")
        self._transition(s, "failed")
        self.assertEqual(
            Notification.objects.filter(
                user=self.user, notification_type="scan_failed",
            ).count(),
            1,
        )

    def test_pref_disabled_suppresses(self):
        from notifications.models import Notification, NotificationPreference
        NotificationPreference.objects.create(
            user=self.user, notify_on_scan_complete=False
        )
        s = self._scan(status="running")
        self._transition(s, "completed")
        self.assertEqual(
            Notification.objects.filter(
                user=self.user, notification_type="scan_complete",
            ).count(),
            0,
        )

    def test_no_owner_skips_cleanly(self):
        from notifications.models import Notification
        s = self._scan(status="running", initiated_by=None)
        self._transition(s, "completed")
        self.assertEqual(
            Notification.objects.filter(
                notification_type="scan_complete",
            ).count(),
            0,
        )


class ReportSignalTests(BaseSignalTestCase):
    def _report(self, status="pending", **kw):
        from reports.models import Report
        defaults = dict(
            name="r", report_type="full", format="html",
            generated_by=self.user, status=status,
        )
        defaults.update(kw)
        return Report.objects.create(**defaults)

    def test_completed_creates_exactly_one(self):
        from notifications.models import Notification
        r = self._report(status="generating")
        self._transition(r, "completed")
        self.assertEqual(
            Notification.objects.filter(
                user=self.user, notification_type="report_ready",
            ).count(),
            1,
        )


class VulnerabilitySignalTests(BaseSignalTestCase):
    def test_critical_via_process_results_creates_one(self):
        from notifications.models import Notification
        from scans.services import ScanService
        s = self._scan(status="completed")
        ScanService._process_results_to_db(s, {
            "vulnerabilities": [
                {"cve": "CVE-TEST-1", "title": "t", "severity": "critical",
                 "cvss": 9.8, "service": "http", "port": 80},
            ],
        })
        self.assertEqual(
            Notification.objects.filter(
                user=self.user, notification_type="vulnerability_found",
            ).count(),
            1,
        )

    def test_critical_via_service_creates_one(self):
        """Requires T0#7 (VulnerabilityService sets discovered_by)."""
        from notifications.models import Notification
        from vulnerabilities.services import VulnerabilityService
        s = self._scan(status="completed")
        VulnerabilityService.create_from_scan_result(s, {
            "cve": "CVE-TEST-2", "title": "t", "severity": "critical",
            "cvss": 9.8, "service": "http", "port": 80,
        })
        self.assertEqual(
            Notification.objects.filter(
                user=self.user, notification_type="vulnerability_found",
            ).count(),
            1,
        )

    def test_low_severity_does_not_notify(self):
        from notifications.models import Notification
        from scans.services import ScanService
        s = self._scan(status="completed")
        ScanService._process_results_to_db(s, {
            "vulnerabilities": [
                {"cve": "CVE-TEST-3", "title": "t", "severity": "low",
                 "cvss": 2.0, "service": "http", "port": 80},
            ],
        })
        self.assertEqual(
            Notification.objects.filter(
                user=self.user, notification_type="vulnerability_found",
            ).count(),
            0,
        )

    # def test_results_vuln_does_not_notify(self):
    #     """
    #     Current behaviour: only `vulnerabilities.Vulnerability` has a signal
    #     receiver; `results.VulnerabilityResult` is silent.

    #     Delete this test once #17 merges the two vuln models.
    #     """
    #     from notifications.models import Notification
    #     from results.models import Vulnerability
    #     s = self._scan(status="completed")
    #     Vulnerability.objects.create(
    #         scan=s, title="t", severity="critical", cve_id="CVE-TEST-4"
    #     )
    #     self.assertEqual(
    #         Notification.objects.filter(
    #             user=self.user, notification_type="vulnerability_found",
    #         ).count(),
    #         0,
    #     )


class NotificationFailureTests(BaseSignalTestCase):
    """T1#12 — if NotificationService raises, admins get a system alert."""

    def test_scan_signal_alerts_admins_on_failure(self):
        from unittest.mock import patch
        from notifications.models import Notification
        admin = User.objects.create_user(
            username="admin", password="pw", is_staff=True
        )
        s = self._scan(status="running")

        with patch(
            "notifications.signals.NotificationService.notify_scan_complete",
            side_effect=RuntimeError("boom"),
        ):
            self._transition(s, "completed")

        self.assertTrue(
            Notification.objects.filter(
                user=admin, notification_type="system",
            ).exists(),
            "Admin should have received a system alert about the failure",
        )