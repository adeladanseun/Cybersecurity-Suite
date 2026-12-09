"""
Ingest a CLI-produced scan JSON into the Django DB.

Usage:
    python3 web_viewer/manage.py ingest_scan data/intermediate/scan_x.json \
        --target-name target1 --scan-type port_scan --initiated-by owner
"""
import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.contrib.auth import get_user_model
from django.utils import timezone

from targets.models import Target
from scans.models import Scan
from scans.services import ScanService
from core.validator import classify_target


class Command(BaseCommand):
    help = "Ingest a CLI scan JSON file into the Django DB."

    def add_arguments(self, parser):
        parser.add_argument("json_file")
        parser.add_argument("--target-name", required=True)
        parser.add_argument("--scan-type", default="port_scan")
        parser.add_argument("--initiated-by", required=True)

    def handle(self, *args, **opts):
        path = Path(opts["json_file"])
        if not path.is_file():
            raise CommandError(f"File not found: {path}")

        User = get_user_model()
        try:
            user = User.objects.get(username=opts["initiated_by"])
        except User.DoesNotExist:
            raise CommandError(f"User not found: {opts['initiated_by']}")

        with path.open() as f:
            data = json.load(f)

        meta = data.get("scan_metadata") or {}
        addr = meta.get("target")
        if not addr and isinstance(data.get("target"), str):
            addr = data["target"]
        if not addr:
            raise CommandError("Cannot determine target address from JSON")

        ttype = {
            "ipv4": "ip", "ipv6": "ip", "cidr": "cidr",
            "domain": "domain", "url": "url", "hostname": "hostname",
        }.get(classify_target(addr), "ip")

        target, _ = Target.objects.get_or_create(
            address=addr, created_by=user,
            defaults={"name": opts["target_name"], "type": ttype},
        )

        scan = Scan.objects.create(
            target=target,
            scan_type=opts["scan_type"],
            status="completed",
            started_at=timezone.now(),
            completed_at=timezone.now(),
            initiated_by=user,
            parameters={},
        )
        ScanService._process_results_to_db(scan, data)
        self.stdout.write(self.style.SUCCESS(f"Scan {scan.id} ingested"))