"""
Scan execution service
Runs CyberSecurity Suite tools from Django
"""
import os
import sys
import json
import threading
from datetime import datetime, timedelta
from pathlib import Path
from scans.models import Scan
from results.models import PortResult, ScanResult


from django.utils import timezone
from django.conf import settings
from core.logger import get_logger
from core.notifier import Notifier


class ScanService:
    """Service for executing scans"""

    logger = get_logger("web_scans")
    notifier = Notifier()

    @classmethod
    def _target_as_url(cls, scan):
        """Return a URL form of the scan's target for web tools.

        DirBuster / TechFingerprint / WebVulnChecker / ParamFuzzer all call
        is_valid_url() and raise ValidationError on bare IPs/domains.
        A Target.address may be ip/cidr/domain/url/hostname; only the `url`
        form is accepted by those tools.

        Rules:
          - url / starts with http(s)://     → use as-is
          - ip / domain / hostname           → prefix with the scheme from
                                               parameters.scheme (default http)
          - cidr (or any address with "/")   → reject; web scans target one host
        """
        from core.exceptions import ScanError

        params = scan.parameters or {}
        scheme = (params.get("scheme") or "http").lower()
        if scheme not in ("http", "https"):
            raise ScanError(
                f"Invalid scheme {scheme!r}; use 'http' or 'https'"
            )

        address = scan.target.address
        ttype = (scan.target.type or "").lower()

        if ttype == "url" or address.startswith(("http://", "https://")):
            return address

        if ttype == "cidr" or "/" in address:
            raise ScanError(
                f"Web scans require a single host, not a CIDR ({address}). "
                "Create a host-type target (IP, domain, or URL) instead."
            )

        return f"{scheme}://{address}"

    @classmethod
    def start_scan(cls, scan):
        """
        Start a scan in background thread.

        Args:
            scan: Scan model instance
        """
        # Update scan status
        scan.status = "running"
        scan.started_at = timezone.now()
        scan.progress = 5
        scan.save()

        # Update target last_scanned
        target = scan.target
        target.last_scanned = timezone.now()
        target.save()

        cls.logger.info(f"Starting {scan.scan_type} on {target.address}")

        # Start scan in background thread
        thread = threading.Thread(target=cls._run_scan, args=(scan.id,), daemon=True)
        thread.start()

    @classmethod
    def _run_scan(cls, scan_id):
        """Run the actual scan"""

        try:
            scan = Scan.objects.get(id=scan_id)

            # Update progress
            scan.progress = 10
            scan.save()

            # Execute appropriate scan
            if scan.scan_type == Scan.PORT_SCAN:
                results = cls._run_port_scan(scan)
            elif scan.scan_type == Scan.FULL_PORT_SCAN:
                results = cls._run_full_port_scan(scan)
            elif scan.scan_type == Scan.UDP_SCAN:
                results = cls._run_udp_scan(scan)
            elif scan.scan_type == Scan.SERVICE_DETECTION:
                results = cls._run_service_scan(scan)
            elif scan.scan_type == Scan.DNS_ENUMERATION:
                results = cls._run_dns_scan(scan)
            elif scan.scan_type == Scan.SUBDOMAIN_DISCOVERY:
                results = cls._run_subdomain_scan(scan)
            elif scan.scan_type == Scan.REVERSE_DNS_LOOKUP:
                results = cls._run_reverse_dns(scan)
            elif scan.scan_type == Scan.ZONE_TRANSFER_TEST:
                results = cls._run_zone_transfer(scan)
            elif scan.scan_type == Scan.DIRECTORY_BRUTE_FORCE:
                results = cls._run_dir_buster(scan)
            elif scan.scan_type == Scan.TECHNOLOGY_FINGERPRINTING:
                results = cls._run_tech_fingerprint(scan)
            elif scan.scan_type == Scan.WEB_VULNERABILITY_SCAN:
                results = cls._run_web_vuln_scan(scan)
            elif scan.scan_type == Scan.PARAMETER_DISCOVERY:
                results = cls._run_param_fuzzer(scan)
            elif scan.scan_type == Scan.VULNERABILITY_SCAN:
                results = cls._run_vuln_scan(scan)
            elif scan.scan_type == Scan.SSL_TLS_SCAN:
                results = cls._run_ssl_scan(scan)
            else:
                results = cls._run_default_scan(scan)

            # Save results
            if results:
                cls._save_results(scan, results)

            # Update scan status
            scan.status = Scan.COMPLETED
            scan.progress = 100
            scan.completed_at = timezone.now()
            scan.duration = scan.completed_at - scan.started_at
            scan.save()

            cls.logger.info(
                f"Scan completed: {scan.scan_type} on {scan.target.address}"
            )
            cls.notifier.beep_complete()

        except Exception as e:
            cls.logger.error(f"Scan failed: {e}")

            try:
                scan = Scan.objects.get(id=scan_id)
                scan.status = Scan.FAILED
                scan.error_message = str(e)
                scan.completed_at = timezone.now()
                scan.save()
            except Exception:
                pass

            cls.notifier.beep_error()

    @classmethod
    def _run_port_scan(cls, scan):
        """Run port scan with parameters"""
        from tools.port_scanner import PortScanner

        scanner = PortScanner()
        target = scan.target.address

        params = scan.parameters or {}
        ports = params.get("ports", "top-1000")
        timing = params.get("timing", "T4")
        sudo = params.get("sudo", True)

        results = scanner.scan(
            target,
            scan_type="tcp",
            ports=ports,
            timing=timing,
            service_detection=params.get("service_detection", False),
            script_scan=params.get("script_scan", False),
            sudo=sudo,
        )

        return results

    @classmethod
    def _run_full_port_scan(cls, scan):
        """Run full port scan with parameters"""
        from tools.port_scanner import PortScanner

        scanner = PortScanner()
        target = scan.target.address

        params = scan.parameters or {}
        timing = params.get("timing", "T3")
        sudo = params.get("sudo", True)

        results = scanner.scan(
            target,
            scan_type="tcp",
            ports="1-65535",
            timing=timing,
            service_detection=params.get("service_detection", True),
            script_scan=params.get("script_scan", True),
            sudo=sudo,
        )

        return results

    @classmethod
    def _run_service_scan(cls, scan):
        """Run service detection scan with parameters"""
        from tools.port_scanner import PortScanner

        scanner = PortScanner()
        target = scan.target.address

        params = scan.parameters or {}
        ports = params.get("ports", "top-1000")
        timing = params.get("timing", "T4")
        sudo = params.get("sudo", True)

        results = scanner.scan(
            target,
            scan_type="tcp",
            ports=ports,
            timing=timing,
            service_detection=True,
            script_scan=False,
            sudo=sudo,
        )

        return results

    @classmethod
    def _run_dns_scan(cls, scan):
        """Run DNS enumeration"""
        from tools.dns_enum import DNSEnumerator

        enumerator = DNSEnumerator()
        target = scan.target.address

        results = enumerator.enumerate(target)

        return results

    @classmethod
    def _run_vuln_scan(cls, scan):
        """Run vulnerability scan with parameters"""
        from tools.vuln_checker import ServiceVulnChecker, CVELookup
        from tools.port_scanner import PortScanner
        
        scanner = PortScanner()
        target = scan.target.address
        
        params = scan.parameters or {}
        ports = params.get('ports', 'top-1000')
        timing = params.get('timing', 'T4')
        sudo = params.get('sudo', True)
        
        scan.progress = 20
        scan.save()
        
        port_results = scanner.scan(
            target,
            scan_type='tcp',
            ports=ports,
            timing=timing,
            service_detection=True,
            script_scan=False,
            sudo=sudo
        )
        
        scan.progress = 50
        scan.save()
        
        vuln_checker = ServiceVulnChecker()
        builtin_vulns = vuln_checker.check_scan_results(port_results)
        
        scan.progress = 70
        scan.save()
        
        cve_lookup = CVELookup()
        cve_vulns = cve_lookup.check_vulnerabilities(port_results)
        
        scan.progress = 85
        scan.save()
        
        combined_vulns = builtin_vulns.get('vulnerabilities', [])
        
        existing_cves = {v.get('cve') for v in combined_vulns}
        for cve_match in cve_vulns.get('matched_cves', []):
            cve_info = cve_match.get('cve', {})
            cve_id = cve_info.get('cve', '')
            if cve_id and cve_id not in existing_cves:
                combined_vulns.append({
                    'host': cve_match.get('host'),
                    'port': cve_match.get('port'),
                    'service': cve_match.get('service'),
                    'cve': cve_id,
                    'severity': 'medium',
                    'description': cve_info.get('title', ''),
                    'exploit_available': cve_info.get('exploit_available', False),
                    'remediation': 'See CVE details for remediation'
                })
        
        return {
            'port_scan': port_results,
            'vulnerability_scan': {
                'timestamp': datetime.now().isoformat(),
                'vulnerabilities': combined_vulns,
                'summary': {
                    'total_vulnerabilities': len(combined_vulns),
                    'builtin_found': len(builtin_vulns.get('vulnerabilities', [])),
                    'cve_lookup_found': len(cve_vulns.get('matched_cves', [])),
                }
            }
        }

    @classmethod
    def _run_ssl_scan(cls, scan):
        """Run SSL/TLS scan with parameters"""
        from tools.vuln_checker import SSLChecker
        
        checker = SSLChecker()
        target = scan.target.address
        
        params = scan.parameters or {}
        port = params.get('port', 443)
        
        results = checker.check_ssl(target, port=port)
        
        return results
    
    @classmethod
    def _run_default_scan(cls, scan):
        """Run default scan"""
        return {
            "status": "completed",
            "message": f"Scan type {scan.scan_type} completed",
            "target": scan.target.address,
            "timestamp": datetime.now().isoformat(),
        }

    @classmethod
    def _run_udp_scan(cls, scan):
        """Run UDP port scan"""
        from tools.port_scanner import PortScanner
        
        scanner = PortScanner()
        target = scan.target.address
        
        params = scan.parameters or {}
        ports = params.get('ports', 'top-100')
        
        results = scanner.udp_scan(target, ports=ports)
        
        return results

    @classmethod
    def _run_subdomain_scan(cls, scan):
        """Run subdomain discovery"""
        from tools.dns_enum import SubdomainFinder
        
        finder = SubdomainFinder()
        target = scan.target.address
        
        params = scan.parameters or {}
        wordlist = params.get('wordlist')
        
        if wordlist:
            results = finder.find_from_file(target, wordlist)
        else:
            results = finder.find_subdomains(target)
        
        return results

    @classmethod
    def _run_reverse_dns(cls, scan):
        """Run reverse DNS lookup"""
        from tools.dns_enum import DNSEnumerator
        
        enumerator = DNSEnumerator()
        target = scan.target.address
        
        results = enumerator.reverse_lookup(target)
        
        return results

    @classmethod
    def _run_zone_transfer(cls, scan):
        """Run zone transfer test"""
        from tools.dns_enum import ZoneTransfer
        
        zt = ZoneTransfer()
        target = scan.target.address
        
        results = zt.attempt_transfer(target)
        
        return results

    @classmethod
    def _run_dir_buster(cls, scan):
        """Run directory brute force"""
        from tools.web_enum import DirBuster
        
        buster = DirBuster()
        target = cls._target_as_url(scan)#scan.target.address
        
        params = scan.parameters or {}
        wordlist = params.get('wordlist')
        extensions = params.get('extensions')
        
        if wordlist:
            results = buster.brute_force_with_file(target, wordlist)
        elif extensions:
            results = buster.brute_force(target, extensions=extensions)
        else:
            results = buster.brute_force(target)
        
        return results

    @classmethod
    def _run_tech_fingerprint(cls, scan):
        """Run technology fingerprinting"""
        from tools.web_enum import TechFingerprint
        
        fingerprint = TechFingerprint()
        target = cls._target_as_url(scan)#scan.target.address
        
        results = fingerprint.fingerprint(target)
        
        return results

    @classmethod
    def _run_web_vuln_scan(cls, scan):
        """Run web vulnerability scan"""
        from tools.vuln_checker import WebVulnChecker
        
        checker = WebVulnChecker()
        target = cls._target_as_url(scan)#scan.target.address
        
        params = scan.parameters or {}
        checks = params.get('checks', ['sqli', 'xss', 'headers'])
        
        results = checker.check_url(target, checks=checks)
        
        return results

    @classmethod
    def _run_param_fuzzer(cls, scan):
        """Run parameter discovery"""
        from tools.web_enum import ParamFuzzer
        
        fuzzer = ParamFuzzer()
        target = cls._target_as_url(scan)#scan.target.address
        
        params = scan.parameters or {}
        param_list = params.get('params')
        
        if param_list:
            results = fuzzer.discover_params(target, params=param_list)
        else:
            results = fuzzer.discover_params(target)
        
        return results

    @classmethod
    def _save_results(cls, scan, results):
        """Save scan results to file AND database."""
        try:
            # Create results directory if needed
            results_dir = os.path.join(settings.MEDIA_ROOT, "scans", "results")
            os.makedirs(results_dir, exist_ok=True)

            # Save results to file
            filename = f"scan_{scan.id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            filepath = os.path.join(results_dir, filename)

            with open(filepath, "w") as f:
                json.dump(results, f, indent=2, default=str)

            # Update scan
            scan.results_file.name = f"scans/results/{filename}"
            scan.save()

            # Process results into database
            cls._process_results_to_db(scan, results)

        except Exception as e:
            cls.logger.error(f"Failed to save results: {e}")

    @classmethod
    def _process_results_to_db(cls, scan, results):
        """
        Ingest scan results into Django models. Idempotent — safe to re-run.

        This is THE ingest path (T3#17). `ResultProcessor` in results/services.py
        is gone. Handles both flat and nested (`port_scan` / `vulnerability_scan`)
        result shapes.
        """
        from results.models import PortResult, ScanResult
        from vulnerabilities.models import Vulnerability

        try:
            # ── Ports ────────────────────────────────────────────────────────
            ports = results.get("ports", [])
            if not ports and "port_scan" in results:
                ports = results["port_scan"].get("ports", [])

            for port_data in ports:
                if port_data.get("state") != "open":
                    continue
                PortResult.objects.get_or_create(
                    scan=scan,
                    port=port_data.get("port"),
                    protocol=port_data.get("protocol", "tcp"),
                    defaults={
                        "state": port_data.get("state", "open"),
                        "service": port_data.get("service", ""),
                        "product": port_data.get("product", ""),
                        "version": port_data.get("version", ""),
                        "extra_info": port_data.get("extrainfo", ""),
                    },
                )

            # ── Vulnerabilities ──────────────────────────────────────────────
            vulns = results.get("vulnerabilities", [])
            if not vulns and "vulnerability_scan" in results:
                vulns = results["vulnerability_scan"].get("vulnerabilities", [])

            for vuln_data in vulns:
                cve_id = vuln_data.get("cve", vuln_data.get("cve_id", ""))
                title = vuln_data.get(
                    "title", vuln_data.get("description", "Unknown Vulnerability")
                )
                cvss = vuln_data.get("cvss_score") or vuln_data.get("cvss")

                Vulnerability.objects.get_or_create(
                    scan=scan,
                    cve_id=cve_id,
                    title=title,
                    defaults={
                        "description": vuln_data.get("description", ""),
                        "severity": vuln_data.get("severity", "medium"),
                        "cvss_score": cvss,
                        "affected_service": vuln_data.get(
                            "service", vuln_data.get("product", "")
                        ),
                        "port": vuln_data.get("port"),
                        "remediation": vuln_data.get("remediation", ""),
                        "discovered_by": scan.initiated_by,
                    },
                )

            # ── Summary ──────────────────────────────────────────────────────
            summary = results.get("summary")
            if not summary and "port_scan" in results:
                summary = results["port_scan"].get("summary")
            if summary:
                ScanResult.objects.update_or_create(
                    scan=scan,
                    result_type="info",
                    data={"summary": summary},
                    defaults={"severity": "info"},
                )

            # ── Findings (T3#18 — was missing entirely) ─────────────────────
            for finding in results.get("findings", []):
                rtype = cls._normalize_result_type(finding.get("type", "info"))
                severity = finding.get("severity", "info")
                if severity not in dict(ScanResult.SEVERITY_CHOICES):
                    severity = "info"

                if not ScanResult.objects.filter(
                    scan=scan, result_type=rtype, data=finding
                ).exists():
                    ScanResult.objects.create(
                        scan=scan,
                        result_type=rtype,
                        severity=severity,
                        data=finding,
                    )

            cls.logger.info(
                f"Results processed: {len(ports)} ports, "
                f"{len(vulns)} vulnerabilities, "
                f"{len(results.get('findings', []))} findings"
            )

        except Exception as e:
            cls.logger.error(f"Failed to process results to DB: {e}", exc_info=True)
            raise


    @staticmethod
    def _normalize_result_type(raw):
        """Map tool-specific finding types to ScanResult.RESULT_TYPE_CHOICES."""
        mapping = {
            "open_port": "port", "closed_port": "port",
            "new_port": "port", "changed_port": "port", "port": "port",
            "service": "service", "service_detection": "service",
            "vulnerability": "vulnerability", "sql_injection": "vulnerability",
            "xss": "vulnerability",
            "missing_header": "web", "web": "web",
            "dns": "dns",
            "ssl": "ssl", "expired_certificate": "ssl",
            "self_signed": "ssl", "weak_protocol": "ssl",
            "info": "info",
        }
        return mapping.get((raw or "").lower(), "info")



    