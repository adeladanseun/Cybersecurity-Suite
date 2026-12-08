"""
Report generation service — bridges Django models to the CLI report_builder
templates so web reports and CLI reports share one HTML shell + one CSS.
"""

import json
import os
import shutil
import sys
import threading
from datetime import datetime
from pathlib import Path

# Ensure project root is on sys.path so tools.* and core.* import cleanly
parent_dir = Path(__file__).resolve().parent.parent.parent
if str(parent_dir) not in sys.path:
    sys.path.insert(0, str(parent_dir))

from django.conf import settings
from django.db import close_old_connections
from django.utils import timezone

from core.logger import get_logger
from core.notifier import Notifier

from results.models import ScanResult, PortResult, VulnerabilityResult

logger = get_logger("web_reports")
notifier = Notifier()

# Where the CLI's templates live
TEMPLATES_DIR = parent_dir / "tools" / "report_builder" / "templates"

# Lazy-initialised Jinja environment (built on first use, thread-safe enough
# for our purposes: the assignment is atomic on CPython)
_jinja_env = None


def _get_jinja_env():
    global _jinja_env
    if _jinja_env is None:
        from jinja2 import Environment, FileSystemLoader
        from markupsafe import Markup

        _jinja_env = Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=True,
            trim_blocks=True,
            lstrip_blocks=True,
            keep_trailing_newline=True,
        )
        _jinja_env.filters["fmt_duration"] = lambda d: f"{float(d or 0):.2f}"

        def _inline_styles(path):
            full = TEMPLATES_DIR / path
            if not full.is_file():
                return Markup(f'<!-- inline_styles: {path} not found -->')
            try:
                css = full.read_text(encoding="utf-8")
            except OSError as e:
                return Markup(f'<!-- inline_styles: cannot read {full}: {e} -->')
            return Markup(f"<style>\n{css}\n</style>")

        _jinja_env.globals["inline_styles"] = _inline_styles

    return _jinja_env

def _inline_stylesheets(html):
    """Replace <link rel=stylesheet href="assets/style.css"> with inline <style>."""
    import re as _re

    css_path = TEMPLATES_DIR / "assets" / "style.css"
    if not css_path.is_file():
        return html
    try:
        css = css_path.read_text(encoding="utf-8")
    except OSError:
        return html

    pattern = _re.compile(
        r'<link\b[^>]*?'
        r'rel\s*=\s*["\']stylesheet["\'][^>]*?'
        r'href\s*=\s*["\'](?:\./)?assets/style\.css["\'][^>]*?>'
        r'|'
        r'<link\b[^>]*?'
        r'href\s*=\s*["\'](?:\./)?assets/style\.css["\'][^>]*?'
        r'rel\s*=\s*["\']stylesheet["\'][^>]*?>',
        _re.IGNORECASE,
    )
    return pattern.sub(f"<style>\n{css}\n</style>", html)

def _safe_beep(fn_name):
    """notifier.* may error in web contexts — never let that kill the report."""
    try:
        getattr(notifier, fn_name)()
    except Exception as e:
        logger.debug(f"notifier.{fn_name} failed: {e}")


class ReportService:
    """Service for generating reports."""

    # ────────────────────────────────────────────────────────────────────
    # Lifecycle
    # ────────────────────────────────────────────────────────────────────
    @classmethod
    def generate_report(cls, report):
        report.status = "generating"
        report.save(update_fields=["status"])

        thread = threading.Thread(
            target=cls._generate, args=(report.id,), daemon=True
        )
        thread.start()

    @classmethod
    def _generate(cls, report_id):
        from reports.models import Report

        close_old_connections()
        try:
            report = Report.objects.get(id=report_id)
            logger.info(f"Generating {report.report_type} report: {report.name}")

            data = cls._prepare_report_data(report)

            fmt = (report.format or "html").lower()
            if fmt == "html":
                content = cls._generate_html(report, data)
            elif fmt == "txt":
                content = cls._generate_text(report, data)
            elif fmt == "json":
                content = cls._generate_json(report, data)
            elif fmt == "csv":
                content = cls._generate_csv(report, data)
            elif fmt == "pdf":
                content = cls._generate_pdf(report, data)
            else:
                content = cls._generate_html(report, data)

            if not content:
                raise Exception("Report generation returned empty content")

            file_path = cls._save_report_file(report, content)

            report.file.name = file_path
            report.status = "completed"
            report.generated_at = timezone.now()
            report.file_size = (
                len(content.encode("utf-8"))
                if isinstance(content, str) else len(content)
            )
            report.save()

            logger.info(f"Report generated: {report.name}")
            _safe_beep("beep_complete")

        except Exception as e:
            logger.error(f"Report generation failed: {e}", exc_info=True)
            try:
                report = Report.objects.get(id=report_id)
                report.status = "failed"
                report.error_message = str(e)
                report.save(update_fields=["status", "error_message"])
            except Exception:
                pass
            _safe_beep("beep_error")
        finally:
            close_old_connections()

    # ────────────────────────────────────────────────────────────────────
    # Data assembly — produces the template-compatible shape AND keeps the
    # legacy `scan_info` / `vulnerabilities` keys for the text/csv paths
    # ────────────────────────────────────────────────────────────────────
    @classmethod
    def _prepare_report_data(cls, report):
        data = {
            "report_info": {
                "name":         report.name,
                "description":  report.description,
                "type":         report.report_type,
                "format":       report.format,
                "generated_at": datetime.now().isoformat(),
            },
            "scan_metadata":    {},
            "summary":          {"total_open_ports": 0, "hosts_up": 0, "hosts_total": 0},
            "ports":            [],
            "hosts":            [],
            "findings":         [],
            "vulnerabilities":  [],
            "risk_score":       cls._default_risk(),
        }

        scan = getattr(report, "scan", None)
        if not scan:
            return data

        started   = scan.started_at.isoformat()   if scan.started_at   else None
        completed = scan.completed_at.isoformat() if scan.completed_at else None
        duration  = 0.0
        if scan.started_at and scan.completed_at:
            duration = (scan.completed_at - scan.started_at).total_seconds()

        # `target` is FK in your model; expose both shapes
        target_obj = scan.target
        target_addr = getattr(target_obj, "address", None) or str(target_obj)
        target_name = getattr(target_obj, "name", None) or target_addr

        data["scan_metadata"] = {
            "audit_name":   report.name,
            "target":       target_addr,
            "targets":      [target_addr],
            "scan_type":    scan.scan_type,
            "mode":         scan.scan_type,
            "status":       scan.status,
            "duration":     duration,
            "timestamp":    started or datetime.now().isoformat(),
            "started_at":   started,
            "completed_at": completed,
            "command":      getattr(scan, "command", None)
                            or getattr(scan, "nmap_command", None),
        }

        # Legacy key (text/csv compat)
        data["scan_info"] = {
            "id":           str(scan.id),
            "type":         scan.scan_type,
            "status":       scan.status,
            "target":       target_name,
            "address":      target_addr,
            "started_at":   started,
            "completed_at": completed,
        }

        # Ports
        ports = list(PortResult.objects.filter(scan=scan))
        data["ports"] = [
            {
                "host":      target_addr,
                "port":      p.port,
                "protocol":  p.protocol,
                "state":     p.state,
                "service":   p.service,
                "product":   p.product,
                "version":   p.version,
                "extrainfo": getattr(p, "extra_info", None),
            }
            for p in ports
        ]
        data["summary"]["total_open_ports"] = sum(
            1 for p in data["ports"] if p["state"] == "open"
        )

        # Vulnerabilities → findings
        vulns = list(VulnerabilityResult.objects.filter(scan=scan))
        data["vulnerabilities"] = [
            {
                "cve":         v.cve_id,
                "title":       v.title,
                "severity":    v.severity,
                "cvss":        v.cvss_score,
                "service":     v.affected_service,
                "port":        v.port,
                "status":      v.status,
                "remediation": v.remediation,
                "target":      target_addr,
            }
            for v in vulns
        ]

        findings = []
        for v in data["vulnerabilities"]:
            findings.append({
                "target":      v["target"],
                "port":        v["port"],
                "service":     v["service"],
                "severity":    v["severity"],
                "title":       v["title"],
                "description": v["title"],          # templates slice or default
                "remediation": v["remediation"],
                "cve":         v["cve"],
                "cvss":        v["cvss"],
                "type":        "vulnerability",
            })

        # Generic results
        for r in ScanResult.objects.filter(scan=scan):
            findings.append({
                "target":      target_addr,
                "type":        r.result_type,
                "severity":    r.severity,
                "title":       f"{r.result_type} finding",
                "description": (
                    json.dumps(r.data)
                    if isinstance(r.data, (dict, list))
                    else str(r.data or "")
                ),
            })

        # Open ports as findings — matches CLI behaviour
        for p in data["ports"]:
            if p["state"] != "open":
                continue
            findings.append({
                "target":      p["host"],
                "port":        p["port"],
                "service":     p["service"],
                "type":        "open_port",
                "severity":    "info",
                "title":       f"Open Port: {p['port']}/{p['protocol']}",
                "description": (
                    f"Port {p['port']} open running {p['service'] or 'unknown'} "
                    f"{p['product'] or ''} {p['version'] or ''}"
                ).strip(),
                "remediation": "Review if this port needs to be publicly accessible",
            })

        data["findings"] = findings

        # Hosts — one entry per unique target (since we're single-target)
        if data["ports"]:
            data["hosts"] = [{
                "ip":       target_addr,
                "status":   "up",
                "hostname": target_name if target_name != target_addr else None,
            }]
        data["summary"]["hosts_up"]    = len(data["hosts"])
        data["summary"]["hosts_total"] = len(data["hosts"])

        # Risk score
        data["risk_score"] = cls._compute_risk(data)

        return data

    # ────────────────────────────────────────────────────────────────────
    # Risk score — always a dict, never raises
    # ────────────────────────────────────────────────────────────────────
    @classmethod
    def _default_risk(cls):
        return {
            "score":   0,
            "level":   "info",
            "summary": "Risk score unavailable for this scan.",
            "factors": [],
        }

    @classmethod
    def _compute_risk(cls, data):
        default = cls._default_risk()
        try:
            from tools.report_builder.risk_calculator import RiskCalculator
            rs = RiskCalculator().calculate_risk_score(data)
        except Exception as e:
            logger.debug(f"risk calculator unavailable: {e}")
            return default

        if isinstance(rs, dict):
            merged = dict(default)
            merged.update({k: v for k, v in rs.items() if v is not None})
            return merged

        if hasattr(rs, "score"):
            return {
                "score":   getattr(rs, "score", 0) or 0,
                "level":   getattr(rs, "level", "info") or "info",
                "summary": getattr(rs, "summary", "") or "",
                "factors": getattr(rs, "factors", []) or [],
            }

        try:
            return {**default, "score": float(rs or 0)}
        except (TypeError, ValueError):
            return default

    # ────────────────────────────────────────────────────────────────────
    # Generators
    # ────────────────────────────────────────────────────────────────────
    @classmethod
    def _generate_html(cls, report, data):
        """Render an HTML report using the CLI's templates."""
        try:
            env = _get_jinja_env()
        except Exception as e:
            logger.error(f"Jinja env unavailable: {e}")
            return cls._fallback_html(report, data)

        wanted = f"{report.report_type}.html"
        available = set(env.list_templates())
        template_name = wanted if wanted in available else "full.html"
        if template_name not in available:
            logger.warning(f"No templates found in {TEMPLATES_DIR}; using fallback")
            return cls._fallback_html(report, data)

        severity_counts = {}
        for f in data.get("findings", []):
            sev = (f.get("severity") or "info").lower()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        try:
            html = env.get_template(template_name).render(
                report_type=report.report_type,
                generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                generated_iso=datetime.now().isoformat(),
                data=data,
                findings=data.get("findings", []),
                severity_counts=severity_counts,
                summary=data.get("summary", {}),
                ports=data.get("ports", []),
                hosts=data.get("hosts", []),
                scan_metadata=data.get("scan_metadata", {}),
                risk_score=data.get("risk_score", cls._default_risk()),
            )
            return _inline_stylesheets(html)
        except Exception as e:
            logger.error(f"Template render failed ({template_name}): {e}")
            return cls._fallback_html(report, data)

    @classmethod
    def _fallback_html(cls, report, data):
        """Minimal HTML used only if templates are missing or fail to render."""
        name = (report.name or "Report").replace("<", "&lt;")
        return f"""<!DOCTYPE html><html><body>
<h1>{name}</h1>
<p>Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
<p>Template rendering failed; see server logs.</p>
</body></html>"""

    @classmethod
    def _generate_text(cls, report, data):
        lines = [
            "=" * 70,
            (report.name or "REPORT").upper(),
            "=" * 70,
            f"Report Type: {report.get_report_type_display()}",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
        ]
        if "scan_info" in data:
            s = data["scan_info"]
            lines += [
                "SCAN INFORMATION", "-" * 40,
                f"  Target:  {s['target']}",
                f"  Address: {s['address']}",
                f"  Type:    {s['type']}",
                "",
            ]
        if data.get("ports"):
            lines += ["OPEN PORTS", "-" * 40]
            for p in data["ports"]:
                if p["state"] == "open":
                    lines.append(
                        f"  {p['port']}/{p['protocol']} - {p['service']} "
                        f"({p['product'] or 'N/A'} {p['version'] or ''})".rstrip()
                    )
            lines.append("")
        if data.get("vulnerabilities"):
            lines += ["VULNERABILITIES", "-" * 40]
            for v in data["vulnerabilities"]:
                lines.append(
                    f"  [{(v['severity'] or 'info').upper()}] "
                    f"{v['cve'] or 'No CVE'} - {v['title']}"
                )
            lines.append("")
        lines.append("=" * 70)
        return "\n".join(lines)

    @classmethod
    def _generate_json(cls, report, data):
        return json.dumps(data, indent=2, default=str)

    @classmethod
    def _generate_csv(cls, report, data):
        import csv
        from io import StringIO

        out = StringIO()
        w = csv.writer(out)

        if "scan_info" in data:
            w.writerow(["Scan Information"])
            w.writerow(["Field", "Value"])
            for k, v in data["scan_info"].items():
                w.writerow([k, v])
            w.writerow([])

        if data.get("ports"):
            w.writerow(["Port Results"])
            w.writerow(["Port", "Protocol", "State", "Service", "Product", "Version"])
            for p in data["ports"]:
                w.writerow([
                    p["port"], p["protocol"], p["state"],
                    p["service"], p["product"], p["version"],
                ])
            w.writerow([])

        if data.get("vulnerabilities"):
            w.writerow(["Vulnerabilities"])
            w.writerow(["CVE", "Title", "Severity", "Service", "Port", "Status"])
            for v in data["vulnerabilities"]:
                w.writerow([
                    v["cve"], v["title"], v["severity"],
                    v["service"], v["port"], v["status"],
                ])
        return out.getvalue()

    @classmethod
    def _generate_pdf(cls, report, data):
        """Render PDF via weasyprint using the HTML template; fall back safely."""
        try:
            import weasyprint
        except ImportError:
            logger.warning(
                f"weasyprint not installed — falling back to HTML "
                f"for report {report.id}"
            )
            # Keep format consistent: mark it html, save as .html
            report.format = "html"
            report.save(update_fields=["format"])
            return cls._generate_html(report, data)

        html_content = cls._generate_html(report, data)
        # base_url lets weasyprint resolve `assets/style.css` relative to templates
        return weasyprint.HTML(
            string=html_content, base_url=str(TEMPLATES_DIR)
        ).write_pdf()

    # ────────────────────────────────────────────────────────────────────
    # File saving
    # ────────────────────────────────────────────────────────────────────
    @classmethod
    def _save_report_file(cls, report, content):
        reports_dir = os.path.join(settings.MEDIA_ROOT, "reports", "generated")
        os.makedirs(reports_dir, exist_ok=True)

        # Copy assets once so <link rel="stylesheet" href="assets/style.css"> works
        cls._ensure_assets(reports_dir)

        fmt = (report.format or "html").lower()
        ext = "pdf" if isinstance(content, bytes) else fmt
        filename = f"report_{report.id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{ext}"
        filepath = os.path.join(reports_dir, filename)

        if isinstance(content, bytes):
            with open(filepath, "wb") as f:
                f.write(content)
        else:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(content)

        return f"reports/generated/{filename}"

    @classmethod
    def _ensure_assets(cls, reports_dir):
        """Copy tools/report_builder/templates/assets/ → MEDIA_ROOT/reports/generated/assets/."""
        src = TEMPLATES_DIR / "assets"
        if not src.is_dir():
            return
        dst = Path(reports_dir) / "assets"
        if not dst.is_dir():
            shutil.copytree(src, dst)
            return
        # Incremental copy: only files that are new or newer
        for f in src.iterdir():
            target = dst / f.name
            if not target.exists() or f.stat().st_mtime > target.stat().st_mtime:
                shutil.copy2(f, target)