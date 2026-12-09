"""
Diff Report Generator - Generate comparison reports between scans
"""

import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from core.file_manager import FileManager
from core.logger import get_logger


class DiffReportGenerator:
    """Generate reports comparing two scan results."""
    
    def __init__(self):
        self.fm = FileManager()
        self.logger = get_logger("diff_report")
    
    def generate_diff(self, current_data, previous_data):
        """Comparison report — uses ScanDiffer as the engine, adds findings
        and metadata on top of the raw diff."""
        from tools.port_scanner.differ import ScanDiffer

        raw = ScanDiffer().compare_scans(current_data, previous_data)

        findings = []

        for p in raw['new_ports']:
            findings.append({
                'type': 'new_port',
                'severity': 'medium',
                'title': f"New open port: {p['port']} ({p.get('service', 'unknown')})",
                'description': (
                    f"Port {p['port']} ({p.get('service', 'unknown')}) on "
                    f"{p.get('host', '?')} is now open. Previously not detected."
                ),
                'port': p['port'],
                'service': p.get('service', 'unknown'),
            })

        for p in raw['closed_ports']:
            findings.append({
                'type': 'closed_port',
                'severity': 'info',
                'title': f"Port closed: {p['port']} ({p.get('service', 'unknown')})",
                'description': (
                    f"Port {p['port']} on {p.get('host', '?')} is no longer open."
                ),
                'port': p['port'],
                'service': p.get('service', 'unknown'),
            })

        for item in raw['changed_ports']:
            changes_str = [
                f"{c['field']}: {c['from']} → {c['to']}"
                for c in item['changes']
            ]
            findings.append({
                'type': 'changed_port',
                'severity': 'high',
                'title': f"Port {item['port']} configuration changed",
                'description': '; '.join(changes_str),
                'port': item['port'],
                'service': item['current'].get('service', 'unknown'),
            })

        return {
            'comparison_metadata': {
                'current_scan_time':  (current_data.get('scan_metadata') or {}).get('timestamp', 'Unknown'),
                'previous_scan_time': (previous_data.get('scan_metadata') or {}).get('timestamp', 'Unknown'),
                'generated_at':       datetime.now().isoformat(),
            },
            'summary': {
                'total_new':       raw['summary']['total_new'],
                'total_closed':    raw['summary']['total_closed'],
                'total_changed':   raw['summary']['total_changed'],
                'total_unchanged': raw['summary']['total_unchanged'],
                'total_findings':  len(findings),
                'risk_change':     self._risk_change(raw['summary']),
            },
            'findings':         findings,
            'new_ports':        raw['new_ports'],
            'closed_ports':     raw['closed_ports'],
            'changed_ports':    raw['changed_ports'],
            'unchanged_ports':  raw['unchanged_ports'],
        }

    def _risk_change(self, summary):
        change = (
            summary['total_new']
            - summary['total_closed']
            + summary['total_changed'] * 2
        )
        if change > 3:
            return 'increased'
        if change < -2:
            return 'decreased'
        return 'stable'

