"""
CSS inlining — the ONE place where `<link rel="stylesheet" href="assets/style.css">`
gets replaced with `<style>…</style>` in rendered HTML.

Used by:
    tools/report_builder/generator.py   (CLI report generation)
    web_viewer/reports/services.py      (web report generation)

Not used by:
    templatetags.inline_static          (Django template tag — different engine)
    Jinja `inline_styles(...)` global   (template-authored inline, no link to replace)
"""
import re
from pathlib import Path


_PATTERN = re.compile(
    r'<link\b[^>]*?'
    r'rel\s*=\s*["\']stylesheet["\'][^>]*?'
    r'href\s*=\s*["\'](?:\./)?assets/style\.css["\'][^>]*?>'
    r'|'
    r'<link\b[^>]*?'
    r'href\s*=\s*["\'](?:\./)?assets/style\.css["\'][^>]*?'
    r'rel\s*=\s*["\']stylesheet["\'][^>]*?>',
    re.IGNORECASE,
)


def read_css(css_path):
    """Return the CSS text, or '' on any error."""
    try:
        return Path(css_path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def inline_stylesheets(html, css_path):
    """Replace <link href="assets/style.css"> with an inline <style> block."""
    css = read_css(css_path)
    if not css:
        return html
    return _PATTERN.sub(f"<style>\n{css}\n</style>", html)