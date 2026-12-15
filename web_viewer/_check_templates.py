"""
Enumerate every template referenced by a view (template_name= or render(...))
and report which ones don't resolve.

Run from web_viewer/:
    python3 _check_templates.py
"""
import os, re, sys, django
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
django.setup()

from pathlib import Path
from django.template.loader import get_template
from django.template import TemplateDoesNotExist

root = Path(__file__).resolve().parent
refs = set()

SKIP = {'migrations', '__pycache__', 'venv', '.venv'}

for py in root.rglob('*.py'):
    if any(part in py.parts for part in SKIP):
        continue
    text = py.read_text(encoding='utf-8', errors='ignore')
    # template_name = '...'  or template_name = "…"
    for m in re.finditer(r"template_name\s*=\s*['\"]([^'\"]+)['\"]", text):
        refs.add(m.group(1))
    # render(request, '...')  or render(request, "…", ...)
    for m in re.finditer(r"render\s*\([^,]+,\s*['\"]([^'\"]+)['\"]", text):
        refs.add(m.group(1))

missing = []
for name in sorted(refs):
    try:
        get_template(name)
    except TemplateDoesNotExist:
        missing.append(name)

print(f"Scanned {len(refs)} template references in {root}")
if missing:
    print(f"\n{len(missing)} MISSING:")
    for m in missing:
        print(f"  • {m}")
else:
    print("\nAll referenced templates exist. ✓")