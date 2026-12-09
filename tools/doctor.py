"""Minimal doctor — extend in T5#28."""
import importlib
import shutil
import sys


_TOOLS = ("nmap", "masscan", "gobuster", "hydra", "searchsploit")
_MODULES = ("weasyprint", "scapy", "dns", "requests", "jinja2")


def _has_module(name):
    """
    True if `name` imports cleanly.

    Catches broad Exception, not just ImportError: WeasyPrint (and other
    cffi-based packages) raise OSError when their native C libraries are
    missing — `import weasyprint` finds the package, then crashes on
    `ffi.dlopen('gobject-2.0-0')`. Doctor must not crash on that.
    """
    try:
        importlib.import_module(name)
        return True
    except Exception:
        return False


def run_doctor(argv):
    checks = []
    for t in _TOOLS:
        checks.append((t, shutil.which(t) is not None))
    for m in _MODULES:
        checks.append((f"py:{m}", _has_module(m)))

    ok = 0
    for name, present in checks:
        print(f"  {'ok     ' if present else 'missing'}  {name}", file=sys.stderr)
        if present:
            ok += 1
    print(f"doctor: {ok}/{len(checks)} ok", file=sys.stderr)
    return 0 if ok == len(checks) else 3