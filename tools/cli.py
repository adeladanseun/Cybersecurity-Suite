"""
Unified CLI entry point — T4#19.

    python3 -m tools.cli {discover,scan,vulns,report,doctor} [options]
    python3 -m tools.cli <sub> ... --json      # structured result to stdout

Exit codes (all subcommands):
    0  success, results produced
    1  failure
    2  bad arguments
    3  ran clean, zero results
"""
import contextlib
import io
import json
import os
import sys


def _get_opt(argv, names, default=None):
    for i, a in enumerate(argv):
        for name in names:
            if a == name and i + 1 < len(argv):
                return argv[i + 1]
            if a.startswith(name + "="):
                return a.split("=", 1)[1]
    return default


def _discover(argv):
    from tools.network_discovery.cli import _cli
    return _cli(argv)


def _scan(argv):
    from tools.port_scanner.cli import _cli
    return _cli(argv)


def _vulns(argv):
    from tools.vuln_checker.cli import _cli
    return _cli(argv)


def _report(argv):
    from tools.report_builder.cli import _cli
    return _cli(argv)


def _doctor(argv):
    from tools.doctor import run_doctor
    return run_doctor(argv)


def _output_path(sub, argv):
    if sub == "discover":
        return _get_opt(argv, ["-o", "--output"], "data/intermediate/discovery.json")
    if sub == "scan":
        combined = _get_opt(argv, ["--combined-output"])
        if combined:
            return combined
        outdir = _get_opt(argv, ["--output-dir", "--output"], "data/intermediate")
        audit = _get_opt(argv, ["--audit-name"], "scan")
        return os.path.join(outdir, f"{audit}_scan.json")
    if sub == "vulns":
        return _get_opt(argv, ["-o", "--output"])
    return None


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print("usage: python3 -m tools.cli {discover,scan,vulns,report,doctor} [options]",
              file=sys.stderr)
        return 0 if argv else 2

    sub, rest = argv[0], argv[1:]
    handlers = {
        "discover": _discover, "scan": _scan, "vulns": _vulns,
        "report": _report, "doctor": _doctor,
    }
    if sub not in handlers:
        print(f"Unknown subcommand: {sub}", file=sys.stderr)
        return 2

    want_json = any(a == "--json" for a in rest)
    if want_json:
        rest = [a for a in rest if a != "--json"]

    if not want_json:
        return handlers[sub](rest)

    captured = io.StringIO()
    with contextlib.redirect_stderr(captured):
        rc = handlers[sub](rest)

    result = {"subcommand": sub, "returncode": rc, "human_output": captured.getvalue()}

    if sub != "doctor":
        path = _output_path(sub, rest)
        result["output_path"] = path
        if path and os.path.exists(path):
            try:
                with open(path) as f:
                    result["data"] = json.load(f)
            except (json.JSONDecodeError, OSError) as e:
                result["error"] = f"could not read output file: {e}"
        else:
            result["error"] = "no output file produced"

    json.dump(result, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())