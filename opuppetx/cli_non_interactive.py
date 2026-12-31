from __future__ import annotations

from .path_helpers import read_text
import re
from .accepted import apply_accepted, load_accepted
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .colour_design_system import _strip_ansi






from .recognise import known_only
from .presence import denied_notes
import contextlib
from .presence import path_exists, path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import argparse
import csv
import io
import json
import sys

from .identity_constants import __edition__, __website__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import explain_rule, run_demo
from .discovery import classify_path, discover
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .hardened_templates import HARDENED_TEMPLATES, template_text
from .interactive_modules import _items_for
from .orchestration import audit_targets, filter_min, worst_severity
from .path_helpers import Ctx, is_executable
from .rendering import render_result
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# CLI mode
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OPuppetX --puppetconf /etc/puppetlabs/puppet/puppet.conf    server/agent settings (+ autosign, ssldir)
  OPuppetX --server-conf /etc/puppetlabs/puppetserver/conf.d  auth.conf, ca.conf, webserver.conf
  OPuppetX --puppetdb /etc/puppetlabs/puppetdb/conf.d         jetty.ini / database.ini
  OPuppetX --path ./control-repo                              auto-discover a control repo
  OPuppetX --manifests site/ --hieradata data/                manifests and hieradata trees
  OPuppetX --root /mnt/image                                  discover & audit an offline tree
  OPuppetX --scan                                             discover Puppet files on this host
  OPuppetX --path . --sarif -o opuppetx.sarif --min-severity medium --fail-on high
  OPuppetX --list-rules --format md
  OPuppetX --explain OPX-040
  OPuppetX --template authconf > auth.conf
  OPuppetX --demo                                             self-test (exit 3 if a detection is missed)

  OPuppetX … -o report.html --accept accepted.json      known exceptions stay out of the score
  OPuppetX … --baseline old.json                        what is new, what was resolved
exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "applies_to", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]), r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(10) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    L.append("")
    L.append(str(len(rules)) + " rules")
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and not path_exists(Path(c).expanduser())) else Path(c).expanduser()
    return p if (path_is_file(p) or path_is_dir(p)) else None

_CLI_KINDS: List[Tuple[str, str, str]] = [("puppetconf", "puppetconf", "puppet.conf (autosign policy & ssldir are followed)"),
    ("autosign", "autosign", "autosign.conf or autosign policy executable"), ("auth", "authconf", "puppetserver auth.conf (HOCON or legacy)"),
    ("server_conf", "serverconf", "puppetserver.conf / ca.conf / webserver.conf or a conf.d dir"),
    ("puppetdb", "puppetdb", "PuppetDB jetty.ini / database.ini or conf.d dir"), ("hiera", "hiera", "hiera.yaml"),
    ("hieradata", "hieradata", "hieradata YAML file or directory"), ("manifests", "manifest", ".pp file or directory"), ("r10k", "r10k", "r10k.yaml"),
    ("puppetfile", "puppetfile", "Puppetfile"), ("ssldir", "ssldir", "Puppet ssldir or CA directory"),]


def _show_diff(diff: Dict[str, Any], fmt: str, args: argparse.Namespace) -> int:
    """Print or save a comparison; --fail-on looks at the new findings."""
    if fmt not in DIFF_FORMATS:
        print(f"[ERROR] a comparison cannot be written as {fmt}", file=sys.stderr)
        return 1
    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(DIFF_FORMATS[fmt](diff), args.output)
    else:
        render_diff(diff)
    floor = args.fail_on or CONFIG.get("fail_on", "none")
    if floor != "none" and any(sev_at_least(f["severity"], floor) for f in diff["added"]):
        print(f"[FAIL] new finding at or above --fail-on '{floor}'", file=sys.stderr)
        return 2
    return rc


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="OPuppetX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OPuppetX — offline, read-only Puppet configuration-hardening auditor")
    for dest, _kind, helptext in _CLI_KINDS:
        parser.add_argument("--" + dest.replace("_", "-"), dest=dest, metavar="PATH", action="append", help=helptext + " (repeatable)")
    parser.add_argument("-p", "--path", metavar="PATH", action="append", help="any file or directory — type auto-detected / discovered (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR", help="offline filesystem root; discover files & resolve absolute paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover Puppet files on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5], help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    for fm in ("json", "sarif", "md", "csv", "html"):
        parser.add_argument("--" + fm, action="store_true", help="shortcut for --format " + fm)
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the report to a file; its ending decides the format")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--no-perms", action="store_true", help="skip file / directory permission checks")
    parser.add_argument("--no-manifests", action="store_true", help="skip .pp files during discovery")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OPX-040)")
    parser.add_argument("--template", nargs="?", const="all", metavar="NAME",
                        help="print a hardened template: " + ", ".join(HARDENED_TEMPLATES) + ", all, list")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"OPuppetX {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    for flag, key, val in (("no_perms", "check_perms", False), ("no_manifests", "scan_manifests", False), ("show_secrets", "show_secrets", True)):
        if getattr(args, flag):
            CONFIG[key] = val
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = next((k for k in EXPORTERS if k != "txt" and getattr(args, k, False)), "") or args.format or (
        by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            return _show_diff(compare_reports(*map(load_report, args.compare)), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        tt = template_text(args.template)
        if tt is None:
            print(f"[ERROR] unknown template: {args.template} (try --template list)", file=sys.stderr)
            return 1
        return _emit(tt, args.output)
    if args.demo:
        if fmt != "txt":
            print("[ERROR] --demo writes plain text only", file=sys.stderr)
            return 1
        if not args.output:
            return run_demo(verbose=not args.quiet)
        with contextlib.redirect_stdout(io.StringIO()) as shown_text:
            rc = run_demo(verbose=not args.quiet)
        return _emit(_strip_ansi(shown_text.getvalue()), args.output) or rc

    if args.root and not path_is_dir(Path(args.root).expanduser()):
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    items: List[Tuple[str, Path]] = []
    named_files: List[Path] = []
    kinds: Dict[str, str] = {}
    for dest, kind, _h in _CLI_KINDS:
        for c in getattr(args, dest) or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            if kind == "ssldir" or path_is_dir(p):
                items.extend([(kind, p)] if kind == "ssldir" else _items_for(kind, p))
            else:
                named_files += [q for _k, q in _items_for(kind, p)]
                kinds.update({str(q): k for k, q in _items_for(kind, p)})
    for c in args.path or []:
        p = _resolve_input(ctx, c)
        if p is None:
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        if path_is_dir(p):
            found = discover(p)
            if not found:
                print(f"[!] no Puppet files discovered under {p}", file=sys.stderr)
            items.extend(found)
        else:
            k = classify_path(p)
            if not k:
                k = "autosign_exec" if is_executable(p) else ("manifest" if p.suffix == ".pp" else None)
            if not k:
                print(f"[ERROR] cannot determine file type of {c}; use a typed option such as --hiera", file=sys.stderr)
                return 1
            items.append((k, p))
    named = {str(p) for p in list(named_files)}
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        items.extend(found)
        if not found:
            print(f"[!] no Puppet files discovered under {base}", file=sys.stderr)
    if not items and not named_files:
        if args.root or args.scan or args.path or any(getattr(args, d) for d, _k, _h in _CLI_KINDS):
            return 1
        parser.print_help()
        return 0

    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List[Tuple[Path, str]] = []
    named_files = known_only(named_files, skipped)
    for p in [q for q in named_files if q.suffix in (".yaml", ".yml", ".eyaml")]:
        if not re.search(r"^\s*[\w:.\"'-]+\s*:(\s|$)", read_text(p)[0] or "", re.M):
            skipped.append((p, "no YAML data in it"))
            named_files.remove(p)
    for p, why in skipped:
        print(("[ERROR] " if str(p) in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    if not (named_files or items):
        return 1
    result = audit_targets(items + [(kinds[str(p)], p) for p in named_files], ctx)
    if not result["reports"]:
        print("[ERROR] nothing to audit", file=sys.stderr)
        return 1
    if accepted:
        result = apply_accepted(result, accepted)
    result["notes"] = (result.get("notes") or []) + denied_notes()
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = dict(filter_min(result, min_sev), min_severity=min_sev)
    if args.baseline:
        try:
            return _show_diff(compare_reports(load_report(args.baseline), shown), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rc = 1 if any(str(p) in named for p, _ in skipped) else 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output) or rc
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
