from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple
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
    p = ctx.real(c) if (ctx.root and c.startswith("/") and not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_dir()) else None

_CLI_KINDS: List[Tuple[str, str, str]] = [("puppetconf", "puppetconf", "puppet.conf (autosign policy & ssldir are followed)"),
    ("autosign", "autosign", "autosign.conf or autosign policy executable"), ("auth", "authconf", "puppetserver auth.conf (HOCON or legacy)"),
    ("server_conf", "serverconf", "puppetserver.conf / ca.conf / webserver.conf or a conf.d dir"),
    ("puppetdb", "puppetdb", "PuppetDB jetty.ini / database.ini or conf.d dir"), ("hiera", "hiera", "hiera.yaml"),
    ("hieradata", "hieradata", "hieradata YAML file or directory"), ("manifests", "manifest", ".pp file or directory"), ("r10k", "r10k", "r10k.yaml"),
    ("puppetfile", "puppetfile", "Puppetfile"), ("ssldir", "ssldir", "Puppet ssldir or CA directory"),]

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
    for fm in ("json", "sarif", "md", "csv"):
        parser.add_argument("--" + fm, action="store_true", help="shortcut for --format " + fm)
    parser.add_argument("-o", "--output", help="write report to file")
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
    fmt = next((fm for fm in ("json", "sarif", "md", "csv") if getattr(args, fm)), args.format or "txt")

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
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    items: List[Tuple[str, Path]] = []
    for dest, kind, _h in _CLI_KINDS:
        for c in getattr(args, dest) or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            items.extend([(kind, p)] if kind == "ssldir" else _items_for(kind, p))
    for c in args.path or []:
        p = _resolve_input(ctx, c)
        if p is None:
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        if p.is_dir():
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
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        items.extend(found)
        if not found:
            print(f"[!] no Puppet files discovered under {base}", file=sys.stderr)
    if not items:
        if args.root or args.scan or args.path:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(items, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
