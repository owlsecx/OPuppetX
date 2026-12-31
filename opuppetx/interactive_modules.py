from __future__ import annotations

from .recognise import why_unknown
from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity_constants import __author__, __edition__, __license__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import explain_rule, run_demo
from .discovery import classify_path, discover, expand_dir
from .finding_model import CATEGORIES, KINDS, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES
from .knowledge_base import _SCAN_BASES
from .orchestration import audit_targets, filter_min
from .path_helpers import Ctx, is_executable
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# Interactive modules
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if path_is_dir(p) if must_dir else (path_is_file(p) or (allow_dir and path_is_dir(p))):
        return p
    err(("Not a directory: " if must_dir else "Not found: ") + str(p))
    return None

def _run_and_show(items: List[Tuple[str, Path]], ctx: Ctx, label: str = "") -> None:
    if not items:
        warn("Nothing to audit.")
        return
    for i, (_k, p) in enumerate(items, 1):
        print(progress_bar(i, len(items), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(items, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def _items_for(kind: str, p: Path) -> List[Tuple[str, Path]]:
    if kind == "autosign":
        return [("autosign_exec" if is_executable(p) else "autosign", p)]
    if path_is_dir(p):
        return expand_dir(p, kind) if kind in ("manifest", "hieradata", "puppetdb", "serverconf") else discover(p)
    return [(kind, p)]

_PICK_KINDS: List[str] = ["puppetconf", "autosign", "authconf", "serverconf", "puppetdb", "hiera", "hieradata",
                          "manifest", "r10k", "puppetfile", "ssldir"]

def module_audit_file() -> None:
    print_header("Audit a Puppet file (type auto-detected)")
    hint("puppet.conf, autosign.conf / policy, auth.conf, ca/webserver/puppetserver.conf, jetty.ini, database.ini,")
    hint("hiera.yaml, hieradata *.yaml, *.pp, r10k.yaml, Puppetfile — or an ssl / conf.d directory.")
    p = _ask_path("Path to file or directory", allow_dir=True)
    if not p:
        return
    why = why_unknown(p) if p.is_file() else ""
    if why:
        err("Not graded: " + why)
        return
    kind = classify_path(p) or ("autosign_exec" if is_executable(p) else ("manifest" if p.suffix == ".pp" else None))
    if not kind:
        ch = menu_choice({str(i): KINDS[k] for i, k in enumerate(_PICK_KINDS, 1)}, "File type")
        if not ch:
            return
        kind = _PICK_KINDS[int(ch) - 1]
    _run_and_show(_items_for(kind, p), Ctx(None), _safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering Puppet configuration, code and key material under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    if not found:
        warn("No Puppet files found under " + str(base))
        return
    for k, n in Counter(k for k, _p in found).items():
        ok(KINDS.get(k, k).ljust(36) + " " + str(n))
    _run_and_show(found, ctx, label)

def module_audit_tree() -> None:
    print_header("Audit a control-repo / config directory")
    hint("Auto-discovers puppet.conf, conf.d, hiera, hieradata, manifests, Puppetfile, r10k.yaml, ssl dirs.")
    p = _ask_path("Directory", must_dir=True)
    if p:
        _discover_and_run(p, Ctx(None), _safe_name(str(p)))

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if p:
        ctx = Ctx(str(p))
        _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches " + ", ".join(_SCAN_BASES[:5]) + " ... Read-only, no network.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    ch = menu_choice({str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        if any(f["category"] == cat for f in r["findings"]):
            print_header(r["target"])
            render_findings(r, verbose=True, categories=[cat])

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = [[rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"], r["mitre"]] for rid, r in sorted(RULES.items())]
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OPX-040 or 40)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    (ok if rc == 0 else err)("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    keys = list(HARDENED_TEMPLATES)
    ch = menu_choice({str(i): HARDENED_TEMPLATES[k][0] for i, k in enumerate(keys, 1)}, "Template")
    if not ch:
        return
    fname, text = HARDENED_TEMPLATES[keys[int(ch) - 1]]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)

def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OPuppetX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "opuppetx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            allowed = {"min_severity": SEVERITIES, "fail_on": ["none"] + SEVERITIES[:5]}.get(k)
            if isinstance(cur, int) and not (v.isdigit() and 1 <= int(v) <= 1000000):
                err("Invalid value: integer 1–1000000"); continue
            if allowed and v not in allowed:
                err("Invalid value: one of " + ", ".join(allowed)); continue
            CONFIG[k] = int(v) if isinstance(cur, int) else v
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OPuppetX")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Covers puppet.conf, autosign, auth.conf, puppetserver conf.d, PuppetDB, Hiera/eyaml, manifests,")
    hint("r10k / Puppetfile and SSL directories. Puppet only — see OAnsibleX / OSaltX for other CM tools.")
    hint("Secrets (passwords, tokens, keys) are always masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
