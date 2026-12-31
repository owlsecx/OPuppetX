from __future__ import annotations

from .interactive_modules import module_compare
import sys
import time

from .identity_constants import __website__
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_audit_file, module_audit_root, module_audit_tree, module_category_view, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# Main menu
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [("1",  C.GREEN,   "Audit File",           "any Puppet file — type auto-detected"),
    ("2",  C.GREEN,   "Audit Directory",      "control-repo / conf.d / ssl tree"),
    ("3",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("4",  C.GREEN,   "Scan This Host",       "find Puppet files locally (read-only)"),
    ("C",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("T",  C.MAGENTA, "Hardened Templates",   "secure Puppet baselines"), ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened sets"),  ("M",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"), ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"), ("X",  C.RED,     "Exit",                 ""),]

_DISPATCH = {"1": module_audit_file, "2": module_audit_tree, "3": module_audit_root, "4": module_scan_local,
    "C": module_category_view, "T": module_hardening_template, "R": module_rules, "E": module_explain,
    "D": module_demo, "M": module_compare, "S": module_settings, "A": module_about,}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
