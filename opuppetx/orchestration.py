from __future__ import annotations

from .presence import path_exists, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import time

from .identity_constants import __version__
from .audit_authconf import audit_authconf, audit_serverconf
from .audit_autosign import audit_autosign, audit_autosign_exec
from .audit_hiera import audit_hiera, audit_hieradata
from .audit_manifest import audit_manifest
from .audit_puppetconf import audit_puppetconf
from .audit_puppetdb import audit_puppetdb
from .audit_ssldir import audit_ssldir
from .audit_supplychain import audit_puppetfile, audit_r10k
from .audit_target import Target
from .colour_design_system import C
from .discovery import _KIND_ORDER
from .finding_model import KINDS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .path_helpers import Ctx
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# Audit orchestration & scoring
# ═══════════════════════════════════════════════════════════════


_AUDITORS: Dict[str, Any] = {"puppetconf": audit_puppetconf, "autosign": audit_autosign, "autosign_exec": audit_autosign_exec,
    "authconf": audit_authconf, "serverconf": audit_serverconf, "puppetdb": audit_puppetdb, "hiera": audit_hiera, "hieradata": audit_hieradata,
    "manifest": audit_manifest, "r10k": audit_r10k, "puppetfile": audit_puppetfile, "ssldir": audit_ssldir,}


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))


def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> Any:
    try:
        return fn()
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OPX-124", file=display, severity="info", evidence=type(e).__name__ + ": " + str(e)))
        return None

def audit_one(t: Target) -> Dict[str, Any]:
    t0 = time.time()
    t.load()
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    role = KINDS.get(t.kind, t.kind)
    if path_is_file(t.path) and t.text is None and t.kind != "autosign_exec":
        ff.append(finding("OPX-123", file=t.display, evidence=t.read_error))
    else:
        res = _safe_run(ff, lambda: _AUDITORS[t.kind](t), t.display)
        if res:
            ff.extend(res[0])
            summary = res[1]
            role = summary.get("role", role)
    ff = sort_findings(dedupe(ff))
    return {"target": t.display, "path": str(t.path), "kind": t.kind, "role": role, "summary": summary,
        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",}

def _correlate(reports: List[Dict[str, Any]], facts: Dict[str, Any]) -> None:
    """Cross-file rules: CA SAN / authz extension acceptance is only dangerous with broad autosign."""
    broad = facts.get("broad_autosign")
    if not broad:
        return
    for r in reports:
        new: List[Dict[str, Any]] = []
        changed = False
        for f in r["findings"]:
            if f["rule"] == "OPX-037":
                rid = "OPX-035" if "subject-alt-names" in f["evidence"] else "OPX-036"
                new.append(finding(rid, file=f["file"], line=f["line"], evidence=f["evidence"] + " + broad autosign (" + str(broad) + ")"))
                changed = True
            else:
                new.append(f)
        if changed:
            r["findings"] = sort_findings(dedupe(new))
            r["score"] = compute_score(r["findings"])

def audit_targets(items: List[Tuple[str, Path]], ctx: Ctx) -> Dict[str, Any]:
    facts: Dict[str, Any] = {}
    queue = sorted(items, key=lambda kp: _KIND_ORDER.index(kp[0]) if kp[0] in _KIND_ORDER else 99)
    seen: Set[Tuple[str, str]] = set()
    reports: List[Dict[str, Any]] = []
    i = 0
    while i < len(queue):
        kind, p = queue[i]
        i += 1
        key = (kind, str(p.resolve()) if path_exists(p) else str(p))
        if key in seen or kind not in _AUDITORS:
            continue
        seen.add(key)
        t = Target(kind, p, ctx, facts)
        reports.append(audit_one(t))
        for ek, ep in t.extra:
            ekey = (ek, str(ep.resolve()))
            if ekey not in seen and not any(ekey == (k2, str(p2.resolve())) for k2, p2 in queue[i:] if path_exists(p2)):
                queue.insert(i, (ek, ep))
    _correlate(reports, facts)
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OPuppetX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports, "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
