"""Report writers: HTML (for the investigation report / demo), Markdown,
JSON and CSV (for further processing, e.g. in Timeline Explorer or Excel)."""

from __future__ import annotations

import csv
import html
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .detector import CHECK_NAMES, Analysis, Result
from .evaluate import METHODS, Evaluation
from .timeutil import format_filetime, human_delta


@dataclass
class CaseInfo:
    case_name: str = "EVIDENCE_USB timestomping examination"
    case_number: str = "DF-CY334-2026-01"
    examiner: str = "M. Zain, Ahmad Murtaza, Abdullah Bashir"
    evidence: str = ""
    evidence_hashes: dict = field(default_factory=dict)
    volume: dict = field(default_factory=dict)
    sources: dict = field(default_factory=dict)
    tz_minutes: int = 0

    @property
    def tz_label(self) -> str:
        if not self.tz_minutes:
            return "UTC"
        sign = "+" if self.tz_minutes > 0 else "-"
        m = abs(self.tz_minutes)
        return f"UTC{sign}{m // 60:02d}:{m % 60:02d}"


def _t(ft, tz):
    return format_filetime(ft, tz) if ft else ""


def result_dict(r: Result, tz: int) -> dict:
    e = r.file
    return {
        "entry": e.entry, "sequence": e.sequence, "path": e.path, "size": e.size,
        "verdict": r.verdict, "score": r.score, "checks_fired": r.fired,
        "baseline_flagged": r.baseline_flagged, "baseline_flags": r.baseline_flags,
        "si": {"created": _t(e.si.created, tz), "modified": _t(e.si.modified, tz),
               "mft_changed": _t(e.si.changed, tz), "accessed": _t(e.si.accessed, tz)},
        "fn": {"created": _t(e.fn.created, tz), "modified": _t(e.fn.modified, tz),
               "mft_changed": _t(e.fn.changed, tz), "accessed": _t(e.fn.accessed, tz)},
        "journal_created": _t(r.journal_created, tz),
        "recovered_created": _t(r.recovered_created, tz), "recovered_source": r.recovered_source,
        "findings": [{"check": f.check, "name": CHECK_NAMES[f.check], "severity": f.severity,
                      "detail": f.detail, "explained": f.explained, "explanation": f.explanation}
                     for f in r.findings],
        "journal_sessions": [{"start": _t(s.start, tz), "reasons": s.reason_text, "names": s.names}
                             for s in r.sessions],
    }


def write_json(path: Path, analysis: Analysis, case: CaseInfo, evaluation: Evaluation | None) -> None:
    data = {
        "tool": f"tsdetect {__version__}", "generated": datetime.now(timezone.utc).isoformat(),
        "timezone": case.tz_label, "case": {k: v for k, v in case.__dict__.items() if k != "tz_minutes"},
        "summary": summary_counts(analysis),
        "results": [result_dict(r, case.tz_minutes) for r in analysis.results],
    }
    if evaluation:
        data["evaluation"] = evaluation_dict(evaluation)
    path.write_text(json.dumps(data, indent=2))


def write_csv(path: Path, analysis: Analysis, tz: int) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Entry", "Seq", "Path", "Verdict", "Score", "ChecksFired", "MFTECmdFlags",
                    "SI_Created", "SI_Modified", "SI_MFTChanged", "SI_Accessed", "FN_Created",
                    "Journal_FileCreate", "Recovered_Created", "Recovered_From", "Reasons"])
        for r in analysis.results:
            e = r.file
            w.writerow([e.entry, e.sequence, e.path, r.verdict, r.score, " ".join(r.fired),
                        " ".join(r.baseline_flags), _t(e.si.created, tz), _t(e.si.modified, tz),
                        _t(e.si.changed, tz), _t(e.si.accessed, tz), _t(e.fn.created, tz),
                        _t(r.journal_created, tz), _t(r.recovered_created, tz), r.recovered_source,
                        " | ".join(f"{f.check}: {f.detail}" for f in r.findings if f.counts)])


def summary_counts(a: Analysis) -> dict:
    c = {"files": len(a.results), "Timestomped": 0, "Suspicious": 0, "Clean": 0, "baseline_flagged": 0,
         "journal_records": a.journal_records, "journal_available": a.journal_available}
    for r in a.results:
        c[r.verdict] += 1
        c["baseline_flagged"] += r.baseline_flagged
    return c


def evaluation_dict(ev: Evaluation) -> dict:
    return {
        "matched_files": ev.matched, "unmatched_truth": ev.unmatched_truth,
        "recovery": {"correct": ev.recovery_ok, "total": ev.recovery_total},
        "detectors": [{
            "name": s.name, "per_method": {m: {"detected": d, "total": t} for m, (d, t) in s.per_method.items()},
            "false_positives_normal": {"flagged": s.fp_normal[0], "total": s.fp_normal[1]},
            "false_positives_edge": {"flagged": s.fp_edge[0], "total": s.fp_edge[1]},
            "recall": round(s.recall, 3), "precision": round(s.precision, 3), "f1": round(s.f1, 3),
            "fp_rate": round(s.fpr, 3), "benign_marked_suspicious": s.suspicious_benign,
        } for s in ev.scores],
    }


# ---------------------------------------------------------------------- HTML

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--mute:#5b6475;--line:#e3e6ec;--red:#c62828;--amber:#b26a00;--green:#2e7d32;--blue:#1f4e8c}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 "Segoe UI",Roboto,Arial,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#13233f;color:#fff;padding:22px 36px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;color:#b9c6dd}
main{padding:22px 36px;max-width:1400px}h2{font-size:17px;margin:26px 0 10px;color:var(--blue)}
.cards{display:flex;gap:14px;flex-wrap:wrap}.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 18px;min-width:150px}
.card .n{font-size:28px;font-weight:700}.card .l{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.red{color:var(--red)}.amber{color:var(--amber)}.green{color:var(--green)}
table{border-collapse:collapse;width:100%;background:var(--card);border:1px solid var(--line);font-size:12.5px}
th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{background:#eef1f6;font-weight:600}
td.mono,span.mono{font-family:Consolas,"DejaVu Sans Mono",monospace;font-size:12px;white-space:nowrap}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11.5px;font-weight:600;color:#fff}
.b-Timestomped{background:var(--red)}.b-Suspicious{background:var(--amber)}.b-Clean{background:var(--green)}
.chk{display:inline-block;margin:1px 3px 1px 0;padding:0 6px;border-radius:4px;background:#e8edf7;color:#1f4e8c;font-size:11px;font-weight:600}
.chk.x{background:#eee;color:#888;text-decoration:line-through}
.kv{display:grid;grid-template-columns:200px 1fr;gap:4px 14px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 18px}
.kv div:nth-child(odd){color:var(--mute)}details{margin:2px 0}summary{cursor:pointer;color:var(--blue)}
.reason{color:var(--mute);font-size:12px}.foot{color:var(--mute);font-size:12px;margin:30px 0}
"""


def _badge(v: str) -> str:
    return f'<span class="badge b-{v}">{v}</span>'


def _chips(r: Result) -> str:
    out = []
    for f in r.findings:
        cls = "chk x" if f.explained else "chk"
        title = html.escape(f.explanation if f.explained else f.detail)
        out.append(f'<span class="{cls}" title="{title}">{f.check}</span>')
    return "".join(out) or '<span class="reason">none</span>'


def _bar_chart(ev: Evaluation) -> str:
    """Grouped bar chart (SVG) of detection rate per method for each detector."""
    colours = ["#9aa5b8", "#1f4e8c", "#e08a00", "#7b3fa0", "#2e7d32"]
    w, h, left, bottom = 760, 260, 50, 40
    groups = METHODS
    n = len(ev.scores)
    gw = (w - left - 20) / len(groups)
    bw = min(26, (gw - 20) / n)
    parts = [f'<svg viewBox="0 0 {w} {h + 22 * n + 10}" width="{w}" role="img" aria-label="Detection rate per method">']
    for pct in (0, 25, 50, 75, 100):
        y = h - bottom - (h - bottom - 10) * pct / 100
        parts.append(f'<line x1="{left}" x2="{w - 10}" y1="{y}" y2="{y}" stroke="#e3e6ec"/>'
                     f'<text x="{left - 8}" y="{y + 4}" font-size="11" text-anchor="end" fill="#5b6475">{pct}%</text>')
    for gi, m in enumerate(groups):
        gx = left + gi * gw + (gw - n * bw) / 2
        for si, s in enumerate(ev.scores):
            d, t = s.per_method.get(m, (0, 0))
            rate = d / t if t else 0
            bh = (h - bottom - 10) * rate
            x = gx + si * bw
            y = h - bottom - bh
            parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw - 3:.1f}" height="{bh:.1f}" fill="{colours[si % 5]}" rx="2"/>')
            parts.append(f'<text x="{x + (bw - 3) / 2:.1f}" y="{y - 3:.1f}" font-size="10" text-anchor="middle" fill="#1d2330">{d}/{t}</text>')
        parts.append(f'<text x="{left + gi * gw + gw / 2:.1f}" y="{h - bottom + 18}" font-size="13" font-weight="600" text-anchor="middle">{m}</text>')
    for si, s in enumerate(ev.scores):
        ly = h + 4 + si * 22
        parts.append(f'<rect x="{left}" y="{ly}" width="12" height="12" fill="{colours[si % 5]}"/>'
                     f'<text x="{left + 18}" y="{ly + 11}" font-size="12">{html.escape(s.name)}</text>')
    parts.append("</svg>")
    return "".join(parts)


def write_html(path: Path, analysis: Analysis, case: CaseInfo, evaluation: Evaluation | None) -> None:
    tz = case.tz_minutes
    c = summary_counts(analysis)
    esc = html.escape
    rows = []
    for r in analysis.results:
        e = r.file
        reasons = "".join(
            f'<div class="reason"><b>{f.check}</b> {esc(f.detail)}'
            + (f' <i>(explained: {esc(f.explanation)})</i>' if f.explained else "") + "</div>"
            for f in r.findings)
        rows.append(
            f"<tr><td>{e.entry}</td><td>{esc(e.path)}</td><td>{_badge(r.verdict)}</td><td>{_chips(r)}</td>"
            f"<td>{esc(' '.join(r.baseline_flags)) or '-'}</td>"
            f'<td class="mono">{_t(e.si.created, tz)}</td><td class="mono">{_t(e.fn.created, tz)}</td>'
            f'<td class="mono">{_t(r.journal_created, tz)}</td>'
            f"<td>{('<details><summary>' + str(len(r.findings)) + ' finding(s)</summary>' + reasons + '</details>') if r.findings else ''}</td></tr>")

    flagged = [r for r in analysis.results if r.flagged]
    tl_rows = []
    for r in sorted(flagged, key=lambda r: r.recovered_created or 0):
        e = r.file
        gap = human_delta((r.recovered_created or e.si.created) - e.si.created) if r.recovered_created else "-"
        tl_rows.append(f"<tr><td>{esc(e.path)}</td><td class='mono'>{_t(e.si.created, tz)}</td>"
                       f"<td class='mono'>{_t(r.recovered_created, tz) or 'not recoverable'}</td>"
                       f"<td>{esc(r.recovered_source) or '-'}</td><td>{gap}</td></tr>")

    eval_html = ""
    if evaluation:
        head = "".join(f"<th>{m}</th>" for m in METHODS)
        body = []
        for s in evaluation.scores:
            cells = "".join(f"<td>{d}/{t}</td>" for d, t in (s.per_method.get(m, (0, 0)) for m in METHODS))
            body.append(f"<tr><td><b>{esc(s.name)}</b></td>{cells}<td>{s.fp_normal[0]}/{s.fp_normal[1]}</td>"
                        f"<td>{s.fp_edge[0]}/{s.fp_edge[1]}</td><td>{s.recall:.0%}</td><td>{s.precision:.0%}</td>"
                        f"<td>{s.f1:.2f}</td><td>{s.suspicious_benign}</td></tr>")
        eval_html = f"""
<h2>Evaluation against ground truth</h2>
<p>{evaluation.matched} files matched to the ground-truth log. A file counts as detected only when
the verdict is <b>Timestomped</b> (for the baseline: when MFTECmd's SI&lt;FN or uSecZeros flag is set).</p>
<table><tr><th>Detector</th>{head}<th>FP normal</th><th>FP edge cases</th><th>Recall</th><th>Precision</th><th>F1</th><th>Benign marked Suspicious</th></tr>
{''.join(body)}</table>
<p style="margin-top:14px">{_bar_chart(evaluation)}</p>
<p>True creation time recovered (within 2 s of ground truth) for <b>{evaluation.recovery_ok} of {evaluation.recovery_total}</b> forged files.</p>"""

    vol = "".join(f"<div>{esc(k)}</div><div>{esc(str(v))}</div>" for k, v in case.volume.items())
    hashes = "".join(f"<div>{esc(k.upper())}</div><div class='mono'>{esc(v)}</div>" for k, v in case.evidence_hashes.items())
    sources = "".join(f"<div>{esc(k)}</div><div>{esc(str(v))}</div>" for k, v in case.sources.items())
    checks = "".join(f"<span class='chk'>{k}</span> {esc(v)} &nbsp; " for k, v in CHECK_NAMES.items())
    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Timestomping detection report - {esc(case.case_name)}</title><style>{CSS}</style></head><body>
<header><h1>NTFS Timestomping Detection Report</h1>
<p>{esc(case.case_name)} &middot; Case {esc(case.case_number)} &middot; Times in {case.tz_label} &middot; tsdetect {__version__}</p></header>
<main>
<div class="cards">
<div class="card"><div class="n">{c['files']}</div><div class="l">Files analysed</div></div>
<div class="card"><div class="n red">{c['Timestomped']}</div><div class="l">Timestomped</div></div>
<div class="card"><div class="n amber">{c['Suspicious']}</div><div class="l">Suspicious</div></div>
<div class="card"><div class="n green">{c['Clean']}</div><div class="l">Clean</div></div>
<div class="card"><div class="n">{c['baseline_flagged']}</div><div class="l">Flagged by MFTECmd flags</div></div>
<div class="card"><div class="n">{c['journal_records'] if c['journal_available'] else 'none'}</div><div class="l">USN journal records</div></div>
</div>
<h2>Case and evidence</h2>
<div class="kv"><div>Examiners</div><div>{esc(case.examiner)}</div><div>Evidence</div><div>{esc(case.evidence)}</div>{hashes}{vol}{sources}</div>
<h2>Recovered timeline of files judged Timestomped</h2>
<table><tr><th>File</th><th>Claimed creation ($SI)</th><th>Recovered true creation</th><th>Recovered from</th><th>Backdated by</th></tr>{''.join(tl_rows) or '<tr><td colspan=5>none</td></tr>'}</table>
{eval_html}
<h2>All files</h2>
<p class="reason">Checks: {checks}. A struck-through check fired but was explained by benign journal activity.</p>
<table><tr><th>MFT #</th><th>Path</th><th>Verdict</th><th>Checks</th><th>MFTECmd</th><th>$SI created</th><th>$FN created</th><th>Journal FileCreate</th><th>Details</th></tr>
{''.join(rows)}</table>
<p class="foot">Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} by tsdetect {__version__}. Method after Oh, Lee &amp; Hwang, IEEE Access 12 (2024) 72544-72565.</p>
</main></body></html>"""
    path.write_text(doc, encoding="utf-8")


def write_markdown(path: Path, analysis: Analysis, case: CaseInfo, evaluation: Evaluation | None) -> None:
    tz = case.tz_minutes
    c = summary_counts(analysis)
    lines = [f"# Timestomping detection report: {case.case_name}", "",
             f"Case {case.case_number}. Examiners: {case.examiner}. Times in {case.tz_label}.", "",
             f"Files analysed: **{c['files']}**, Timestomped: **{c['Timestomped']}**, "
             f"Suspicious: **{c['Suspicious']}**, Clean: **{c['Clean']}**. "
             f"MFTECmd flags alone would flag {c['baseline_flagged']}.", "",
             "## Files judged Timestomped", "",
             "| MFT # | File | Claimed creation ($SI) | Recovered true creation | Source | Checks |",
             "|---|---|---|---|---|---|"]
    for r in analysis.results:
        if r.flagged:
            lines.append(f"| {r.file.entry} | {r.file.path} | {_t(r.file.si.created, tz)} | "
                         f"{_t(r.recovered_created, tz)} | {r.recovered_source} | {' '.join(r.fired)} |")
    sus = [r for r in analysis.results if r.verdict == "Suspicious"]
    if sus:
        lines += ["", "## Suspicious (one weak indicator)", ""]
        for r in sus:
            lines.append(f"- `{r.file.path}`: " + "; ".join(f.detail for f in r.findings if f.counts))
    if evaluation:
        lines += ["", "## Evaluation", "", "| Detector | " + " | ".join(METHODS) + " | FP normal | FP edge | Recall | Precision |",
                  "|---" * (len(METHODS) + 5) + "|"]
        for s in evaluation.scores:
            lines.append(f"| {s.name} | " + " | ".join(f"{d}/{t}" for d, t in (s.per_method.get(m, (0, 0)) for m in METHODS))
                         + f" | {s.fp_normal[0]}/{s.fp_normal[1]} | {s.fp_edge[0]}/{s.fp_edge[1]} | {s.recall:.0%} | {s.precision:.0%} |")
        lines.append(f"\nTrue creation time recovered for {evaluation.recovery_ok}/{evaluation.recovery_total} forged files.")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
