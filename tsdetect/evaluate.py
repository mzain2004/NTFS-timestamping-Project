"""Compare detector output with a ground-truth log and compute the metrics
named in the proposal (Section 7.5): detection rate per method, false-positive
rate for normal files and for edge cases, precision, and timestamp recovery.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path

from .detector import Analysis, Result
from .timeutil import TICKS_PER_SECOND, parse_timestamp

METHODS = ["M1", "M2", "M3", "M4"]


@dataclass
class TruthRow:
    path: str
    group: str  # normal | edge | forged
    method: str
    case: str
    true_created: int | None
    claimed_created: int | None
    notes: str


def load_ground_truth(path: str | Path) -> dict[str, TruthRow]:
    rows: dict[str, TruthRow] = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            key = _norm(r["path"])
            rows[key] = TruthRow(path=r["path"], group=r["group"], method=r.get("method", ""),
                                 case=r.get("case", ""),
                                 true_created=parse_timestamp(r.get("true_created_utc", "")),
                                 claimed_created=parse_timestamp(r.get("claimed_created_utc", "")),
                                 notes=r.get("notes", ""))
    return rows


def _norm(p: str) -> str:
    return p.replace("/", "\\").lstrip(".\\").lower()


@dataclass
class Scores:
    name: str
    per_method: dict[str, tuple[int, int]] = field(default_factory=dict)  # detected, total
    fp_normal: tuple[int, int] = (0, 0)
    fp_edge: tuple[int, int] = (0, 0)
    suspicious_benign: int = 0
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def fpr(self) -> float:
        n = self.fp_normal[1] + self.fp_edge[1]
        return (self.fp_normal[0] + self.fp_edge[0]) / n if n else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0


@dataclass
class Evaluation:
    scores: list[Scores]
    matched: int
    unmatched_truth: list[str]
    per_file: list[dict]
    recovery_ok: int
    recovery_total: int


def score(name: str, results: list[Result], truth: dict[str, TruthRow], use_baseline: bool) -> Scores:
    s = Scores(name=name)
    det = {m: [0, 0] for m in METHODS}
    fpn, fpe = [0, 0], [0, 0]
    for r in results:
        t = truth.get(_norm(r.file.path))
        if t is None:
            continue
        flagged = r.baseline_flagged if use_baseline else r.flagged
        if t.group == "forged":
            det.setdefault(t.method, [0, 0])
            det[t.method][1] += 1
            if flagged:
                det[t.method][0] += 1
                s.tp += 1
            else:
                s.fn += 1
        else:
            bucket = fpn if t.group == "normal" else fpe
            bucket[1] += 1
            if flagged:
                bucket[0] += 1
                s.fp += 1
            elif not use_baseline and r.verdict == "Suspicious":
                s.suspicious_benign += 1
    s.per_method = {m: tuple(v) for m, v in det.items()}
    s.fp_normal, s.fp_edge = tuple(fpn), tuple(fpe)
    return s


def evaluate(analyses: dict[str, Analysis], truth: dict[str, TruthRow], primary: str) -> Evaluation:
    scores = [score("MFTECmd flags (baseline: C1+C2)", analyses[primary].results, truth, True)]
    for name, a in analyses.items():
        scores.append(score(name, a.results, truth, False))
    seen = {_norm(r.file.path) for r in analyses[primary].results}
    unmatched = [t.path for k, t in truth.items() if k not in seen]
    per_file = []
    ok = total = 0
    for r in analyses[primary].results:
        t = truth.get(_norm(r.file.path))
        if t is None:
            continue
        rec_ok = None
        if t.group == "forged" and t.true_created:
            total += 1
            if r.recovered_created is not None and abs(r.recovered_created - t.true_created) <= 2 * TICKS_PER_SECOND:
                ok += 1
                rec_ok = True
            else:
                rec_ok = False
        per_file.append({"path": r.file.path, "group": t.group, "method": t.method, "case": t.case,
                         "verdict": r.verdict, "baseline": r.baseline_flagged,
                         "fired": ",".join(r.fired), "recovered_ok": rec_ok})
    return Evaluation(scores=scores, matched=len(per_file), unmatched_truth=unmatched,
                      per_file=per_file, recovery_ok=ok, recovery_total=total)
