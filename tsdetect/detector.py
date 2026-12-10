"""Detection checks C1-C5 and the per-file verdict.

=====  ==============================  ========  =========================================
Check  Rule                            Weight    Explained away (benign) when ...
=====  ==============================  ========  =========================================
C1     $SI Born earlier than $FN Born  strong    the journal shows NTFS filename tunnelling
C2     zero sub-seconds in $SI B or M  weak      only M is zero and the journal shows the
                                                 time was set while the file was being
                                                 written (copy / archive extraction)
C3     journal BasicInfoChange with    weak      (cannot be explained: attribute changes
       no data change in the session             look the same, so it is weak on its own)
C4     $SI B (or M) earlier than the   strong    tunnelling, or (for M only) the creation
       journal FileCreate of the entry           session also set times (copy / extract)
C5     $SI Born much older than the    weak      tunnelling
       $FN Born of lower MFT entries
=====  ==============================  ========  =========================================

Verdict: ``Timestomped`` if at least one unexplained strong indicator or two
unexplained weak ones; ``Suspicious`` if exactly one weak indicator; otherwise
``Clean``. The MFTECmd baseline flags a file when SI<FN or uSecZeros is true.

The journal-correlation idea and the tunnelling exception follow Oh, Lee and
Hwang (IEEE Access, 2024), who showed that earlier journal-based methods
mislabel normal events such as copies and application "safe saves".
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import FileEntry, mftecmd_flags
from .timeutil import TICKS_PER_DAY, TICKS_PER_SECOND, format_filetime, human_delta, subsecond_ticks
from .usn import (BASIC_INFO_CHANGE, FILE_DELETE, RENAME_NEW_NAME, RENAME_OLD_NAME, FILE_CREATE,
                  Session, UsnRecord, group_sessions)

TOLERANCE = 2 * TICKS_PER_SECOND  # clock / journal write skew
TUNNEL_WINDOW = 15 * TICKS_PER_SECOND  # Windows default tunnelling cache lifetime
C5_WINDOW = 10
C5_MIN_NEIGHBOURS = 2

CHECK_NAMES = {
    "C1": "SI<FN (born)",
    "C2": "Zero sub-seconds",
    "C3": "Journal BasicInfoChange",
    "C4": "Journal creation mismatch",
    "C5": "MFT entry order",
}


@dataclass
class Finding:
    check: str
    severity: str  # "strong" | "weak"
    detail: str
    explained: bool = False
    explanation: str = ""

    @property
    def counts(self) -> bool:
        return not self.explained


@dataclass
class Result:
    file: FileEntry
    findings: list[Finding] = field(default_factory=list)
    verdict: str = "Clean"
    score: int = 0
    baseline_flagged: bool = False
    baseline_flags: list[str] = field(default_factory=list)
    journal_created: int | None = None
    recovered_created: int | None = None
    recovered_source: str = ""
    sessions: list[Session] = field(default_factory=list)

    @property
    def fired(self) -> list[str]:
        return [f.check for f in self.findings if f.counts]

    @property
    def flagged(self) -> bool:
        return self.verdict == "Timestomped"


class JournalIndex:
    """Fast look-ups over parsed USN records."""

    def __init__(self, records: list[UsnRecord]):
        self.records = sorted(records, key=lambda r: r.usn)
        self.sessions = group_sessions(self.records)
        self.by_entry: dict[int, list[UsnRecord]] = {}
        for r in self.records:
            self.by_entry.setdefault(r.entry, []).append(r)
        self.first_time = min((r.timestamp for r in self.records), default=None)

    def sessions_for(self, e: FileEntry) -> list[Session]:
        return self.sessions.get((e.entry, e.sequence), [])

    def create_session(self, e: FileEntry) -> Session | None:
        return next((s for s in self.sessions_for(e) if s.is_create), None)

    def name_given_time(self, e: FileEntry) -> int | None:
        """When the file got its current name (FileCreate or RenameNewName)."""
        t = None
        for s in self.sessions_for(e):
            for r in s.records:
                if r.name.lower() == e.name.lower() and r.reason & (FILE_CREATE | RENAME_NEW_NAME):
                    t = r.timestamp
        return t

    def tunnel_source(self, e: FileEntry) -> UsnRecord | None:
        """A delete / rename-away of the same name in the same folder just before
        this file received the name: NTFS then copies the old creation time
        into the new file ("filename tunnelling", a benign cause of SI<FN)."""
        t = self.name_given_time(e)
        if t is None:
            return None
        for r in self.records:
            if (r.entry, r.sequence) == (e.entry, e.sequence):
                continue
            if (r.reason & (FILE_DELETE | RENAME_OLD_NAME) and r.name.lower() == e.name.lower()
                    and r.parent_entry == e.parent_entry and 0 <= t - r.timestamp <= TUNNEL_WINDOW):
                return r
        return None


def _neighbour_anchor_violations(e: FileEntry, by_entry: dict[int, FileEntry]) -> list[FileEntry]:
    """Lower-numbered (earlier allocated) neighbours whose kernel-maintained
    $FN creation time is more than a day *after* this file's claimed birth."""
    out = []
    for n in range(max(0, e.entry - C5_WINDOW), e.entry):
        nb = by_entry.get(n)
        if nb is None or nb.is_system or not nb.in_use:
            continue
        if nb.sequence > e.sequence:
            # Re-allocated after this entry was, so it says nothing about
            # when *this* entry was allocated.
            continue
        if nb.fn.created - e.si.created > TICKS_PER_DAY:
            out.append(nb)
    return out


def analyse_file(e: FileEntry, journal: JournalIndex | None, by_entry: dict[int, FileEntry],
                 tz_minutes: int = 0) -> Result:
    res = Result(file=e)

    def fmt(ft: int) -> str:
        return format_filetime(ft, tz_minutes)

    si, fn = e.si, e.fn
    tunnel = journal.tunnel_source(e) if journal else None
    tunnel_note = (f"filename tunnelling: '{tunnel.name}' was removed from the same folder at "
                   f"{fmt(tunnel.timestamp)} just before this file took the name"
                   if tunnel else "")
    create = journal.create_session(e) if journal else None
    if journal:
        res.sessions = journal.sessions_for(e)
        if create:
            res.journal_created = create.start

    # C1 - SI<FN
    if si.created < fn.created:
        res.findings.append(Finding(
            "C1", "strong",
            f"$SI born {fmt(si.created)} is {human_delta(fn.created - si.created)} "
            f"earlier than $FN born {fmt(fn.created)}",
            explained=bool(tunnel), explanation=tunnel_note))

    # C2 - zero sub-seconds
    zero_b = subsecond_ticks(si.created) == 0
    zero_m = subsecond_ticks(si.modified) == 0
    if zero_b or zero_m:
        which = " and ".join(x for x, z in (("Born", zero_b), ("Modified", zero_m)) if z)
        explained = bool(not zero_b and create is not None and create.reason & BASIC_INFO_CHANGE)
        res.findings.append(Finding(
            "C2", "weak", f"$SI {which} has .0000000 sub-seconds",
            explained=explained,
            explanation="Modified time was copied from the source while the file was being "
                        "written (copy / archive extraction), see journal creation session"
                        if explained else ""))

    # C3 - journal BasicInfoChange without data change
    if journal:
        lone = [s for s in res.sessions if s.lone_basic_info_change]
        if lone:
            times = ", ".join(fmt(s.start) for s in lone)
            res.findings.append(Finding(
                "C3", "weak",
                f"{len(lone)} journal session(s) changed only basic info (timestamps/attributes) "
                f"with no data written: {times}"))

    # C4 - journal creation mismatch
    if create is not None:
        tc = create.start
        if si.created < tc - TOLERANCE:
            res.findings.append(Finding(
                "C4", "strong",
                f"$SI born {fmt(si.created)} is {human_delta(tc - si.created)} before "
                f"the journal FileCreate at {fmt(tc)}",
                explained=bool(tunnel), explanation=tunnel_note))
        elif si.modified < tc - TOLERANCE and not (create.reason & BASIC_INFO_CHANGE):
            res.findings.append(Finding(
                "C4", "strong",
                f"$SI modified {fmt(si.modified)} is before the journal FileCreate at "
                f"{fmt(tc)} and the creation session never set times (not a copy)"))

    # C5 - MFT entry allocation order
    viol = _neighbour_anchor_violations(e, by_entry)
    if len(viol) >= C5_MIN_NEIGHBOURS:
        res.findings.append(Finding(
            "C5", "weak",
            f"claimed birth is older than the $FN birth of {len(viol)} earlier-allocated MFT "
            f"entries (e.g. #{viol[0].entry} born {fmt(viol[0].fn.created)})",
            explained=bool(tunnel), explanation=tunnel_note))

    strong = sum(1 for f in res.findings if f.counts and f.severity == "strong")
    weak = sum(1 for f in res.findings if f.counts and f.severity == "weak")
    res.score = min(100, strong * 60 + weak * 25)
    if strong or weak >= 2:
        res.verdict = "Timestomped"
    elif weak == 1:
        res.verdict = "Suspicious"

    # Baseline: MFTECmd's SI<FN and uSecZeros columns
    if e.mftecmd_si_lt_fn is not None:
        b_si, b_usec = bool(e.mftecmd_si_lt_fn), bool(e.mftecmd_usec_zeros)
    else:
        b_si, b_usec, _ = mftecmd_flags(e)
    res.baseline_flags = [n for n, v in (("SI<FN", b_si), ("uSecZeros", b_usec)) if v]
    res.baseline_flagged = bool(res.baseline_flags)

    # Recovery of the true creation time
    if res.flagged:
        if create is not None:
            res.recovered_created, res.recovered_source = create.start, "USN journal FileCreate"
        elif si.created < fn.created:
            res.recovered_created, res.recovered_source = fn.created, "$FILE_NAME born"
    return res


@dataclass
class Analysis:
    results: list[Result]
    journal_records: int
    journal_available: bool
    files_total: int


def analyse(entries: list[FileEntry], usn_records: list[UsnRecord] | None,
            include_dirs: bool = False, tz_minutes: int = 0) -> Analysis:
    journal = JournalIndex(usn_records) if usn_records else None
    by_entry = {e.entry: e for e in entries if e.in_use}
    targets = [e for e in entries if e.in_use and not e.is_system
               and (include_dirs or not e.is_directory)]
    results = [analyse_file(e, journal, by_entry, tz_minutes) for e in sorted(targets, key=lambda x: x.entry)]
    return Analysis(results=results, journal_records=len(usn_records or []),
                    journal_available=journal is not None, files_total=len(targets))
