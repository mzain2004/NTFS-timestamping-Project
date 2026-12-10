"""Common in-memory model fed by either a raw $MFT/image or MFTECmd CSV output."""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path

from .mft import MACB, MFTRecord
from .timeutil import format_filetime, parse_timestamp, subsecond_ticks
from .usn import UsnRecord, parse_reason_text

ROOT_ENTRY = 5


@dataclass
class FileEntry:
    entry: int
    sequence: int
    in_use: bool
    is_directory: bool
    name: str
    parent_entry: int
    size: int
    si: MACB
    fn: MACB
    path: str = ""
    # Flags as reported by MFTECmd when the input is its CSV (None otherwise).
    mftecmd_si_lt_fn: bool | None = None
    mftecmd_usec_zeros: bool | None = None

    @property
    def is_system(self) -> bool:
        return self.entry < 24 or (self.name.startswith("$") and self.parent_entry in (ROOT_ENTRY, 11))

    @property
    def extension(self) -> str:
        return self.name.rsplit(".", 1)[-1].lower() if "." in self.name else ""


def entries_from_records(records: list[MFTRecord]) -> list[FileEntry]:
    by_entry = {r.entry: r for r in records}
    out: list[FileEntry] = []
    for r in records:
        if r.base_record:  # extension record of another file
            continue
        best = r.best_name
        if r.si is None or best is None:
            continue
        out.append(FileEntry(entry=r.entry, sequence=r.sequence, in_use=r.in_use,
                             is_directory=r.is_directory, name=best.name,
                             parent_entry=best.parent_entry, size=r.file_size or best.real_size,
                             si=r.si, fn=best.times))
    _resolve_paths(out, by_entry)
    return out


def _resolve_paths(entries: list[FileEntry], by_entry: dict[int, MFTRecord]) -> None:
    names: dict[int, tuple[str, int]] = {}
    for e in entries:
        names[e.entry] = (e.name, e.parent_entry)
    cache: dict[int, str] = {ROOT_ENTRY: ""}

    def path_of(entry: int, depth: int = 0) -> str:
        if entry in cache:
            return cache[entry]
        if depth > 64 or entry not in names:
            return "<orphan>"
        name, parent = names[entry]
        p = path_of(parent, depth + 1) + "\\" + name
        cache[entry] = p
        return p

    for e in entries:
        e.path = ".\\" + path_of(e.entry).lstrip("\\") if e.entry != ROOT_ENTRY else "."


# --------------------------------------------------------------------------
# MFTECmd CSV interoperability
# --------------------------------------------------------------------------

MFTECMD_MFT_COLUMNS = [
    "EntryNumber", "SequenceNumber", "InUse", "ParentEntryNumber", "ParentSequenceNumber",
    "ParentPath", "FileName", "Extension", "FileSize", "IsDirectory", "SI<FN", "uSecZeros",
    "Copied", "Created0x10", "Created0x30", "LastModified0x10", "LastModified0x30",
    "LastRecordChange0x10", "LastRecordChange0x30", "LastAccess0x10", "LastAccess0x30",
]


def _bool(v: str) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes")


def mftecmd_flags(e: FileEntry) -> tuple[bool, bool, bool]:
    """Recompute MFTECmd's SI<FN, uSecZeros and Copied columns for one entry."""
    si_lt_fn = e.si.created < e.fn.created
    usec_zeros = subsecond_ticks(e.si.created) == 0 or subsecond_ticks(e.si.modified) == 0
    copied = e.si.modified < e.si.created
    return si_lt_fn, usec_zeros, copied


def write_mftecmd_csv(entries: list[FileEntry], path: str | Path) -> None:
    """Write an MFTECmd-compatible $MFT CSV (subset of columns), e.g. for Timeline Explorer."""
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(MFTECMD_MFT_COLUMNS)
        for e in sorted(entries, key=lambda x: x.entry):
            si_lt_fn, usec, copied = mftecmd_flags(e)
            parent = e.path.rsplit("\\", 1)[0] if "\\" in e.path else "."
            w.writerow([e.entry, e.sequence, e.in_use, e.parent_entry, "", parent, e.name,
                        "." + e.extension if e.extension else "", e.size, e.is_directory,
                        si_lt_fn, usec, copied,
                        format_filetime(e.si.created), format_filetime(e.fn.created),
                        format_filetime(e.si.modified), format_filetime(e.fn.modified),
                        format_filetime(e.si.changed), format_filetime(e.fn.changed),
                        format_filetime(e.si.accessed), format_filetime(e.fn.accessed)])


def entries_from_mftecmd_csv(path: str | Path) -> list[FileEntry]:
    """Load MFTECmd ``--csv`` output for an $MFT file."""
    out: list[FileEntry] = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            if row.get("IsAds", "False").lower() == "true":
                continue
            ts = lambda col: parse_timestamp(row.get(col, "")) or 0  # noqa: E731
            name = row.get("FileName", "")
            parent_path = row.get("ParentPath", ".") or "."
            e = FileEntry(
                entry=int(row["EntryNumber"]), sequence=int(row.get("SequenceNumber") or 0),
                in_use=_bool(row.get("InUse", "True")), is_directory=_bool(row.get("IsDirectory", "False")),
                name=name, parent_entry=int(row.get("ParentEntryNumber") or 0),
                size=int(float(row.get("FileSize") or 0)),
                si=MACB(ts("Created0x10"), ts("LastModified0x10"), ts("LastRecordChange0x10"), ts("LastAccess0x10")),
                fn=MACB(ts("Created0x30") or ts("Created0x10"), ts("LastModified0x30"),
                        ts("LastRecordChange0x30"), ts("LastAccess0x30")),
                path=parent_path.rstrip("\\") + "\\" + name,
                mftecmd_si_lt_fn=_bool(row["SI<FN"]) if "SI<FN" in row else None,
                mftecmd_usec_zeros=_bool(row["uSecZeros"]) if "uSecZeros" in row else None,
            )
            out.append(e)
    # MFTECmd emits one row per $FILE_NAME; keep the first (long-name) row per entry.
    seen: dict[tuple[int, int], FileEntry] = {}
    for e in out:
        seen.setdefault((e.entry, e.sequence), e)
    return list(seen.values())


MFTECMD_J_COLUMNS = ["Name", "Extension", "EntryNumber", "SequenceNumber", "ParentEntryNumber",
                     "ParentSequenceNumber", "ParentPath", "UpdateSequenceNumber",
                     "UpdateTimestamp", "UpdateReasons", "FileAttributes", "OffsetToData",
                     "SourceFile"]


def write_mftecmd_j_csv(records: list[UsnRecord], path: str | Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(MFTECMD_J_COLUMNS)
        for r in records:
            ext = "." + r.name.rsplit(".", 1)[-1] if "." in r.name else ""
            w.writerow([r.name, ext, r.entry, r.sequence, r.parent_entry, r.parent_sequence, "",
                        r.usn, format_filetime(r.timestamp), r.reason_text.replace("|", "|"),
                        "Archive", r.usn, "$J"])


def usn_from_mftecmd_csv(path: str | Path) -> list[UsnRecord]:
    """Load MFTECmd ``--csv`` output for a $J file."""
    out: list[UsnRecord] = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            out.append(UsnRecord(
                usn=int(row.get("UpdateSequenceNumber") or 0),
                timestamp=parse_timestamp(row.get("UpdateTimestamp", "")) or 0,
                entry=int(row.get("EntryNumber") or 0), sequence=int(row.get("SequenceNumber") or 0),
                parent_entry=int(row.get("ParentEntryNumber") or 0),
                parent_sequence=int(row.get("ParentSequenceNumber") or 0),
                reason=parse_reason_text(row.get("UpdateReasons", "")), name=row.get("Name", "")))
    return out
