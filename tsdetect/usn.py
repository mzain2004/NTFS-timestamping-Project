"""USN change journal ($UsnJrnl:$J) records.

Windows appends a record to $J each time a file changes. The ``Reason``
field is a bit mask that accumulates while a handle is open; a final record
with the CLOSE bit ends that "session". A session that contains
BASIC_INFO_CHANGE but no data change and no creation is the classic
signature of a timestamp being set through the API (SetFileTime).

Both USN_RECORD_V2 and USN_RECORD_V3 are supported for reading; V2 (the
Windows default) is written by :func:`build_record`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

REASONS = {
    0x00000001: "DataOverwrite",
    0x00000002: "DataExtend",
    0x00000004: "DataTruncation",
    0x00000010: "NamedDataOverwrite",
    0x00000020: "NamedDataExtend",
    0x00000040: "NamedDataTruncation",
    0x00000100: "FileCreate",
    0x00000200: "FileDelete",
    0x00000400: "EaChange",
    0x00000800: "SecurityChange",
    0x00001000: "RenameOldName",
    0x00002000: "RenameNewName",
    0x00004000: "IndexableChange",
    0x00008000: "BasicInfoChange",
    0x00010000: "HardLinkChange",
    0x00020000: "CompressionChange",
    0x00040000: "EncryptionChange",
    0x00080000: "ObjectIdChange",
    0x00100000: "ReparsePointChange",
    0x00200000: "StreamChange",
    0x00400000: "TransactedChange",
    0x00800000: "IntegrityChange",
    0x80000000: "Close",
}
NAME_TO_REASON = {v.lower(): k for k, v in REASONS.items()}

DATA_OVERWRITE = 0x1
DATA_EXTEND = 0x2
DATA_TRUNCATION = 0x4
FILE_CREATE = 0x100
FILE_DELETE = 0x200
RENAME_OLD_NAME = 0x1000
RENAME_NEW_NAME = 0x2000
BASIC_INFO_CHANGE = 0x8000
CLOSE = 0x80000000
DATA_CHANGE = DATA_OVERWRITE | DATA_EXTEND | DATA_TRUNCATION | 0x10 | 0x20 | 0x40


def reason_text(mask: int) -> str:
    return "|".join(name for bit, name in REASONS.items() if mask & bit) or "None"


def parse_reason_text(text: str) -> int:
    """Parse ``FileCreate|DataExtend|Close`` (MFTECmd style) to a bit mask."""
    mask = 0
    for part in text.replace(",", "|").split("|"):
        part = part.strip().lower()
        if part:
            mask |= NAME_TO_REASON.get(part, 0)
    return mask


@dataclass
class UsnRecord:
    usn: int
    timestamp: int  # FILETIME
    entry: int
    sequence: int
    parent_entry: int
    parent_sequence: int
    reason: int
    name: str
    attributes: int = 0
    major: int = 2

    @property
    def reason_text(self) -> str:
        return reason_text(self.reason)


def parse_journal(data: bytes) -> list[UsnRecord]:
    """Parse a $J stream. Zero padding (sparse areas, page ends) is skipped."""
    out: list[UsnRecord] = []
    pos = 0
    n = len(data)
    while pos + 8 <= n:
        rec_len = struct.unpack_from("<I", data, pos)[0]
        if rec_len == 0:
            pos = (pos + 8) & ~7  # skip zeros, stay 8-byte aligned
            continue
        if rec_len < 60 or pos + rec_len > n:
            pos += 8
            continue
        major, _minor = struct.unpack_from("<HH", data, pos + 4)
        try:
            if major == 2:
                (fref, pref, usn, ts, reason, _src, _sec, attrs, nlen, noff) = struct.unpack_from(
                    "<QQqqIIIIHH", data, pos + 8)
                entry, seq = fref & 0xFFFFFFFFFFFF, fref >> 48
                pentry, pseq = pref & 0xFFFFFFFFFFFF, pref >> 48
            elif major == 3:
                fref = int.from_bytes(data[pos + 8:pos + 24], "little")
                pref = int.from_bytes(data[pos + 24:pos + 40], "little")
                (usn, ts, reason, _src, _sec, attrs, nlen, noff) = struct.unpack_from(
                    "<qqIIIIHH", data, pos + 40)
                entry, seq = fref & 0xFFFFFFFFFFFF, (fref >> 48) & 0xFFFF
                pentry, pseq = pref & 0xFFFFFFFFFFFF, (pref >> 48) & 0xFFFF
            else:
                pos += 8
                continue
            name = data[pos + noff:pos + noff + nlen].decode("utf-16-le", "replace")
        except struct.error:
            break
        out.append(UsnRecord(usn=usn, timestamp=ts, entry=entry, sequence=seq,
                             parent_entry=pentry, parent_sequence=pseq, reason=reason,
                             name=name, attributes=attrs, major=major))
        pos += (rec_len + 7) & ~7
    return out


def build_record(usn: int, timestamp: int, entry: int, sequence: int, parent_entry: int,
                 parent_sequence: int, reason: int, name: str, attributes: int = 0x20) -> bytes:
    """Serialise one USN_RECORD_V2 exactly as Windows lays it out."""
    name_b = name.encode("utf-16-le")
    rec_len = (60 + len(name_b) + 7) & ~7
    fref = (sequence << 48) | entry
    pref = (parent_sequence << 48) | parent_entry
    hdr = struct.pack("<IHHQQqqIIIIHH", rec_len, 2, 0, fref, pref, usn, timestamp, reason,
                      0, 0, attributes, len(name_b), 60)
    return (hdr + name_b).ljust(rec_len, b"\0")


@dataclass
class Session:
    """All journal records for one file between an open and its CLOSE record."""

    entry: int
    sequence: int
    start: int
    end: int
    reason: int = 0
    names: list[str] = field(default_factory=list)
    parent_entry: int = 0
    records: list[UsnRecord] = field(default_factory=list)

    @property
    def is_create(self) -> bool:
        return bool(self.reason & FILE_CREATE)

    @property
    def has_data_change(self) -> bool:
        return bool(self.reason & DATA_CHANGE)

    @property
    def lone_basic_info_change(self) -> bool:
        """BASIC_INFO_CHANGE with no creation and no data written in the same session."""
        return bool(self.reason & BASIC_INFO_CHANGE) and not (
            self.reason & (FILE_CREATE | DATA_CHANGE | RENAME_NEW_NAME | RENAME_OLD_NAME))

    @property
    def reason_text(self) -> str:
        return reason_text(self.reason)


def group_sessions(records: list[UsnRecord]) -> dict[tuple[int, int], list[Session]]:
    """Group records into per-file sessions keyed by (entry, sequence)."""
    open_sessions: dict[tuple[int, int], Session] = {}
    result: dict[tuple[int, int], list[Session]] = {}
    for r in sorted(records, key=lambda x: x.usn):
        key = (r.entry, r.sequence)
        s = open_sessions.get(key)
        if s is None:
            s = Session(entry=r.entry, sequence=r.sequence, start=r.timestamp, end=r.timestamp,
                        parent_entry=r.parent_entry)
            open_sessions[key] = s
            result.setdefault(key, []).append(s)
        s.reason |= r.reason
        s.end = r.timestamp
        s.parent_entry = r.parent_entry
        s.records.append(r)
        if r.name not in s.names:
            s.names.append(r.name)
        if r.reason & CLOSE:
            del open_sessions[key]
    return result
