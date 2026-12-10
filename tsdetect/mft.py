"""Parser for NTFS Master File Table ($MFT) records.

Only the parts needed for timestamp analysis are decoded:

* the FILE record header (entry number, sequence number, flags),
* the update sequence array ("fixups") that protects each 512-byte sector,
* $STANDARD_INFORMATION (type 0x10): the four MACB times shown by Explorer,
* $FILE_NAME (type 0x30): the four MACB times kept by the kernel with each name,
* $DATA (type 0x80): size, residency and data runs (used to read $MFT and $J).

References: Carrier, "File System Forensic Analysis" (2005), ch. 11-13, and
the Linux-NTFS project's NTFS documentation.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterator

ATTR_STANDARD_INFORMATION = 0x10
ATTR_ATTRIBUTE_LIST = 0x20
ATTR_FILE_NAME = 0x30
ATTR_DATA = 0x80
ATTR_END = 0xFFFFFFFF

FLAG_IN_USE = 0x0001
FLAG_DIRECTORY = 0x0002

# $FILE_NAME namespaces
NS_POSIX, NS_WIN32, NS_DOS, NS_WIN32_DOS = 0, 1, 2, 3
_NS_PREFERENCE = {NS_WIN32_DOS: 0, NS_WIN32: 1, NS_POSIX: 2, NS_DOS: 3}

SECTOR = 512


class MFTError(ValueError):
    """Raised when a record is malformed."""


@dataclass
class MACB:
    """One set of NTFS timestamps, as FILETIME integers.

    NTFS stores them in the order Created (B), Modified (M), MFT-entry
    Changed (C) and Accessed (A).
    """

    created: int
    modified: int
    changed: int
    accessed: int

    def as_tuple(self) -> tuple[int, int, int, int]:
        return (self.created, self.modified, self.changed, self.accessed)


@dataclass
class FileNameAttr:
    parent_entry: int
    parent_seq: int
    times: MACB
    name: str
    namespace: int
    allocated_size: int
    real_size: int
    flags: int
    offset: int  # offset of the attribute *value* inside the record


@dataclass
class DataAttr:
    name: str
    resident: bool
    size: int
    runs: list[tuple[int | None, int]] = field(default_factory=list)  # (lcn|None, length)
    resident_data: bytes = b""


@dataclass
class MFTRecord:
    entry: int
    sequence: int
    flags: int
    link_count: int
    base_record: int
    lsn: int
    si: MACB | None = None
    si_attributes: int = 0
    si_usn: int = 0
    si_offset: int = -1
    file_names: list[FileNameAttr] = field(default_factory=list)
    data: list[DataAttr] = field(default_factory=list)
    has_attribute_list: bool = False

    @property
    def in_use(self) -> bool:
        return bool(self.flags & FLAG_IN_USE)

    @property
    def is_directory(self) -> bool:
        return bool(self.flags & FLAG_DIRECTORY)

    @property
    def best_name(self) -> FileNameAttr | None:
        """The long (Win32 / POSIX) name, ignoring the 8.3 DOS alias if possible."""
        if not self.file_names:
            return None
        return sorted(self.file_names, key=lambda f: _NS_PREFERENCE.get(f.namespace, 9))[0]

    @property
    def fn(self) -> MACB | None:
        best = self.best_name
        return best.times if best else None

    @property
    def name(self) -> str:
        best = self.best_name
        return best.name if best else ""

    @property
    def file_size(self) -> int:
        for d in self.data:
            if d.name == "":
                return d.size
        return 0

    def unnamed_data(self) -> DataAttr | None:
        return next((d for d in self.data if d.name == ""), None)

    def named_data(self, name: str) -> DataAttr | None:
        return next((d for d in self.data if d.name == name), None)


# --------------------------------------------------------------------------
# Fixups
# --------------------------------------------------------------------------

def apply_fixups(raw: bytes | bytearray) -> bytearray:
    """Return a copy of a FILE record with the update sequence array applied.

    NTFS writes a check value (the update sequence number) over the last two
    bytes of every 512-byte sector and moves the real bytes into the array.
    A mismatch means a torn or corrupt write.
    """
    buf = bytearray(raw)
    usa_ofs, usa_count = struct.unpack_from("<HH", buf, 4)
    if usa_count == 0:
        return buf
    if usa_ofs + 2 * usa_count > len(buf):
        raise MFTError("update sequence array outside record")
    usn = buf[usa_ofs:usa_ofs + 2]
    for i in range(1, usa_count):
        end = i * SECTOR - 2
        if end + 2 > len(buf):
            break
        if buf[end:end + 2] != usn:
            raise MFTError(f"fixup mismatch in sector {i}")
        buf[end:end + 2] = buf[usa_ofs + 2 * i:usa_ofs + 2 * i + 2]
    return buf


def remove_fixups(buf: bytes | bytearray) -> bytearray:
    """Inverse of :func:`apply_fixups`, used when writing a record back.

    The update sequence number is incremented, as NTFS does on every write.
    """
    out = bytearray(buf)
    usa_ofs, usa_count = struct.unpack_from("<HH", out, 4)
    if usa_count == 0:
        return out
    usn = (struct.unpack_from("<H", out, usa_ofs)[0] + 1) & 0xFFFF or 1
    struct.pack_into("<H", out, usa_ofs, usn)
    for i in range(1, usa_count):
        end = i * SECTOR - 2
        if end + 2 > len(out):
            break
        out[usa_ofs + 2 * i:usa_ofs + 2 * i + 2] = out[end:end + 2]
        struct.pack_into("<H", out, end, usn)
    return out


# --------------------------------------------------------------------------
# Data runs
# --------------------------------------------------------------------------

def decode_runs(buf: bytes | bytearray, offset: int) -> list[tuple[int | None, int]]:
    """Decode an NTFS mapping-pairs array into (LCN, length) tuples.

    LCN is None for sparse runs. Offsets in the array are signed and relative
    to the previous run.
    """
    runs: list[tuple[int | None, int]] = []
    lcn = 0
    pos = offset
    while pos < len(buf):
        header = buf[pos]
        if header == 0:
            break
        len_size = header & 0x0F
        off_size = header >> 4
        pos += 1
        length = int.from_bytes(buf[pos:pos + len_size], "little")
        pos += len_size
        if off_size:
            delta = int.from_bytes(buf[pos:pos + off_size], "little", signed=True)
            pos += off_size
            lcn += delta
            runs.append((lcn, length))
        else:
            runs.append((None, length))
    return runs


# --------------------------------------------------------------------------
# Record parsing
# --------------------------------------------------------------------------

def _parse_macb(buf: bytes | bytearray, off: int) -> MACB:
    return MACB(*struct.unpack_from("<QQQQ", buf, off))


def parse_record(raw: bytes | bytearray, entry_hint: int | None = None) -> MFTRecord | None:
    """Parse one FILE record. Returns None for empty / non-FILE slots."""
    if len(raw) < 48 or raw[:4] != b"FILE":
        return None
    buf = apply_fixups(raw)
    (lsn, seq, link_count, attrs_off, flags, used, _alloc, base_ref) = struct.unpack_from(
        "<QHHHHIIQ", buf, 8)
    entry = struct.unpack_from("<I", buf, 44)[0] if attrs_off >= 48 else (entry_hint or 0)
    if entry_hint is not None and entry != entry_hint and attrs_off < 48:
        entry = entry_hint
    rec = MFTRecord(entry=entry, sequence=seq, flags=flags, link_count=link_count,
                    base_record=base_ref & 0xFFFFFFFFFFFF, lsn=lsn)
    pos = attrs_off
    limit = min(used, len(buf))
    while pos + 16 <= limit:
        a_type, a_len = struct.unpack_from("<II", buf, pos)
        if a_type == ATTR_END or a_len == 0 or pos + a_len > len(buf):
            break
        non_resident, name_len, name_off = struct.unpack_from("<BBH", buf, pos + 8)
        a_name = buf[pos + name_off:pos + name_off + 2 * name_len].decode("utf-16-le", "replace") if name_len else ""
        if not non_resident:
            v_len, v_off = struct.unpack_from("<IH", buf, pos + 16)
            vpos = pos + v_off
            value = buf[vpos:vpos + v_len]
            if a_type == ATTR_STANDARD_INFORMATION and v_len >= 48:
                rec.si = _parse_macb(buf, vpos)
                rec.si_attributes = struct.unpack_from("<I", buf, vpos + 32)[0]
                rec.si_offset = vpos
                if v_len >= 72:
                    rec.si_usn = struct.unpack_from("<Q", buf, vpos + 64)[0]
            elif a_type == ATTR_FILE_NAME and v_len >= 66:
                parent_ref = struct.unpack_from("<Q", buf, vpos)[0]
                times = _parse_macb(buf, vpos + 8)
                alloc_sz, real_sz, fn_flags = struct.unpack_from("<QQI", buf, vpos + 40)
                n_len, ns = struct.unpack_from("<BB", buf, vpos + 64)
                name = buf[vpos + 66:vpos + 66 + 2 * n_len].decode("utf-16-le", "replace")
                rec.file_names.append(FileNameAttr(
                    parent_entry=parent_ref & 0xFFFFFFFFFFFF, parent_seq=parent_ref >> 48,
                    times=times, name=name, namespace=ns, allocated_size=alloc_sz,
                    real_size=real_sz, flags=fn_flags, offset=vpos))
            elif a_type == ATTR_DATA:
                rec.data.append(DataAttr(name=a_name, resident=True, size=v_len,
                                         resident_data=bytes(value)))
            elif a_type == ATTR_ATTRIBUTE_LIST:
                rec.has_attribute_list = True
        else:
            if a_type == ATTR_DATA:
                (_lvcn, _hvcn, runs_off) = struct.unpack_from("<QQH", buf, pos + 16)
                data_size = struct.unpack_from("<Q", buf, pos + 48)[0]
                runs = decode_runs(buf[:pos + a_len], pos + runs_off)
                rec.data.append(DataAttr(name=a_name, resident=False, size=data_size, runs=runs))
            elif a_type == ATTR_ATTRIBUTE_LIST:
                rec.has_attribute_list = True
        pos += a_len
    return rec


def iter_records(mft: bytes, record_size: int = 1024) -> Iterator[MFTRecord]:
    """Iterate over all parseable records in a raw $MFT file."""
    for i in range(len(mft) // record_size):
        raw = mft[i * record_size:(i + 1) * record_size]
        try:
            rec = parse_record(raw, entry_hint=i)
        except (MFTError, struct.error):
            continue
        if rec is not None:
            rec.entry = i
            yield rec


def detect_record_size(mft: bytes) -> int:
    """Guess the record size (1024 or 4096) from the first record's header."""
    if len(mft) >= 32 and mft[:4] == b"FILE":
        alloc = struct.unpack_from("<I", mft, 28)[0]
        if alloc in (1024, 4096):
            return alloc
    return 1024


# --------------------------------------------------------------------------
# Writing timestamps (used by the lab builder to emulate forging tools)
# --------------------------------------------------------------------------

def set_si_times(raw: bytes | bytearray, times: MACB) -> bytearray:
    """Return a new raw record with $STANDARD_INFORMATION times replaced."""
    buf = apply_fixups(raw)
    rec = parse_record(raw)
    if rec is None or rec.si_offset < 0:
        raise MFTError("record has no $STANDARD_INFORMATION")
    struct.pack_into("<QQQQ", buf, rec.si_offset, *times.as_tuple())
    return remove_fixups(buf)


def set_fn_times(raw: bytes | bytearray, times: MACB) -> bytearray:
    """Return a new raw record with every $FILE_NAME attribute's times replaced."""
    buf = apply_fixups(raw)
    rec = parse_record(raw)
    if rec is None or not rec.file_names:
        raise MFTError("record has no $FILE_NAME")
    for fn in rec.file_names:
        struct.pack_into("<QQQQ", buf, fn.offset + 8, *times.as_tuple())
    return remove_fixups(buf)
