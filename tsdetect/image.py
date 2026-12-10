"""Read-only access to a raw (dd) NTFS volume image.

Locates the $MFT from the boot sector, extracts it, and extracts the USN
change journal ($Extend\\$UsnJrnl:$J) when it exists. Nothing is ever
written to the evidence image by this module.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path

from .mft import MFTRecord, iter_records, parse_record

MFT_ENTRY_EXTEND = 11


class NotNTFSError(ValueError):
    pass


@dataclass
class BootSector:
    oem_id: str
    bytes_per_sector: int
    sectors_per_cluster: int
    total_sectors: int
    mft_lcn: int
    mftmirr_lcn: int
    record_size: int
    index_size: int
    serial: int

    @property
    def cluster_size(self) -> int:
        return self.bytes_per_sector * self.sectors_per_cluster

    @property
    def volume_size(self) -> int:
        return self.total_sectors * self.bytes_per_sector


def _size_from_clusters_field(value: int, cluster_size: int) -> int:
    # Positive: number of clusters. Negative: size is 2**-value bytes.
    if value >= 0x80:
        value -= 0x100
    return cluster_size * value if value > 0 else 1 << (-value)


def parse_boot_sector(sector: bytes, offset: int = 0) -> BootSector:
    if sector[3:11] != b"NTFS    ":
        raise NotNTFSError("no NTFS signature at volume offset %d" % offset)
    bps, spc = struct.unpack_from("<HB", sector, 0x0B)
    total = struct.unpack_from("<Q", sector, 0x28)[0]
    mft_lcn, mirr_lcn = struct.unpack_from("<QQ", sector, 0x30)
    cpr = sector[0x40]
    cpi = sector[0x44]
    serial = struct.unpack_from("<Q", sector, 0x48)[0]
    cs = bps * spc
    return BootSector(oem_id=sector[3:11].decode().strip(), bytes_per_sector=bps,
                      sectors_per_cluster=spc, total_sectors=total, mft_lcn=mft_lcn,
                      mftmirr_lcn=mirr_lcn, record_size=_size_from_clusters_field(cpr, cs),
                      index_size=_size_from_clusters_field(cpi, cs), serial=serial)


class NTFSImage:
    """A raw NTFS volume (or a disk image plus a partition byte offset)."""

    def __init__(self, path: str | Path, offset: int = 0):
        self.path = Path(path)
        self.offset = offset
        self._fh = open(self.path, "rb")
        self._fh.seek(offset)
        self.boot = parse_boot_sector(self._fh.read(512), offset)
        self._mft_record0 = self._read_mft_record0()
        data = self._mft_record0.unnamed_data()
        if data is None or data.resident:
            raise NotNTFSError("$MFT has no non-resident $DATA attribute")
        self.mft_runs = data.runs
        self.mft_size = data.size

    # -- low level ---------------------------------------------------------
    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> "NTFSImage":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def read_at(self, byte_offset: int, length: int) -> bytes:
        self._fh.seek(self.offset + byte_offset)
        return self._fh.read(length)

    def read_runs(self, runs, size: int, skip_sparse: bool = False) -> bytes:
        """Read a non-resident attribute's content from its data runs."""
        cs = self.boot.cluster_size
        out = bytearray()
        for lcn, length in runs:
            if lcn is None:
                if not skip_sparse:
                    out += bytes(length * cs)
                continue
            out += self.read_at(lcn * cs, length * cs)
        return bytes(out[:size]) if not skip_sparse else bytes(out)

    def _read_mft_record0(self) -> MFTRecord:
        raw = self.read_at(self.boot.mft_lcn * self.boot.cluster_size, self.boot.record_size)
        rec = parse_record(raw, entry_hint=0)
        if rec is None:
            raise NotNTFSError("cannot read $MFT record 0")
        return rec

    def record_offset(self, entry: int) -> int:
        """Byte offset (inside the volume) of MFT record ``entry``."""
        cs = self.boot.cluster_size
        target = entry * self.boot.record_size
        vcn_bytes = 0
        for lcn, length in self.mft_runs:
            run_bytes = length * cs
            if target < vcn_bytes + run_bytes:
                if lcn is None:
                    raise ValueError("MFT record lies in a sparse run")
                return lcn * cs + (target - vcn_bytes)
            vcn_bytes += run_bytes
        raise IndexError(f"MFT entry {entry} beyond end of $MFT")

    # -- high level --------------------------------------------------------
    def read_mft(self) -> bytes:
        """Return the full $MFT as bytes (equivalent of exporting $MFT in FTK Imager)."""
        return self.read_runs(self.mft_runs, self.mft_size)

    def records(self) -> list[MFTRecord]:
        return list(iter_records(self.read_mft(), self.boot.record_size))

    def read_usn_journal(self, records: list[MFTRecord] | None = None) -> bytes | None:
        """Return the allocated part of $UsnJrnl:$J, or None if the volume has none."""
        records = records if records is not None else self.records()
        for rec in records:
            if not rec.in_use:
                continue
            if any(fn.name == "$UsnJrnl" and fn.parent_entry == MFT_ENTRY_EXTEND
                   for fn in rec.file_names):
                j = rec.named_data("$J")
                if j is None:
                    return None
                if j.resident:
                    return j.resident_data
                return self.read_runs(j.runs, j.size, skip_sparse=True)
        return None

    def volume_label(self, records: list[MFTRecord] | None = None) -> str:
        """Read $Volume's $VOLUME_NAME (attribute 0x60) from record 3."""
        raw = self.read_at(self.record_offset(3), self.boot.record_size)
        from .mft import apply_fixups
        buf = apply_fixups(raw)
        pos = struct.unpack_from("<H", buf, 20)[0]
        while pos + 24 <= len(buf):
            a_type, a_len = struct.unpack_from("<II", buf, pos)
            if a_type == 0xFFFFFFFF or a_len == 0:
                break
            if a_type == 0x60:
                v_len, v_off = struct.unpack_from("<IH", buf, pos + 16)
                return buf[pos + v_off:pos + v_off + v_len].decode("utf-16-le", "replace")
            pos += a_len
        return ""


def hash_file(path: str | Path, algorithms=("md5", "sha1", "sha256")) -> dict[str, str]:
    """Hash a file in 1 MiB chunks, as done when verifying an acquired image."""
    hashers = {a: hashlib.new(a) for a in algorithms}
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            for h in hashers.values():
                h.update(chunk)
    return {a: h.hexdigest() for a, h in hashers.items()}
