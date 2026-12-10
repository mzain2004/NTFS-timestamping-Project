"""Build the EVIDENCE_USB test volume on Linux.

Steps
-----
1. Create a raw image and format it as NTFS with ``mkntfs`` (ntfs-3g tools).
2. Mount it with ``ntfs-3g`` and replay every file-system action of the
   scenario in true chronological order, so that MFT entries are allocated in
   the same order as on a real drive.
3. Unmount, then write the timestamps that Windows (and each forging tool)
   would have left, directly into the $STANDARD_INFORMATION and $FILE_NAME
   attributes of the raw MFT records (with correct update-sequence fixups).
4. Write the USN change journal ($UsnJrnl:$J) that Windows would have
   recorded for the same actions, as a raw stream of USN_RECORD_V2 records.
   (ntfs-3g does not maintain a USN journal, so this part is synthesised from
   the action log; see docs/METHODOLOGY.md.)
5. Hash the image, export $MFT and $J, and write the ground-truth log.

Run as root (FUSE mount):  sudo python3 -m lab.build_evidence --out evidence
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lab.scenario import FORMAT_TIME, PKT, SEED, Op, build_ops  # noqa: E402
from tsdetect.image import NTFSImage, hash_file  # noqa: E402
from tsdetect.mft import MACB, parse_record, set_fn_times, set_si_times  # noqa: E402
from tsdetect.model import entries_from_records, write_mftecmd_csv, write_mftecmd_j_csv  # noqa: E402
from tsdetect.timeutil import TICKS_PER_SECOND, datetime_to_filetime, format_filetime  # noqa: E402
from tsdetect import usn as U  # noqa: E402

MS = 10_000  # ticks per millisecond
ROOT = 5
ATTR_ARCHIVE, ATTR_DIR, ATTR_READONLY = 0x20, 0x10, 0x01


@dataclass
class Obj:
    """One file or directory as it lives on the volume."""

    path: str
    is_dir: bool
    entry: int
    si: list[int]
    fn: list[int]
    alive: bool = True
    seq: int = 0
    group: str = ""
    case: str = ""
    method: str = ""
    true_created: int = 0
    history: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.path.rsplit("\\", 1)[-1]

    @property
    def parent(self) -> str:
        return self.path.rsplit("\\", 1)[0] if "\\" in self.path else ""


class Builder:
    def __init__(self, out: Path, size_mb: int = 48):
        self.out = out
        self.size_mb = size_mb
        self.rng = random.Random(SEED + 1)
        self.objs: dict[str, Obj] = {}  # current path -> object
        self.all_objs: list[Obj] = []
        self.journal_events: list[tuple[int, Obj, str, str, int]] = []  # (time, obj, name, parent_path, reason)
        self.actions: list[dict] = []
        self.image = out / "EVIDENCE_USB.img"

    # ------------------------------------------------------------------ time
    def ft(self, dt: datetime, zero: bool = False) -> int:
        return datetime_to_filetime(dt) + (0 if zero else self.rng.randrange(1, TICKS_PER_SECOND))

    # ------------------------------------------------------------------ fs
    def host(self, mnt: Path, path: str) -> Path:
        return mnt.joinpath(*path.split("\\"))

    def make_image(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        if self.image.exists():
            self.image.unlink()
        with open(self.image, "wb") as fh:
            fh.truncate(self.size_mb * 1024 * 1024)
        subprocess.run(["mkntfs", "-F", "-Q", "-q", "-L", "EVIDENCE_USB", "-c", "4096", str(self.image)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def replay(self, ops: list[Op]) -> None:
        mnt = Path(tempfile.mkdtemp(prefix="evidence_usb_"))
        subprocess.run(["ntfs-3g", "-o", "rw", str(self.image), str(mnt)], check=True)
        try:
            for op in ops:
                self.apply(op, mnt)
        finally:
            subprocess.run(["sync"], check=False)
            subprocess.run(["umount", str(mnt)], check=True)
            mnt.rmdir()

    def _new(self, path: str, is_dir: bool, ino: int, t: int) -> Obj:
        o = Obj(path=path, is_dir=is_dir, entry=ino, si=[t] * 4, fn=[t] * 4, true_created=t)
        self.objs[path] = o
        self.all_objs.append(o)
        return o

    def _write(self, p: Path, size: int) -> None:
        """Write placeholder content: a small random header plus filler text,
        so the compressed evidence image stays small enough for Git."""
        head = self.rng.randbytes(64)
        filler = (f"{p.name} - EVIDENCE_USB test content (fictional case, CY334). ".encode() * (size // 60 + 1))
        p.write_bytes((head + filler)[:max(size, 1)])

    def _event(self, t: int, o: Obj, reason: int, name: str | None = None, parent: str | None = None) -> None:
        self.journal_events.append((t, o, name or o.name, o.parent if parent is None else parent, reason))

    def _log(self, op: Op, t: int, detail: str) -> None:
        self.actions.append({"time_pkt": format_filetime(t, 300), "time_utc": format_filetime(t),
                             "action": op.kind, "path": op.path, "method": op.method,
                             "detail": detail})

    def apply(self, op: Op, mnt: Path) -> None:
        t = self.ft(op.when)
        hp = self.host(mnt, op.path)
        R = U
        if op.kind == "mkdir":
            hp.mkdir()
            o = self._new(op.path, True, hp.stat().st_ino, t)
            self._event(t, o, R.FILE_CREATE)
            self._event(t + MS, o, R.FILE_CREATE | R.CLOSE)
            self._log(op, t, "directory created")
        elif op.kind == "create":
            self._write(hp, op.size)
            o = self._new(op.path, False, hp.stat().st_ino, t)
            o.group, o.case = op.group, op.case
            self._event(t, o, R.FILE_CREATE)
            self._event(t + 2 * MS, o, R.FILE_CREATE | R.DATA_EXTEND)
            self._event(t + 5 * MS, o, R.FILE_CREATE | R.DATA_EXTEND | R.CLOSE)
            self._log(op, t, f"new file, {op.size} bytes")
        elif op.kind == "modify":
            o = self.objs[op.path]
            with open(hp, "ab") as fh:
                fh.write(b"edited " * 70)
            o.si[1] = o.si[2] = o.si[3] = t
            self._event(t, o, R.DATA_OVERWRITE)
            self._event(t + MS, o, R.DATA_OVERWRITE | R.DATA_EXTEND)
            self._event(t + 3 * MS, o, R.DATA_OVERWRITE | R.DATA_EXTEND | R.CLOSE)
            self._log(op, t, "content edited and saved")
        elif op.kind in ("copy", "extract"):
            hp.parent.mkdir(parents=True, exist_ok=True)
            self._write(hp, op.size)
            o = self._new(op.path, False, hp.stat().st_ino, t)
            o.group, o.case = op.group, op.case
            zero = op.source_zero_subsec or op.kind == "extract"
            src = self.ft(op.source_mtime, zero=zero)
            if op.kind == "extract":  # ZIP stores DOS times: 2-second resolution
                src -= (src // TICKS_PER_SECOND % 2) * TICKS_PER_SECOND
            done = t + 40 * MS
            o.si = [t, src, done, done]
            o.fn = [t, t, t, t]
            self._event(t, o, R.FILE_CREATE)
            self._event(t + 3 * MS, o, R.FILE_CREATE | R.DATA_EXTEND)
            self._event(done, o, R.FILE_CREATE | R.DATA_EXTEND | R.BASIC_INFO_CHANGE)
            self._event(done + MS, o, R.FILE_CREATE | R.DATA_EXTEND | R.BASIC_INFO_CHANGE | R.CLOSE)
            self._log(op, t, f"{op.case}; source modified {format_filetime(src, 300)} PKT kept")
        elif op.kind == "attrib":
            o = self.objs[op.path]
            o.group, o.case = op.group, op.case
            o.si[2] = t
            self._event(t, o, R.BASIC_INFO_CHANGE)
            self._event(t + MS, o, R.BASIC_INFO_CHANGE | R.CLOSE)
            self._log(op, t, "read-only attribute set")
        elif op.kind == "move":
            o = self.objs.pop(op.path)
            new_hp = self.host(mnt, op.new_path)
            new_hp.parent.mkdir(parents=True, exist_ok=True)
            os.rename(hp, new_hp)
            old_name, old_parent = o.name, o.parent
            o.path = op.new_path
            self.objs[o.path] = o
            o.si[2] = t
            # Observed Windows behaviour: a move/rename refreshes $FN from $SI.
            o.fn = [o.si[0], o.si[1], t, o.si[3]]
            self._event(t, o, R.RENAME_OLD_NAME, old_name, old_parent)
            self._event(t + MS, o, R.RENAME_NEW_NAME)
            self._event(t + 2 * MS, o, R.RENAME_NEW_NAME | R.CLOSE)
            self._log(op, t, f"moved to {op.new_path}")
        elif op.kind == "tunnel_save":
            orig = self.objs.pop(op.path)
            tmp_path = orig.parent + "\\~WRL0001.tmp"
            tmp_hp = self.host(mnt, tmp_path)
            self._write(tmp_hp, op.size)
            tmp = self._new(tmp_path, False, tmp_hp.stat().st_ino, t)
            del self.objs[tmp_path]
            self._event(t, tmp, R.FILE_CREATE)
            self._event(t + 2 * MS, tmp, R.FILE_CREATE | R.DATA_EXTEND)
            self._event(t + 9 * MS, tmp, R.FILE_CREATE | R.DATA_EXTEND | R.CLOSE)
            t_del = t + 1 * TICKS_PER_SECOND
            hp.unlink()
            orig.alive = False
            orig.si[2] = t_del
            self._event(t_del, orig, R.FILE_DELETE | R.CLOSE)
            t_ren = t_del + 200 * MS
            os.rename(tmp_hp, hp)
            tmp.path = op.path
            self.objs[op.path] = tmp
            tmp.group, tmp.case = op.group, op.case
            tmp.si = [orig.si[0], t, t_ren, t_ren]  # creation time tunnelled from the old file
            tmp.fn = [tmp.si[0], tmp.si[1], t_ren, tmp.si[3]]
            self._event(t_ren, tmp, R.RENAME_OLD_NAME, "~WRL0001.tmp")
            self._event(t_ren + MS, tmp, R.RENAME_NEW_NAME)
            self._event(t_ren + 2 * MS, tmp, R.RENAME_NEW_NAME | R.CLOSE)
            self._log(op, t, "safe-save: temp written, original deleted, temp renamed (tunnelling)")
        elif op.kind == "stomp":
            o = self.objs[op.path]
            o.method = op.method
            whole = op.method in ("M1", "M2")
            forged = self.ft(op.forged_to, zero=whole)
            if op.method in ("M1", "M2"):
                # PowerShell / BulkFileChanger: SetFileTime on B, M, A. Windows sets C itself.
                o.si = [forged, forged + (0 if whole else 0), t, forged]
                self._event(t, o, R.BASIC_INFO_CHANGE)
                self._event(t + MS, o, R.BASIC_INFO_CHANGE | R.CLOSE)
            elif op.method == "M3":
                # nTimestomp: all four $SI values, with chosen non-zero sub-seconds.
                o.si = [forged, forged, forged, forged]
                self._event(t, o, R.BASIC_INFO_CHANGE)
                self._event(t + MS, o, R.BASIC_INFO_CHANGE | R.CLOSE)
            else:
                # SetMACE: all eight $SI and $FN values written to the raw volume;
                # modelled as leaving no USN record (no API call is made).
                o.si = [forged] * 4
                o.fn = [forged] * 4
            self._log(op, t, f"{op.method} set claimed time {format_filetime(forged, 300)} PKT")
        else:
            raise ValueError(op.kind)

    # ------------------------------------------------------------------ raw patching
    def patch_mft(self) -> dict[int, int]:
        """Write modelled timestamps into the MFT; return entry -> sequence."""
        img = NTFSImage(self.image)
        offsets = {}
        format_t = self.ft(FORMAT_TIME)
        ours = {o.entry for o in self.all_objs}
        seqs: dict[int, int] = {}
        with open(self.image, "r+b") as fh:
            for rec in img.records():
                off = img.record_offset(rec.entry)
                offsets[rec.entry] = off
                fh.seek(off)
                raw = fh.read(img.boot.record_size)
                if rec.entry not in ours:
                    if rec.in_use and rec.si is not None:
                        raw = set_si_times(raw, MACB(*[format_t] * 4))
                        if rec.file_names:
                            raw = set_fn_times(raw, MACB(*[format_t] * 4))
                        fh.seek(off)
                        fh.write(raw)
                    continue
            for o in self.all_objs:
                off = img.record_offset(o.entry)
                fh.seek(off)
                raw = fh.read(img.boot.record_size)
                rec = parse_record(raw)
                # A freed entry has its sequence number bumped (and may have
                # been re-used since), so the deleted file's sequence is one less.
                o.seq = rec.sequence if o.alive else max(1, rec.sequence - 1)
                if not o.alive:
                    continue
                seqs[o.entry] = o.seq
                raw = set_si_times(raw, MACB(*o.si))
                if rec.file_names:
                    raw = set_fn_times(raw, MACB(*o.fn))
                fh.seek(off)
                fh.write(raw)
        img.close()
        return seqs

    # ------------------------------------------------------------------ journal
    def journal_bytes(self, since: int | None = None) -> bytes:
        dir_entry = {o.path: o for o in self.all_objs if o.is_dir}
        out = bytearray()
        usn = 0x2_0000_0000  # journals rarely start at 0; leave a realistic base
        for t, o, name, parent, reason in sorted(self.journal_events, key=lambda e: e[0]):
            if since is not None and t < since:
                continue
            p = dir_entry.get(parent)
            pentry, pseq = (p.entry, p.seq) if p else (ROOT, ROOT)
            attrs = ATTR_DIR if o.is_dir else ATTR_ARCHIVE
            rec = U.build_record(usn + len(out), t, o.entry, o.seq, pentry, pseq, reason, name, attrs)
            out += rec
        return bytes(out)

    # ------------------------------------------------------------------ outputs
    def write_outputs(self) -> None:
        ext = self.out / "extracted"
        ext.mkdir(exist_ok=True)
        jbytes = self.journal_bytes()
        (ext / "UsnJrnl_J.bin").write_bytes(jbytes)
        cutoff = datetime_to_filetime(datetime(2026, 12, 15, 18, 30, tzinfo=PKT))
        (ext / "UsnJrnl_J_partial.bin").write_bytes(self.journal_bytes(since=cutoff))
        img = NTFSImage(self.image)
        mft = img.read_mft()
        (ext / "MFT.bin").write_bytes(mft)
        entries = entries_from_records(img.records())
        img.close()
        csvdir = self.out / "mftecmd_format"
        csvdir.mkdir(exist_ok=True)
        write_mftecmd_csv(entries, csvdir / "MFT_Output.csv")
        write_mftecmd_j_csv(U.parse_journal(jbytes), csvdir / "J_Output.csv")

        with open(self.out / "ground_truth.csv", "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["path", "group", "method", "case", "mft_entry", "true_created_utc",
                        "claimed_created_utc", "notes"])
            for o in sorted(self.all_objs, key=lambda x: x.entry):
                if o.is_dir or not o.alive or not o.group:
                    continue
                notes = []
                if o.method and any(a["action"] == "move" and a["detail"].endswith(o.path) for a in self.actions):
                    notes.append("moved after forging ($FN refreshed from $SI)")
                w.writerow([o.path, o.group, o.method, o.case, o.entry, format_filetime(o.true_created),
                            format_filetime(o.si[0]), "; ".join(notes)])
        with open(self.out / "actions_log.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(self.actions[0].keys()))
            w.writeheader()
            for a in sorted(self.actions, key=lambda a: a["time_utc"]):
                w.writerow(a)
        hashes = hash_file(self.image)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        with open(self.out / "EVIDENCE_USB.img.hashes.txt", "w") as fh:
            fh.write(f"Image: EVIDENCE_USB.img\nSize: {self.image.stat().st_size} bytes\nAcquired: {now}\n")
            for k, v in hashes.items():
                fh.write(f"{k.upper()}: {v}\n")
        subprocess.run(["gzip", "-k", "-f", "-9", str(self.image)], check=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="evidence", type=Path)
    ap.add_argument("--size-mb", type=int, default=48)
    args = ap.parse_args(argv)
    for tool in ("mkntfs", "ntfs-3g"):
        if not shutil.which(tool):
            print(f"error: {tool} not found (sudo apt install ntfs-3g)", file=sys.stderr)
            return 2
    if os.geteuid() != 0:
        print("error: run as root so ntfs-3g can mount the image (sudo)", file=sys.stderr)
        return 2
    b = Builder(args.out, args.size_mb)
    ops = build_ops()
    print(f"[1/5] formatting {b.image} ({args.size_mb} MiB NTFS, label EVIDENCE_USB)")
    b.make_image()
    print(f"[2/5] replaying {len(ops)} scenario actions through ntfs-3g")
    b.replay(ops)
    print("[3/5] writing Windows/forging-tool timestamps into raw $SI/$FN attributes")
    b.patch_mft()
    print(f"[4/5] writing USN journal ({len(b.journal_events)} records)")
    b.write_outputs()
    print(f"[5/5] done -> {args.out}/")
    for line in (args.out / "EVIDENCE_USB.img.hashes.txt").read_text().splitlines():
        print("      " + line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
